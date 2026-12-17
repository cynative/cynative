package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// oneDay is the retention unit; audit.retention_days is expressed in whole days.
const oneDay = 24 * time.Hour

// rotateDueByAge reports whether the active audit file should be rotated because
// its oldest record has aged past the retention window. It returns false when
// retention is disabled (<= 0) or the oldest-record time is unknown.
func rotateDueByAge(oldest, now time.Time, retention time.Duration) bool {
	if retention <= 0 || oldest.IsZero() {
		return false
	}
	return now.Sub(oldest) >= retention
}

// retentionFromDays converts a whole-day retention count to a Duration.
func retentionFromDays(days int) time.Duration {
	return time.Duration(min(days, int(math.MaxInt64/oneDay))) * oneDay
}

// parseFirstRecordTime extracts the timestamp of the first audit record on a
// line, used to check the active file's age under the path lock. It is best-effort:
// an empty, whitespace-only, malformed, or time-less line yields (zero, false)
// and the writer preserves a nonempty undated file on the next append.
func parseFirstRecordTime(line []byte) (time.Time, bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return time.Time{}, false
	}
	var rec struct {
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal(line, &rec); err != nil || rec.Time.IsZero() {
		return time.Time{}, false
	}
	return rec.Time, true
}

// FileConfig describes the shared log. All writers using the same path should
// use the same retention and compression settings.
type FileConfig struct {
	Path          string
	MaxSizeMB     int
	RetentionDays int
	MaxBackups    int
	Compress      bool
	// Failed reports a latched audit failure or expired settlement. Orderly
	// shutdown must still allow admitted calls to record their results.
	Failed func() bool
	// Interrupted stops the CLI's lock wait without dropping uncontended
	// result records during a graceful interrupt.
	Interrupted func() bool
}

const (
	bytesPerMB         = 1 << 20
	defaultSizeMB      = 100
	lockRetry          = 10 * time.Millisecond
	lockTimeout        = 5 * time.Second
	stagingSuffix      = ".gz.part"
	jobSuffix          = ".gz.job"
	retiredFlag   byte = 1
	// The previous writer's retention parser reads this exact format as UTC.
	backupLayout  = "2006-01-02T15-04-05.000"
	preciseLayout = "2006-01-02T15-04-05.000000000Z"
)

var (
	errOversize       = errors.New("audit: record exceeds maximum file size")
	errFileType       = errors.New("audit: expected a regular file")
	errLockBusy       = errors.New("audit: file lock busy")
	errBackupTime     = errors.New("audit: cannot represent the next backup timestamp")
	errArchiveMissing = errors.New("audit: archive disappeared during compression")
	errArchiveChanged = errors.New("audit: archive file replaced during compression")
	errSettlement     = errors.New("audit: settlement failed")
)

// A writer locks its own path only. Keep active logs out of every writer's
// lock and rotation names, including archives of extensionless logs. Fold
// case for filesystems where the same name has multiple spellings.
func validateLogName(name string) error {
	name = strings.ToUpper(strings.TrimRight(name, " ."))
	if strings.HasSuffix(name, ".LOCK") {
		return fmt.Errorf("audit: reserved lock name: %w", fs.ErrInvalid)
	}
	for _, suffix := range []string{"", ".gz", stagingSuffix, jobSuffix} {
		plain, ok := strings.CutSuffix(name, strings.ToUpper(suffix))
		if ok && (hasBackupStamp(plain) || hasBackupStamp(strings.TrimSuffix(plain, filepath.Ext(plain)))) {
			return fmt.Errorf("audit: reserved backup name: %w", fs.ErrInvalid)
		}
	}
	return nil
}

func hasBackupStamp(stem string) bool {
	for _, layout := range []string{backupLayout, preciseLayout} {
		i := len(stem) - len(layout)
		if i > 0 && stem[i-1] == '-' {
			if _, ok := backupTime(stem, stem[:i], ""); ok {
				return true
			}
		}
	}
	return false
}

// For "audit" the compressed backup and for "audit.gz" the plain backup
// both use audit-<timestamp>.gz. Return the shared startup lock and the
// competing active path. A .lock.lock cannot itself be a path
// lock because active names ending in .lock are reserved.
func startupLocks(path string) (string, string) {
	ext := filepath.Ext(path)
	if ext == "" {
		return path + ".lock.lock", path + ".gz"
	}
	stem := strings.TrimSuffix(path, ext)
	if strings.EqualFold(ext, ".gz") && filepath.Base(path) != ext && filepath.Ext(stem) == "" {
		return stem + ".lock.lock", stem
	}
	return "", ""
}

func (cfg FileConfig) check() error {
	if cfg.Failed != nil && cfg.Failed() {
		return errSettlement
	}
	return nil
}

// Check between chunks so a long compression stops at the audit latch.
type compressionSource struct {
	reader io.Reader
	cfg    FileConfig
}

func (s compressionSource) Read(p []byte) (int, error) {
	if err := s.cfg.check(); err != nil {
		return 0, err
	}
	return s.reader.Read(p)
}

type fileState struct {
	size         int64
	oldest       time.Time
	unterminated bool
}

// The logger emits a single line ending in LF. A short write or process
// exit can leave any prefix of it, even a whole object without its LF.
// Inspect the last byte under the same lock as the next append.
func unfinishedLine(r io.ReaderAt, size int64) (bool, error) {
	if size == 0 {
		return false, nil
	}
	var last [1]byte
	if _, err := r.ReadAt(last[:], size-1); err != nil {
		return false, fmt.Errorf("audit: read final byte: %w", err)
	}
	return last[0] != '\n', nil
}

// The job holds the source, stage and retirement record open until the
// writer reacquires the lock. A later generation may reuse all three names.
type archiveJob struct {
	compress func() error
	close    func() error
	retired  func() (bool, error)
	source   func() error
	stage    func() error
	publish  func() error
}

//go:generate go tool moq -out pathlock_mock_test.go . pathLock

type pathLock interface {
	io.Closer
	claim(check func() error) error
}

type fileOps struct {
	lock             func(path string) (pathLock, error)
	stat             func(path string) (fs.FileInfo, error)
	pause            func(time.Duration)
	probe            func(path string) (fileState, error)
	append           func(path string, p []byte) (int, error)
	list             func(dir string) ([]fs.DirEntry, error)
	archive          func(src, dst string) error
	reserve          func(path string) (*archiveJob, error)
	retire           func(path string) error
	remove           func(path string) error
	removedOrPending func(path string) bool
}

// A lock on the active file would follow it into the archive. Lock a stable
// sidecar instead. Never cache file descriptors, byte counts or age anchors
// between appends because another process can rotate the file at any time.
type fileWriter struct {
	mu      sync.Mutex
	closed  bool
	started bool
	cfg     FileConfig
	files   fileOps
	now     func() time.Time
}

func (w *fileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *fileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, fs.ErrClosed
	}
	var n int
	var rotated backup
	var job *archiveJob
	err := w.withLock(func() error {
		var writeErr error
		n, rotated, writeErr = w.locked(p)
		if writeErr != nil || !w.cfg.Compress || rotated.path == "" {
			return writeErr
		}
		// Reserve before any peer can prune and reuse the archive name.
		job, writeErr = w.files.reserve(rotated.path)
		return writeErr
	})
	if job == nil {
		return n, err
	}
	if err == nil {
		err = job.compress()
	}
	if err != nil {
		return n, errors.Join(err, job.close())
	}
	return n, w.publish(job)
}

// Hold all three file identities until we have the lock again. Close under
// the lock so Windows can finish a peer's pending deletion before the
// identity checks. If the lock fails, release only our handles.
func (w *fileWriter) publish(job *archiveJob) error {
	closed := false
	err := w.withLock(func() error {
		closed = true
		return job.settle()
	})
	if !closed {
		return errors.Join(err, job.close())
	}
	return err
}

// A new job file is empty. Its only valid transition is a single byte
// written by retention under the path lock. The reader holds the exact
// file open, so the signal survives unlink without a persistent journal.
func retirementRecorded(f io.ReaderAt) (bool, error) {
	var data [2]byte
	n, err := f.ReadAt(data[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if n != 1 || data[0] != retiredFlag {
		return false, errArchiveChanged
	}
	return true, nil
}

// Read the peer's decision through our own handle before closing it.
// The stage goes first during pruning. A missing source with the original
// stage still present cannot be explained by a legitimate prune.
func (job *archiveJob) settle() error {
	retired, err := job.retired()
	if err = errors.Join(err, job.close()); err != nil {
		return err
	}
	source, stage := job.source(), job.stage()
	if retired && archiveGone(stage) && (source == nil || archiveGone(source)) {
		return nil
	}
	if errors.Is(source, fs.ErrNotExist) || errors.Is(stage, fs.ErrNotExist) {
		return errArchiveMissing
	}
	if err = errors.Join(source, stage); err != nil || retired {
		// Both files may still exist if a peer stopped just after marking.
		return err
	}
	return job.publish()
}

func archiveGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, errArchiveChanged)
}

// Serialize competing first opens. Only claim the backup names after the
// active file has passed its probe, while holding both locks. Never unlink
// the synchronization file, even on failure. Both waits share one deadline.
func (w *fileWriter) open() error {
	probe := func() error {
		_, err := w.files.probe(w.cfg.Path)
		return err
	}
	guard, conflict := startupLocks(w.cfg.Path)
	if guard == "" {
		return w.withLock(probe)
	}
	deadline := w.now().Add(lockTimeout)
	return w.lockUntil(guard, deadline, func(pathLock) error {
		if err := w.checkConflict(conflict); err != nil {
			return err
		}
		return w.lockUntil(w.cfg.Path+".lock", deadline, func(lock pathLock) error {
			if err := probe(); err != nil {
				return err
			}
			return lock.claim(w.cfg.check)
		})
	})
}

// A failed probe can leave an empty lock or even an empty active file.
// A nonempty lock reserves the names across rotation. A nonempty active
// file protects records from versions that did not mark their locks.
func (w *fileWriter) occupied(path string) (bool, error) {
	for _, name := range []string{path + ".lock", path} {
		info, err := w.files.stat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if !info.Mode().IsRegular() || info.Size() != 0 {
			return true, nil
		}
	}
	return false, nil
}

func (w *fileWriter) checkConflict(other string) error {
	taken, err := w.occupied(other)
	if err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("audit: conflicting backup names: %w", fs.ErrInvalid)
	}
	owned, err := w.occupied(w.cfg.Path)
	if err != nil {
		return err
	}
	// A legacy writer could stop between rotation and recreation. The
	// extensionless log alone produces plain, unsuffixed backups. Only
	// its gzip sibling produces doubly suffixed compressed backups.
	entries, err := w.files.list(filepath.Dir(w.cfg.Path))
	if err != nil {
		return err
	}
	base := filepath.Base(w.cfg.Path)
	ext := filepath.Ext(base)
	prefix := strings.ToUpper(strings.TrimSuffix(base, ext)) + "-"
	otherSuffix := ".GZ.GZ"
	if ext != "" {
		otherSuffix = ""
	}
	for _, entry := range entries {
		name := strings.ToUpper(entry.Name())
		if _, ok := backupTime(name, prefix, otherSuffix); ok {
			return fmt.Errorf("audit: conflicting backup names: %w", fs.ErrInvalid)
		}
		if _, ok := backupTime(name, prefix, ".GZ"); ok && !owned {
			return fmt.Errorf("audit: ambiguous backup owner: %w", fs.ErrInvalid)
		}
	}
	return nil
}

// Lock acquisition has its own bound even when no MCP settlement is active.
// Recheck after acquiring the lock in case the owner released it too late.
func (w *fileWriter) withLock(fn func() error) error {
	return w.lockUntil(w.cfg.Path+".lock", w.now().Add(lockTimeout), func(pathLock) error { return fn() })
}

func (w *fileWriter) lockUntil(path string, deadline time.Time, fn func(pathLock) error) error {
	waiting := false
	for {
		if err := w.lockStatus(deadline, waiting); err != nil {
			return err
		}
		lock, err := w.files.lock(path)
		if errors.Is(err, errLockBusy) {
			waiting = true
			w.files.pause(lockRetry)
			continue
		}
		if err != nil {
			return fmt.Errorf("audit: lock: %w", err)
		}
		if err = w.lockStatus(deadline, waiting); err == nil {
			err = fn(lock)
		}
		return errors.Join(err, lock.Close())
	}
}

func (w *fileWriter) lockStatus(deadline time.Time, waiting bool) error {
	if !w.now().Before(deadline) {
		return fmt.Errorf("audit: waiting for path lock: %w", context.DeadlineExceeded)
	}
	if waiting && w.cfg.Interrupted != nil && w.cfg.Interrupted() {
		return fmt.Errorf("audit: waiting for path lock: %w", context.Canceled)
	}
	return w.cfg.check()
}

func (w *fileWriter) locked(p []byte) (int, backup, error) {
	var rotated backup
	state, err := w.files.probe(w.cfg.Path)
	if err != nil {
		return 0, rotated, fmt.Errorf("audit: probe: %w", err)
	}
	limit := int64(w.cfg.MaxSizeMB)
	if limit <= 0 {
		limit = defaultSizeMB
	}
	limit = min(limit, math.MaxInt64/bytesPerMB) * bytesPerMB
	if int64(len(p)) > limit {
		return 0, rotated, errOversize
	}
	now := w.now().UTC()
	retention := retentionFromDays(w.cfg.RetentionDays)
	// A nonempty file with no usable first timestamp would otherwise
	// disable age rotation for every future writer. Preserve it once.
	unknown := state.size > 0 && state.oldest.IsZero() && retention > 0
	// Preserve a short append intact. Never join another writer's record
	// to it, even if age-based retention is disabled.
	rotate := state.unterminated || state.size > limit-int64(len(p)) || unknown ||
		rotateDueByAge(state.oldest, now, retention)
	if rotate || !w.started && retention > 0 {
		rotated, err = w.maintain(now, retention, rotate)
		if err != nil {
			return 0, rotated, fmt.Errorf("audit: rotation: %w", err)
		}
		w.started = true
	}
	if err = w.cfg.check(); err != nil {
		return 0, rotated, err
	}
	n, err := w.files.append(w.cfg.Path, p)
	return n, rotated, err
}

// A crash between gzip publication and removal of the plain archive can
// leave both. They occupy a single position in the retention order.
type backup struct {
	path  string
	at    time.Time
	files []string
}

func (w *fileWriter) backups() ([]backup, error) {
	dir, base := filepath.Split(w.cfg.Path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	entries, err := w.files.list(filepath.Dir(w.cfg.Path))
	if err != nil {
		return nil, err
	}
	var backups []backup
	group := make(map[string]int)
	for _, entry := range entries {
		// A lock left by a previous writer identifies a separate audit
		// history even when its basename looks like one of our backups.
		name, locked := strings.CutSuffix(entry.Name(), ".lock")
		plain := archiveBase(name, ext)
		at, ok := backupTime(plain, prefix, ext)
		if !ok {
			continue
		}
		if locked {
			return nil, fmt.Errorf("audit: backup name reserved by another log: %w", fs.ErrInvalid)
		}
		if !entry.Type().IsRegular() {
			return nil, errFileType
		}
		idx, found := group[plain]
		if !found {
			idx = len(backups)
			group[plain] = idx
			backups = append(backups, backup{path: filepath.Join(dir, plain), at: at})
		}
		backups[idx].files = append(backups[idx].files, filepath.Join(dir, name))
	}
	slices.SortStableFunc(backups, func(a, b backup) int { return b.at.Compare(a.at) })
	return backups, nil
}

func (w *fileWriter) maintain(now time.Time, retention time.Duration, rotate bool) (backup, error) {
	var rotated backup
	backups, err := w.backups()
	if err != nil {
		return rotated, err
	}
	if rotate {
		stamp := now.Truncate(time.Millisecond)
		if len(backups) > 0 && !stamp.After(backups[0].at) {
			stamp = backups[0].at.Truncate(time.Millisecond).Add(time.Millisecond)
		}
		dir, base := filepath.Split(w.cfg.Path)
		ext := filepath.Ext(base)
		prefix := strings.TrimSuffix(base, ext) + "-"
		name := prefix + stamp.Format(backupLayout) + ext
		if decoded, ok := backupTime(name, prefix, ext); !ok || !decoded.Equal(stamp) {
			return rotated, errBackupTime
		}
		dst := filepath.Join(dir, name)
		if err = w.cfg.check(); err != nil {
			return rotated, err
		}
		if err = w.files.archive(w.cfg.Path, dst); err != nil {
			return rotated, err
		}
		rotated = backup{path: dst, at: stamp}
	}
	return rotated, w.pruneBackups(backups, now, retention, rotate)
}

func (w *fileWriter) pruneBackups(backups []backup, now time.Time, retention time.Duration, rotate bool) error {
	// A stage or job is created after the plain backup and removed before
	// it. A standalone artifact reserves the timestamp but is no proof of
	// ownership. Neither prune it nor charge it against actual backups.
	count := 0
	for _, b := range backups {
		if !slices.Contains(b.files, b.path) && !slices.Contains(b.files, b.path+".gz") {
			continue
		}
		count++
		overCount := rotate && w.cfg.MaxBackups > 0 && count >= w.cfg.MaxBackups
		if overCount || rotateDueByAge(b.at, now, retention) {
			if err := w.prune(b); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *fileWriter) prune(b backup) error {
	// Record the decision before the first unlink. The compressor can
	// observe it even after the last name is removed and the clock rolls
	// back. Never attest to retirement of an already incomplete pair.
	if slices.Contains(b.files, b.path+jobSuffix) && slices.Contains(b.files, b.path) &&
		slices.Contains(b.files, b.path+stagingSuffix) {
		if err := w.cfg.check(); err != nil {
			return err
		}
		note := b.path + jobSuffix
		if err := w.files.retire(note); err != nil && !w.deletionConfirmed(note, err) {
			return err
		}
	}
	// ReadDir sorts by name. Remove the stage before either complete
	// copy so an interrupted prune cannot strand only a partial file.
	for _, path := range slices.Backward(b.files) {
		if err := w.cfg.check(); err != nil {
			return err
		}
		if err := w.files.remove(path); err != nil && !w.deletionConfirmed(path, err) {
			return err
		}
	}
	return nil
}

// On Windows an earlier prune can leave names visible until a failed
// compressor closes its handles outside the lock. That can happen before
// the operation or before its status check. Verify each name separately.
func (w *fileWriter) deletionConfirmed(path string, err error) bool {
	return (errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist)) && w.files.removedOrPending(path)
}

// The retirement record, stage and completed copies form one generation. The
// configured extension itself may be .gz, or empty.
func archiveBase(name, ext string) string {
	for _, suffix := range []string{stagingSuffix, jobSuffix, ".gz"} {
		if strings.HasSuffix(name, ext+suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

func backupTime(name, prefix, ext string) (time.Time, bool) {
	stamp, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return time.Time{}, false
	}
	stamp, ok = strings.CutSuffix(stamp, ext)
	if !ok {
		return time.Time{}, false
	}
	if at, err := time.Parse(backupLayout, stamp); err == nil {
		return at, at.Format(backupLayout) == stamp
	}
	// Also recognize the nanosecond UTC names used by pre-release builds.
	at, err := time.Parse(preciseLayout, stamp)
	return at, err == nil && at.Format(preciseLayout) == stamp
}

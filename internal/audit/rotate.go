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
	"unicode/utf8"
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
	plainSuffix        = ""
	gzipSuffix         = ".gz"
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

// Prune in this order, regardless of directory sorting. Removing the
// stage first keeps a complete copy available if pruning stops early.
func backupSuffixes() []string {
	return []string{stagingSuffix, jobSuffix, gzipSuffix, plainSuffix}
}

// A writer locks its own path only. Keep active logs out of every writer's
// lock and rotation names, including archives of extensionless logs. Fold
// case for filesystems where the same name has multiple spellings.
func validateLogName(name string) error {
	// Windows can drop a trailing dot or space from the active name
	// while keeping it inside the lock name.
	if name != strings.TrimRight(name, " .") {
		return fmt.Errorf("audit: trailing dot or space in log name: %w", fs.ErrInvalid)
	}
	name = strings.ToUpper(name)
	if strings.HasSuffix(name, ".LOCK") {
		return fmt.Errorf("audit: reserved lock name: %w", fs.ErrInvalid)
	}
	for _, suffix := range backupSuffixes() {
		plain, ok := strings.CutSuffix(name, strings.ToUpper(suffix))
		if ok && (hasBackupStamp(plain) || hasBackupStamp(strings.TrimSuffix(plain, filepath.Ext(plain)))) {
			return fmt.Errorf("audit: reserved backup name: %w", fs.ErrInvalid)
		}
	}
	return nil
}

func hasBackupStamp(stem string) bool {
	stamp, _ := backupStamp(stem)
	return stamp != ""
}

func backupStamp(stem string) (string, time.Time) {
	for _, layout := range []string{backupLayout, preciseLayout} {
		i := len(stem) - len(layout)
		if i > 0 && stem[i-1] == '-' {
			if at, ok := parseBackupStamp(stem[i:]); ok {
				return stem[i:], at
			}
		}
	}
	return "", time.Time{}
}

// For "audit" the compressed backup and for "audit.gz" the plain backup
// both use audit-<timestamp>.gz. Serialize all spellings of this pair
// under one guard. Active names ending in .lock are already reserved.
func startupLocks(path string) (string, string) {
	base := filepath.Base(path)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" || filepath.Ext(stem) != "" || (ext != "" && !strings.EqualFold(ext, gzipSuffix)) {
		return "", ""
	}
	other := stem
	if ext == "" {
		other += gzipSuffix
	}
	return filepath.Join(filepath.Dir(path), startupGuard(stem)), other
}

// Keep the existing ASCII locks, including when ſ and s both map to S.
// A filesystem can normalize Unicode differently from Go's case mapping.
// Serialize the remaining pairs only during startup in this directory.
func startupGuard(stem string) string {
	folded := strings.ToUpper(stem)
	// The Greek question mark, Greek varia and Kelvin sign have
	// canonical decompositions consisting entirely of ASCII.
	folded = strings.ReplaceAll(folded, "\u037e", ";")
	folded = strings.ReplaceAll(folded, "\u1fef", "\x60")
	folded = strings.ReplaceAll(folded, "\u212a", "K")
	if len(folded) == utf8.RuneCountInString(folded) {
		return strings.ToLower(folded) + ".lock.lock"
	}
	return ".unicode.lock.lock"
}

type backupPattern struct {
	prefix, ext string
	suffixes    []string
	foldCase    bool
}

func (cfg FileConfig) backupPattern() backupPattern {
	base := filepath.Base(cfg.Path)
	ext := filepath.Ext(base)
	return backupPattern{prefix: strings.TrimSuffix(base, ext) + "-", ext: ext, suffixes: backupSuffixes()}
}

func (cfg FileConfig) sizeLimit() int64 {
	mb := int64(cfg.MaxSizeMB)
	if mb <= 0 {
		mb = defaultSizeMB
	}
	return min(mb, math.MaxInt64/bytesPerMB) * bytesPerMB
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
	match            func(path string, entry fs.DirEntry) error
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
	var job *archiveJob
	err := w.withLock(func() error {
		rotated, err := w.prepareAppend(int64(len(p)))
		if err != nil {
			return err
		}
		if err = w.cfg.check(); err != nil {
			return err
		}
		n, err = w.files.append(w.cfg.Path, p)
		if err == nil && w.cfg.Compress && rotated != "" {
			// Reserve before any peer can prune and reuse the archive name.
			job, err = w.files.reserve(rotated)
		}
		return err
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

func (w *fileWriter) checkConflict(other string) error {
	dir := filepath.Dir(w.cfg.Path)
	entries, err := w.files.list(dir)
	if err != nil {
		return err
	}
	// A legacy writer could stop between rotation and recreation. The
	// extensionless log alone produces plain, unsuffixed backups. Only
	// its gzip sibling produces doubly suffixed compressed backups.
	pattern := w.cfg.backupPattern()
	otherSuffix := gzipSuffix + gzipSuffix
	if pattern.ext != "" {
		otherSuffix = plainSuffix
	}
	pattern = backupPattern{prefix: pattern.prefix, suffixes: []string{otherSuffix, gzipSuffix}, foldCase: true}
	// Look up the configured spelling directly as well. A filesystem
	// can accept a composed name and list its decomposed equivalent.
	claims := []string{other + ".lock", other}
	folded := strings.ToUpper(other)
	var ambiguous bool
	for _, entry := range entries {
		name := strings.ToUpper(entry.Name())
		if strings.TrimSuffix(name, ".LOCK") == folded && entry.Name() != other && entry.Name() != other+".lock" {
			claims = append(claims, entry.Name())
		}
		file, matchErr := w.lookupBackup(entry, pattern)
		if matchErr != nil {
			return matchErr
		}
		if file.stamp == "" || file.locked || file.pending {
			continue
		}
		if file.suffix == otherSuffix {
			return fmt.Errorf("audit: conflicting backup names: %w", fs.ErrInvalid)
		}
		ambiguous = true
	}
	taken, err := w.occupied(claims...)
	if err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("audit: conflicting log name: %w", fs.ErrInvalid)
	}
	if !ambiguous {
		return nil
	}
	base := filepath.Base(w.cfg.Path)
	if owned, statErr := w.occupied(base+".lock", base); owned || statErr != nil {
		return statErr
	}
	return fmt.Errorf("audit: ambiguous backup owner: %w", fs.ErrInvalid)
}

// A failed probe can leave an empty lock or active file. A nonempty
// lock reserves the names across rotation, and a nonempty log protects
// records from versions that did not mark their locks.
func (w *fileWriter) occupied(names ...string) (bool, error) {
	dir := filepath.Dir(w.cfg.Path)
	for _, name := range names {
		info, err := w.files.stat(filepath.Join(dir, name))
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

// prepareAppend runs under the path lock. Return the new archive path only
// when the active file rotated, so the writer can reserve it for compression.
func (w *fileWriter) prepareAppend(size int64) (string, error) {
	state, err := w.files.probe(w.cfg.Path)
	if err != nil {
		return "", fmt.Errorf("audit: probe: %w", err)
	}
	limit := w.cfg.sizeLimit()
	if size > limit {
		return "", errOversize
	}
	now := w.now().UTC()
	retention := retentionFromDays(w.cfg.RetentionDays)
	// Preserve a short append even if age retention is disabled. When enabled,
	// preserve undated records once so they cannot prevent future age rotation.
	undated := retention > 0 && state.size > 0 && state.oldest.IsZero()
	rotate := state.unterminated || state.size > limit-size || undated || rotateDueByAge(state.oldest, now, retention)
	if !rotate && (w.started || retention <= 0) {
		return "", nil
	}
	rotated, err := w.maintain(now, retention, rotate)
	if err != nil {
		return "", fmt.Errorf("audit: rotation: %w", err)
	}
	w.started = true
	return rotated, nil
}

// A crash between gzip publication and removal of the plain archive can
// leave both. They occupy a single position in the retention order.
type backup struct {
	at    time.Time
	files map[string]string // Archive suffix to actual path, preserving directory spelling.
}

type backupFile struct {
	stamp, suffix string
	at            time.Time
	locked        bool
	pending       bool
}

// Match the timestamp from the right. A directory can return a different
// spelling or even a different byte length for the configured stem and
// extension. Use the filesystem to confirm ownership before pruning.
func (w *fileWriter) lookupBackup(entry fs.DirEntry, pattern backupPattern) (backupFile, error) {
	folded := strings.ToUpper(entry.Name())
	name, locked := strings.CutSuffix(folded, ".LOCK")
	for _, suffix := range pattern.suffixes {
		stem, ok := strings.CutSuffix(name, strings.ToUpper(suffix))
		if !ok {
			continue
		}
		if pattern.ext != "" {
			stem = strings.TrimSuffix(stem, filepath.Ext(stem))
		}
		stamp, at := backupStamp(stem)
		if stamp == "" {
			continue
		}
		expected := pattern.prefix + stamp + pattern.ext + suffix
		if locked {
			expected += ".lock"
		}
		file := backupFile{stamp: stamp, suffix: suffix, at: at, locked: locked}
		if expected == entry.Name() || (pattern.foldCase && strings.ToUpper(expected) == folded) {
			return file, nil
		}
		dir := filepath.Dir(w.cfg.Path)
		err := w.files.match(filepath.Join(dir, expected), entry)
		// Windows may deny access to a retired file or lose its identity
		// while the compressor still holds it open. Reserve its timestamp
		// without treating the name as a file we can prune.
		gone := archiveGone(err)
		if (errors.Is(err, fs.ErrPermission) || (gone && strings.ToUpper(expected) == folded)) &&
			w.files.removedOrPending(filepath.Join(dir, entry.Name())) {
			return backupFile{stamp: stamp, at: at, pending: true}, nil
		}
		if !gone {
			return file, err
		}
	}
	return backupFile{}, nil
}

func (w *fileWriter) backups() ([]backup, error) {
	dir := filepath.Dir(w.cfg.Path)
	pattern := w.cfg.backupPattern()
	entries, err := w.files.list(dir)
	if err != nil {
		return nil, err
	}
	var backups []backup
	group := make(map[string]int)
	for _, entry := range entries {
		file, matchErr := w.lookupBackup(entry, pattern)
		if matchErr != nil {
			return nil, matchErr
		}
		if file.stamp == "" {
			continue
		}
		// A lock left by a previous writer identifies a separate audit
		// history even when its basename looks like one of our backups.
		if file.locked {
			return nil, fmt.Errorf("audit: backup name reserved by another log: %w", fs.ErrInvalid)
		}
		if !entry.Type().IsRegular() {
			return nil, errFileType
		}
		idx, found := group[file.stamp]
		if !found {
			idx = len(backups)
			group[file.stamp] = idx
			backups = append(backups, backup{at: file.at, files: make(map[string]string)})
		}
		if !file.pending {
			backups[idx].files[file.suffix] = filepath.Join(dir, entry.Name())
		}
	}
	slices.SortStableFunc(backups, func(a, b backup) int { return b.at.Compare(a.at) })
	return backups, nil
}

func (w *fileWriter) maintain(now time.Time, retention time.Duration, rotate bool) (string, error) {
	var rotated string
	backups, err := w.backups()
	if err != nil {
		return "", err
	}
	if rotate {
		stamp := now.Truncate(time.Millisecond)
		if len(backups) > 0 && !stamp.After(backups[0].at) {
			stamp = backups[0].at.Truncate(time.Millisecond).Add(time.Millisecond)
		}
		pattern := w.cfg.backupPattern()
		encoded := stamp.Format(backupLayout)
		if decoded, ok := parseBackupStamp(encoded); !ok || !decoded.Equal(stamp) {
			return "", errBackupTime
		}
		rotated = filepath.Join(filepath.Dir(w.cfg.Path), pattern.prefix+encoded+pattern.ext)
		if err = w.cfg.check(); err != nil {
			return "", err
		}
		if err = w.files.archive(w.cfg.Path, rotated); err != nil {
			return "", err
		}
	}
	return rotated, w.pruneBackups(backups, now, retention, rotate)
}

func (w *fileWriter) pruneBackups(backups []backup, now time.Time, retention time.Duration, rotate bool) error {
	// Pending deletions and standalone compression artifacts reserve
	// timestamps but do not count toward retention or need pruning.
	count := 0
	for _, b := range backups {
		if b.files[plainSuffix] == "" && b.files[gzipSuffix] == "" {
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
	if b.files[plainSuffix] != "" && b.files[jobSuffix] != "" && b.files[stagingSuffix] != "" {
		if err := w.pruneFile(b.files[jobSuffix], w.files.retire); err != nil {
			return err
		}
	}
	for _, suffix := range backupSuffixes() {
		path := b.files[suffix]
		if path == "" {
			continue
		}
		if err := w.pruneFile(path, w.files.remove); err != nil {
			return err
		}
	}
	return nil
}

func (w *fileWriter) pruneFile(path string, action func(string) error) error {
	if err := w.cfg.check(); err != nil {
		return err
	}
	err := action(path)
	if (errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist)) && w.files.removedOrPending(path) {
		return nil
	}
	return err
}

func parseBackupStamp(stamp string) (time.Time, bool) {
	if at, err := time.Parse(backupLayout, stamp); err == nil {
		return at, at.Format(backupLayout) == stamp
	}
	// Also recognize the nanosecond UTC names used by pre-release builds.
	at, err := time.Parse(preciseLayout, stamp)
	return at, err == nil && at.Format(preciseLayout) == stamp
}

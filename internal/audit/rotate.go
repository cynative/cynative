package audit

import (
	"bytes"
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
	// Failed reports a latched audit failure. Orderly shutdown must still
	// allow admitted calls to record their results.
	Failed func() bool
}

const (
	bytesPerMB    = 1 << 20
	defaultSizeMB = 100
	lockRetry     = 10 * time.Millisecond
	// The previous writer's retention parser reads this exact format as UTC.
	backupLayout  = "2006-01-02T15-04-05.000"
	preciseLayout = "2006-01-02T15-04-05.000000000Z"
)

var (
	errOversize       = errors.New("audit: record exceeds maximum file size")
	errFileType       = errors.New("audit: expected a regular file")
	errLockBusy       = errors.New("audit: file lock busy")
	errArchiveMissing = errors.New("audit: archive disappeared before compression")
	errSettlement     = errors.New("audit: settlement failed")
)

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
	size   int64
	oldest time.Time
}

type exclusive func(func() error) error

type fileOps struct {
	lock     func(path string) (io.Closer, error)
	pause    func(time.Duration)
	probe    func(path string) (fileState, error)
	append   func(path string, p []byte) (int, error)
	list     func(dir string) ([]fs.DirEntry, error)
	archive  func(src, dst string) error
	compress func(path string, publish exclusive) (bool, error)
	remove   func(path string) error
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
	err := w.withLock(func() error {
		var writeErr error
		n, rotated, writeErr = w.locked(p)
		return writeErr
	})
	if err != nil || !w.cfg.Compress || rotated.path == "" {
		return n, err
	}
	// The plain archive is complete. Other writers can append and rotate
	// while we compress it. Reacquire the path lock only to publish.
	missing, err := w.files.compress(rotated.path, w.withLock)
	if err == nil && missing {
		err = w.withLock(func() error { return w.confirmPruned(rotated) })
	}
	return n, err
}

// Never sleep in a blocking kernel lock after an MCP settlement has expired.
// A waiting writer also rechecks the latch immediately after acquiring the lock.
func (w *fileWriter) withLock(fn func() error) error {
	for {
		if err := w.cfg.check(); err != nil {
			return err
		}
		lock, err := w.files.lock(w.cfg.Path + ".lock")
		if errors.Is(err, errLockBusy) {
			w.files.pause(lockRetry)
			continue
		}
		if err != nil {
			return fmt.Errorf("audit: lock: %w", err)
		}
		if err = w.cfg.check(); err == nil {
			err = fn()
		}
		return errors.Join(err, lock.Close())
	}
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
	rotate := state.size > limit-int64(len(p)) || unknown || rotateDueByAge(state.oldest, now, retention)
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
		name := entry.Name()
		at, ok := backupTime(name, prefix, ext)
		if !ok {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, errFileType
		}
		plain := name
		if strings.HasSuffix(name, ext+".gz") {
			plain = strings.TrimSuffix(name, ".gz")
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
		ext := filepath.Ext(w.cfg.Path)
		dst := strings.TrimSuffix(w.cfg.Path, ext) + "-" + stamp.Format(backupLayout) + ext
		if err = w.cfg.check(); err != nil {
			return rotated, err
		}
		if err = w.files.archive(w.cfg.Path, dst); err != nil {
			return rotated, err
		}
		rotated = backup{path: dst, at: stamp}
	}
	for i, b := range backups {
		overCount := rotate && w.cfg.MaxBackups > 0 && i >= w.cfg.MaxBackups-1
		if overCount || rotateDueByAge(b.at, now, retention) {
			if err = w.prune(b); err != nil {
				return rotated, err
			}
		}
	}
	return rotated, nil
}

func (w *fileWriter) prune(b backup) error {
	for _, path := range b.files {
		if err := w.cfg.check(); err != nil {
			return err
		}
		if err := w.files.remove(path); err != nil {
			return err
		}
	}
	return nil
}

// Never restore a backup a peer has already retired. An unexplained loss
// remains fatal. This check runs under the same lock as retention.
func (w *fileWriter) confirmPruned(b backup) error {
	if rotateDueByAge(b.at, w.now(), retentionFromDays(w.cfg.RetentionDays)) {
		return nil
	}
	backups, err := w.backups()
	if err != nil {
		return err
	}
	n := w.cfg.MaxBackups
	if n > 0 && len(backups) >= n && backups[n-1].at.After(b.at) {
		return nil
	}
	return errArchiveMissing
}

func backupTime(name, prefix, ext string) (time.Time, bool) {
	stamp, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return time.Time{}, false
	}
	if compressed, gz := strings.CutSuffix(stamp, ext+".gz"); gz {
		stamp = compressed
	} else {
		stamp, ok = strings.CutSuffix(stamp, ext)
		if !ok {
			return time.Time{}, false
		}
	}
	if at, err := time.Parse(backupLayout, stamp); err == nil {
		return at, at.Format(backupLayout) == stamp
	}
	// Also recognize the nanosecond UTC names used by pre-release builds.
	at, err := time.Parse(preciseLayout, stamp)
	return at, err == nil && at.Format(preciseLayout) == stamp
}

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
// so a parse problem never forces or blocks a rotation.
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
}

const (
	bytesPerMB    = 1 << 20
	defaultSizeMB = 100
	backupLayout  = "2006-01-02T15-04-05.000000000Z"
	legacyLayout  = "2006-01-02T15-04-05.000"
)

var (
	errOversize = errors.New("audit: record exceeds maximum file size")
	errFileType = errors.New("audit: expected a regular file")
)

type fileState struct {
	size   int64
	oldest time.Time
}

type fileOps struct {
	lock    func(path string) (io.Closer, error)
	probe   func(path string) (fileState, error)
	append  func(path string, p []byte) (int, error)
	list    func(dir string) ([]fs.DirEntry, error)
	archive func(src, dst string, compress bool) error
	remove  func(path string) error
}

// A lock on the active file would follow it into the archive. Lock a stable
// sidecar instead. Never cache file descriptors, byte counts or age anchors
// between appends because another process can rotate the file at any time.
type fileWriter struct {
	mu     sync.Mutex
	closed bool
	cfg    FileConfig
	files  fileOps
	now    func() time.Time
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
	return w.commit(p, false)
}

func (w *fileWriter) commit(p []byte, opening bool) (int, error) {
	lock, err := w.files.lock(w.cfg.Path + ".lock")
	if err != nil {
		return 0, fmt.Errorf("audit: lock: %w", err)
	}
	n, err := w.locked(p, opening)
	return n, errors.Join(err, lock.Close())
}

func (w *fileWriter) locked(p []byte, opening bool) (int, error) {
	state, err := w.files.probe(w.cfg.Path)
	if err != nil {
		return 0, fmt.Errorf("audit: probe: %w", err)
	}
	limit := int64(w.cfg.MaxSizeMB)
	if limit <= 0 {
		limit = defaultSizeMB
	}
	limit = min(limit, math.MaxInt64/bytesPerMB) * bytesPerMB
	if int64(len(p)) > limit {
		return 0, errOversize
	}
	now := w.now().UTC()
	retention := retentionFromDays(w.cfg.RetentionDays)
	rotate := !opening && (state.size > limit-int64(len(p)) || rotateDueByAge(state.oldest, now, retention))
	if opening || rotate {
		if err = w.maintain(now, retention, rotate); err != nil {
			return 0, fmt.Errorf("audit: rotation: %w", err)
		}
	}
	if opening {
		return 0, nil
	}

	return w.files.append(w.cfg.Path, p)
}

type backup struct {
	path string
	at   time.Time
}

// maintain runs synchronously inside the append settlement. Errors preserving
// the old file or pruning expired backups must reach the audit failure latch.
func (w *fileWriter) maintain(now time.Time, retention time.Duration, rotate bool) error {
	dir, base := filepath.Split(w.cfg.Path)
	ext := filepath.Ext(base)
	prefix := strings.TrimSuffix(base, ext) + "-"
	entries, err := w.files.list(filepath.Dir(w.cfg.Path))
	if err != nil {
		return err
	}
	var backups []backup
	for _, entry := range entries {
		at, ok := backupTime(entry.Name(), prefix, ext)
		if !ok {
			continue
		}
		if !entry.Type().IsRegular() {
			return errFileType
		}
		backups = append(backups, backup{filepath.Join(dir, entry.Name()), at})
	}
	slices.SortFunc(backups, func(a, b backup) int { return b.at.Compare(a.at) })
	keep := w.cfg.MaxBackups
	if rotate {
		keep--
		stamp := now
		if len(backups) > 0 && !stamp.After(backups[0].at) {
			stamp = backups[0].at.Add(time.Nanosecond)
		}
		dst := filepath.Join(dir, prefix+stamp.Format(backupLayout)+ext)
		if err = w.files.archive(w.cfg.Path, dst, w.cfg.Compress); err != nil {
			return err
		}
	}
	for i, b := range backups {
		if w.cfg.MaxBackups > 0 && i >= keep || rotateDueByAge(b.at, now, retention) {
			if err = w.files.remove(b.path); err != nil {
				return err
			}
		}
	}
	return nil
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
	// Earlier releases wrote millisecond timestamps in local time.
	at, err := time.ParseInLocation(legacyLayout, stamp, time.Local)
	return at, err == nil && at.Format(legacyLayout) == stamp
}

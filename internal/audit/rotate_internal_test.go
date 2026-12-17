package audit

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"
)

func TestRotateDueByAge(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour

	tests := []struct {
		name      string
		oldest    time.Time
		now       time.Time
		retention time.Duration
		want      bool
	}{
		{"disabled retention zero", base.Add(-100 * day), base, 0, false},
		{"disabled retention negative", base.Add(-100 * day), base, -day, false},
		{"oldest unknown", time.Time{}, base, day, false},
		{"younger than retention", base.Add(-12 * time.Hour), base, day, false},
		{"exactly retention", base.Add(-day), base, day, true},
		{"older than retention", base.Add(-3 * day), base, day, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := rotateDueByAge(tt.oldest, tt.now, tt.retention); got != tt.want {
				t.Errorf("rotateDueByAge(%v,%v,%v) = %v, want %v",
					tt.oldest, tt.now, tt.retention, got, tt.want)
			}
		})
	}
}

func TestRetentionFromDays(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		days int
		want time.Duration
	}{
		{"zero", 0, 0},
		{"one day", 1, 24 * time.Hour},
		{"thirty days", 30, 30 * 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := retentionFromDays(tt.days); got != tt.want {
				t.Errorf("retentionFromDays(%d) = %v, want %v", tt.days, got, tt.want)
			}
		})
	}
}

func TestParseFirstRecordTime(t *testing.T) {
	t.Parallel()

	want := time.Date(2026, 6, 19, 9, 30, 0, 0, time.UTC)
	tests := []struct {
		name   string
		line   []byte
		wantOK bool
	}{
		{"valid record", []byte(`{"time":"2026-06-19T09:30:00Z","seq":1,"actor":"x"}` + "\n"), true},
		{"extra fields ignored", []byte(`{"actor":"x","time":"2026-06-19T09:30:00Z","result":"y"}`), true},
		{"empty", []byte(""), false},
		{"whitespace only", []byte("   \n"), false},
		{"malformed json", []byte("{not json"), false},
		{"no time field", []byte(`{"seq":1,"actor":"x"}`), false},
		{"zero time", []byte(`{"time":"0001-01-01T00:00:00Z"}`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseFirstRecordTime(tt.line)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && !got.Equal(want) {
				t.Errorf("time = %v, want %v", got, want)
			}
		})
	}
}

type lockCloser func() error

func (f lockCloser) Close() error { return f() }

func TestSharedFileWriter(t *testing.T) {
	t.Parallel()

	const size = 1 << 20
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	for _, tc := range []rotationCase{
		{"fresh", fileState{}, 1, false},
		{"within retention", fileState{oldest: now.Add(-oneDay + time.Second)}, 1, false},
		{"aged", fileState{oldest: now.Add(-oneDay)}, 1, true},
		{"disabled", fileState{oldest: now.Add(-oneDay)}, 0, false},
		{"exact fit", fileState{size: size - 2}, 1, false},
		{"size", fileState{size: size - 1}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			testWritePair(t, tc, now)
		})
	}
}

type rotationCase struct {
	name   string
	state  fileState
	days   int
	rotate bool
}

func testWritePair(t *testing.T, tc rotationCase, now time.Time) {
	t.Helper()
	var locked bool
	var writes, rotations int
	underLock := func(scope string, path, expected string) {
		t.Helper()
		if !locked || path != expected {
			t.Fatalf("%s on %q outside lock or wrong path", scope, path)
		}
	}
	cfg := FileConfig{Path: filepath.Join("dir", "a.log"), MaxSizeMB: 1, RetentionDays: tc.days, Compress: true}
	files := fileOps{
		lock: func(path string) (io.Closer, error) {
			if locked || path != cfg.Path+".lock" {
				t.Fatalf("bad lock on %q", path)
			}
			locked = true
			return lockCloser(func() error { locked = false; return nil }), nil
		},
		probe: func(path string) (fileState, error) {
			underLock("probe", path, cfg.Path)
			if writes == 0 {
				return tc.state, nil
			}
			return fileState{size: 2, oldest: now}, nil
		},
		list: func(dir string) ([]fs.DirEntry, error) {
			underLock("list", dir, "dir")
			return nil, nil
		},
		append: func(path string, p []byte) (int, error) {
			underLock("append", path, cfg.Path)
			writes++
			return len(p), nil
		},
		archive: func(src, dst string, compress bool) error {
			if !locked || src != cfg.Path ||
				dst != filepath.Join("dir", "a-2026-06-22T12-00-00.000000000Z.log") ||
				!compress {
				t.Fatalf("bad archive %q -> %q", src, dst)
			}
			rotations++
			return nil
		},
	}
	w := &fileWriter{cfg: cfg, files: files, now: func() time.Time { return now }}
	for range 2 {
		if n, err := w.Write([]byte("a\n")); err != nil || n != 2 || locked {
			t.Fatalf("append %d, err=%v, locked=%v", n, err, locked)
		}
	}
	if writes != 2 || rotations > 1 || tc.rotate != (rotations == 1) {
		t.Fatalf("writes=%d, rotations=%d", writes, rotations)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(nil); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("closed write: %v", err)
	}
}

func TestSharedFileWriter_FailClosed(t *testing.T) {
	t.Parallel()

	for _, fail := range []string{"lock", "probe", "list", "archive", "prune", "write", "unlock"} {
		t.Run(fail, func(t *testing.T) {
			t.Parallel()

			testFileError(t, fail)
		})
	}
}

func testFileError(t *testing.T, fail string) {
	t.Helper()
	sentinel := errors.New("disk error")
	var steps []string
	step := func(name string) error {
		steps = append(steps, name)
		if fail == name {
			return sentinel
		}
		return nil
	}
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	w := &fileWriter{
		cfg: FileConfig{Path: "a.log", RetentionDays: 1},
		now: func() time.Time { return now },
		files: fileOps{
			lock: func(string) (io.Closer, error) {
				return lockCloser(func() error { return step("unlock") }), step("lock")
			},
			probe: func(string) (fileState, error) { return fileState{oldest: now.Add(-oneDay)}, step("probe") },
			list: func(string) ([]fs.DirEntry, error) {
				entries, err := fs.ReadDir(fstest.MapFS{"a-2026-06-19T12-00-00.000.log": {}}, ".")
				if err != nil {
					t.Fatal(err)
				}
				return entries, step("list")
			},
			archive: func(string, string, bool) error { return step("archive") },
			remove:  func(string) error { return step("prune") },
			append:  func(string, []byte) (int, error) { return 0, step("write") },
		},
	}
	logger := New(w)
	for range 2 {
		if err := logger.Log(Record{}); !errors.Is(err, ErrLog) || !errors.Is(err, sentinel) {
			t.Fatalf("error %v", err)
		}
	}
	order := []string{"lock", "probe", "list", "archive", "prune", "write", "unlock"}
	want := slices.Clone(order[:slices.Index(order, fail)+1])
	if fail != "lock" && fail != "unlock" {
		want = append(want, "unlock")
	}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %v, want %v", steps, want)
	}
}

func TestSharedFileWriter_Oversized(t *testing.T) {
	t.Parallel()
	w := &fileWriter{cfg: FileConfig{MaxSizeMB: 1}, files: fileOps{
		lock:  func(string) (io.Closer, error) { return io.NopCloser(bytes.NewReader(nil)), nil },
		probe: func(string) (fileState, error) { return fileState{}, nil },
	}}
	if _, err := w.Write(make([]byte, 1+(1<<20))); !errors.Is(err, errOversize) {
		t.Fatalf("oversize = %v", err)
	}
}

func TestSharedFileWriter_BackupSelection(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	const newName = "a-2026-06-22T12-00-00.000000000Z.log"
	files := fstest.MapFS{
		"a.log": {}, "other.log": {}, "a-helper.log": {}, "a-x.txt": {}, "a-2020-01-01T00-00-00.000.log.gz": {},
		newName: {}, "a-2026-06-22T11-00-00.000000000Z.log.gz": {},
	}
	var archived, removed string
	w := &fileWriter{
		cfg: FileConfig{Path: "a.log", MaxBackups: 3},
		files: fileOps{
			list:    func(dir string) ([]fs.DirEntry, error) { return fs.ReadDir(files, dir) },
			archive: func(_, target string, _ bool) error { archived = target; return nil },
			remove:  func(path string) error { removed += path; return nil },
		},
	}
	if err := w.maintain(now, 0, true); err != nil {
		t.Fatal(err)
	}
	if archived != "a-2026-06-22T12-00-00.000000001Z.log" || removed != "a-2020-01-01T00-00-00.000.log.gz" {
		t.Fatalf("archived %q removed %q", archived, removed)
	}
	files[newName].Mode = fs.ModeDir
	if err := w.maintain(now, 0, false); !errors.Is(err, errFileType) {
		t.Fatalf("directory in backups: %v", err)
	}
}

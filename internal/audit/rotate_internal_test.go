package audit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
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
		{"unknown age", fileState{size: 2}, 1, true},
		{"unknown age disabled", fileState{size: 2}, 0, false},
		{"exact fit", fileState{size: size - 2, oldest: now}, 1, false},
		{"size", fileState{size: size - 1, oldest: now}, 1, true},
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
	var writes, rotations, compressed int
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
		archive: func(src, dst string) error {
			underLock("archive source", src, cfg.Path)
			underLock("archive target", dst, filepath.Join("dir", "a-2026-06-22T12-00-00.000.log"))
			rotations++
			return nil
		},
		compress: func(path string, publish exclusive) (bool, error) {
			if locked || writes != 1 {
				t.Fatal("compression must follow the committed append and unlock")
			}
			return false, publish(func() error {
				underLock("publish", path, filepath.Join("dir", "a-2026-06-22T12-00-00.000.log"))
				compressed++
				return nil
			})
		},
	}
	w := &fileWriter{cfg: cfg, files: files, now: func() time.Time { return now }}
	for range 2 {
		if n, err := w.Write([]byte("a\n")); err != nil || n != 2 || locked {
			t.Fatalf("append %d, err=%v, locked=%v", n, err, locked)
		}
	}
	if writes != 2 || rotations != compressed || rotations > 1 || tc.rotate != (rotations == 1) {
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
			archive: func(string, string) error { return step("archive") },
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
	w := &fileWriter{cfg: FileConfig{MaxSizeMB: 1}, now: time.Now, files: fileOps{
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
		newName: {}, newName + ".gz": {}, "a-2026-06-22T11-00-00.000000000Z.log.gz": {},
	}
	var archived, removed string
	w := &fileWriter{
		cfg: FileConfig{Path: "a.log", MaxBackups: 3},
		files: fileOps{
			list:    func(dir string) ([]fs.DirEntry, error) { return fs.ReadDir(files, dir) },
			archive: func(_, target string) error { archived = target; return nil },
			remove:  func(path string) error { removed += path; return nil },
		},
	}
	if _, err := w.maintain(now, 0, true); err != nil {
		t.Fatal(err)
	}
	if archived != "a-2026-06-22T12-00-00.001.log" || removed != "a-2020-01-01T00-00-00.000.log.gz" {
		t.Fatalf("archived %q removed %q", archived, removed)
	}
	files[newName].Mode = fs.ModeDir
	if _, err := w.maintain(now, 0, false); !errors.Is(err, errFileType) {
		t.Fatalf("directory in backups: %v", err)
	}
}

func openTestWriter(t *testing.T, cfg FileConfig) *fileWriter {
	t.Helper()
	f, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f.(*fileWriter)
}

func TestSharedFileWriter_Settlement(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"busy", "acquired", "probe", "list", "prune", "compress"} {
		t.Run(at, func(t *testing.T) {
			t.Parallel()
			testSettlement(t, at)
		})
	}
}

func testSettlement(t *testing.T, at string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	var failed bool
	w := openTestWriter(t, FileConfig{Path: path, RetentionDays: 1, Failed: func() bool { return failed }})
	switch at {
	case "busy":
		lock, err := lockFile(path + ".lock")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Close() }()
		w.files.pause = func(d time.Duration) {
			if d != lockRetry {
				t.Fatal("unexpected retry interval")
			}
			failed = true
		}
	case "acquired":
		w.files.lock = func(string) (io.Closer, error) {
			failed = true
			return io.NopCloser(bytes.NewReader(nil)), nil
		}
		w.files.probe = func(string) (fileState, error) { t.Fatal("probed after failure"); return fileState{}, nil }
	case "probe":
		w.files.probe = func(string) (fileState, error) { failed = true; return fileState{}, nil }
	case "list", "prune":
		if at == "list" {
			w.files.probe = func(string) (fileState, error) { return fileState{size: 1}, nil }
		}
		w.files.list = func(string) ([]fs.DirEntry, error) {
			failed = true
			return fs.ReadDir(fstest.MapFS{"audit-2001-01-01T00-00-00.000.log": {}}, ".")
		}
		w.files.remove = func(string) error { t.Fatal("pruned after failure"); return nil }
		w.files.archive = func(string, string) error { t.Fatal("rotated after failure"); return nil }
	case "compress":
		src := compressionSource{cfg: w.cfg, reader: bytes.NewReader([]byte("abc"))}
		var buf [1]byte
		if n, err := src.Read(buf[:]); n != 1 || err != nil || buf[0] != 'a' {
			t.Fatal("could not read before failure")
		}
		failed = true
		if n, err := src.Read(buf[:]); n != 0 || !errors.Is(err, errSettlement) {
			t.Fatal("read continued after failure")
		}
	}
	if n, err := w.Write([]byte("late")); n != 0 || !errors.Is(err, errSettlement) {
		t.Fatalf("late append n=%d err=%v", n, err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("log changed after expiry: %v", err)
	}
}

func TestSharedFileWriter_CompressionOverlapsPeer(t *testing.T) {
	t.Parallel()
	for _, retire := range []bool{false, true} {
		name := "append"
		if retire {
			name = "rotate and retire"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testPeerDuringCompression(t, retire)
		})
	}
}

func testPeerDuringCompression(t *testing.T, retire bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := FileConfig{Path: path, MaxSizeMB: 1, MaxBackups: 1, Compress: true}
	w, peer := openTestWriter(t, cfg), openTestWriter(t, cfg)
	// A rotation by the peer in the same millisecond must select a fresh name.
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	w.now = func() time.Time { return now }
	peer.now = w.now
	if _, err := w.Write(bytes.Repeat([]byte{'a'}, 1<<20)); err != nil {
		t.Fatal(err)
	}
	peer.files.pause = func(time.Duration) { t.Fatal("peer blocked on compression") }
	var first string
	w.files.compress = func(src string, publish exclusive) (bool, error) {
		first = src
		return cfg.compressBackup(src, afterReservation(t, src, publish, func() {
			row := []byte("peer\n")
			if retire {
				row = bytes.Repeat([]byte{'p'}, 1<<20)
			}
			if _, err := peer.Write(row); err != nil {
				t.Fatal(err)
			}
		}))
	}
	if n, err := w.Write([]byte("writer\n")); n != 7 || err != nil {
		t.Fatalf("write %d: %v", n, err)
	}
	if first == "" {
		t.Fatal("missing compression")
	}
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plain file retained: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(filepath.Dir(path), "audit-*.log.gz"))
	if err != nil || len(archives) != 1 || (archives[0] == first+".gz") == retire {
		t.Fatalf("archives %v, error %v", archives, err)
	}
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*"+stagingSuffix))
	if err != nil || len(left) != 0 {
		t.Fatal("temporary archive retained")
	}
}

// Run the peer after the compressor has opened both files and released
// the path lock, before it copies any data.
func afterReservation(t *testing.T, src string, locked exclusive, runPeer func()) exclusive {
	t.Helper()
	reserved := false
	return func(fn func() error) error {
		if err := locked(fn); err != nil {
			return err
		}
		if !reserved {
			reserved = true
			if _, err := os.Stat(src + stagingSuffix); err != nil {
				t.Fatal(err)
			}
			runPeer()
		}
		return nil
	}
}

func TestSharedFileWriter_UnexpectedArchiveLoss(t *testing.T) {
	t.Parallel()
	cfg := FileConfig{Path: filepath.Join(t.TempDir(), "audit.log"), RetentionDays: 1, Compress: true}
	w := openTestWriter(t, cfg)
	if _, err := w.Write([]byte("{\n")); err != nil {
		t.Fatal(err)
	}
	w.files.compress = func(path string, publish exclusive) (bool, error) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		return cfg.compressBackup(path, publish)
	}
	logger := New(w)
	if err := logger.Log(Record{}); !errors.Is(err, errArchiveMissing) || !errors.Is(err, ErrLog) {
		t.Fatalf("unexpected loss: %v", err)
	}
	now := time.Now()
	w.now = func() time.Time { return now }
	if err := w.confirmPruned(backup{at: now.Add(-oneDay)}); err != nil {
		t.Fatal(err)
	}
	w.files.list = func(string) ([]fs.DirEntry, error) { return nil, fs.ErrPermission }
	if err := w.confirmPruned(backup{at: now}); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("inaccessible directory: %v", err)
	}
}

func TestSharedFileWriter_ArchiveTimestampOverflow(t *testing.T) {
	t.Parallel()
	for _, stamp := range []string{"9999-12-31T23-59-59.999", "9999-12-31T23-59-59.999999999Z"} {
		t.Run(stamp, func(t *testing.T) {
			t.Parallel()
			testArchiveTimestampOverflow(t, stamp)
		})
	}
}

func testArchiveTimestampOverflow(t *testing.T, stamp string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	future := filepath.Join(dir, "audit-"+stamp+".log")
	for _, p := range []string{path, future} {
		if err := os.WriteFile(p, []byte("preserve\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		w := openTestWriter(t, FileConfig{Path: path, RetentionDays: 1})
		if n, err := w.Write([]byte("must not append")); n != 0 || !errors.Is(err, errBackupTime) {
			t.Fatalf("unrepresentable timestamp: n=%d err=%v", n, err)
		}
	}
	for _, p := range []string{path, future} {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != "preserve\n" {
			t.Fatalf("archive collision damaged %q: %v", p, err)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
		t.Fatal("unexpected archive created")
	}
}

func TestSharedFileWriter_InterruptedGzipRetention(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{"age", "count"} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			testStagedRetention(t, reason)
		})
	}
}

func testStagedRetention(t *testing.T, reason string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	keep := filepath.Join(dir, "audit-2026-06-22T01-00-00.000.log")
	retire := filepath.Join(dir, "audit-2026-06-18T01-00-00.000.log")
	other := filepath.Join(dir, "other-2026-06-18T01-00-00.000.log.gz.part")
	cfg := FileConfig{Path: path, MaxBackups: 2, RetentionDays: 30}
	stamp := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	active := []byte("{\n")
	if reason == "age" {
		cfg.RetentionDays = 1
		active = []byte("{\"time\":\"2026-06-22T10:00:00Z\"}\n")
	}
	if err := os.WriteFile(path, active, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{keep, keep + ".gz.part", retire, retire + ".gz.part", other} {
		if err := os.WriteFile(p, []byte("pending"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w := openTestWriter(t, cfg)
	w.now = func() time.Time { return stamp }
	if _, err := w.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{retire, retire + ".gz.part"} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("generation left behind: %s err=%v", p, err)
		}
	}
	for _, p := range []string{keep, keep + ".gz.part", other} {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != "pending" {
			t.Fatalf("wrong generation pruned: %s err=%v", p, err)
		}
	}
}

func TestSharedFileWriter_ContendedOpen(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	held, err := lockFile(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	cfg := FileConfig{Path: path, Interrupted: func() bool { return true }}
	if _, err = Open(cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("contended open: %v", err)
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled open touched active file: %v", err)
	}
}

func TestSharedFileWriter_LockWait(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		want error
	}{
		{"transient", nil},
		{"uncontended result", nil},
		{"timeout", context.DeadlineExceeded},
		{"acquired too late", context.DeadlineExceeded},
		{"interrupted", context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testLockWait(t, tc.name, tc.want)
		})
	}
}

func testLockWait(t *testing.T, name string, want error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	interrupted := name == "uncontended result"
	w := openTestWriter(t, FileConfig{Path: path, Interrupted: func() bool { return interrupted }})
	now := time.Now()
	w.now = func() time.Time { return now }
	paused, released := false, false
	w.files.lock = func(string) (io.Closer, error) {
		if !paused && name != "uncontended result" {
			return nil, errLockBusy
		}
		if name == "acquired too late" {
			now = now.Add(lockTimeout)
		}
		return lockCloser(func() error { released = true; return nil }), nil
	}
	w.files.pause = func(d time.Duration) {
		if paused || d != lockRetry {
			t.Fatal("unexpected lock retry")
		}
		paused = true
		now = now.Add(d)
		switch name {
		case "timeout":
			now = now.Add(lockTimeout)
		case "interrupted":
			interrupted = true
		}
	}
	logger := New(w)
	err := logger.Log(Record{})
	if !errors.Is(err, want) || (want != nil && !errors.Is(err, ErrLog)) {
		t.Fatalf("lock wait: got %v, want %v", err, want)
	}
	if released != (want == nil || name == "acquired too late") {
		t.Fatalf("unexpected lock release: %v", released)
	}
	if want != nil && !errors.Is(logger.Log(Record{}), want) {
		t.Fatal("lock failure was not latched")
	}
	info, err := os.Stat(path)
	if err != nil || (info.Size() > 0) != (want == nil) {
		t.Fatalf("unexpected log after lock wait: %v err=%v", info, err)
	}
}

func TestSharedFileWriter_PruneConcurrentCleanup(t *testing.T) {
	t.Parallel()
	const path = "audit-2026-06-22T01-00-00.000.log"
	b := backup{path: path, files: []string{path, path + stagingSuffix}}
	var removed []string
	w := &fileWriter{files: fileOps{remove: func(name string) error {
		removed = append(removed, name)
		if name == path+stagingSuffix {
			return fs.ErrNotExist
		}
		return nil
	}}}
	if err := w.prune(b); err != nil || !slices.Equal(removed, []string{path + stagingSuffix, path}) {
		t.Fatalf("pruned %v: %v", removed, err)
	}
	w.files.remove = func(string) error { return fs.ErrNotExist }
	if err := w.prune(b); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing plain backup: %v", err)
	}
}

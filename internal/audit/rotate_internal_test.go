package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

func lockCloser(release func() error) pathLock {
	return &pathLockMock{CloseFunc: release}
}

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
		{"partial record", fileState{size: 2, oldest: now, unterminated: true}, 0, true},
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
		lock: func(path string) (pathLock, error) {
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
		reserve: func(path string) (*archiveJob, error) {
			target := filepath.Join("dir", "a-2026-06-22T12-00-00.000.log")
			underLock("reserve", path, target)
			return &archiveJob{
				compress: func() error {
					if locked || writes != 1 {
						t.Fatal("compression must follow the committed append and unlock")
					}
					compressed++
					return nil
				},
				close:   func() error { underLock("close", path, target); return nil },
				retired: func() (bool, error) { underLock("retired", path, target); return false, nil },
				source:  func() error { underLock("source", path, target); return nil },
				stage:   func() error { underLock("stage", path, target); return nil },
				publish: func() error { underLock("publish", path, target); return nil },
			}, nil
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

func runRotationCases(t *testing.T, check func(*testing.T, string), cases ...string) {
	t.Helper()
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			check(t, name)
		})
	}
}

func writeAuditFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, fileMode); err != nil {
		t.Fatal(err)
	}
}

func appendAuditRecord(t *testing.T, w io.Writer, data []byte) {
	t.Helper()
	if n, err := w.Write(data); err != nil || n != len(data) {
		t.Fatalf("append wrote %d of %d bytes: %v", n, len(data), err)
	}
}

func TestSharedFileWriter_FailClosed(t *testing.T) {
	t.Parallel()

	runRotationCases(t, testFileError, "lock", "probe", "list", "archive", "prune", "write", "unlock")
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
			lock: func(string) (pathLock, error) {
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
		lock:  func(string) (pathLock, error) { return lockCloser(func() error { return nil }), nil },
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

func TestSharedFileWriter_BackupCase(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const stamp = "2001-01-02T15-04-05.123"
	first := filepath.Join(dir, "audit.log")
	next := filepath.Join(dir, "AUDIT.LOG")
	old := filepath.Join(dir, "audit-"+stamp+".log")
	writeAuditFixture(t, old, []byte("old history\n"))
	openTestWriter(t, FileConfig{Path: first})
	w := openTestWriter(t, FileConfig{Path: next, MaxBackups: 1})
	// A case-sensitive directory can contain two genuinely distinct
	// histories. In a case-insensitive one this is the same writer.
	a, err := os.Stat(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Stat(next)
	if err != nil {
		t.Fatal(err)
	}
	separate := !os.SameFile(a, b)
	if separate {
		writeAuditFixture(t, filepath.Join(dir, "AUDIT-"+stamp+".LOG"), []byte("second history\n"))
	}
	// Leave the first compressor's handles open while its peer checks
	// the directory. Only a writer sharing this history may retire it.
	job, err := w.cfg.reserveBackup(old)
	if err != nil {
		t.Fatal(err)
	}
	closeJob := sync.OnceValue(job.close)
	t.Cleanup(func() { _ = closeJob() })
	writeAuditFixture(t, next, []byte("unfinished"))
	appendAuditRecord(t, w, []byte("current\n"))
	retired, err := job.retired()
	if err = errors.Join(err, closeJob()); err != nil || retired == separate {
		t.Fatalf("separate histories: %t, retired: %t, error: %v", separate, retired, err)
	}
	if _, err = os.Stat(filepath.Join(dir, "AUDIT-"+stamp+".LOG")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("did not prune oldest backup: %v", err)
	}
	if separate {
		if data, readErr := os.ReadFile(old); readErr != nil || string(data) != "old history\n" {
			t.Fatalf("separate history changed: %q, %v", data, readErr)
		}
	}
}

func TestSharedFileWriter_MixedCaseGeneration(t *testing.T) {
	t.Parallel()
	const plain = "audit-2001-01-02T15-04-05.123.log"
	const gzip = "Audit-2001-01-02T15-04-05.123.Log.Gz"
	const job = "audit-2001-01-02T15-04-05.123.LOG.GZ.job"
	const stage = "AUDIT-2001-01-02T15-04-05.123.log.gz.part"
	files := fstest.MapFS{plain: {}, gzip: {}, job: {}, stage: {}}
	var operations []string
	record := func(name string) error { operations = append(operations, name); return nil }
	w := &fileWriter{
		cfg: FileConfig{Path: "audit.LOG"},
		files: fileOps{
			list: func(dir string) ([]fs.DirEntry, error) { return fs.ReadDir(files, dir) },
			match: func(path string, entry fs.DirEntry) error {
				if !strings.EqualFold(path, entry.Name()) {
					t.Fatalf("unexpected lookup: %q for %q", path, entry.Name())
				}
				return nil
			},
			retire: record, remove: record,
		},
	}
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	if _, err := w.maintain(
		now,
		oneDay,
		false,
	); err != nil ||
		!slices.Equal(operations, []string{job, stage, job, gzip, plain}) {
		t.Fatalf("unexpected retention order or spelling: %v, %v", operations, err)
	}
	files[stage+".LOCK"] = &fstest.MapFile{}
	if _, err := w.backups(); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("missed competing lock: %v", err)
	}
	w.files.match = func(string, fs.DirEntry) error { return fs.ErrPermission }
	w.files.removedOrPending = func(string) bool { return false }
	if _, err := w.backups(); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("ignored identity check failure: %v", err)
	}
	// The native query must use the actual spelling from the directory,
	// including the stage, job and both complete copies.
	delete(files, stage+".LOCK")
	var checked []string
	w.files.removedOrPending = func(name string) bool {
		checked = append(checked, name)
		return files[name] != nil
	}
	// The names still block reuse even though none can be pruned again.
	w.cfg.MaxBackups = 1
	sameTime := time.Date(2001, 1, 2, 15, 4, 5, 123*int(time.Millisecond), time.UTC)
	for _, failure := range []error{fs.ErrPermission, fs.ErrNotExist, errArchiveChanged} {
		var archived string
		operations, checked = nil, nil
		w.files.archive = func(_, dst string) error { archived = dst; return nil }
		w.files.match = func(string, fs.DirEntry) error { return failure }
		_, err := w.maintain(sameTime, oneDay, true)
		if err != nil || archived != "audit-2001-01-02T15-04-05.124.LOG" || len(operations) != 0 ||
			!slices.Equal(checked, []string{stage, gzip, job, plain}) {
			t.Fatalf("pending aliases (%v): %q, %v, %v, %v", failure, archived, checked, operations, err)
		}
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
	runRotationCases(t, testSettlement, "busy", "acquired", "probe", "list", "prune", "compress")
}

func testSettlement(t *testing.T, at string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	var failed bool
	w := openTestWriter(t, FileConfig{Path: path, RetentionDays: 1, Failed: func() bool { return failed }})
	switch at {
	case "busy":
		// Force contention independently of any inherited descriptors
		// briefly held by concurrent process tests.
		w.files.lock = func(string) (pathLock, error) { return nil, errLockBusy }
		w.files.pause = func(d time.Duration) {
			if d != lockRetry {
				t.Fatal("unexpected retry interval")
			}
			failed = true
		}
	case "acquired":
		w.files.lock = func(string) (pathLock, error) {
			failed = true
			return lockCloser(func() error { return nil }), nil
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
			name = "two rotations while source and stage stay open"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testPeerDuringCompression(t, retire, nil)
		})
	}
}

func testPeerDuringCompression(t *testing.T, retire bool, remove func(string) error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := FileConfig{Path: path, MaxSizeMB: 1, MaxBackups: 1, Compress: true}
	w, peer := openTestWriter(t, cfg), openTestWriter(t, cfg)
	if remove != nil {
		peer.files.remove = remove
	}
	// A rotation by the peer in the same millisecond must select a fresh name.
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	w.now = func() time.Time { return now }
	peer.now = w.now
	appendAuditRecord(t, w, bytes.Repeat([]byte{'a'}, 1<<20))
	// A nonblocking lock can report a transient retry even after Close.
	// Advance the injected clock so the normal timeout still catches a stall.
	pause := peer.files.pause
	peer.files.pause = func(d time.Duration) {
		now = now.Add(d)
		pause(d)
	}
	w.files.pause = peer.files.pause
	var first string
	afterReservation(t, w, func(src string) {
		first = src
		row := []byte("peer\n")
		if retire {
			row = bytes.Repeat([]byte{'p'}, 1<<20)
		}
		appendAuditRecord(t, peer, row)
		// Re-scan the directory after retiring the first generation.
		// The first compressor still holds the source, stage and job open.
		if retire {
			appendAuditRecord(t, peer, []byte("next\n"))
		}
	})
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
	if retire {
		checkSuccessor(t, archives[0], bytes.Repeat([]byte{'p'}, 1<<20))
	}
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*"+stagingSuffix))
	if err != nil || len(left) != 0 {
		t.Fatal("temporary archive retained")
	}
}

// Run the peer after the compressor has opened its files and released
// the path lock, before it copies any data.
func afterReservation(t *testing.T, w *fileWriter, runPeer func(string)) {
	t.Helper()
	held := false
	lock := w.files.lock
	w.files.lock = func(path string) (pathLock, error) {
		f, err := lock(path)
		if err != nil {
			return nil, err
		}
		held = true
		return lockCloser(func() error {
			closeErr := f.Close()
			held = false
			return closeErr
		}), nil
	}
	reserve := w.files.reserve
	w.files.reserve = func(src string) (*archiveJob, error) {
		job, err := reserve(src)
		if err != nil {
			return nil, err
		}
		compress := job.compress
		job.compress = func() error {
			if held {
				t.Fatal("compression started before releasing the path lock")
			}
			if _, statErr := os.Stat(src + stagingSuffix); statErr != nil {
				t.Fatal(statErr)
			}
			runPeer(src)
			return compress()
		}
		return job, nil
	}
}

func TestSharedFileWriter_UnexpectedArchiveLoss(t *testing.T) {
	t.Parallel()
	cfg := FileConfig{Path: filepath.Join(t.TempDir(), "audit.log"), RetentionDays: 1, Compress: true}
	w := openTestWriter(t, cfg)
	appendAuditRecord(t, w, []byte("{\n"))
	afterReservation(t, w, func(path string) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	})
	logger := New(w)
	if err := logger.Log(Record{}); !errors.Is(err, errArchiveMissing) || !errors.Is(err, ErrLog) {
		t.Fatalf("unexpected loss: %v", err)
	}
}

func TestSharedFileWriter_ArchiveTimestampOverflow(t *testing.T) {
	t.Parallel()
	runRotationCases(t, testArchiveTimestampOverflow, "9999-12-31T23-59-59.999", "9999-12-31T23-59-59.999999999Z")
}

func testArchiveTimestampOverflow(t *testing.T, stamp string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	future := filepath.Join(dir, "audit-"+stamp+".log")
	for _, p := range []string{path, future} {
		writeAuditFixture(t, p, []byte("preserve\n"))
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
	runRotationCases(t, testStagedRetention, "age", "count")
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
	writeAuditFixture(t, path, active)
	for _, p := range []string{keep, keep + ".gz.part", retire, retire + ".gz.part", other} {
		writeAuditFixture(t, p, []byte("pending"))
	}
	w := openTestWriter(t, cfg)
	w.now = func() time.Time { return stamp }
	appendAuditRecord(t, w, []byte("new\n"))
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
	w.files.lock = func(string) (pathLock, error) {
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

func compressingBackup(path string) backup {
	return backup{files: map[string]string{"": path, jobSuffix: path + jobSuffix, stagingSuffix: path + stagingSuffix}}
}

func TestSharedFileWriter_PruneStageFirst(t *testing.T) {
	t.Parallel()
	const path = "audit-2026-06-22T01-00-00.000.log"
	b := backup{files: map[string]string{"": path, stagingSuffix: path + stagingSuffix}}
	var removed []string
	w := &fileWriter{files: fileOps{remove: func(name string) error {
		removed = append(removed, name)
		return nil
	}}}
	if err := w.prune(b); err != nil || !slices.Equal(removed, []string{path + stagingSuffix, path}) {
		t.Fatalf("pruned %v: %v", removed, err)
	}
	w.files.remove = func(string) error { return fs.ErrNotExist }
	w.files.removedOrPending = func(string) bool { return false }
	if err := w.prune(b); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing stage under lock: %v", err)
	}
}

// A publication can succeed and still report an unlock error. Delay its
// return while another writer ages out the backup and, after a wall-clock
// correction, reuses the timestamp. The old error handler must leave the
// successor's stage alone.
func TestSharedFileWriter_StageReuse(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := FileConfig{Path: path, MaxSizeMB: 1, RetentionDays: 1, Compress: true}
	old := openTestWriter(t, cfg)
	next := openTestWriter(t, cfg)
	pruner := openTestWriter(t, cfg)
	stamp := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	old.now = func() time.Time { return stamp }
	next.now = old.now
	pruner.now = func() time.Time { return stamp.Add(oneDay) }
	plain := filepath.Join(filepath.Dir(path), "audit-"+stamp.Format(backupLayout)+".log")
	appendAuditRecord(t, old, []byte("rotate me\n"))
	// The active file is a minute younger than the archive at pruning time.
	first := []byte("{\"time\":\"2026-06-22T12:01:00Z\"}\n")
	published, resume := make(chan struct{}), make(chan struct{})
	allowReturn := sync.OnceFunc(func() { close(resume) })
	defer allowReturn()
	old.files.lock = delayedUnlock(plain+".gz", published, resume)
	done := make(chan error, 1)
	go func() {
		_, err := old.Write(first)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("first writer returned before publication: %v", err)
	case <-published:
	}
	appendAuditRecord(t, pruner, []byte("fresh\n"))
	if _, err := os.Stat(plain + ".gz"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("original generation not pruned: %v", err)
	}
	var reused bool
	afterReservation(t, next, func(src string) {
		reused = src == plain
		allowReturn()
		if oldErr := <-done; !errors.Is(oldErr, fs.ErrInvalid) {
			t.Fatalf("expected delayed unlock error: %v", oldErr)
		}
	})
	if _, err := next.Write(bytes.Repeat([]byte{'z'}, 1<<20)); err != nil || !reused {
		t.Fatalf("successor publication after timestamp reuse: reused=%t err=%v", reused, err)
	}
	checkSuccessor(t, plain+".gz", append(first, []byte("fresh\n")...))
}

func checkSuccessor(t *testing.T, path string, want []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rd, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rd)
	if closeErr := rd.Close(); err != nil || closeErr != nil || !bytes.Equal(want, got) {
		t.Fatalf("successor archive length %d, want %d: %v, %v", len(got), len(want), err, closeErr)
	}
}

func delayedUnlock(
	publishedPath string,
	published chan<- struct{},
	resume <-chan struct{},
) func(string) (pathLock, error) {
	return func(path string) (pathLock, error) {
		lock, lockErr := lockFile(path)
		if lockErr != nil {
			return nil, lockErr
		}
		return lockCloser(func() error {
			if err := lock.Close(); err != nil {
				return err
			}
			if _, err := os.Stat(publishedPath); err == nil {
				close(published)
				<-resume
				return fs.ErrInvalid
			}
			return nil
		}), nil
	}
}

func TestSharedFileWriter_ReplacedFiles(t *testing.T) {
	t.Parallel()
	runRotationCases(t, testArchiveReplacement, "plain", "stage", "record")
}

func testArchiveReplacement(t *testing.T, name string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	w := openTestWriter(t, FileConfig{Path: path, RetentionDays: 1, Compress: true})
	appendAuditRecord(t, w, []byte("rotate me\n"))
	var replacement string
	afterReservation(t, w, func(src string) {
		replacement = src
		switch name {
		case "stage":
			replacement += stagingSuffix
		case "record":
			replacement += jobSuffix
		}
		if err := os.Rename(replacement, replacement+".previous"); err != nil {
			t.Fatal(err)
		}
		writeAuditFixture(t, replacement, []byte("next generation"))
	})
	if err := New(w).Log(Record{}); !errors.Is(err, errArchiveChanged) || !errors.Is(err, ErrLog) {
		t.Fatalf("replacement accepted: %v", err)
	}
	data, err := os.ReadFile(replacement)
	if err != nil || string(data) != "next generation" {
		t.Fatalf("successor changed: %q, %v", data, err)
	}
	gz, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.gz"))
	if err != nil || len(gz) != 0 {
		t.Fatalf("unexpected publication: %v, %v", gz, err)
	}
}

func TestSharedFileWriter_CompressionFailures(t *testing.T) {
	t.Parallel()
	runRotationCases(
		t,
		testCompressionFailure,
		"reserve",
		"unlock",
		"compress",
		"relock",
		"close",
		"retirement",
		"source",
		"stage",
		"publish",
	)
}

func testCompressionFailure(t *testing.T, fail string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	w := openTestWriter(t, FileConfig{Path: path, RetentionDays: 1, Compress: true})
	appendAuditRecord(t, w, []byte("rotate me\n"))
	failAt := func(step string) error {
		if step == fail {
			return fs.ErrPermission
		}
		return nil
	}
	var locks, closed int
	var published, copied bool
	w.files.lock = func(string) (pathLock, error) {
		locks++
		if locks > 1 {
			return lockCloser(func() error { return nil }), failAt("relock")
		}
		return lockCloser(func() error { return failAt("unlock") }), nil
	}
	w.files.reserve = func(string) (*archiveJob, error) {
		if err := failAt("reserve"); err != nil {
			return nil, err
		}
		return &archiveJob{
			compress: func() error { copied = true; return failAt("compress") },
			close:    func() error { closed++; return failAt("close") },
			retired:  func() (bool, error) { return false, failAt("retirement") },
			source:   func() error { return failAt("source") },
			stage:    func() error { return failAt("stage") },
			publish:  func() error { published = true; return failAt("publish") },
		}, nil
	}
	logger := New(w)
	for range 2 {
		if err := logger.Log(Record{}); !errors.Is(err, fs.ErrPermission) || !errors.Is(err, ErrLog) {
			t.Fatalf("compression failure not latched: %v", err)
		}
	}
	wantClose := 1
	if fail == "reserve" {
		wantClose = 0
	}
	wantCopy := fail != "reserve" && fail != "unlock"
	if closed != wantClose || copied != wantCopy || published != (fail == "publish") {
		t.Fatalf("closed=%d copied=%t published=%t", closed, copied, published)
	}
}

func TestSharedFileWriter_Retirement(t *testing.T) {
	t.Parallel()
	runRotationCases(t, testRetirement,
		"rollback", "reuse", "reserved again", "partial prune", "marked only",
		"plain missing", "both missing", "stage missing", "plain missing before prune",
	)
}

func testRetirement(t *testing.T, name string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	cfg := FileConfig{Path: path, MaxSizeMB: 1, RetentionDays: 1, Compress: true}
	w := openTestWriter(t, cfg)
	peer := openTestWriter(t, cfg)
	stamp := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	now := stamp
	w.now = func() time.Time { return now }
	peer.now = func() time.Time { return stamp.Add(oneDay) }
	appendAuditRecord(t, w, []byte("rotate me\n"))
	first := []byte("{\"time\":\"2026-06-22T12:01:00Z\"}\n")
	var source string
	afterReservation(t, w, func(src string) {
		source = src
		switch name {
		case "plain missing", "both missing", "stage missing":
			now = peer.now()
			removeUnconfirmed(t, src, name)
		default:
			retireDuringCopy(t, peer, src, name)
		}
	})
	_, err := w.Write(first)
	switch name {
	case "rollback", "reuse", "reserved again", "partial prune", "marked only":
		if err != nil {
			t.Fatalf("legitimate retirement failed: %v", err)
		}
		checkRetirement(t, cfg, peer.now(), source, name, first)
	default:
		if !errors.Is(err, errArchiveMissing) {
			t.Fatalf("unexplained loss not detected: %v", err)
		}
	}
}

func removeUnconfirmed(t *testing.T, src, name string) {
	t.Helper()
	if name != "stage missing" {
		if err := os.Remove(src); err != nil {
			t.Fatal(err)
		}
	}
	if name != "plain missing" {
		if err := os.Remove(src + stagingSuffix); err != nil {
			t.Fatal(err)
		}
	}
}

func retireDuringCopy(t *testing.T, peer *fileWriter, src, name string) {
	t.Helper()
	pause := name == "partial prune" || name == "plain missing before prune" || name == "marked only"
	if pause {
		peer.files.remove = func(path string) error {
			if path != src+stagingSuffix {
				t.Fatalf("unexpected first removal: %q", path)
			}
			switch name {
			case "plain missing before prune":
				path = src
			case "marked only":
				return fs.ErrInvalid
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			return fs.ErrInvalid
		}
	}
	_, err := peer.Write([]byte("peer\n"))
	if pause {
		if !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("expected interruption: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if name == "reserved again" {
		reserveSuccessor(t, peer, src)
	}
	if name == "reuse" {
		next := openTestWriter(t, peer.cfg)
		now := peer.now().Add(-oneDay)
		next.now = func() time.Time { return now }
		if _, writeErr := next.Write(bytes.Repeat([]byte{'z'}, 1<<20)); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
}

// Simulate a later generation that still owns all three names at settlement.
func reserveSuccessor(t *testing.T, w *fileWriter, src string) {
	t.Helper()
	err := w.withLock(func() error {
		for _, suffix := range []string{"", stagingSuffix, jobSuffix} {
			body := []byte("successor")
			if suffix == jobSuffix {
				body = nil
			}
			if err := os.WriteFile(src+suffix, body, 0o600); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func checkRetirement(t *testing.T, cfg FileConfig, at time.Time, source, name string, first []byte) {
	t.Helper()
	if name == "reuse" {
		checkSuccessor(t, source+".gz", append(first, []byte("peer\n")...))
		return
	}
	if _, err := os.Stat(source + ".gz"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("retired backup published: %v", err)
	}
	if name == "reserved again" {
		for _, suffix := range []string{"", stagingSuffix, jobSuffix} {
			data, err := os.ReadFile(source + suffix)
			want := "successor"
			if suffix == jobSuffix {
				want = ""
			}
			if err != nil || string(data) != want {
				t.Fatalf("successor %q changed: %v", suffix, err)
			}
		}
		return
	}
	// The next eligible maintenance pass finishes an interrupted prune.
	later := openTestWriter(t, cfg)
	later.now = func() time.Time { return at }
	appendAuditRecord(t, later, []byte("later\n"))
	for _, suffix := range []string{"", stagingSuffix, jobSuffix} {
		if _, err := os.Stat(source + suffix); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("leftover %q: %v", suffix, err)
		}
	}
}

func TestSharedFileWriter_RetirementRecordFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	plain := filepath.Join(filepath.Dir(path), "audit-2026-06-22T12-00-00.000.log")
	b := compressingBackup(plain)
	for _, p := range b.files {
		writeAuditFixture(t, p, []byte("malformed"))
	}
	var failed bool
	w := openTestWriter(t, FileConfig{Path: path, Failed: func() bool { return failed }})
	if err := w.prune(b); !errors.Is(err, errArchiveChanged) {
		t.Fatalf("malformed retirement: %v", err)
	}
	failed = true
	if err := w.prune(b); !errors.Is(err, errSettlement) {
		t.Fatalf("expired settlement: %v", err)
	}
	for _, p := range b.files {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != "malformed" {
			t.Fatalf("unexpected change to %q: %v", p, err)
		}
	}
	f, err := os.Open(plain + jobSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = retirementRecorded(f); !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("unreadable retirement: %v", err)
	}
}

func TestSharedFileWriter_ReservedNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, stamp := range []string{"2001-01-02T15-04-05.123", "2001-01-02T15-04-05.123456789Z"} {
		for _, ext := range []string{"", ".log", ".gz"} {
			for _, suffix := range []string{"", ".gz", stagingSuffix, jobSuffix} {
				assertReservedName(t, dir, "multi.audit-"+stamp+ext+suffix)
			}
		}
	}
	for _, name := range []string{"a.log.", "a.log ", "a.log.lock", "a.LOCK", "-2001-01-02T15-04-05.123.log.GZ.PART"} {
		assertReservedName(t, dir, name)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("reserved name created a file: %v, %v", entries, err)
	}
	for _, name := range []string{"client-a.log", "client-b.log", "client", "client.logs.gz", "client-2026-01-02.log", ".gz"} {
		openTestWriter(t, FileConfig{Path: filepath.Join(dir, name)})
	}
}

func assertReservedName(t *testing.T, dir, name string) {
	t.Helper()
	w, err := Open(FileConfig{Path: filepath.Join(dir, name)})
	if err == nil {
		_ = w.Close()
		t.Fatalf("opened reserved audit path %q", name)
	}
	if !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("reserved name %q: %v", name, err)
	}
}

func TestSharedFileWriter_UnpairedArtifacts(t *testing.T) {
	t.Parallel()
	runRotationCases(t, testUnpairedArtifacts, "age", "count")
}

func testUnpairedArtifacts(t *testing.T, reason string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	keep := filepath.Join(dir, "audit-2026-06-21T12-00-00.000.log")
	stage := filepath.Join(dir, "audit-2026-06-22T01-00-00.000.log.gz.part")
	record := filepath.Join(dir, "audit-2026-06-22T02-00-00.000.log.gz.job")
	for _, p := range []string{keep, stage, record} {
		writeAuditFixture(t, p, []byte("history\n"))
	}
	cfg := FileConfig{Path: path, RetentionDays: 1}
	now := time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC)
	if reason == "count" {
		cfg.RetentionDays, cfg.MaxBackups = 30, 2
		writeAuditFixture(t, path, []byte("rotate\n"))
	}
	w := openTestWriter(t, cfg)
	w.now = func() time.Time { return now }
	appendAuditRecord(t, w, []byte("new\n"))
	want := []string{stage, record}
	if reason == "count" {
		want = append(want, keep)
	} else if _, err := os.Stat(keep); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expired backup was not pruned: %v", err)
	}
	for _, p := range want {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != "history\n" {
			t.Fatalf("unexpected retention for %q: %q, %v", p, data, err)
		}
	}
}

func TestSharedFileWriter_DeletePending(t *testing.T) {
	t.Parallel()
	const path = "audit-2026-06-22T12-00-00.000.log"
	const note = path + jobSuffix
	const stage = path + stagingSuffix
	b := compressingBackup(path)
	for _, tc := range []struct {
		name, denied string
		probes       []string
	}{
		{"already removed", "", []string{note, stage, note, path}},
		{"retire denied", note, []string{note}},
		{"remove stage denied", stage, []string{note, stage}},
		{"remove backup denied", path, []string{note, stage, note, path}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var probes []string
			denied := func(string) error { return fs.ErrPermission }
			w := &fileWriter{files: fileOps{
				retire: denied, remove: denied,
				removedOrPending: func(name string) bool {
					probes = append(probes, name)
					return name != tc.denied
				},
			}}
			var want error
			if tc.denied != "" {
				want = fs.ErrPermission
			}
			if err := w.prune(b); !errors.Is(err, want) || !slices.Equal(probes, tc.probes) {
				t.Fatalf("probes %v, prune error %v", probes, err)
			}
		})
	}
}

func TestSharedFileWriter_OverlappingBackups(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{
		{"audit", "audit.gz"}, {"audit.gz", "audit"}, {"audit.GZ", "audit"}, {"audit", "audit.Gz"},
	} {
		t.Run(pair[0]+" before "+pair[1], func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			first := openTestWriter(t, FileConfig{Path: filepath.Join(dir, pair[0]), RetentionDays: 1})
			assertReservedName(t, dir, pair[1])
			appendAuditRecord(t, first, []byte("ok\n"))
			// The failed open must not reserve the second name.
			openTestWriter(t, first.cfg)
		})
	}
}

func TestSharedFileWriter_PriorLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "audit-2001-01-02T15-04-05.123.log")
	for _, name := range []string{archive, archive + stagingSuffix, archive + stagingSuffix + ".lock"} {
		writeAuditFixture(t, name, []byte("history\n"))
	}
	w := openTestWriter(t, FileConfig{Path: filepath.Join(dir, "audit.log"), RetentionDays: 1})
	if n, err := w.Write([]byte("new\n")); n != 0 || !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("conflict with a previous log: n=%d, err=%v", n, err)
	}
	if data, err := os.ReadFile(archive + stagingSuffix); err != nil || string(data) != "history\n" {
		t.Fatalf("lost previous log: %q, %v", data, err)
	}
}

func TestSharedFileWriter_ConcurrentFirstOpen(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"audit", "audit.gz"}, {"audit", "AuDit.Gz"}, {"ſ", "s.gz"}} {
		t.Run(pair[1], func(t *testing.T) {
			t.Parallel()
			first, _ := startupLocks(pair[0])
			second, _ := startupLocks(pair[1])
			if first != second {
				t.Fatalf("competing logs have distinct guards %q and %q", first, second)
			}
			testConcurrentFirstOpen(t, pair)
		})
	}
}

func testConcurrentFirstOpen(t *testing.T, names [2]string) {
	t.Helper()
	dir := t.TempDir()
	type result struct {
		path string
		err  error
	}
	done := make(chan result, len(names))
	var ready sync.WaitGroup
	ready.Add(len(names))
	// Align the first lock attempts, after both writers have finished
	// validating the configured paths.
	for _, name := range names {
		go func() {
			path := filepath.Join(dir, name)
			align := sync.OnceFunc(func() { ready.Done(); ready.Wait() })
			w, err := Open(FileConfig{Path: path, Failed: func() bool { align(); return false }})
			if err == nil {
				err = w.Close()
			}
			done <- result{path, err}
		}()
	}
	a, b := <-done, <-done
	if a.err != nil {
		a, b = b, a
	}
	if a.err != nil || !errors.Is(b.err, fs.ErrInvalid) {
		t.Fatalf("want one owner and one conflict, got %v and %v", a.err, b.err)
	}
	if _, err := os.Stat(b.path + ".lock"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("failed open blocked future owners: %v", err)
	}
	owner := openTestWriter(t, FileConfig{Path: a.path})
	appendAuditRecord(t, owner, []byte("retry\n"))
	assertReservedName(t, dir, filepath.Base(b.path))
}

// Simulate a directory that lists decomposed names and accepts either spelling.
func normalizedWriter(path, existing string) *fileWriter {
	decompose := func(s string) string { return strings.ReplaceAll(s, "é", "e\u0301") }
	files := fstest.MapFS{decompose(existing): {Data: []byte{1}}}
	return &fileWriter{cfg: FileConfig{Path: path}, now: time.Now, files: fileOps{
		lock: func(string) (pathLock, error) { return lockCloser(func() error { return nil }), nil },
		list: func(dir string) ([]fs.DirEntry, error) { return fs.ReadDir(files, dir) },
		stat: func(name string) (fs.FileInfo, error) { return fs.Stat(files, decompose(name)) },
		match: func(name string, entry fs.DirEntry) error {
			if decompose(name) != entry.Name() {
				return fs.ErrNotExist
			}
			return nil
		},
	}}
}

func TestSharedFileWriter_NormalizedSibling(t *testing.T) {
	t.Parallel()
	// Uppercasing before normalization can turn a combining Greek
	// subscript into a separate iota. Both spellings need one guard.
	for _, pair := range [][2]string{
		{"\u1fb3", "\u03b1\u0345.gz"},
		{"café", "cafe\u0301.gz"},
		{"İ", "I\u0307.gz"},
		{"K", "k.gz"},
		{"log\u037e", "log;.gz"},
		{"log\u1fef", "log\x60.gz"},
	} {
		guard, _ := startupLocks(pair[0])
		peer, _ := startupLocks(pair[1])
		if guard == "" || guard != peer {
			t.Fatalf("different startup guards for %q: %q and %q", pair, guard, peer)
		}
	}
	const plain = "café-2001-01-02T15-04-05.123"
	for _, pair := range [][2]string{
		{"café", "café.gz.lock"},
		{"café.gz", "café"},
		{"café", plain + ".gz"},
		{"café.gz", plain},
		{"café", plain + ".gz.gz"},
	} {
		t.Run(pair[1], func(t *testing.T) {
			t.Parallel()
			w := normalizedWriter(pair[0], pair[1])
			w.files.probe = func(string) (fileState, error) { t.Fatal("probed conflicting log"); return fileState{}, nil }
			if err := w.open(); !errors.Is(err, fs.ErrInvalid) {
				t.Fatalf("missed normalized sibling %q: %v", pair[1], err)
			}
		})
	}
	w := normalizedWriter("café.é", plain+".é.gz")
	b, err := w.backups()
	if err != nil || len(b) != 1 || b[0].files[gzipSuffix] != "cafe\u0301-2001-01-02T15-04-05.123.e\u0301.gz" {
		t.Fatalf("normalized generation: %v, %v", b, err)
	}
	w = normalizedWriter("café", plain+".gz")
	w.files.match = func(string, fs.DirEntry) error { return fs.ErrPermission }
	w.files.removedOrPending = func(string) bool { return false }
	if err = w.open(); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("ignored backup lookup failure during startup: %v", err)
	}
}

func TestSharedFileWriter_PruneAfterLastClose(t *testing.T) {
	t.Parallel()
	const path = "audit-2026-06-22T12-00-00.000.log"
	b := compressingBackup(path)
	var probes []string
	w := &fileWriter{files: fileOps{
		retire: func(string) error { return fs.ErrPermission },
		remove: func(string) error { return fs.ErrNotExist },
		removedOrPending: func(p string) bool {
			probes = append(probes, p)
			return true
		},
	}}
	want := []string{path + jobSuffix, path + stagingSuffix, path + jobSuffix, path}
	if err := w.prune(b); err != nil || !slices.Equal(probes, want) {
		t.Fatalf("prune after last close: %v, checked %v", err, probes)
	}
}

func TestSharedFileWriter_FirstOpenDeadline(t *testing.T) {
	t.Parallel()
	files := fstest.MapFS{
		"audit.lock":                       {},
		"audit.gz":                         {Data: []byte("owner\n")},
		"audit-2001-01-02T15-04-05.123.gz": {},
	}
	now := time.Now()
	var locks, inspected []string
	var released bool
	w := &fileWriter{
		cfg: FileConfig{Path: "audit.gz"},
		now: func() time.Time { return now },
		files: fileOps{
			stat: func(name string) (fs.FileInfo, error) {
				inspected = append(inspected, name)
				if released || len(locks) != 1 {
					t.Fatalf("conflict check for %q with locks %v after release=%v", name, locks, released)
				}
				return fs.Stat(files, name)
			},
			list: func(string) ([]fs.DirEntry, error) {
				return fs.ReadDir(files, ".")
			},
			pause: func(d time.Duration) { now = now.Add(d) },
			lock: func(path string) (pathLock, error) {
				locks = append(locks, path)
				if len(locks) == 1 {
					now = now.Add(lockTimeout - lockRetry)
					return lockCloser(func() error { released = true; return nil }), nil
				}
				return nil, errLockBusy
			},
		},
	}
	err := w.open()
	if !errors.Is(err, context.DeadlineExceeded) || !released ||
		!slices.Equal(locks, []string{"audit.lock.lock", "audit.gz.lock"}) ||
		!slices.Equal(inspected, []string{"audit.lock", "audit", "audit.gz.lock", "audit.gz"}) {
		t.Fatalf("startup locks %v, inspected %v, released %v, error %v", locks, inspected, released, err)
	}
}

func TestSharedFileWriter_FailedFirstOpen(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"audit", "audit.gz"}, {"audit.gz", "audit"}} {
		t.Run(pair[0], func(t *testing.T) {
			t.Parallel()
			testFailedFirstOpen(t, pair)
		})
	}
}

func testFailedFirstOpen(t *testing.T, pair [2]string) {
	t.Helper()
	dir := t.TempDir()
	bad := filepath.Join(dir, pair[0])
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	if w, err := Open(FileConfig{Path: bad}); !errors.Is(err, errFileType) {
		if err == nil {
			_ = w.Close()
		}
		t.Fatalf("open directory: %v", err)
	}
	lock, err := os.Stat(bad + ".lock")
	if err != nil || lock.Size() != 0 {
		t.Fatalf("expected an unclaimed lock, got %v, %v", lock, err)
	}
	if err = os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	cfg := FileConfig{Path: filepath.Join(dir, pair[1])}
	owner := openTestWriter(t, cfg)
	appendAuditRecord(t, owner, []byte("owner\n"))
	// Even between rotation and recreation of the active file,
	// the successful opener still owns these backup names.
	archive := filepath.Join(dir, "audit-2026-06-22T12-00-00.000.gz")
	if err = os.Rename(cfg.Path, archive); err != nil {
		t.Fatal(err)
	}
	assertReservedName(t, dir, pair[0])
	openTestWriter(t, cfg)
	if current, statErr := os.Stat(bad + ".lock"); statErr != nil || !os.SameFile(lock, current) {
		t.Fatalf("lock replaced: %v, %v", current, statErr)
	}
}

func TestSharedFileWriter_ExistingHistory(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"no lock", "unmarked lock"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active := filepath.Join(dir, "audit")
			writeAuditFixture(t, active, []byte("history\n"))
			if name == "unmarked lock" {
				writeAuditFixture(t, active+".lock", nil)
			}
			assertReservedName(t, dir, "audit.gz")
			openTestWriter(t, FileConfig{Path: active})
		})
	}
}

func TestSharedFileWriter_SettlementBeforeClaim(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.gz")
	var failed bool
	w := &fileWriter{
		cfg: FileConfig{Path: path, Failed: func() bool { return failed }},
		now: time.Now,
		files: fileOps{
			lock: lockFile, pause: time.Sleep, stat: os.Lstat, list: os.ReadDir,
			probe: func(name string) (fileState, error) {
				state, err := probeActive(name)
				failed = true
				return state, err
			},
		},
	}
	if err := w.open(); !errors.Is(err, errSettlement) {
		t.Fatalf("expected failure after the active file probe: %v", err)
	}
	for _, file := range []string{path, path + ".lock"} {
		if info, err := os.Stat(file); err != nil || info.Size() != 0 {
			t.Fatalf("unexpected claim on %q: %v, %v", file, info, err)
		}
	}
	openTestWriter(t, FileConfig{Path: filepath.Join(dir, "audit")})
	assertReservedName(t, dir, "audit.gz")
}

func TestSharedFileWriter_AmbiguousHistory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "audit-2001-01-02T15-04-05.123.gz")
	writeAuditFixture(t, archive, []byte("history\n"))
	writeAuditFixture(t, filepath.Join(dir, "audit.lock"), nil)
	assertReservedName(t, dir, "audit.gz")
	assertReservedName(t, dir, "audit")
	assertReservedName(t, dir, "AUDIT.GZ")
	if got, err := os.ReadFile(archive); err != nil || string(got) != "history\n" {
		t.Fatalf("ambiguous history changed: %q, %v", got, err)
	}
}

func TestSharedFileWriter_ClaimErrors(t *testing.T) {
	t.Parallel()
	for _, fail := range []string{"audit.lock", "audit.gz", "list", "claim"} {
		t.Run(fail, func(t *testing.T) {
			t.Parallel()
			var closed []string
			w := &fileWriter{
				cfg: FileConfig{Path: "audit.gz"}, now: time.Now,
				files: fileOps{
					lock: func(path string) (pathLock, error) {
						return &pathLockMock{
							CloseFunc: func() error { closed = append(closed, path); return nil },
							claimFunc: func(func() error) error { return fs.ErrInvalid },
						}, nil
					},
					stat: func(path string) (fs.FileInfo, error) {
						if path == fail {
							return nil, fs.ErrPermission
						}
						return nil, fs.ErrNotExist
					},
					list: func(string) ([]fs.DirEntry, error) {
						if fail == "list" {
							return nil, fs.ErrPermission
						}
						files := fstest.MapFS{"audit.lock": {}}
						if fail == "audit.gz" {
							files["audit-2001-01-02T15-04-05.123.gz"] = &fstest.MapFile{}
						}
						return fs.ReadDir(files, ".")
					},
					probe: func(string) (fileState, error) { return fileState{}, nil },
				},
			}
			want, locks := fs.ErrPermission, []string{"audit.lock.lock"}
			if fail == "claim" {
				want, locks = fs.ErrInvalid, []string{"audit.gz.lock", "audit.lock.lock"}
			}
			if err := w.open(); !errors.Is(err, want) || !slices.Equal(closed, locks) {
				t.Fatalf("failed at %q: closed %v, error %v", fail, closed, err)
			}
		})
	}
}

func TestSharedFileWriter_BackupOnlyHistory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ owner, other, suffix string }{
		{"audit", "audit.gz", ""},
		{"audit.gz", "audit", ".gz.gz"},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, tc.owner)
			archive := filepath.Join(dir, "audit-2001-01-02T15-04-05.123"+tc.suffix)
			writeAuditFixture(t, archive, []byte("history\n"))
			writeAuditFixture(t, path+".lock", nil)
			assertReservedName(t, dir, tc.other)
			openTestWriter(t, FileConfig{Path: path})
			assertReservedName(t, dir, tc.other)
			if got, err := os.ReadFile(archive); err != nil || string(got) != "history\n" {
				t.Fatalf("backup-only history changed: %q, %v", got, err)
			}
		})
	}
}

func TestSharedFileWriter_PartialAppend(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		days        int
		gzip        bool
		newlineOnly bool
	}{
		{"partial JSON", 30, false, false},
		{"partial JSON with gzip", 0, true, false},
		{"missing newline", 0, false, true},
		{"missing newline with gzip", 30, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			testPartialAppend(t, tc.days, tc.gzip, tc.newlineOnly)
		})
	}
}

func testPartialAppend(t *testing.T, days int, compress, missingNewline bool) {
	t.Helper()
	dir := t.TempDir()
	cfg := FileConfig{Path: filepath.Join(dir, "audit.log"), RetentionDays: days, Compress: compress}
	peer, broken := openTestWriter(t, cfg), openTestWriter(t, cfg)
	logger := New(peer, WithActor("mcp"))
	if err := logger.Log(Record{CallID: "earlier", Phase: PhaseAttempt}); err != nil {
		t.Fatal(err)
	}

	// Leave a short second line after a recent, valid timestamp. The
	// already running peer must check the boundary again on each append.
	write := broken.files.append
	broken.files.append = func(path string, line []byte) (int, error) {
		end := len(line) / 2
		if missingNewline {
			end = len(line) - 1
		}
		return write(path, line[:end])
	}
	failed := New(broken, WithActor("other"))
	if err := failed.Log(Record{CallID: "short"}); !errors.Is(err, io.ErrShortWrite) || !errors.Is(err, ErrLog) {
		t.Fatalf("expected a latched short write, got %v", err)
	}
	damaged, err := os.ReadFile(cfg.Path)
	if err != nil || bytes.HasSuffix(damaged, []byte("\n")) || bytes.Count(damaged, []byte("\n")) != 1 {
		t.Fatalf("expected one record and an unfinished line: %v", err)
	}
	if err = logger.Log(Record{CallID: "next", Phase: PhaseAttempt}); err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(cfg.Path)
	var next Record
	if err != nil || !bytes.HasSuffix(active, []byte("\n")) || json.Unmarshal(active, &next) != nil ||
		next.Actor != "mcp" || next.CallID != "next" || next.Phase != PhaseAttempt || next.Seq != 2 {
		t.Fatalf("peer acknowledged an unreadable attempt: %v, %q", err, active)
	}
	archives, err := filepath.Glob(filepath.Join(dir, "audit-*.log*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("expected one archive, got %v, %v", archives, err)
	}
	if compress {
		checkSuccessor(t, archives[0], damaged)
	} else if data, readErr := os.ReadFile(archives[0]); readErr != nil || !bytes.Equal(data, damaged) {
		t.Fatalf("partial line or prior records lost: %v", readErr)
	}
}

func TestSharedFileWriter_UnfinishedLineFailure(t *testing.T) {
	t.Parallel()
	if _, err := unfinishedLine(bytes.NewReader(nil), 1); !errors.Is(err, io.EOF) {
		t.Fatalf("unreadable final byte: %v", err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFixture(t, path, []byte("{"))
	w := openTestWriter(t, FileConfig{Path: path})
	w.files.archive = func(string, string) error { return fs.ErrPermission }
	logger := New(w)
	err := logger.Log(Record{CallID: "blocked", Phase: PhaseAttempt})
	if !errors.Is(err, ErrLog) || !errors.Is(err, fs.ErrPermission) || !errors.Is(logger.Err(), err) {
		t.Fatalf("failed rotation did not latch: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "{" {
		t.Fatalf("unfinished line changed after rotation failure: %v, %q", err, got)
	}
}

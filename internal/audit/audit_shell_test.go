package audit_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/audit"
)

// wantPerm is the expected audit-file mode (named to satisfy the mnd linter on
// the mode comparisons below).
const wantPerm os.FileMode = 0o600

func TestOpen_CreatesFileWith0600(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "sub", "audit.log")
	w, err := audit.Open(audit.FileConfig{Path: path, MaxSizeMB: 100, RetentionDays: 30, Compress: false})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != wantPerm {
		t.Errorf("perm: got %o want 600", perm)
	}
}

func TestOpen_ChmodsPreexisting0644(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	w, err := audit.Open(audit.FileConfig{Path: path, MaxSizeMB: 100, RetentionDays: 30, Compress: false})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = w.Close() }()

	info, _ := os.Stat(path)
	if perm := info.Mode().Perm(); perm != wantPerm {
		t.Errorf("perm after chmod: got %o want 600", perm)
	}
}

func TestOpen_BadPath_Errors(t *testing.T) {
	t.Parallel()

	// A path whose parent is a regular file cannot be created.
	file := filepath.Join(t.TempDir(), "afile")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_, err := audit.Open(audit.FileConfig{Path: filepath.Join(file, "audit.log"), MaxSizeMB: 1, RetentionDays: 1})
	if err == nil {
		t.Fatal("expected error for unwritable path")
	}
}

func TestOpen_WritesAppendableLine(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "audit.log")
	w, err := audit.Open(audit.FileConfig{Path: path, MaxSizeMB: 100, RetentionDays: 30})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, werr := w.Write([]byte("line\n")); werr != nil {
		t.Fatalf("write: %v", werr)
	}
	_ = w.Close()

	b, _ := os.ReadFile(path)
	if string(b) != "line\n" {
		t.Errorf("content: %q", b)
	}
}

func TestOpen_AgeRotatesStaleActiveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")

	// Seed a stale active file: one record dated 3 days ago.
	stale := fmt.Sprintf(`{"time":%q,"seq":1,"actor":"seed","result":%q}`+"\n",
		time.Now().Add(-72*time.Hour).Format(time.RFC3339Nano), strings.Repeat("s", 8192))
	if err := os.WriteFile(path, []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}

	w, err := audit.Open(audit.FileConfig{Path: path, MaxSizeMB: 100, RetentionDays: 1, Compress: false})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = w.Close() }()

	if _, werr := w.Write([]byte(`{"time":"now","seq":2}` + "\n")); werr != nil {
		t.Fatalf("write: %v", werr)
	}

	// The first append rotates the stale active file to a timestamped backup.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var backups int
	for _, e := range entries {
		if e.Name() != "audit.log" && strings.HasPrefix(e.Name(), "audit-") {
			backups++
		}
	}
	if backups == 0 {
		t.Fatalf("expected a rotated backup for the stale active file; dir=%v", entries)
	}
}

const (
	processRecords = 12
	recordBytes    = 150 << 10
	groupSize      = 4
)

// TestAuditWriterProcess is run in a fresh process by TestAuditConcurrentRotation.
// Each writer opens the active path before any writer is released.
func TestAuditWriterProcess(t *testing.T) {
	t.Parallel()

	args := flag.Args()
	if len(args) != 5 || args[0] != "audit-writer" {
		return
	}
	path, actor := args[1], args[2]
	stamp, err := time.Parse(time.RFC3339Nano, args[4])
	if err != nil {
		t.Fatal(err)
	}
	w, err := audit.Open(audit.FileConfig{
		Path: path, MaxSizeMB: 1, MaxBackups: 10, RetentionDays: 30,
		Compress: args[3] == "true",
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stdout, "ready")
	if _, err = io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	for i := range processRecords {
		line, encodeErr := json.Marshal(writerRecord(actor, i, stamp))
		if encodeErr != nil {
			t.Fatal(encodeErr)
		}
		if n, writeErr := w.Write(append(line, '\n')); n != len(line)+1 || writeErr != nil {
			t.Fatalf("write %d: n=%d, error=%v", i, n, writeErr)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
}

func writerRecord(actor string, i int, stamp time.Time) audit.Record {
	outer := actor + "-" + strconv.Itoa(i/groupSize)
	rec := audit.Record{
		Time: stamp, Seq: uint64(i + 1), Actor: actor, CallID: outer, Phase: audit.PhaseAttempt,
		Result: strings.Repeat(actor[:1], recordBytes),
	}
	if i%groupSize == 1 || i%groupSize == 2 {
		rec.CallID = outer + "-child"
		rec.ParentCallID = outer
	}
	if i%groupSize >= 2 {
		rec.Phase = audit.PhaseResult
	}
	return rec
}

func TestAuditConcurrentRotation(t *testing.T) {
	t.Parallel()
	for _, compress := range []bool{false, true} {
		t.Run("compress="+strconv.FormatBool(compress), func(t *testing.T) {
			t.Parallel()
			// Exercise compressed archive and staging paths beyond MAX_PATH
			// on the native Windows test job. Each component stays short.
			path := filepath.Join(t.TempDir(), strings.Repeat("a", 120), strings.Repeat("b", 120), "multi.audit.log")
			actors := []string{"cli", "mcp1", "mcp2"}
			stamp := time.Now().UTC()
			startAuditWriters(t, path, actors, compress, stamp)
			backups, err := filepath.Glob(filepath.Join(filepath.Dir(path), "multi.audit-*.log*"))
			if err != nil || len(backups) != 5 {
				t.Fatalf("expected 5 rotations, got %d: %v", len(backups), err)
			}
			next := make(map[string]int)
			for _, backup := range backups {
				if strings.HasSuffix(backup, ".gz") != compress {
					t.Fatalf("compression mismatch: %s", backup)
				}
				checkAuditFile(t, backup, next, stamp)
			}
			checkAuditFile(t, path, next, stamp)
			for _, actor := range actors {
				if next[actor] != processRecords {
					t.Fatalf("%s: got %d records", actor, next[actor])
				}
			}
		})
	}
}

func startAuditWriters(t *testing.T, path string, actors []string, compress bool, stamp time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	read, release, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = read.Close(); _ = release.Close() }()
	var writers []*exec.Cmd
	for _, actor := range actors {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAuditWriterProcess$", "--",
			"audit-writer", path, actor, strconv.FormatBool(compress), stamp.Format(time.RFC3339Nano))
		cmd.Stdin, cmd.Stderr = read, os.Stderr
		out, pipeErr := cmd.StdoutPipe()
		if pipeErr != nil {
			t.Fatal(pipeErr)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		writers = append(writers, cmd)
		if line, readErr := bufio.NewReader(out).ReadString('\n'); line != "ready\n" || readErr != nil {
			t.Fatalf("writer not ready: %q, %v", line, readErr)
		}
	}
	if err = release.Close(); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range writers {
		if err = cmd.Wait(); err != nil {
			t.Errorf("writer failed: %v", err)
		}
	}
}

func checkAuditFile(t *testing.T, path string, next map[string]int, stamp time.Time) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(path, ".gz") {
		rd, gzErr := gzip.NewReader(bytes.NewReader(data))
		if gzErr != nil {
			t.Fatal(gzErr)
		}
		data, err = io.ReadAll(rd)
		if err != nil {
			t.Fatal(err)
		}
		if err = rd.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if len(data) > 1<<20 || !bytes.HasSuffix(data, []byte("\n")) {
		t.Fatalf("bad file %s size %d", path, len(data))
	}
	for line := range bytes.SplitSeq(data[:len(data)-1], []byte("\n")) {
		var rec audit.Record
		if err = json.Unmarshal(line, &rec); err != nil || rec.Actor == "" {
			t.Fatalf("broken record in %s: %v", path, err)
		}
		expected, marshalErr := json.Marshal(writerRecord(rec.Actor, next[rec.Actor], stamp))
		if marshalErr != nil || !bytes.Equal(expected, line) {
			t.Fatalf("%s record %d corrupt, missing or duplicated", rec.Actor, rec.Seq)
		}
		next[rec.Actor]++
	}
}

func TestOpen_UndatedFileRotatesOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	const broken = "{\n"
	if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		w, err := audit.Open(audit.FileConfig{Path: path, RetentionDays: 1})
		if err != nil {
			t.Fatal(err)
		}
		l := audit.New(w)
		if err = l.Log(audit.Record{}); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	archives, err := filepath.Glob(filepath.Join(dir, "audit-*.log"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("archives=%v err=%v", archives, err)
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(archives[0]), "audit-"), ".log")
	// The rollback writer parses the entire suffix at millisecond precision.
	if _, err = time.Parse("2006-01-02T15-04-05.000", stamp); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(archives[0])
	if err != nil || string(old) != broken {
		t.Fatalf("original not preserved: %v", err)
	}
	active, err := os.ReadFile(path)
	if err != nil || bytes.Count(active, []byte("\n")) != 2 {
		t.Fatalf("valid records lost: %v", err)
	}
}

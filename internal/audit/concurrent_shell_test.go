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
	if len(args) != 4 || args[0] != "audit-writer" {
		return
	}
	path, actor := args[1], args[2]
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
		line, encodeErr := json.Marshal(writerRecord(actor, i))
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

func writerRecord(actor string, i int) audit.Record {
	outer := actor + "-" + strconv.Itoa(i/groupSize)
	rec := audit.Record{
		Seq: uint64(i + 1), Actor: actor, CallID: outer, Phase: audit.PhaseAttempt,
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
			path := filepath.Join(t.TempDir(), "multi.audit.log")
			actors := []string{"cli", "mcp1", "mcp2"}
			startAuditWriters(t, path, actors, compress)
			backups, err := filepath.Glob(filepath.Join(filepath.Dir(path), "multi.audit-*.log*"))
			if err != nil || len(backups) != 5 {
				t.Fatalf("expected 5 rotations, got %d: %v", len(backups), err)
			}
			next := make(map[string]int)
			for _, backup := range backups {
				if strings.HasSuffix(backup, ".gz") != compress {
					t.Fatalf("compression mismatch: %s", backup)
				}
				checkAuditFile(t, backup, next)
			}
			checkAuditFile(t, path, next)
			for _, actor := range actors {
				if next[actor] != processRecords {
					t.Fatalf("%s: got %d records", actor, next[actor])
				}
			}
		})
	}
}

func startAuditWriters(t *testing.T, path string, actors []string, compress bool) {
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
			"audit-writer", path, actor, strconv.FormatBool(compress))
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

func checkAuditFile(t *testing.T, path string, next map[string]int) {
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
		expected, marshalErr := json.Marshal(writerRecord(rec.Actor, next[rec.Actor]))
		if marshalErr != nil || !bytes.Equal(expected, line) {
			t.Fatalf("%s record %d corrupt, missing or duplicated", rec.Actor, rec.Seq)
		}
		next[rec.Actor]++
	}
}

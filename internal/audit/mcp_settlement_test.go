package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/workgate"
)

const appendTimeout = 5 * time.Second

type appendWriterFunc func([]byte) (int, error)

func (f appendWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestAudit_MCPAppendSettlement(t *testing.T) {
	t.Parallel()

	t.Run("timely full append", func(t *testing.T) {
		t.Parallel()

		g := workgate.New(t.Context(), workgate.Config{})
		var buf bytes.Buffer
		logger := audit.New(&buf,
			audit.WithAppendSettlement(g.StartAppend, appendTimeout),
			audit.WithTextRedactor(nil),
			audit.WithTextRedactor(fixedRedactor{}.Redact),
			audit.WithArgumentRedactor(fixedRedactor{}.Redact),
		)
		err := logger.Log(audit.Record{
			AdmissionContext: t.Context(), Phase: audit.PhaseAttempt,
			Arguments: audit.RawArgs(`{"value":"SECRET"}`), Result: "SECRET",
		})
		if err != nil || g.Reason() != nil || logger.Err() != nil {
			t.Fatalf("Log = %v, gate reason = %v, sticky = %v", err, g.Reason(), logger.Err())
		}
		if log := buf.String(); strings.Contains(log, "SECRET") || strings.Count(log, "[REDACTED]") != 2 {
			t.Fatalf("redacted append = %q", log)
		}
	})

	testAppendFailures(t)
	t.Run("timer while writer is blocked", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, testBlockedAppend)
	})
	t.Run("cancellation around admission", func(t *testing.T) {
		t.Parallel()

		testAppendCancellation(t)
	})
}

func testAppendFailures(t *testing.T) {
	t.Helper()

	diskErr := errors.New("write failure")
	marshalErr := errors.New("marshal failure")
	for _, tc := range []struct {
		name       string
		marshal    func(any) ([]byte, error)
		write      func([]byte) (int, error)
		want       error
		wantWrites int
	}{
		{"marshal", func(any) ([]byte, error) { return nil, marshalErr }, nil, marshalErr, 0},
		{"write", json.Marshal, func([]byte) (int, error) { return 0, diskErr }, diskErr, 1},
		{"short write", json.Marshal, func(p []byte) (int, error) { return len(p) - 1, nil }, io.ErrShortWrite, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			callbacks, writes := 0, 0
			g := workgate.New(t.Context(), workgate.Config{OnAuditFailure: func() { callbacks++ }})
			w := appendWriterFunc(func(p []byte) (int, error) {
				writes++
				if tc.write == nil {
					t.Error("write ran after marshal failure")

					return len(p), nil
				}

				return tc.write(p)
			})
			logger := audit.New(w, audit.WithAppendSettlement(g.StartAppend, appendTimeout))
			audit.WithMarshal(logger, tc.marshal)
			err := logger.Log(audit.Record{Phase: audit.PhaseAttempt, AdmissionContext: t.Context()})
			sticky := logger.Log(audit.Record{Phase: audit.PhaseResult})
			if !errors.Is(err, audit.ErrLog) || !errors.Is(err, tc.want) ||
				!errors.Is(sticky, err) || !errors.Is(logger.Err(), err) {
				t.Fatalf("Log = %v, next Log = %v, latch = %v, want ErrLog wrapping %v",
					err, sticky, logger.Err(), tc.want)
			}
			if callbacks != 1 || !errors.Is(g.Reason(), workgate.ErrAuditFailure) || writes != tc.wantWrites {
				t.Fatalf("callbacks = %d, gate reason = %v, writes = %d", callbacks, g.Reason(), writes)
			}
		})
	}
}

func testBlockedAppend(t *testing.T) {
	t.Helper()

	callbacks := make(chan struct{}, 2)
	started, resume := make(chan struct{}), make(chan struct{})
	var writes int
	w := appendWriterFunc(func(p []byte) (int, error) {
		writes++
		if writes == 1 {
			close(started)
			<-resume
		}

		return len(p), nil
	})
	g := workgate.New(t.Context(), workgate.Config{OnAuditFailure: func() { callbacks <- struct{}{} }})
	logger := audit.New(w, audit.WithAppendSettlement(g.StartAppend, appendTimeout))
	logged := make(chan error, 1)
	go func() { logged <- logger.Log(audit.Record{Phase: audit.PhaseAttempt, AdmissionContext: t.Context()}) }()
	<-started
	defer func() {
		if resume != nil {
			close(resume)
		}
	}()

	committed := make(chan error, 1)
	go func() {
		release, err := g.Begin(t.Context())
		if err == nil {
			release()
		}
		committed <- err
	}()
	synctest.Wait()
	if len(committed) != 0 {
		t.Fatal("downstream commit returned while the audit writer was blocked")
	}

	time.Sleep(appendTimeout)
	synctest.Wait()
	if !errors.Is(g.Reason(), workgate.ErrAuditFailure) || len(callbacks) != 1 {
		t.Fatalf("gate reason = %v, failures = %d while writer was blocked", g.Reason(), len(callbacks))
	}
	if err := <-committed; !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("downstream commit after timeout = %v", err)
	}
	close(resume)
	synctest.Wait()
	resume = nil
	lateSuccess := <-logged
	sticky := logger.Log(audit.Record{Phase: audit.PhaseResult})
	if !errors.Is(lateSuccess, audit.ErrLog) || !errors.Is(lateSuccess, workgate.ErrAuditFailure) ||
		!errors.Is(sticky, lateSuccess) || writes != 1 || len(callbacks) != 1 {
		t.Fatalf("late Log = %v, next Log = %v, writes = %d, failures = %d",
			lateSuccess, sticky, writes, len(callbacks))
	}
}

func testAppendCancellation(t *testing.T) {
	t.Helper()

	g := workgate.New(t.Context(), workgate.Config{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var buf bytes.Buffer
	logger := audit.New(appendWriterFunc(func(p []byte) (int, error) {
		cancel()

		return buf.Write(p)
	}), audit.WithAppendSettlement(g.StartAppend, appendTimeout))
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	err := logger.Log(audit.Record{Phase: audit.PhaseAttempt, AdmissionContext: cancelled})
	if !errors.Is(err, context.Canceled) || buf.Len() != 0 || logger.Err() != nil {
		t.Fatalf("pre-admission Log = %v, bytes = %d, latch = %v", err, buf.Len(), logger.Err())
	}

	reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Sink: logger, Name: "http_request", Args: "{}", Delegated: true, StopReason: g.Reason,
		ScopedRun: func(context.Context, string) (string, error) {
			t.Error("tool ran after cancellation during the attempt append")

			return "", nil
		},
	})
	if reply != "" || outcome.Outcome != audit.OutcomeCancelled || !errors.Is(err, context.Canceled) {
		t.Fatalf("Invoke reply = %q, outcome = %q, err = %v", reply, outcome.Outcome, err)
	}
	records := json.NewDecoder(&buf)
	for i, phase := range []string{audit.PhaseAttempt, audit.PhaseResult} {
		var rec audit.Record
		if decodeErr := records.Decode(&rec); decodeErr != nil || rec.Phase != phase || rec.Seq != uint64(i+1) {
			t.Fatalf("record %d = %+v, decode error = %v", i, rec, decodeErr)
		}
		if phase == audit.PhaseResult && rec.Outcome != audit.OutcomeCancelled {
			t.Fatalf("result record outcome = %q", rec.Outcome)
		}
	}
	if records.More() || logger.Err() != nil || g.Reason() != nil {
		t.Fatalf("extra record = %t, latch = %v, gate reason = %v", records.More(), logger.Err(), g.Reason())
	}
}

func TestAudit_MCPBackupCap(t *testing.T) {
	t.Parallel()

	const (
		backupCap      = 10
		oneMiB         = 1 << 20
		cleanupTimeout = 5 * time.Second
	)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	// Seed distinct timestamps so a single real size rotation exercises the cap.
	for i := range backupCap {
		name := fmt.Sprintf("audit-2020-01-01T00-00-%02d.000.log", i)
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, openErr := audit.Open(audit.FileConfig{Path: path, MaxSizeMB: 1, MaxBackups: backupCap})
	if openErr != nil {
		t.Fatal(openErr)
	}
	defer func() { _ = w.Close() }()
	if _, err := w.Write(bytes.Repeat([]byte("a"), oneMiB-1)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("rotates\n")); err != nil {
		t.Fatal(err)
	}

	oldest := filepath.Join(dir, "audit-2020-01-01T00-00-00.000.log")
	deadline := time.Now().Add(cleanupTimeout)
	for {
		_, err := os.Stat(oldest)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil || !time.Now().Before(deadline) {
			t.Fatalf("oldest backup was not pruned: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	entries, err := filepath.Glob(filepath.Join(dir, "audit-*.log"))
	if err != nil || len(entries) != backupCap {
		t.Fatalf("retained backups = %d, glob error = %v", len(entries), err)
	}
}

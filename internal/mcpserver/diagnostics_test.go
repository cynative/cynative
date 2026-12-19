package mcpserver_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/mcpserver"
)

func TestMCP_Diagnostics(t *testing.T) {
	t.Parallel()

	t.Run("fixed events", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testDiagnosticEvents)
	})
	t.Run("stalled peer and full queue", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testDiagnosticOverflow)
	})
}

func testDiagnosticEvents(t *testing.T) {
	t.Helper()
	var peer bytes.Buffer
	d := mcpserver.NewDiagnostics(&peer)
	time.Sleep(17 * time.Millisecond) // Fake time inside synctest.
	d.Ready()
	if err := d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	d.Connector(auth.ConnectorStatus{Name: "opaque\nname", Actionable: true})
	d.Connector(auth.ConnectorStatus{Name: "aws"})
	d.Connector(auth.ConnectorStatus{Name: "github", Available: true, Warn: true})
	d.Connector(auth.ConnectorStatus{Name: "gcp", Available: true})
	d.Connector(auth.ConnectorStatus{Name: "azure", Actionable: true, Reason: "opaque private reason"})
	d.Connector(auth.ConnectorStatus{Name: "gcp", Actionable: true, Reason: auth.ErrMCPCredentialHelper.Error()})
	d.Connector(auth.ConnectorStatus{Name: "aws", Actionable: true, Reason: auth.ErrMCPAWSCA.Error()})
	if _, err := d.ConnectorWarnings().Write([]byte("opaque hardening warning")); err != nil {
		t.Fatal(err)
	}
	sink := d.ObserveCalls(nil)
	release, holdErr := diagnosticHolder(t, sink).Hold()
	if holdErr != nil {
		t.Fatal(holdErr)
	}
	release()
	for _, rec := range []audit.Record{
		{Phase: audit.PhaseAttempt, Tool: "http_request"},
		{
			Phase: audit.PhaseResult, Tool: "http_request", Outcome: audit.OutcomeError,
			CallID: "child", ParentCallID: "outer", StartedAt: time.Now().Add(-3 * time.Millisecond),
			Result: "opaque", Facts: audit.ResultFacts{Status: 404},
		},
		{
			Phase: audit.PhaseResult, Tool: "code_execution", Outcome: audit.OutcomeOK, Result: "opaque",
			CallID: "outer", StartedAt: time.Now().Add(-5 * time.Millisecond),
		},
		{Phase: audit.PhaseResult, Tool: "api_reference", Outcome: audit.OutcomeOK, CallID: "untimed"},
	} {
		if err := sink.Log(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	const want = "cynative mcp: ready duration_ms=17\n" +
		"cynative mcp: connector connector=aws state=skipped reason=refused\n" +
		"cynative mcp: connector connector=github state=warning reason=broadened\n" +
		"cynative mcp: connector connector=gcp state=available reason=ok\n" +
		"cynative mcp: connector connector=azure state=unavailable reason=error\n" +
		"cynative mcp: connector connector=gcp state=unavailable reason=executable_credentials_disabled\n" +
		"cynative mcp: connector connector=aws state=unavailable reason=aws_ca_unavailable\n" +
		"cynative mcp: connector_warning\n" +
		"cynative mcp: call tool=http_request outcome=error reason=http_error status=404" +
		" call_id=child duration_ms=3 parent_call_id=outer\n" +
		"cynative mcp: call tool=code_execution outcome=ok reason=ok call_id=outer duration_ms=5\n" +
		"cynative mcp: call tool=api_reference outcome=ok reason=ok call_id=untimed\n"
	if peer.String() != want {
		t.Fatalf("fixed events = %q, want %q", peer.String(), want)
	}
}

func testDiagnosticOverflow(t *testing.T) {
	t.Helper()

	var peer bytes.Buffer
	started, release := make(chan struct{}), make(chan struct{})
	d := mcpserver.NewDiagnostics(writeFunc(func(p []byte) (int, error) {
		if peer.Len() == 0 {
			close(started)
			<-release
		}
		return peer.Write(p)
	}))
	defer closeIfOpen(release)

	d.AuditDrain(time.Second)
	<-started
	for range mcpserver.DiagnosticLines {
		d.AuditDrain(2 * time.Second)
	}
	d.AuditDrain(3 * time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), mcpserver.DiagnosticFlush)
	defer cancel()
	start := time.Now()
	if err := d.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) ||
		time.Since(start) != mcpserver.DiagnosticFlush {
		t.Fatalf("stalled flush = %v after %v", err, time.Since(start))
	}
	close(release)
	if err := d.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := "cynative mcp: audit_wait duration_ms=1000\n" +
		strings.Repeat("cynative mcp: audit_wait duration_ms=2000\n", mcpserver.DiagnosticLines) +
		"cynative mcp: counters slot_busy=0 rate_limited=0 dropped=1\n"
	if peer.String() != want {
		t.Fatalf("queue output = %q", peer.String())
	}
}

func closeIfOpen(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func TestMCP_CallDiagnosticsPreserveAuditError(t *testing.T) {
	t.Parallel()
	broken := errors.New("opaque audit write error")
	l := audit.New(writeFunc(func([]byte) (int, error) { return 0, broken }))
	var peer bytes.Buffer
	d := mcpserver.NewDiagnostics(&peer)
	sink := d.ObserveCalls(l)
	if err := l.Closer(func() error { return nil })(); err != nil {
		t.Fatal(err)
	}
	if _, err := diagnosticHolder(t, sink).Hold(); !errors.Is(err, audit.ErrLog) {
		t.Fatalf("closed logger hold = %v", err)
	}
	if err := sink.Log(
		audit.Record{Phase: audit.PhaseResult, Arguments: audit.RawArgs("{}")},
	); !errors.Is(
		err,
		broken,
	) {
		t.Fatalf("audit error = %v", err)
	}
	if err := d.Flush(t.Context()); err != nil || peer.Len() != 0 {
		t.Fatalf("failed append event = %q, flush error = %v", peer.String(), err)
	}
}

func diagnosticHolder(t *testing.T, sink audit.Sink) audit.Holder {
	t.Helper()
	holder, ok := sink.(audit.Holder)
	if !ok {
		t.Fatalf("%T does not preserve audit holds", sink)
	}
	return holder
}

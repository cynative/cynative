package mcpserver

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
)

// DiagnosticLines bounds the queue. Each event line has a fixed format.
const (
	DiagnosticLines = 64
	AuditIncomplete = "audit incomplete"
	ShutdownExpired = "cynative mcp: shutdown deadline exceeded"
)

// Diagnostics queues only server-written events for the peer.
type Diagnostics struct {
	peer    io.Writer
	started time.Time

	mu                   sync.Mutex
	queue                []string
	notice               string
	drained              chan struct{}
	slots, rate, dropped uint64
}

// NewDiagnostics prepares an event stream separate from the protocol writer.
func NewDiagnostics(peer io.Writer) *Diagnostics {
	return &Diagnostics{peer: peer, started: time.Now(), queue: make([]string, 0, DiagnosticLines)}
}

// Ready reports the elapsed time from startup until calls can run.
func (d *Diagnostics) Ready() {
	d.enqueue(fmt.Sprintf("cynative mcp: ready duration_ms=%d\n", time.Since(d.started).Milliseconds()), false)
}

// Connector emits only closed-set codes. An arbitrary registration reason
// may contain private data and must never be copied to the diagnostic stream.
func (d *Diagnostics) Connector(status auth.ConnectorStatus) {
	connector := connectorCode(status.Name)
	if connector == unrecognized {
		return
	}
	const unavailable = "unavailable"
	var state, reason string
	switch {
	case status.Available && status.Warn:
		state, reason = "warning", "broadened"
	case status.Available:
		state, reason = "available", "ok"
	case status.Actionable && status.Reason == auth.ErrMCPCredentialHelper.Error():
		state, reason = unavailable, "executable_credentials_disabled"
	case status.Actionable && status.Reason == auth.ErrMCPAWSCA.Error():
		state, reason = unavailable, "aws_ca_unavailable"
	case status.Actionable:
		state, reason = unavailable, "error"
	default:
		state, reason = "skipped", "refused"
	}
	d.enqueue(fmt.Sprintf("cynative mcp: connector connector=%s state=%s reason=%s\n", connector, state, reason), false)
}

// ConnectorWarnings maps the connector hardening writer to a fixed warning
// event. Its input bytes are discarded.
func (d *Diagnostics) ConnectorWarnings() io.Writer {
	return connectorWarnings{diagnostics: d}
}

type connectorWarnings struct{ diagnostics *Diagnostics }

func (w connectorWarnings) Write(p []byte) (int, error) {
	w.diagnostics.enqueue("cynative mcp: connector_warning\n", false)
	return len(p), nil
}

// AuditDrain reports that shutdown is waiting for held audit records.
func (d *Diagnostics) AuditDrain(bound time.Duration) {
	d.enqueue(fmt.Sprintf("cynative mcp: audit_wait duration_ms=%d\n", bound.Milliseconds()), false)
}

// ObserveCalls adds fixed result events while preserving the shared sink and
// its hold lifecycle. Verbose events work with or without an audit file.
func (d *Diagnostics) ObserveCalls(sink audit.Sink) audit.Sink {
	return &callDiagnosticSink{diagnostics: d, sink: sink}
}

type callDiagnosticSink struct {
	diagnostics *Diagnostics
	sink        audit.Sink
}

func (s *callDiagnosticSink) Log(rec audit.Record) error {
	if s.sink != nil {
		if err := s.sink.Log(rec); err != nil {
			return err //nolint:wrapcheck // Preserve the sink's admission and latch errors.
		}
	}
	if rec.Phase == audit.PhaseResult {
		s.diagnostics.call(rec)
	}
	return nil
}

func (s *callDiagnosticSink) Hold() (func(), error) {
	return audit.Hold(s.sink)
}

func (d *Diagnostics) call(rec audit.Record) {
	tool := auditTool(rec.Tool)
	outcome := auditOutcome(rec.Outcome)
	result := resultProjection(rec)
	line := fmt.Sprintf("cynative mcp: call tool=%s outcome=%s reason=%s", tool, outcome, result.Reason)
	if result.Status != 0 {
		line += fmt.Sprintf(" status=%d", result.Status)
	}
	line += " call_id=" + rec.CallID
	if !rec.StartedAt.IsZero() {
		line += fmt.Sprintf(" duration_ms=%d", time.Since(rec.StartedAt).Milliseconds())
	}
	if rec.ParentCallID != "" {
		line += " parent_call_id=" + rec.ParentCallID
	}
	d.enqueue(line+"\n", false)
}

type refusal int

const (
	slotsFull refusal = iota
	rateLimited
)

// Coalesce pre-admission refusals without allocating a queued event per request.
func (d *Diagnostics) refused(reason refusal) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if reason == slotsFull {
		d.slots++
	} else {
		d.rate++
	}
	d.startWriter()
}

// Flush waits for queued output or cancellation.
func (d *Diagnostics) Flush(ctx context.Context) error {
	d.mu.Lock()
	drained := d.drained
	d.mu.Unlock()
	return waitFor(ctx, drained)
}

func (d *Diagnostics) enqueue(line string, final bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch {
	case final:
		d.notice = line
	case len(d.queue) < DiagnosticLines:
		d.queue = append(d.queue, line)
	default:
		d.dropped++
		return
	}
	d.startWriter()
}

// startWriter runs under mu.
func (d *Diagnostics) startWriter() {
	if d.drained == nil {
		d.drained = make(chan struct{})
		go d.writeQueued()
	}
}

func (d *Diagnostics) writeQueued() {
	for {
		line := d.nextLine()
		if line == "" {
			return
		}
		// Peer diagnostics are best effort, including when their pipe closes.
		_, _ = io.WriteString(d.peer, line)
	}
}

func (d *Diagnostics) nextLine() string {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.notice != "" {
		line := d.notice
		d.notice = ""
		return line
	}
	if len(d.queue) > 0 {
		line := d.queue[0]
		d.queue = slices.Delete(d.queue, 0, 1)
		return line
	}
	if d.slots != 0 || d.rate != 0 || d.dropped != 0 {
		line := fmt.Sprintf(
			"cynative mcp: counters slot_busy=%d rate_limited=%d dropped=%d\n",
			d.slots,
			d.rate,
			d.dropped,
		)
		d.slots, d.rate, d.dropped = 0, 0, 0
		return line
	}
	close(d.drained)
	d.drained = nil
	return ""
}

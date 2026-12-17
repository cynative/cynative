package mcpserver

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/audit"
)

// DiagnosticLines bounds the queue. Each event line has a fixed format.
const (
	DiagnosticLines = 64
	AuditIncomplete = "audit incomplete"
	ShutdownExpired = "cynative mcp: shutdown deadline exceeded"
)

// Diagnostics queues only server-written events for the peer.
type Diagnostics struct {
	peer io.Writer

	mu      sync.Mutex
	queue   []string
	notice  string
	drained chan struct{}
}

// NewDiagnostics prepares an event stream separate from the protocol writer.
func NewDiagnostics(peer io.Writer) *Diagnostics {
	return &Diagnostics{peer: peer, queue: make([]string, 0, DiagnosticLines)}
}

// Connector emits a connector inventory event. The available, warning and
// actionable flags come from connector registration.
func (d *Diagnostics) Connector(name string, available, warning, actionable bool) {
	connector := connectorCode(name)
	if connector == unrecognized {
		return
	}
	var state, reason string
	switch {
	case available && warning:
		state, reason = "warning", "broadened"
	case available:
		state, reason = "available", "ok"
	case actionable:
		state, reason = "unavailable", "error"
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
	if holder, ok := s.sink.(audit.Holder); ok {
		return holder.Hold() //nolint:wrapcheck // Preserve the shared sink's hold semantics.
	}
	return func() {}, nil
}

func (d *Diagnostics) call(rec audit.Record) {
	tool := auditTool(rec.Tool)
	outcome := auditOutcome(rec.Outcome)
	result := resultProjection(rec)
	line := fmt.Sprintf("cynative mcp: call tool=%s outcome=%s reason=%s", tool, outcome, result.Reason)
	if result.Status != 0 {
		line += fmt.Sprintf(" status=%d", result.Status)
	}
	d.enqueue(line+"\n", false)
}

// Flush waits for queued output or cancellation.
func (d *Diagnostics) Flush(ctx context.Context) error {
	d.mu.Lock()
	drained := d.drained
	d.mu.Unlock()
	if drained == nil {
		return nil
	}

	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
		return
	}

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
	if len(d.queue) == 0 {
		close(d.drained)
		d.drained = nil
		return ""
	}
	line := d.queue[0]
	copy(d.queue, d.queue[1:])
	d.queue[len(d.queue)-1] = ""
	d.queue = d.queue[:len(d.queue)-1]
	return line
}

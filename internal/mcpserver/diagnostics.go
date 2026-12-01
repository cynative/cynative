package mcpserver

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/cynative/cynative/internal/redact"
)

// Diagnostic bounds include the newline in the line's byte budget.
const (
	DiagnosticLineBytes = 4096
	DiagnosticLines     = 64
	AuditIncomplete     = "audit incomplete"
)

// Diagnostics assembles and redacts complete lines before queuing them for the peer.
type Diagnostics struct {
	peer   io.Writer
	redact func(string) string

	inputMu  sync.Mutex
	line     []byte
	dropping bool

	mu      sync.Mutex
	queue   []string
	notice  string
	drained chan struct{}
}

// NewDiagnostics prepares a diagnostic writer separate from the protocol writer.
func NewDiagnostics(peer io.Writer, redactLine func(string) string) *Diagnostics {
	if redactLine == nil {
		redactLine = redact.New().Redact
	}
	return &Diagnostics{
		peer: peer, redact: redactLine,
		line: make([]byte, 0, DiagnosticLineBytes-1), queue: make([]string, 0, DiagnosticLines),
	}
}

// Write accepts fragments and drops whole lines that exceed the staging limit.
// It never waits for the peer to read.
func (d *Diagnostics) Write(p []byte) (int, error) {
	d.inputMu.Lock()
	defer d.inputMu.Unlock()

	remaining := p
	for len(remaining) != 0 {
		part, rest, complete := bytes.Cut(remaining, []byte{'\n'})
		d.assemble(part, complete)
		remaining = rest
	}

	return len(p), nil
}

// Flush waits for queued output or cancellation. A partial input line stays staged.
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

func (d *Diagnostics) assemble(part []byte, complete bool) {
	if len(part) > DiagnosticLineBytes-1-len(d.line) {
		d.dropping = true
	}
	if !d.dropping {
		d.line = append(d.line, part...)
	}
	if complete {
		if !d.dropping {
			d.enqueue(d.safeLine(string(d.line)), false)
		}
		d.line = d.line[:0]
		d.dropping = false
	}
}

func (d *Diagnostics) safeLine(raw string) string {
	var line strings.Builder
	for _, r := range d.redact(raw) {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = ' '
		}
		if line.Len()+utf8.RuneLen(r) >= DiagnosticLineBytes {
			break
		}
		line.WriteRune(r)
	}
	line.WriteByte('\n')
	return line.String()
}

func (d *Diagnostics) enqueue(line string, deadlineNotice bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch {
	case deadlineNotice:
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

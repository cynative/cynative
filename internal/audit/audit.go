// Package audit writes a persistent, structured JSONL trail of every tool call
// (and approval decision) the agent makes. It is a pure leaf over the standard
// library and internal/redact, so nothing it depends on can create an import
// cycle. The file open and rotation live in the excluded audit_shell.go.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/redact"
)

// AgentProvenance identifies the agent file that framed a run, so an audited
// action is attributable to the instructions that produced it.
//
// Source is a string, not the catalog's Source enum, for two reasons: this
// package is a leaf and must not import internal/agentcatalog, and an integer
// enum would be an unstable value to write into a forensic log. Valid values
// are "user" and "builtin".
//
// The agent BODY is never logged; SHA256 over the exact raw file bytes is what
// ties a record back to a specific file revision.
type AgentProvenance struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

// Record is one audited tool invocation. Time, Seq, and Actor are stamped by the
// Logger; the caller (the dispatch loop or the code_execution invoker) sets the
// rest. An attempt record carries no Decision/Outcome/Result.
type Record struct {
	Time      time.Time `json:"time"`
	Seq       uint64    `json:"seq"`
	SessionID string    `json:"session_id"`
	RunID     string    `json:"run_id"`
	CallID    string    `json:"call_id"`
	// ParentCallID links a script call or metadata lookup child to its outer call.
	ParentCallID string `json:"parent_call_id,omitempty"`
	Depth        int    `json:"depth"`
	Actor        string `json:"actor"`
	Origin       string `json:"origin,omitempty"`
	// Agent is the agent file that framed this run, when one was selected. Set
	// by the Logger, never by the caller.
	Agent     *AgentProvenance `json:"agent,omitempty"`
	Phase     string           `json:"phase"`
	Via       string           `json:"via,omitempty"`
	Tool      string           `json:"tool"`
	Arguments json.RawMessage  `json:"arguments"`
	Decision  string           `json:"decision,omitempty"`
	Outcome   string           `json:"outcome,omitempty"`
	Result    string           `json:"result,omitempty"`
	// Route is the egress route transport.do selected for an http_request
	// result (RouteDirect or RouteProxy); empty when the request was rejected
	// before selection or the record is not an http_request result.
	Route string `json:"route,omitempty"`
	// AdmissionContext carries the caller's context for a delegated outer attempt.
	AdmissionContext context.Context `json:"-"`
	// StartedAt travels with the attempt through its result for elapsed-time
	// diagnostics. The logger stamps each append independently in Time.
	StartedAt time.Time `json:"-"`
	// Facts carries typed observations for sinks that project records.
	Facts ResultFacts `json:"-"`
}

// Attempt starts a tool record with the caller's identity and raw arguments.
func (s Scope) Attempt(tool string, args json.RawMessage) Record {
	return Record{
		SessionID: s.SessionID, RunID: s.RunID, CallID: s.CallID, Depth: s.Depth, Origin: s.Origin,
		Phase: PhaseAttempt, Tool: tool, Arguments: args, StartedAt: time.Now(),
	}
}

// ChildAttempt links a script or metadata call to the outer tool.
func (s Scope) ChildAttempt(id, via, tool string, args json.RawMessage) Record {
	rec := s.Attempt(tool, args)
	rec.ParentCallID, rec.CallID, rec.Via = s.CallID, id, via
	return rec
}

// Phase, Decision, Outcome and Via field values. The Route values live in
// context.go, beside the recorder that produces them.
const (
	PhaseAttempt = "attempt"
	PhaseResult  = "result"

	DecisionApproved        = "approved"
	DecisionDenied          = "denied"
	DecisionUngated         = "ungated"
	DecisionApprovedSession = "approved_session"
	// DecisionDelegated records that an MCP client sent the call.
	DecisionDelegated = "delegated"
	// DecisionUnprompted labels a call that ran without a prompt by design and could use a connector's credentials
	// for metadata reads at host-built paths: a targeted api_reference lookup and each read it made.
	DecisionUnprompted = "unprompted"

	OutcomeOK        = "ok"
	OutcomeDenied    = "denied"
	OutcomeError     = "error"
	OutcomeCancelled = "cancelled"

	ViaCodeExecution = "code_execution"
	ViaAPIReference  = "api_reference"

	// ToolLookupRead is the tool name of a child record for one credentialed read a targeted api_reference
	// lookup made.
	ToolLookupRead = "lookup_read"
	// ToolLookupBootstrap is the tool name of a child record for one control-plane call a targeted api_reference
	// lookup triggered while it resolved its target: a cluster resolution or the ClusterRole fetch.
	ToolLookupBootstrap = "lookup_bootstrap"
)

// ErrLog wraps any audit marshal, write or settlement failure. [errors.Is](err, ErrLog) marks a
// fatal audit error that must abort the run (fail-closed).
var ErrLog = errors.New("audit: log write failed")

// Sink records audit events. *Logger implements it; a nil sink (used when audit
// is disabled, or in tests) is treated as a no-op by callers.
type Sink interface {
	Log(rec Record) error
}

// Logger serializes Records as one JSON object per line to w. It is safe for
// concurrent use: every Log call is serialized under mu, so concurrent inner
// sandbox workers and the verifier panel can share one Logger.
//
// The first marshal, write or settlement failure latches: every later Log returns that same
// error, writes nothing and spends no sequence number. A record written from a
// goroutine that outlives its tool call can fail after the loop's last write, so
// the latch keeps that failure for the closer to report.
type Logger struct {
	mu            sync.Mutex
	w             io.Writer
	clock         func() time.Time
	redactText    func(string) string
	redactArgs    func(string) string
	marshal       func(any) ([]byte, error)
	project       func(Record) Record
	startAppend   AppendSettlement
	appendTimeout time.Duration
	actor         string
	agent         *AgentProvenance
	seq           uint64
	err           error

	// drain bounds how long the closer waits for held records; holds counts them, and drained is closed when the
	// count returns to zero. They have their own lock, so a record written by a holder never waits on a closer.
	drain   time.Duration
	notice  func(time.Duration)
	holdMu  sync.Mutex
	holds   int
	drained chan struct{}
	closing bool
}

// Option configures a Logger at construction.
type Option func(*Logger)

// AppendSettlement starts an audited append and returns its completion function.
// A start error refuses the append before any bytes are written.
type AppendSettlement func(context.Context, time.Duration) (func(error) error, error)

// WithAppendSettlement orders each append against downstream work and gives it a deadline.
func WithAppendSettlement(start AppendSettlement, timeout time.Duration) Option {
	return func(l *Logger) {
		l.startAppend = start
		l.appendTimeout = timeout
	}
}

// WithTextRedactor sets the redactor for results.
func WithTextRedactor(redact func(string) string) Option {
	return func(l *Logger) {
		if redact != nil {
			l.redactText = redact
		}
	}
}

// WithArgumentRedactor sets the redactor for arguments of records that no projection rewrites.
func WithArgumentRedactor(redact func(string) string) Option {
	return func(l *Logger) {
		if redact != nil {
			l.redactArgs = redact
		}
	}
}

// WithProjection transforms each record before text redaction and marshaling.
func WithProjection(project func(Record) Record) Option {
	return func(l *Logger) { l.project = project }
}

// WithDrain sets how long the closer waits for records still held (Hold) before it closes the writer.
func WithDrain(d time.Duration) Option {
	return func(l *Logger) { l.drain = d }
}

// WithDrainNotice sets a function the closer calls once, with the bound, when it is about to wait for a held
// record, so a run that pauses at exit can say why.
func WithDrainNotice(notice func(time.Duration)) Option {
	return func(l *Logger) { l.notice = notice }
}

// PendingRecordsError reports records held (Hold) that were not written before the log closed. It matches ErrLog,
// since the log is missing records.
type PendingRecordsError struct {
	Records int
}

func (e *PendingRecordsError) Error() string {
	if e.Records == 1 {
		return ErrLog.Error() + ": 1 record was not written before the log closed"
	}

	return fmt.Sprintf("%s: %d records were not written before the log closed", ErrLog, e.Records)
}

// Is reports that a PendingRecordsError is an ErrLog.
func (e *PendingRecordsError) Is(target error) bool { return target == ErrLog }

// WithActor sets the actor identity stamped on every record (e.g. provider/model).
func WithActor(a string) Option {
	return func(l *Logger) { l.actor = a }
}

// WithAgent sets the agent provenance stamped on every record. The Logger keeps
// its own copy, so a later mutation by the caller cannot alter what is logged.
func WithAgent(p AgentProvenance) Option {
	return func(l *Logger) {
		copied := p
		l.agent = &copied
	}
}

// New builds a Logger writing to w. The clock defaults to [time.Now] and the
// redactor to redact.New().
func New(w io.Writer, opts ...Option) *Logger {
	l := &Logger{ //nolint:exhaustruct // The clock, redactor and marshaler have defaults.
		w:          w,
		clock:      time.Now,
		redactText: redact.New().Redact,
		redactArgs: redact.New().Redact,
		marshal:    json.Marshal,
	}
	for _, o := range opts {
		o(l)
	}

	return l
}

// Log stamps Time, Seq and Actor, redacts the result and any arguments marked
// for redaction, and writes one JSONL line. An append failure latches as ErrLog.
func (l *Logger) Log(rec Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.err != nil {
		return l.err
	}

	finish := func(err error) error { return err }
	if l.startAppend != nil {
		var err error
		finish, err = l.startAppend(rec.AdmissionContext, l.appendTimeout)
		if err != nil {
			return err
		}
	}
	if err := finish(l.append(rec)); err != nil {
		l.err = fmt.Errorf("%w: %w", ErrLog, err)
	}

	return l.err
}

func (l *Logger) append(rec Record) error {
	l.seq++
	rec.Seq = l.seq
	rec.Time = l.clock()
	rec.Actor = l.actor
	// Provenance is the Logger's to set, like Actor: a caller-supplied value is
	// overwritten so a tool call can never forge the agent it claims to be under.
	rec.Agent = l.agent
	if l.project != nil {
		rec = l.project(rec)
	} else {
		rec.Arguments = RawArgs(l.redactArgs(string(rec.Arguments)))
	}
	rec.Result = l.redactText(rec.Result)

	line, err := l.marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	line = append(line, '\n')
	n, err := l.w.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}

	return nil
}

// Err returns the latched append failure, or nil while every append has succeeded.
func (l *Logger) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.err
}

// Holder is a Sink that can be asked, at close, to wait for a record still to be written. *Logger implements it.
type Holder interface {
	Hold() (release func(), err error)
}

// Hold keeps a sink open for a late record. Sinks without a lifecycle,
// including a disabled sink, need no release work.
func Hold(sink Sink) (func(), error) {
	if h, ok := sink.(Holder); ok {
		return h.Hold()
	}
	return func() {}, nil
}

// errClosing refuses a hold once the closer has stopped waiting: a record it covers could land after the log
// closed.
var errClosing = fmt.Errorf("%w: the audit log is closing", ErrLog)

var _ Holder = (*Logger)(nil)

// Hold reports a record that will be written later, by a call that can outlive the tool call that started it: a
// targeted lookup's control-plane call runs on after the lookup returns when it times out. The closer waits for
// every hold to be released before it closes. Once the closer has stopped waiting, Hold refuses with an ErrLog
// error, so the call it would cover is never started. The release it returns counts once, however often it is
// called.
func (l *Logger) Hold() (func(), error) {
	l.holdMu.Lock()
	if l.closing {
		l.holdMu.Unlock()

		return nil, errClosing
	}
	if l.holds == 0 {
		l.drained = make(chan struct{})
	}
	l.holds++
	l.holdMu.Unlock()
	return sync.OnceFunc(func() {
		l.holdMu.Lock()
		defer l.holdMu.Unlock()
		if l.holds--; l.holds == 0 {
			close(l.drained)
		}
	}), nil
}

// pendingAfter waits up to bound for every hold to be released and returns how many are still held. It re-reads
// the holds after every wake, so a hold taken while it waits is waited for too, and it marks the log closing in the
// same critical section as its last read, so no hold can be taken after it stops waiting.
func (l *Logger) pendingAfter(bound time.Duration) int {
	deadline := time.Now().Add(bound)
	noticed := false
	for {
		l.holdMu.Lock()
		n, drained := l.holds, l.drained
		wait := time.Until(deadline)
		if n == 0 || wait <= 0 {
			l.closing = true
			l.holdMu.Unlock()

			return n
		}
		l.holdMu.Unlock()
		if !noticed && l.notice != nil {
			l.notice(l.drain)
		}
		noticed = true
		timer := time.NewTimer(wait)
		select {
		case <-drained:
		case <-timer.C:
		}
		timer.Stop()
	}
}

// Closer wraps the audit writer's close for the composition root. It first waits, up to the drain bound, for the
// records still held, then always closes. It returns the latched failure when there is one, then a held record
// that never arrived, then the close error, so a failed or missing write that no later record reported still ends
// the run with an error.
func (l *Logger) Closer(closeWriter func() error) func() error {
	return func() error {
		// A latched failure is what the closer returns whatever a held record does, so it does not wait for one.
		bound := l.drain
		if l.Err() != nil {
			bound = 0
		}
		pending := l.pendingAfter(bound)
		cerr := closeWriter()
		if err := l.Err(); err != nil {
			return err
		}
		if pending > 0 {
			return &PendingRecordsError{Records: pending}
		}

		return cerr
	}
}

// RawArgs returns s as a [json.RawMessage] when it is valid JSON, otherwise a
// JSON-quoted string of s, so a malformed argument blob can never make a Record
// fail to marshal.
func RawArgs(s string) json.RawMessage {
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	quoted, _ := json.Marshal(s) // Marshaling a string cannot fail.

	return quoted
}

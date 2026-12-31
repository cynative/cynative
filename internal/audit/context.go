package audit

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
)

// ctxKey is the unexported context-key type for this package's values.
type ctxKey int

const (
	scopeKey ctxKey = iota
	decisionKey
	fatalKey
	failureKey
	routeKey
	resultKey
	hintsKey
)

// Reason is a fixed result classification for a projected audit record.
type Reason string

const (
	ReasonOK               Reason = "ok"
	ReasonGateDenied       Reason = "gate_denied"
	ReasonRefused          Reason = "refused"
	ReasonHTTPError        Reason = "http_error"
	ReasonTransportError   Reason = "transport_error"
	ReasonCancelled        Reason = "cancelled"
	ReasonTimeout          Reason = "timeout"
	ReasonScriptError      Reason = "script_error"
	ReasonScriptIncomplete Reason = "script_incomplete"
	ReasonAuditError       Reason = "audit_error"
	ReasonError            Reason = "error"
)

// ResultFacts is the source data for the projected result. Status zero means
// that no HTTP response was observed.
type ResultFacts struct {
	Reason           Reason
	Status           int
	ResponseBytes    int
	Truncated        bool
	Progress         int
	ScriptIncomplete bool
	// ScriptCallLimit is set when the script went over its tool call limit.
	ScriptCallLimit bool
	// ScriptHints holds what the host observed while a failed script ran. Only the reply uses it.
	ScriptHints Hints
	operations  *operationSet
}

const (
	maxOperations     = 16
	maxOperationBytes = 256
)

// OperationPattern matches one operation name.
// Only gate-owned identifiers and route templates belong in the projection. The set holds the characters the catalogs
// use: "$", "@", "(", ")", "'", "," and "=" come from GitLab's package routes, and "$" from Azure too. The connector
// audit parser (test/lib/connector_audit/engine.py) checks the same set.
const OperationPattern = `[a-zA-Z0-9_./:{}*+$@(),='-]+`

var operationName = regexp.MustCompile("^" + OperationPattern + "$")

// ValidOperation reports whether name is a bounded identifier that the redactor leaves alone. A catalog can contain
// token-shaped text.
func ValidOperation(name string, redact func(string) string) bool {
	return len(name) <= maxOperationBytes && operationName.MatchString(name) && redact(name) == name
}

type operationSet struct {
	names     []string
	truncated bool
}

// Operations returns the sorted, distinct gate matches and whether any
// names were omitted. The caller owns the returned slice.
func (f ResultFacts) Operations() ([]string, bool) {
	if f.operations == nil {
		return nil, false
	}
	return slices.Clone(f.operations.names), f.operations.truncated
}

// ReasonCode returns a closed reason code from the outcome and recorded facts.
func (f ResultFacts) ReasonCode(outcome string, err error) Reason {
	const clientErrorStatus = 400
	switch {
	case errors.Is(err, ErrLog):
		return ReasonAuditError
	case errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	case outcome == OutcomeCancelled, errors.Is(err, context.Canceled):
		return ReasonCancelled
	}
	switch f.Reason {
	case ReasonOK, ReasonGateDenied, ReasonRefused, ReasonHTTPError, ReasonTransportError,
		ReasonCancelled, ReasonTimeout, ReasonScriptError, ReasonScriptIncomplete, ReasonAuditError, ReasonError:
		return f.Reason
	}
	switch {
	case f.ScriptIncomplete:
		return ReasonScriptIncomplete
	case f.Status >= clientErrorStatus:
		return ReasonHTTPError
	case outcome == OutcomeDenied:
		return ReasonGateDenied
	case outcome == OutcomeOK:
		return ReasonOK
	default:
		return ReasonError
	}
}

// Result records typed facts for one call. A script child uses a separate recorder.
type Result struct {
	mu    sync.Mutex
	facts ResultFacts
}

// WithResult installs a fresh result recorder.
func WithResult(ctx context.Context) (context.Context, *Result) {
	r := &Result{}
	return context.WithValue(ctx, resultKey, r), r
}

// OperationRecorder binds the transport's redactor to the current MCP result.
// Only a transport request, including a lookup read, collects gate matches.
func OperationRecorder(ctx context.Context, redact func(string) string) func(string) {
	scope, _ := ScopeFrom(ctx)
	r, _ := ctx.Value(resultKey).(*Result)
	if scope.Origin != "mcp" || r == nil {
		return nil
	}
	return func(name string) { r.recordOperation(name, redact) }
}

// Limit the set while collecting it. Keeping the first names in lexical
// order gives the same record regardless of catalog traversal order.
func (r *Result) recordOperation(name string, redact func(string) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.facts.operations == nil {
		r.facts.operations = &operationSet{}
	}
	ops := r.facts.operations
	// Drop a name before sorting so final log redaction cannot replace it
	// with a non-identifier.
	if !ValidOperation(name, redact) {
		ops.truncated = true
		return
	}
	i, found := slices.BinarySearch(ops.names, name)
	if found {
		return
	}
	if len(ops.names) == maxOperations {
		ops.truncated = true
		if i == maxOperations {
			return
		}
		ops.names = ops.names[:maxOperations-1]
	}
	ops.names = slices.Insert(ops.names, i, name)
}

// MarkReason records a reason at the point where the classification is known.
func MarkReason(ctx context.Context, reason Reason) {
	if r, ok := ctx.Value(resultKey).(*Result); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.facts.Reason = reason
	}
}

// Refused reports whether the current call was turned down before it was sent.
func Refused(ctx context.Context) bool {
	r, ok := ctx.Value(resultKey).(*Result)

	return ok && r.Facts().Reason == ReasonRefused
}

// MarkScriptCallLimit records that a script went over its tool call limit.
func MarkScriptCallLimit(ctx context.Context) {
	if r, ok := ctx.Value(resultKey).(*Result); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.facts.ScriptCallLimit = true
	}
}

// MarkHTTP records the HTTP facts before the response is rendered by the tool.
func MarkHTTP(ctx context.Context, status, responseBytes int, truncated bool) {
	if r, ok := ctx.Value(resultKey).(*Result); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.facts.Status, r.facts.ResponseBytes, r.facts.Truncated = status, responseBytes, truncated
	}
}

// Facts returns the facts observed so far.
func (r *Result) Facts() ResultFacts {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.facts
	if ops := f.operations; ops != nil {
		f.operations = &operationSet{names: slices.Clone(ops.names), truncated: ops.truncated}
	}
	return f
}

// Scope is the per-call correlation threaded from the agent dispatch loop into
// tools, so code_execution can stamp its inner http_request records with the
// enclosing call's session/run/depth.
type Scope struct {
	SessionID string
	RunID     string
	Depth     int
	// CallID is the dispatch loop's call ID for the tool call, so a tool's child records can name their parent.
	CallID string
	// Origin identifies the invoking surface on both outer and child records.
	Origin string
}

// WithScope attaches s to ctx.
func WithScope(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeKey, s)
}

// ScopeFrom returns the Scope attached to ctx, if any.
func ScopeFrom(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(scopeKey).(Scope)

	return s, ok
}

// Decision is the approval outcome the approval decorator records and the
// dispatch loop reads. Using a context-carried pointer makes the decision
// unforgeable — a tool's output string can no longer masquerade as a denial.
type Decision struct {
	Decided  bool
	Approved bool
	// Session is set when the approval came from a pre-existing per-tool session
	// grant (the operator's earlier [a]) rather than a fresh prompt for this call.
	Session bool
	// Unprompted is set by an ungated tool whose call could use a connector's
	// credentials for metadata reads (a targeted api_reference lookup).
	Unprompted bool
	// Delegated is set when the MCP client sent the outer call.
	Delegated bool
}

// WithDecision installs a fresh Decision recorder on ctx and returns it.
func WithDecision(ctx context.Context) (context.Context, *Decision) {
	d := &Decision{} //nolint:exhaustruct // Decided, Approved, and Session all default false until recorded.

	return context.WithValue(ctx, decisionKey, d), d
}

// RecordDecision records the approval outcome on the recorder in ctx. It is a
// no-op when no recorder is installed (e.g. unit tests of the bare tool).
func RecordDecision(ctx context.Context, approved bool) {
	if d, ok := ctx.Value(decisionKey).(*Decision); ok {
		d.Decided = true
		d.Approved = approved
	}
}

// RecordSessionApproval records an approval that came from a standing session
// grant (no fresh human review of this call). It is a no-op when no recorder is
// installed.
func RecordSessionApproval(ctx context.Context) {
	if d, ok := ctx.Value(decisionKey).(*Decision); ok {
		d.Decided, d.Approved, d.Session = true, true, true
	}
}

// RecordUnprompted marks the call as one that may use a connector's
// credentials without a prompt, so the loop labels it unprompted rather than
// ungated. It is a no-op when no recorder is installed.
func RecordUnprompted(ctx context.Context) {
	if d, ok := ctx.Value(decisionKey).(*Decision); ok {
		d.Unprompted = true
	}
}

// SessionApproved reports whether the decision recorder on ctx (if any) marks a
// session-grant approval. False when no recorder is installed.
func SessionApproved(ctx context.Context) bool {
	d, ok := ctx.Value(decisionKey).(*Decision)

	return ok && d.Session
}

// Delegated reports whether the decision recorder marks a call sent by an MCP client.
func Delegated(ctx context.Context) bool {
	d, ok := ctx.Value(decisionKey).(*Decision)

	return ok && d.Delegated
}

// Fatal latches the first fatal inner audit-write error so code_execution.Run
// can return it (aborting the run) even though the sandbox stringifies ordinary
// script errors.
type Fatal struct {
	mu  sync.Mutex
	err error
}

// WithFatal installs a fresh Fatal latch on ctx and returns it.
func WithFatal(ctx context.Context) (context.Context, *Fatal) {
	f := &Fatal{} //nolint:exhaustruct // mu/err zero-init.

	return context.WithValue(ctx, fatalKey, f), f
}

// FatalFrom returns the Fatal latch attached to ctx, if any.
func FatalFrom(ctx context.Context) (*Fatal, bool) {
	f, ok := ctx.Value(fatalKey).(*Fatal)

	return f, ok
}

// LogChild records one phase and latches a write failure on the outer tool.
// An absent latch still leaves the error visible to the caller.
func (f *Fatal) LogChild(sink Sink, rec Record) error {
	if sink == nil {
		return nil
	}
	err := sink.Log(rec)
	if err != nil && f != nil {
		f.Set(err)
	}
	return err
}

// Set latches err the first time it is called with a non-nil error.
func (f *Fatal) Set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = err
	}
}

// Err returns the latched error, or nil when no latch or failure is present.
func (f *Fatal) Err() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.err
}

// Failure lets an I/O tool that returns its execution failure as a result string
// (so the model can self-correct rather than aborting the run) still signal a
// non-OK outcome to the dispatch loop for the audit record. It counts failures so a
// code_execution script's concurrent inner http_request calls can each mark a failure
// safely (the count is atomic) and the dispatch loop can credit each one to the
// consecutive-failure halt instead of collapsing them into a single increment.
// Failures the provider answered are also listed apart, because the halt treats them
// differently.
type Failure struct {
	count      atomic.Int64 // no-progress outcomes (errors, denials, >=400 responses).
	progress   atomic.Int64 // useful outcomes (a <400 response), so a mixed fan-out is not "stuck".
	incomplete atomic.Bool

	mu      sync.Mutex
	answers []string // one request key per MarkAnswered, repeats included; guarded by mu.
	gaps    Gaps     // requests without a confirmed result; guarded by mu.
}

// WithFailure installs a fresh Failure recorder on ctx and returns it.
func WithFailure(ctx context.Context) (context.Context, *Failure) {
	f := &Failure{} //nolint:exhaustruct // count's zero value is a valid atomic.Int64.

	return context.WithValue(ctx, failureKey, f), f
}

// MarkFailed records one non-OK tool outcome on the recorder in ctx. It is a no-op
// when no recorder is installed, and safe to call from concurrent sandbox workers.
func MarkFailed(ctx context.Context) {
	if f, ok := ctx.Value(failureKey).(*Failure); ok {
		f.count.Add(1)
	}
}

// MarkAnswered records that a request got a provider response that is a result in
// itself, such as a 404 for an absent resource. request is an opaque key that is equal
// for equal requests. The tool still marks the failure, so audit records and MCP replies
// keep reporting it. No-op without a recorder; concurrency-safe.
func MarkAnswered(ctx context.Context, request string) {
	if f, ok := ctx.Value(failureKey).(*Failure); ok {
		f.addAnswers(request)
	}
}

func (f *Failure) addAnswers(requests ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answers = append(f.answers, requests...)
}

// FailureFrom returns the failure recorder installed on ctx, if any.
func FailureFrom(ctx context.Context) (*Failure, bool) {
	f, ok := ctx.Value(failureKey).(*Failure)

	return f, ok
}

// MarkProgress records one useful (non-failed) outcome on the recorder in ctx — a
// request that got a sub-4xx response. No-op without a recorder; concurrency-safe.
func MarkProgress(ctx context.Context) {
	if f, ok := ctx.Value(failureKey).(*Failure); ok {
		f.progress.Add(1)
	}
}

// MarkScriptIncomplete records that a script ended before completing, even if it made progress.
func MarkScriptIncomplete(ctx context.Context) {
	if f, ok := ctx.Value(failureKey).(*Failure); ok {
		f.incomplete.Store(true)
	}
}

// ScriptIncomplete reports whether the script ended before completing.
func (f *Failure) ScriptIncomplete() bool { return f.incomplete.Load() }

// Failed reports whether the call was marked failed at least once.
func (f *Failure) Failed() bool { return f.count.Load() > 0 }

// Count returns how many times the call (or its inner sandbox calls) was marked failed.
func (f *Failure) Count() int { return int(f.count.Load()) }

// Answers returns the request key of every failure that was an answer from the
// provider. The caller owns the slice.
func (f *Failure) Answers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.answers)
}

// Progress returns how many useful (sub-4xx) outcomes the call (or its inner sandbox
// calls) recorded — used to keep a mixed-success fan-out off the no-progress halt.
func (f *Failure) Progress() int { return int(f.progress.Load()) }

// Propagate adds a completed child call's tallies to its parent. Each child
// retains its own outcome even when several finish concurrently.
func (f *Failure) Propagate(parent context.Context) {
	if outer, ok := FailureFrom(parent); ok {
		outer.count.Add(f.count.Load())
		outer.addAnswers(f.Answers()...)
		outer.progress.Add(f.progress.Load())
		MergeGaps(parent, f.Gaps())
	}
}

// Route values recorded on an http_request result: the route transport.do
// selected for the request, recorded whether or not the connection then
// succeeded. A request denied before route selection carries none.
const (
	RouteDirect = "direct"
	RouteProxy  = "proxy"
)

// The recorder's atomic value: 0 unset, 1 direct, 2 proxy.
const (
	routeUnset int32 = iota
	routeDirect
	routeProxy
)

// Route is the context-carried route recorder. transport.do marks it once per
// request; the dispatch loop and code_execution read it into the result
// record. The value is atomic because, with auditing disabled, inner sandbox
// calls share the outer call's recorder and may mark it concurrently.
type Route struct {
	v atomic.Int32
}

// WithRoute installs a fresh Route recorder on ctx and returns it.
func WithRoute(ctx context.Context) (context.Context, *Route) {
	r := &Route{}

	return context.WithValue(ctx, routeKey, r), r
}

// MarkRoute records whether the request left through the proxy. It is a no-op
// when no recorder is installed and safe to call from concurrent workers.
func MarkRoute(ctx context.Context, proxied bool) {
	r, ok := ctx.Value(routeKey).(*Route)
	if !ok {
		return
	}
	if proxied {
		r.v.Store(routeProxy)

		return
	}
	r.v.Store(routeDirect)
}

// Value returns the recorded route label, or "" when the request never
// reached route selection.
func (r *Route) Value() string {
	switch r.v.Load() {
	case routeDirect:
		return RouteDirect
	case routeProxy:
		return RouteProxy
	default:
		return ""
	}
}

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
)

// interruptPollInterval is how often a long blocking dispatch (a running
// code_execution script, a verifier skeptic) polls for a graceful stop, so the
// operator's interrupt cancels in-flight I/O promptly instead of waiting out the
// call's own timeout.
const interruptPollInterval = 50 * time.Millisecond

// errBudgetExceeded halts a run when the per-session token budget is
// reached. The main loop returns it; Run renders a notice and recovers (it is
// not a fatal error). It is errname-compliant (err-prefixed) and
// gochecknoglobals-exempt (error-typed global, like auth's sentinels).
var errBudgetExceeded = errors.New("agent: budget exceeded")

// errInterrupted halts a run when the operator requests a graceful stop (Esc / first
// Ctrl-C). Run renders a terse notice and returns ErrInterrupted (non-fatal in an
// interactive session; exit 130 in one-shot). Errname-compliant; the error type exempts
// it from gochecknoglobals.
var errInterrupted = errors.New("agent: interrupted")

// ErrInterrupted is the exported form so the cli/main can map a one-shot interrupt to
// exit code 130 and the interactive loop can treat it as non-fatal.
var ErrInterrupted = errInterrupted

// errIterationLimit ends a run that exhausted maxIter without reaching a final
// answer. It exists so the exhaustion notice is only ever printed for actual
// exhaustion: before it, every non-answer shared one empty string, and a model
// turn carrying no answer was reported as an iteration limit on a run that had
// most of its budget left. Errname-compliant; the error type exempts it from
// gochecknoglobals.
var errIterationLimit = errors.New("agent: iteration limit reached")

// errEmptyResponses ends a run whose model returned maxConsecutiveEmpty blank
// turns in a row. Run renders its own notice and recovers; like the iteration
// limit it is not fatal.
var errEmptyResponses = errors.New("agent: model returned no answer")

// ErrNoAnswer is the exported umbrella for every futile stop Run recovers from
// (budget, iteration limit, repeated-empty, output limit, content filter,
// stopped-early): the run completed without producing an answer. Run wraps the
// specific cause with it after rendering the operator notice, so the cli can map
// a scripted one-shot to a distinct exit code while the interactive loop keeps
// treating the turn as non-fatal.
var ErrNoAnswer = errors.New("agent: run produced no answer")

// maxConsecutiveEmpty is how many blank assistant turns a run tolerates in a row
// before giving up. A blank turn is retried because it is usually transient, but
// a model that is deterministically blank (a content filter, an output budget
// consumed by reasoning) would otherwise burn every remaining iteration on
// billed round-trips: the token budget is unbounded by default, so maxIter is
// the only other stop. Three means one blank plus two retries.
const maxConsecutiveEmpty = 3

// errOutputLimit ends a run the model's output limit made unwinnable: a blank
// turn whose entire output budget went to invisible tokens (retrying cannot
// help: neither the request nor the configuration changes between attempts),
// or maxConsecutiveTruncated tool-call turns in a row cut off at that limit
// (the bounded retry with truncatedCallsDirective changed nothing).
var errOutputLimit = errors.New("agent: model output limit reached")

// errContentFiltered ends a run whose model response was withheld by a content
// filter. Like the output limit, it is futile to retry.
var errContentFiltered = errors.New("agent: model response was filtered")

// errStoppedEarly ends a run whose model reported a terminal stop reason cynative
// does not recognize. It is never returned bare: stoppedEarlyError wraps it, so
// the operator notice can name the reason while [errors.Is] still matches.
var errStoppedEarly = errors.New("agent: model stopped without an answer")

// maxRawReasonBytes bounds how much of a backend-supplied stop reason reaches the
// operator's terminal.
const maxRawReasonBytes = 64

// stoppedEarlyError carries the backend's raw stop reason to the Run notice. A
// bare sentinel cannot hold data, and stashing the reason on *Agent would break
// the guarantee that concurrent sub-runs share no mutable state.
type stoppedEarlyError struct{ raw string }

func (e *stoppedEarlyError) Error() string {
	return "agent: model stopped with reason " + clampRawReason(e.raw)
}

// Unwrap lets callers keep matching with [errors.Is](err, errStoppedEarly).
func (e *stoppedEarlyError) Unwrap() error { return errStoppedEarly }

// clampRawReason renders a backend-supplied stop reason safely for an operator
// notice. The value is provider-influenced text, so it is redacted, truncated and
// then quoted. Redaction runs before the clip so a credential that straddles the
// limit is masked whole rather than leaving its prefix. [strconv.Quote] escapes
// control characters and newlines, which is what stops a crafted reason from
// forging extra lines in the terminal, and it renders any byte left invalid by
// the truncation as an escape rather than raw output.
func clampRawReason(raw string) string {
	raw = redact.NewSignedText(auth.IsSignedRedirectHost).Redact(raw)
	if len(raw) > maxRawReasonBytes {
		raw = raw[:maxRawReasonBytes]
	}

	return strconv.Quote(raw)
}

// emptyTurnDirective is appended as a trusted host message after a blank turn.
// Resending the transcript unchanged tends to reproduce the same blank response,
// so the retry carries an explicit instruction instead — the same shape as
// stopSummaryDirective.
const emptyTurnDirective = "Your previous response was empty: it contained neither text nor a " +
	"tool call. Continue the investigation with a tool call, or give your final answer as text."

// maxConsecutiveTruncated is how many length-truncated tool-call turns a run
// tolerates in a row before giving up with errOutputLimit. Like the blank-turn
// ceiling, the retry is bounded so a model that deterministically overruns its
// output budget cannot burn every remaining iteration on billed round-trips.
const maxConsecutiveTruncated = 3

// truncatedCallsDirective is appended as a trusted host message in place of a
// length-truncated tool-call turn's refused calls, steering the retry toward
// smaller output the same way emptyTurnDirective steers a blank turn.
const truncatedCallsDirective = "Your previous response hit the output limit midway through writing " +
	"tool calls, so none of them were run. Re-issue the work in smaller steps: shorter arguments, " +
	"or fewer tool calls per turn."

// truncatedCallsNotice warns the operator that a turn's tool calls were refused
// because the response was cut at the model's output limit. Rendered, never
// recorded, like truncatedAnswerNotice.
const truncatedCallsNotice = "\n⚠️  The response was cut off at the model's output limit; " +
	"its tool calls were not run."

// deniedInterruptResult is the model-facing message returned by dispatch when the
// operator interrupted before the tool was dispatched; it matches the unframed
// denial convention (trusted host/user signal, not untrusted tool output).
const deniedInterruptResult = "Tool not run: the operator interrupted the turn."

// truncatedAnswerNotice warns that a final answer was cut off at the model's
// output limit. It is rendered, never recorded: concatenating it into the answer
// would put a host annotation into session history for the model to reason about
// on the next turn.
const truncatedAnswerNotice = "\n⚠️  This answer reached the model's output limit and may be incomplete."

// toolset indexes the tools the loop dispatches against and the schemas offered
// to the model.
type toolset struct {
	tools map[string]schema.InvokableTool // name → dispatchable tool; I/O tools arrive pre-wrapped.
	infos []*schema.ToolInfo              // schemas offered to the model.
}

// runState carries one run's mutable execution state. Each run — the top-level
// turn or a task sub-run — gets its own instance, so concurrent sub-runs share
// no mutable state on *Agent (the prerequisite for the verifier panel and for
// programmatic task fan-out).
type runState struct {
	depth int       // Sub-agent nesting depth; 0 = top-level. Immutable after creation.
	out   io.Writer // This run's rendering target.
	// runID correlates every record of one turn (main run + its task sub-runs).
	runID string
	// consecutiveFailures counts no-progress tool calls in this run; reset on any
	// progress. At maxConsecutiveFailures the run halts into a model summary.
	consecutiveFailures int
	// answered holds the keys of the requests a provider has answered in this run, so
	// trackFailures can tell a repeat from a new question.
	answered map[string]bool
	// gaps holds the requests of this run and its finished sub-runs that still lack a
	// confirmed result. A later success on the same target clears its entry.
	gaps audit.Gaps
	// consecutiveEmpty counts blank assistant turns in this run; reset on any turn
	// that carries text or a tool call. At maxConsecutiveEmpty the run gives up.
	// It lives here, not on *Agent, so concurrent sub-runs share no mutable state.
	consecutiveEmpty int
	// consecutiveTruncated counts length-truncated tool-call turns in this run;
	// reset by any accepted turn. A blank turn neither counts nor resets, so
	// alternating failure shapes cannot stretch the retry budget. At
	// maxConsecutiveTruncated the run gives up with errOutputLimit.
	consecutiveTruncated int
	// answerTruncated records that this run's final answer stopped on the model's
	// output limit, so a caller can mark a conclusion the model did not finish.
	// It lives here, not on *Agent, so concurrent sub-runs stay race-free.
	answerTruncated bool
	// answerReasoning is the reasoning returned with the turn that produced this
	// run's answer, nil when it carried none, so Run can keep its text in history.
	answerReasoning *schema.ReasoningBlock
	// hostAnswer marks an answer cynative wrote itself rather than the model (the
	// failure summary's fallback notice). Run keeps it out of the Q&A history:
	// it is not a model turn, so it has no reasoning to replay, and some backends
	// reject any earlier assistant turn without one.
	hostAnswer bool
}

// runScopedTool is implemented by the in-package orchestration tools that need
// the current run's state. dispatch prefers runScoped over Run, so these tools
// never observe a foreign run's depth or output writer.
type runScopedTool interface {
	schema.InvokableTool
	runScoped(ctx context.Context, rs *runState, argumentsInJSON string) (string, error)
}

// run drives one tool-calling loop to a final answer. turn is the working
// transcript seeded by the caller; rs is this run's private state. The loop
// terminates when the model emits an assistant turn that carries text and no
// tool calls — the final answer. A turn carrying neither is not an answer: it is
// retried with a directive, and after maxConsecutiveEmpty in a row the run ends
// with errEmptyResponses. A blank turn whose stop reason is length, content_filter, or
// unrecognized ends the run at once instead, since re-asking cannot change a
// futile stop. A tool-call turn reporting StopLength is quarantined: nothing
// dispatches, the retry carries truncatedCallsDirective, and after
// maxConsecutiveTruncated in a row the run ends with errOutputLimit.
// Exhausting maxIter ends it with errIterationLimit. All are
// non-fatal and distinguishable, so the caller reports the stop that actually
// happened. Tool failures and unknown tools come back as tool-result content,
// never as a Go error, so the model can self-correct. A non-nil error from
// dispatch (fatal audit failure) aborts the run immediately.
func (a *Agent) run(ctx context.Context, rs *runState, turn []*schema.Message, maxIter int) (string, error) {
	firstResponse := true
	for range maxIter {
		// Top-of-iteration halt check: interrupt (highest priority) then budget.
		if err := a.haltErr(); err != nil {
			return "", err
		}

		// Cancel a hung/slow model call on the first graceful stop, so a one-shot is
		// not stuck for the provider timeout waiting on Generate; the
		// poll mirrors the dispatch's in-flight cancellation.
		gctx, gcancel := context.WithCancel(ctx)
		gstop := a.cancelOnInterrupt(gcancel, interruptPollInterval)
		gen, err := a.model.Generate(gctx, turn, a.tools.infos)
		gstop()
		gcancel()
		a.metrics.AddRoundTrip()

		// Halt check ahead of the error return: a graceful stop (or budget cross)
		// during Generate wins over a coincident model error, so an interrupt that
		// canceled the in-flight call surfaces as ErrInterrupted/130 rather than a
		// generic model failure — and a normal response is never rendered after a stop.
		if herr := a.haltErr(); herr != nil {
			return "", herr
		}
		if err != nil {
			return "", fmt.Errorf("agent: model generate: %w", err)
		}
		// Record a true model response only when Generate returned a usable message
		// (not an error or cancellation). AddRoundTrip counts every attempt;
		// AddResponse counts only successful ones, used by the CLI liveness check.
		a.metrics.AddResponse()

		// Fire the one-shot first-response hook before rendering this turn, at depth 0
		// only, so the CLI can place the LLM ✓ status right after Connectors and before
		// the model's prose — in every mode. A local flag (not *Agent state) keeps
		// concurrent depth-0 runs race-free; depth>0 sub-runs never fire it.
		a.maybeFireFirstResponse(&firstResponse, rs.depth)

		var answer string
		var done bool
		var calls []schema.ToolCallBlock
		turn, calls, answer, done, err = a.acceptTurn(turn, gen, rs)
		if err != nil {
			return "", err
		}
		if done {
			return answer, nil
		}

		// The dispatch set comes from acceptTurn, never from gen.Message directly:
		// a retried blank turn and a quarantined truncated turn both return no
		// calls, so this loop is a no-op and the run falls through to the next
		// iteration.
		for _, tc := range calls {
			a.metrics.AddToolCall()
			var halt string
			turn, halt, err = a.dispatchAndTrack(ctx, rs, tc, turn)
			if err != nil {
				return "", err
			}
			if halt != "" {
				return halt, nil
			}
		}
	}

	return "", a.haltOr(errIterationLimit)
}

// haltOr returns a pending operator-facing halt (interrupt, then budget) in
// preference to fallback. Every terminal return that is not itself a halt goes
// through it: Run maps errIterationLimit and errEmptyResponses to a notice and
// ErrNoAnswer, so a stop that landed after the last checkpoint would otherwise
// be reported as a model or budget-shaped failure and swallow the operator's
// Ctrl-C.
func (a *Agent) haltOr(fallback error) error {
	if err := a.haltErr(); err != nil {
		return err
	}

	return fallback
}

// blankTurn reports whether an assistant turn carries nothing the run can use:
// no tool call, and no text once trimmed. Providers produce these on truncation,
// a content filter, or a reasoning-only response, and a lossy provider
// conversion can strip a real answer down to one. A nil message counts as blank,
// so a ChatModel returning (nil, nil) is retried rather than dereferenced.
func blankTurn(msg *schema.Message) bool {
	if msg == nil {
		return true
	}

	return len(msg.ToolCalls()) == 0 && strings.TrimSpace(msg.Text()) == ""
}

// acceptTurn classifies one assistant turn and extends the transcript. It
// returns the updated turn, the tool calls the run may dispatch, the final
// answer when the run is over, whether it is over, and a halt error. The
// dispatch set is the classification's verdict: a blank or quarantined turn
// returns none, so the loop cannot dispatch what acceptTurn refused.
//
// A blank turn is NOT appended: an assistant message with neither content nor
// tool calls re-encodes to a content-less message that Bifrost's Anthropic
// adapter serializes as "content": [] and its OpenAI adapter as a bare role,
// both of which those APIs reject. Gemini's adapter drops it instead, which is
// why appending one went unnoticed. The retry therefore carries a host directive
// in place of the blank turn rather than a repaired version of it.
//
// A tool-call turn reporting StopLength is quarantined the same way: the model
// demonstrably did not finish writing the calls, so none of them dispatch. This
// is the one place the stop reason refines a NON-blank turn, and only because
// no content signal can replace it: truncation can land on a valid-JSON
// boundary, so even parseable arguments cannot be trusted.
func (a *Agent) acceptTurn(
	turn []*schema.Message, gen schema.Generation, rs *runState,
) ([]*schema.Message, []schema.ToolCallBlock, string, bool, error) {
	msg := gen.Message
	if blankTurn(msg) {
		next, err := a.handleBlankTurn(turn, gen, rs)

		return next, nil, "", false, err
	}

	rs.consecutiveEmpty = 0
	calls := msg.ToolCalls()
	if len(calls) > 0 && gen.StopReason == schema.StopLength {
		next, err := a.refuseTruncatedCalls(turn, msg, rs)

		return next, nil, "", false, err
	}
	rs.consecutiveTruncated = 0

	turn = append(turn, msg)
	a.renderTurn(msg, rs.out)

	if len(calls) > 0 {
		return turn, calls, "", false, nil
	}

	// Re-check after rendering: a stop that landed while the final answer was
	// being written still surfaces ErrInterrupted/130 instead of recording the
	// answer and exiting 0.
	if herr := a.haltErr(); herr != nil {
		return turn, nil, "", false, herr
	}

	// A comparison, not a switch: exhaustive does not police it. A future member
	// leaves this branch inert, which is fine since it only ever fires on StopLength.
	if gen.StopReason == schema.StopLength {
		rs.answerTruncated = true
		fmt.Fprintln(rs.out, truncatedAnswerNotice)
	}
	rs.answerReasoning = msg.Reasoning()

	return turn, nil, msg.Text(), true, nil
}

// refuseTruncatedCalls quarantines a tool-call turn cut off at the model's
// output limit. The calls are refused wholesale and never replayed: a
// half-written call re-encodes hazardously (Bifrost's Anthropic adapter passes
// invalid-JSON arguments through raw, which can fail every subsequent request
// in the session), and the reason belongs to the whole generation, so a call
// that happens to parse proves nothing about the batch. The turn's prose is
// kept byte-identical in a projection without the calls, together with the
// turn's reasoning (a whitespace-only projection is skipped, like a blank
// turn); the retry carries a host directive in place of the calls. At
// maxConsecutiveTruncated in a row the run gives up with errOutputLimit,
// through haltOr, so an operator stop or budget crossing that raced in is
// reported as itself.
func (a *Agent) refuseTruncatedCalls(
	turn []*schema.Message, msg *schema.Message, rs *runState,
) ([]*schema.Message, error) {
	rs.consecutiveTruncated++

	if text := msg.Text(); strings.TrimSpace(text) != "" {
		projected := schema.AssistantMessage(text, nil)
		// Keep the turn's reasoning with its prose: a strict backend rejects an
		// assistant turn replayed without it. The calls stay quarantined, so this
		// cannot dispatch anything; whether the reasoning is complete is best
		// effort, since StopLength does not say.
		if r := msg.Reasoning(); r != nil {
			projected.Content = append([]schema.Block{*r}, projected.Content...)
		}
		turn = append(turn, projected)
		a.renderTurn(projected, rs.out)
	}
	fmt.Fprintln(rs.out, truncatedCallsNotice)

	if rs.consecutiveTruncated >= maxConsecutiveTruncated {
		return turn, a.haltOr(errOutputLimit)
	}

	return append(turn, schema.UserMessage(truncatedCallsDirective)), nil
}

// handleBlankTurn decides what to do about an assistant turn carrying neither
// text nor a tool call. A stop reason that re-asking cannot fix ends the run at
// once; everything else keeps the bounded retry.
//
// Every terminal return goes through haltOr, so an interrupt or budget crossing
// that raced in during Generate is reported as itself rather than as truncation.
func (a *Agent) handleBlankTurn(
	turn []*schema.Message, gen schema.Generation, rs *runState,
) ([]*schema.Message, error) {
	switch gen.StopReason {
	case schema.StopLength:
		return turn, a.haltOr(errOutputLimit)
	case schema.StopContentFilter:
		return turn, a.haltOr(errContentFiltered)
	case schema.StopOther:
		return turn, a.haltOr(&stoppedEarlyError{raw: gen.RawReason})
	case schema.StopUnspecified, schema.StopNormal, schema.StopToolCalls:
		// Retryable. A blank turn reporting a normal stop is usually transient,
		// and seven distinct Gemini conditions reach here reporting exactly that,
		// so no reason can separate them, so the bounded retry stays.
	}

	rs.consecutiveEmpty++
	if rs.consecutiveEmpty >= maxConsecutiveEmpty {
		return turn, a.haltOr(errEmptyResponses)
	}

	return append(turn, schema.UserMessage(emptyTurnDirective)), nil
}

// dispatchAndTrack dispatches one tool call, appends its result to turn, updates the
// consecutive-failure counter, and checks for halt conditions (interrupt, budget, failure
// ceiling). It returns the updated turn and — when a halt is triggered — the halt answer.
// A non-empty halt answer means the caller must return it immediately. A non-nil error is
// always fatal and must be propagated unwrapped.
func (a *Agent) dispatchAndTrack(
	ctx context.Context, rs *runState, tc schema.ToolCallBlock, turn []*schema.Message,
) ([]*schema.Message, string, error) {
	result, outcome, derr := a.dispatch(ctx, rs, tc)
	if derr != nil {
		return turn, "", fmt.Errorf("agent: %w", derr)
	}
	// Tool errors ride in the result text, never as a Go error.
	turn = append(turn, schema.ToolMessage(result, tc.ID))

	rs.trackFailures(outcome)
	rs.gaps.Merge(outcome.Gaps)

	// Post-dispatch halt check: interrupt or budget may have been crossed during this
	// tool call; interrupt and budget take precedence over the consecutive-failure halt.
	if err := a.haltErr(); err != nil {
		return turn, "", err
	}
	if a.failuresExhausted(rs) {
		answer, err := a.failureSummary(ctx, rs, turn)
		if err != nil {
			return turn, "", err
		}

		return turn, answer, nil
	}

	return turn, "", nil
}

// haltErr returns errInterrupted when a graceful stop was requested, errBudgetExceeded
// when the per-session budget is consumed, and nil otherwise. Interrupt takes
// priority over budget so the operator's Ctrl-C always wins. It is called at the
// top of each iteration, immediately after Generate, and after each dispatch.
func (a *Agent) haltErr() error {
	if a.interrupted() {
		return errInterrupted
	}
	if a.metrics.BudgetExceeded() {
		return errBudgetExceeded
	}

	return nil
}

// cancelOnInterrupt starts a goroutine that cancels (via cancel) when a graceful stop
// is requested, so in-flight I/O — a running code_execution script, a verifier skeptic
// — aborts promptly instead of running to its own timeout. The returned stop func ends
// the poll and blocks until the goroutine has exited, so it never outlives the dispatch.
func (a *Agent) cancelOnInterrupt(cancel context.CancelFunc, poll time.Duration) func() {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(poll)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if a.interrupted() {
					cancel()

					return
				}
			}
		}
	}()

	return func() {
		close(done)
		<-finished
	}
}

// dispatch audits the tool call and returns its reply and classified outcome.
func (a *Agent) dispatch(
	ctx context.Context, rs *runState, tc schema.ToolCallBlock,
) (string, toolcall.Outcome, error) {
	callID := ""
	if a.newID != nil {
		callID = a.newID()
	}
	t := a.tools.tools[tc.Name]
	in := toolcall.Invocation{
		Sink: a.audit, Scope: audit.Scope{SessionID: a.sessionID, RunID: rs.runID, Depth: rs.depth, CallID: callID},
		Tool: t, Name: tc.Name, Args: tc.Arguments,
		DeniedResult: a.deniedResult, PrepareDeniedResult: deniedInterruptResult,
	}
	switch scoped, ok := t.(runScopedTool); {
	case ok:
		in.ScopedRun = func(ctx context.Context, args string) (string, error) {
			return scoped.runScoped(ctx, rs, args)
		}
	case t != nil:
		in.Prepare = a.prepareIO
	}

	return toolcall.Invoke(ctx, in)
}

// trackFailures applies one tool call to the consecutive-failure streak. Every failed
// attempt counts (a batched code_execution can carry several), so a script making N
// denied or malformed requests reaches the ceiling instead of counting as one.
//
// A call whose only outcomes were provider answers leaves the streak alone. A 404 can
// be the finding, so it is not a failure, but it must not clear earlier denials either.
// If the run already had every one of those answers, the call learned nothing and counts
// as one failure. It counts once however many requests it repeats, because running an
// edited script over the same names is a normal way to fix its output. Any other call
// without failures resets the streak.
func (rs *runState) trackFailures(oc toolcall.Outcome) {
	learned := rs.recordAnswers(oc.Answers)
	credited := creditedFailures(oc)
	switch {
	case credited > 0:
		rs.consecutiveFailures += credited
	case oc.Progress > 0 || len(oc.Answers) == 0:
		rs.consecutiveFailures = 0
	case !learned:
		rs.consecutiveFailures++
	}
}

// recordAnswers remembers the answered requests and reports whether any was new.
func (rs *runState) recordAnswers(requests []string) bool {
	known := len(rs.answered)
	if rs.answered == nil {
		rs.answered = make(map[string]bool, len(requests))
	}
	for _, r := range requests {
		rs.answered[r] = true
	}

	return len(rs.answered) > known
}

// creditedFailures is how many no-progress failures to add to the consecutive-failure
// streak for one tool call: the recorder's tally without the provider's answers,
// floored at 1 for any other non-OK outcome so a denial or a Go error (which records no
// count) or a script that stopped early still counts. It is ZERO when the call also
// made useful progress (a sub-4xx response), since a mixed-success code_execution
// fan-out is not a stuck streak, and zero for a plain OK call.
func creditedFailures(oc toolcall.Outcome) int {
	if oc.Progress > 0 {
		return 0
	}
	if unanswered := oc.Failures - len(oc.Answers); unanswered > 0 {
		return unanswered
	}
	if oc.ScriptIncomplete || (oc.Outcome != audit.OutcomeOK && len(oc.Answers) == 0) {
		return 1
	}

	return 0
}

// failuresExhausted reports whether the run hit the consecutive-failure ceiling.
// A ceiling of 0 disables the trigger.
func (a *Agent) failuresExhausted(rs *runState) bool {
	return a.maxConsecutiveFailures > 0 && rs.consecutiveFailures >= a.maxConsecutiveFailures
}

// prepareIO checks for an interrupt after the attempt and cancels live I/O when an interrupt arrives.
func (a *Agent) prepareIO(ctx context.Context) (context.Context, func(), bool) {
	if a.interrupted() {
		return ctx, nil, false
	}

	ctx, cancel := context.WithCancel(ctx)
	stop := a.cancelOnInterrupt(cancel, interruptPollInterval)

	return ctx, func() {
		stop()
		cancel()
	}, true
}

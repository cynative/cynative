// Package toolcall runs the audited transaction shared by tool callers.
package toolcall

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
)

// Invocation supplies the tool and the caller's audit and reply policies.
type Invocation struct {
	Sink      audit.Sink
	Scope     audit.Scope
	Tool      schema.InvokableTool
	Name      string
	Args      string
	Delegated bool
	// Run replaces Tool.Run. Tool still supplies the audit decision.
	Run    func(context.Context, string) (string, error)
	Redact func(string) string
	// ReplySuffix supplies host-validated reply-only text after result redaction and logging.
	ReplySuffix func() string
	// StopReason reports the delegated work gate's stop, which takes precedence over caller cancellation.
	StopReason func() error
	// Prepare runs after admission. It can provide a call context and cleanup, or deny execution.
	Prepare             func(context.Context) (context.Context, func(), bool)
	PrepareDeniedResult string
	DeniedResult        string
	ScopedRun           func(context.Context, string) (string, error)
}

// Outcome classifies a tool call and tracks the useful and failed work within it.
type Outcome struct {
	Decision         string
	Outcome          string
	Result           string
	Route            string
	Failures         int
	Answers          []string // Request keys of the failures that were provider answers, such as a 404.
	Progress         int
	ScriptIncomplete bool
	Gaps             audit.Gaps // Requests without a confirmed result. Only the reply and the run summary use them.
	Facts            audit.ResultFacts
}

// Invoke writes the attempt before running the tool and writes the result before returning a reply.
// An audit failure aborts the call. An admitted delegated call records caller cancellation and drops its reply.
func Invoke(ctx context.Context, in Invocation) (string, Outcome, error) {
	if stop := in.stop(ctx); stop != nil {
		return "", Outcome{}, stop
	}

	rec := in.Scope.Attempt(in.Name, audit.RawArgs(in.Args))
	if in.Delegated {
		rec.AdmissionContext = ctx
	}
	if err := in.log(rec); err != nil {
		// A sink can refuse admission before appending. A real append failure remains fatal.
		if !errors.Is(err, audit.ErrLog) {
			if stop := in.stop(ctx); stop != nil {
				return "", Outcome{}, stop
			}
		}

		return "", Outcome{}, err
	}

	outcome, unfenced, stop := in.runAdmitted(ctx)
	if errors.Is(stop, audit.ErrLog) {
		return "", Outcome{}, stop
	}
	rec.AdmissionContext = nil
	rec.Phase, rec.Decision, rec.Outcome = audit.PhaseResult, outcome.Decision, outcome.Outcome
	rec.Result, rec.Route = outcome.Result, outcome.Route
	rec.Facts = outcome.Facts
	if err := in.log(rec); err != nil {
		return "", Outcome{}, err
	}
	// A stop during the result append also suppresses the reply.
	stop = cmp.Or(in.stop(ctx), stop)
	if errors.Is(stop, audit.ErrLog) {
		return "", Outcome{}, stop
	}
	if stop != nil {
		return "", outcome, stop
	}

	return in.reply(outcome, unfenced), outcome, nil
}

func (in Invocation) runAdmitted(ctx context.Context) (Outcome, bool, error) {
	stop := in.stop(ctx)
	outcome := Outcome{}
	unfenced := false
	if stop == nil {
		var err error
		outcome, unfenced, err = in.runRedacted(ctx)
		if err != nil {
			return Outcome{}, false, err
		}
		stop = in.stop(ctx)
	} else {
		outcome.Decision = in.decisionLabel(&audit.Decision{Delegated: in.Delegated})
	}

	switch {
	case errors.Is(stop, context.DeadlineExceeded):
		outcome.Outcome = audit.OutcomeError
		outcome.Facts.Reason = audit.ReasonTimeout
	case errors.Is(stop, context.Canceled):
		outcome.Outcome = audit.OutcomeCancelled
	case stop != nil:
		outcome.Outcome = audit.OutcomeError
	}

	return outcome, unfenced, stop
}

// runRedacted runs the call and, for a delegated caller, redacts its result.
func (in Invocation) runRedacted(ctx context.Context) (Outcome, bool, error) {
	outcome, unfenced, err := in.run(ctx)
	if err != nil || !in.Delegated {
		return outcome, unfenced, err
	}
	redactResult := in.Redact
	if redactResult == nil {
		redactResult = redact.New().Redact
	}
	outcome.Result = redactResult(outcome.Result)

	return outcome, unfenced, nil
}

func (in Invocation) run(ctx context.Context) (Outcome, bool, error) {
	if in.Prepare != nil {
		prepared, cleanup, allowed := in.Prepare(ctx)
		if cleanup != nil {
			defer cleanup()
		}
		if !allowed {
			return Outcome{
				Decision: audit.DecisionDenied, Outcome: audit.OutcomeDenied, Result: in.PrepareDeniedResult,
			}, true, nil
		}
		ctx = prepared
	}

	switch {
	case in.ScopedRun != nil:
		recorded, failure := audit.WithFailure(ctx)
		out, err := in.ScopedRun(recorded, in.Args)
		outcome, unfenced, fatal := in.classifyRun(audit.DecisionUngated, "", out, err)
		outcome.Gaps = failure.Gaps()

		return outcome, unfenced, fatal
	case in.Tool == nil:
		return Outcome{
			Decision: audit.DecisionUngated, Outcome: audit.OutcomeError,
			Result: fmt.Sprintf("Error: unknown tool %q.", in.Name),
		}, !in.Delegated, nil
	default:
		return in.runIO(ctx)
	}
}

func (in Invocation) runIO(ctx context.Context) (Outcome, bool, error) {
	ctx, decision := audit.WithDecision(ctx)
	decision.Delegated = in.Delegated
	ctx = audit.WithScope(ctx, in.Scope)
	ctx, failure := audit.WithFailure(ctx)
	ctx, route := audit.WithRoute(ctx)
	ctx, facts := audit.WithResult(ctx)

	run := in.Tool.Run
	if in.Run != nil {
		run = in.Run
	}
	out, err := run(ctx, in.Args)
	outcome, unfenced, fatal := in.classifyRun(in.decisionLabel(decision), route.Value(), out, err)
	outcome.Facts, outcome.Gaps = facts.Facts(), failure.Gaps()
	if err != nil {
		outcome.Facts.Reason = outcome.Facts.ReasonCode(outcome.Outcome, err)
		return outcome, unfenced, fatal
	}

	outcome.Failures, outcome.Answers, outcome.Progress = failure.Count(), failure.Answers(), failure.Progress()
	outcome.ScriptIncomplete = failure.ScriptIncomplete()
	outcome.Facts.Progress, outcome.Facts.ScriptIncomplete = outcome.Progress, outcome.ScriptIncomplete
	switch {
	case outcome.Decision == audit.DecisionDenied:
		outcome.Outcome = audit.OutcomeDenied
	case failure.Failed():
		outcome.Outcome = audit.OutcomeError
	}
	unfenced = !in.Delegated && in.DeniedResult != "" && out == in.DeniedResult

	return outcome, unfenced, nil
}

func (in Invocation) classifyRun(decision, route, out string, err error) (Outcome, bool, error) {
	if errors.Is(err, audit.ErrLog) {
		return Outcome{}, false, err
	}
	outcome := Outcome{Decision: decision, Outcome: audit.OutcomeOK, Result: out, Route: route}
	if err != nil {
		outcome.Outcome = audit.OutcomeError
		outcome.Result = fmt.Sprintf("Error executing tool %q: %v", in.Name, err)

		return outcome, !in.Delegated, nil
	}

	return outcome, !in.Delegated && in.ScopedRun != nil, nil
}

func (in Invocation) decisionLabel(d *audit.Decision) string {
	_, ungated := in.Tool.(interface{ UngatedIO() })
	switch {
	case in.Tool == nil || in.ScopedRun != nil:
		return audit.DecisionUngated
	case ungated:
		if d.Unprompted {
			return audit.DecisionUnprompted
		}

		return audit.DecisionUngated
	case d.Delegated:
		return audit.DecisionDelegated
	case d.Decided && !d.Approved:
		return audit.DecisionDenied
	case d.Session:
		return audit.DecisionApprovedSession
	default:
		return audit.DecisionApproved
	}
}

func (in Invocation) stop(ctx context.Context) error {
	if !in.Delegated {
		return nil
	}
	if in.StopReason == nil {
		return ctx.Err()
	}
	return cmp.Or(in.StopReason(), ctx.Err())
}

func (in Invocation) log(rec audit.Record) error {
	if in.Sink == nil {
		return nil
	}

	return in.Sink.Log(rec)
}

func (in Invocation) reply(outcome Outcome, unfenced bool) string {
	result, gaps := outcome.Result, GapNotes(outcome.Gaps)
	if unfenced {
		return gaps + result
	}
	if in.ReplySuffix != nil {
		result += in.ReplySuffix()
	}

	return scriptNotes(outcome.Facts) + gaps + WrapUntrusted(in.Name, result)
}

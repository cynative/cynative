package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/schema"
)

// taskArgs is the task tool's argument schema.
type taskArgs struct {
	Description  string `json:"description"             jsonschema_description:"The self-contained task for the sub-agent. It starts with a fresh context and returns only a summary."` //nolint:lll // schema tag
	SubagentType string `json:"subagent_type,omitempty" jsonschema_description:"Optional sub-agent type. Currently a single general sub-agent is available."`                           //nolint:lll // schema tag
}

// taskTool delegates a focused sub-investigation to a quarantined sub-agent run.
type taskTool struct {
	agent *Agent
	info  *schema.ToolInfo
}

var (
	_ schema.InvokableTool = (*taskTool)(nil)
	_ runScopedTool        = (*taskTool)(nil)
)

const taskToolName = "task"

const taskDesc = "Delegate a focused sub-investigation to a sub-agent that starts " +
	"with a clean context and returns only a concise result. Use this to keep your " +
	"main context focused when a step requires many tool calls."

// maxTaskDepth bounds sub-agent nesting: the top-level agent (depth 0) may spawn
// sub-agents, but a sub-agent (depth 1) may not delegate further. The sub-run
// reuses the same *Agent whose toolset includes the task tool (each run carries
// its depth on its own runState), so without this bound a sub-agent could call
// task → task → ... until stack exhaustion.
const maxTaskDepth = 1

// subagentDelegationGuidance is returned (as a tool result, not a Go error) when
// a sub-agent tries to delegate, so the model self-corrects and does the work
// inline instead of recursing.
const subagentDelegationGuidance = "Sub-agents cannot themselves delegate with task; " +
	"do the work directly in this sub-agent."

// subagentIterationLimit and subagentNoAnswer are the model-facing conclusions for
// a sub-run that stopped without one. They are returned unfenced: a host notice is
// trusted output, unlike the sub-agent's own summary.
const (
	subagentIterationLimit = "Sub-agent reached its iteration limit without a conclusion."
	subagentNoAnswer       = "Sub-agent stopped: the model returned repeated empty responses."
	// The three below deliberately carry no backend-supplied text. These notices
	// re-enter the parent transcript unfenced as trusted host output, so admitting
	// a provider-controlled string here would be an instruction-laundering path.
	subagentOutputLimit  = "Sub-agent stopped: the model reached its output limit before answering."
	subagentFiltered     = "Sub-agent stopped: the model's content filter blocked the response."
	subagentStoppedEarly = "Sub-agent stopped: the model ended the turn without an answer."
)

// subagentTruncatedMarker tells the parent model that a sub-agent's
// conclusion was cut off. The sub-run renders its own notice to its output,
// which is [io.Discard], so without this the parent would
// build on a truncated finding with no signal. Host-authored: no backend text.
const subagentTruncatedMarker = "[The sub-agent's answer reached the model's output limit and may be incomplete.]"

// subagentStop maps a sub-run's non-fatal stop conditions to the notice the parent
// model sees. It reports false for a nil error and for the fatal ones (interrupt,
// budget, audit failure), which must propagate to the parent run instead.
func subagentStop(err error) (bool, string) {
	switch {
	case errors.Is(err, errIterationLimit):
		return true, subagentIterationLimit
	case errors.Is(err, errEmptyResponses):
		return true, subagentNoAnswer
	case errors.Is(err, errOutputLimit):
		return true, subagentOutputLimit
	case errors.Is(err, errContentFiltered):
		return true, subagentFiltered
	case errors.Is(err, errStoppedEarly):
		return true, subagentStoppedEarly
	default:
		return false, ""
	}
}

// newTaskTool builds the task tool bound to a.
func newTaskTool(a *Agent) *taskTool {
	return &taskTool{
		agent: a,
		info:  &schema.ToolInfo{Name: taskToolName, Desc: taskDesc, Params: schema.ReflectParams[taskArgs]()},
	}
}

// Info returns the tool's static schema.
func (t *taskTool) Info() *schema.ToolInfo {
	return t.info
}

// Run satisfies schema.InvokableTool; dispatch never calls it (runScoped is
// preferred), so it returns fixed guidance.
func (t *taskTool) Run(context.Context, string) (string, error) {
	return orchestrationOutsideLoop, nil
}

// runScoped starts a sub-agent with a fresh transcript (system prompt + the
// task description) and its own runState, drives it under the sub-agent
// iteration budget, and returns only its final summary. The sub-run is
// bracketed on the parent run's output: a start notice announcing the
// description, and a close notice on every return path after it (the error
// path must close too — dispatch converts the error into a tool result and the
// parent loop continues, so an open bracket would dangle).
//
// INVARIANT: the sub-run reuses the parent's toolset (the same *Agent
// receiver), so every credentialed I/O call a sub-agent makes still goes
// through the parent's approval-wrapped http_request/code_execution tools.
// task itself is surfaced, not approval-gated; that is only safe while this
// reuse holds. Guarded by TestIntegration_SubagentIOStaysGated.
func (t *taskTool) runScoped(ctx context.Context, rs *runState, argumentsInJSON string) (string, error) {
	// Depth guard: a sub-agent already at the max nesting depth must not delegate
	// further. rs.depth is immutable per run, so the guard is race-free under
	// concurrent sub-runs. Returned as a tool result (not a Go error) so the
	// model self-corrects.
	if rs.depth >= maxTaskDepth {
		return subagentDelegationGuidance, nil
	}

	var args taskArgs
	if err := json.Unmarshal([]byte(argumentsInJSON), &args); err != nil || args.Description == "" {
		// Bad args come back as a guidance result string (not a Go error) so the
		// model can self-correct, matching the tool-result contract.
		return "Provide a non-empty 'description' for the sub-agent task.", nil //nolint:nilerr // see comment above.
	}

	t.agent.metrics.AddSubagent()

	seed := []*schema.Message{
		schema.SystemMessage(t.agent.systemPrompt),
		schema.UserMessage(args.Description),
	}

	// The sub-run gets its own state: elevated depth (immutable), a discarded
	// output, and a fresh plan. Its prose is model text that went through no
	// redaction, so only its fixed -v tool events reach the terminal.
	sub := &runState{depth: rs.depth + 1, out: io.Discard, runID: rs.runID}

	t.agent.renderTaskStart(rs.out)
	answer, err := t.agent.run(ctx, sub, seed, t.agent.maxSubagentIter)
	// The sub-agent can leave a failed request out of its summary. The host notes it in the reply and adds it to the
	// parent run, apart from the result that the audit log records.
	audit.MergeGaps(ctx, sub.gaps)
	// A sub-agent that ran out of iterations or could not produce an answer still
	// completed as far as the parent is concerned: it reports the outcome as a tool
	// result so the parent model can adapt, exactly as it did when both arrived as
	// an empty answer. Only a genuine error closes the bracket as failed, so this
	// classification has to happen before the error check, not after it.
	stopped, notice := subagentStop(err)
	t.agent.renderTaskEnd(err == nil || stopped, rs.out)
	if stopped {
		return notice, nil
	}
	if err != nil {
		return "", err
	}

	if sub.answerTruncated {
		answer += "\n\n" + subagentTruncatedMarker
	}

	// The summary is shaped by a sub-investigation of external data, so fence it
	// as untrusted to close the instruction-laundering path.
	return wrapUntrusted(taskToolName, answer), nil
}

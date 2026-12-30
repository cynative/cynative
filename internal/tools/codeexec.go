//go:generate go tool moq -out codeexec_mock_test.go . codeRunner

package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/invopop/jsonschema"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/sandbox"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/scriptworker"
)

// Compile-time assertion: codeExecutionTool implements InvokableTool.
var _ schema.InvokableTool = (*codeExecutionTool)(nil)

const (
	codeExecutionName = "code_execution"
	emptyObject       = "{}"
)

const (
	minCodeTimeoutSeconds     = 1
	defaultCodeTimeoutSeconds = 120
)

// codeRunner runs a script in the CLI sandbox or an isolated MCP worker.
type codeRunner interface {
	Run(ctx context.Context, code string, timeout time.Duration) (string, error)
}

// codeArgs is the code_execution tool's argument schema.
type codeArgs struct {
	Code           string `json:"code"                      jsonschema_description:"JavaScript to run on the sobek engine (see this tool's description for runtime, helpers, and response shapes). console.log(...) to return output; tool functions are async — await them."` //nolint:lll // struct tags are indivisible
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema_description:"Execution timeout in seconds (1-600, default 120)."`
}

// codeExecOptions holds the configurable seams for NewCodeExecutionTool.
type codeExecOptions struct {
	newSandbox func(map[string]sandbox.ToolFunc, io.Writer, int) (codeRunner, error)
	newID      func() string
}

// codeExecOption is a functional option for NewCodeExecutionTool.
type codeExecOption func(*codeExecOptions)

// codeExecutionTool runs model-authored JavaScript that can call the other tools
// programmatically.
type codeExecutionTool struct {
	toolContract

	sandbox codeRunner
}

// NewCodeExecutionTool builds the code_execution tool, exposing each inner tool
// as a JS function. sink, when non-nil, receives an attempt+result audit record
// for every inner tool call executed inside a script. verbose, when non-nil,
// receives a line per inner tool call. maxConcurrency caps how many inner tool
// calls run simultaneously inside one script (non-positive values are clamped by
// sandbox.New).
func NewCodeExecutionTool(
	inner []schema.InvokableTool,
	verbose io.Writer,
	maxConcurrency int,
	sink audit.Sink,
) (schema.InvokableTool, error) {
	return NewCodeExecutionToolFor(inner, verbose, maxConcurrency, sink, SurfaceCLI, nil)
}

// NewCodeExecutionToolFor builds code_execution for the selected surface.
// MCP defers sandbox construction until a script passes validation.
func NewCodeExecutionToolFor(
	inner []schema.InvokableTool,
	verbose io.Writer,
	maxConcurrency int,
	sink audit.Sink,
	surface Surface,
	r *redact.Redactor,
) (schema.InvokableTool, error) {
	return newCodeExecutionToolFor(inner, verbose, maxConcurrency, sink, surface, r)
}

func newCodeExecutionToolFor(
	inner []schema.InvokableTool,
	verbose io.Writer,
	maxConcurrency int,
	sink audit.Sink,
	surface Surface,
	r *redact.Redactor,
	opts ...codeExecOption,
) (schema.InvokableTool, error) {
	if surface == SurfaceCLI {
		r = redact.NewSignedText(auth.IsSignedRedirectHost)
	}
	o := &codeExecOptions{
		newSandbox: func(funcs map[string]sandbox.ToolFunc, w io.Writer, mc int) (codeRunner, error) {
			if surface == SurfaceMCP {
				return scriptworker.New(funcs, mc, r.RedactUnit), nil
			}
			return sandbox.New(funcs, w, scriptworker.MaxOutput, mc, r.RedactUnit)
		},
		newID: uuid.NewString,
	}

	for _, opt := range opts {
		opt(o)
	}

	funcs, descs := buildToolFuncs(inner, sink, o.newID)

	// The MCP runner creates a fresh isolated VM on each Run. The research CLI
	// keeps a single in-process sandbox across invocations.
	runner, err := o.newSandbox(funcs, verbose, maxConcurrency)
	if err != nil {
		return nil, fmt.Errorf("tools: build sandbox: %w", err)
	}

	preamble := codeExecPreamble
	params := schema.ReflectParams[codeArgs]()
	member, _ := params.Properties.Get("code")
	if surface == SurfaceMCP {
		preamble = mcpCodePreamble
		// This negated class uses the same whitespace set in Go and JSON Schema clients.
		member.Pattern = "[^\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]"
	} else {
		member.Description += " State persists across calls only via globalThis, and a call that does not run " +
			"to completion resets it; let/const/var/function are scoped to one call."
	}

	return &codeExecutionTool{
		toolContract: surface.contract(codeExecutionName, codeDescription(preamble, descs, json.Marshal), params),
		sandbox:      runner,
	}, nil
}

// Run runs the script. Execution failures are returned as the tool result (not a
// Go error) so the model can self-correct. A fatal audit-write error (from an
// inner loggingToolFunc) is surfaced as a Go error to abort the run.
func (t *codeExecutionTool) Run(ctx context.Context, argumentsInJSON string) (string, error) {
	if err := t.validate(ctx, argumentsInJSON); err != nil {
		return "Error: " + err.Error(), nil //nolint:nilerr // report the fixed rejection as a tool result.
	}
	var args codeArgs
	if err := t.decodeCodeArgs(argumentsInJSON, &args); err != nil {
		markRefused(ctx)

		return fmt.Sprintf("Error: invalid code_execution arguments: %v", err), nil
	}

	ctx, fatal := audit.WithFatal(ctx)
	ctx, hints := audit.WithHints(ctx)

	out, err := t.sandbox.Run(ctx, args.Code, clampCodeTimeout(args.TimeoutSeconds))
	// The sandbox waits for all in-flight workers before returning, so a fatal
	// audit failure latched by any inner call is visible here. Surface it as a
	// Go error (ErrLog-wrapped) so the agent loop aborts the run.
	if ferr := fatal.Err(); ferr != nil {
		return "", ferr
	}
	if errors.Is(err, sandbox.ErrInnerCallLimit) {
		audit.MarkScriptCallLimit(ctx)
	}
	if err != nil {
		audit.MarkScriptIncomplete(ctx)
		audit.MarkScriptHints(ctx, hints.Value())
		// A script failure (syntax/runtime/timeout/rejection) is signaled as
		// sandbox.ErrScript with the full diagnostic already in out; hand that to the
		// model. Mark the audit outcome failed — but only when no inner call already
		// recorded a failure, so an uncaught inner http_request error (already counted
		// and propagated) is not double-counted toward the halt.
		if f, ok := audit.FailureFrom(ctx); !ok || f.Count() == 0 {
			audit.MarkFailed(ctx)
		}
		if errors.Is(err, sandbox.ErrScript) {
			reason := audit.ReasonScriptError
			if errors.Is(err, context.DeadlineExceeded) {
				reason = audit.ReasonTimeout
			}
			audit.MarkReason(ctx, reason)
			return out, nil
		}

		return fmt.Sprintf("Error executing code: %v", err), nil
	}

	return out, nil
}

// DecodeCodeScript returns the script the research CLI's code_execution tool
// runs for arguments, decoded the way the tool decodes them.
func DecodeCodeScript(arguments string) (string, error) {
	var args codeArgs
	if err := decodeCLICodeArgs(arguments, &args); err != nil {
		return "", err
	}

	return args.Code, nil
}

func decodeCLICodeArgs(raw string, args *codeArgs) error {
	return json.Unmarshal([]byte(raw), args) //nolint:wrapcheck // the caller supplies the context.
}

func (t *codeExecutionTool) decodeCodeArgs(raw string, args *codeArgs) error {
	if t.surface != SurfaceMCP {
		return decodeCLICodeArgs(raw, args)
	}
	mcp := struct {
		*codeArgs

		Timeout schema.ArgumentInteger `json:"timeout_seconds"`
	}{codeArgs: args}
	err := json.Unmarshal([]byte(raw), &mcp)
	args.TimeoutSeconds = int(mcp.Timeout)

	return err //nolint:wrapcheck // Run supplies the tool context.
}

// buildToolFuncs maps each inner tool to a sandbox function and a description
// entry, excluding code_execution and unprompted API lookups.
func buildToolFuncs(
	inner []schema.InvokableTool,
	sink audit.Sink,
	newID func() string,
) (map[string]sandbox.ToolFunc, []*schema.ToolInfo) {
	funcs := make(map[string]sandbox.ToolFunc, len(inner))
	descs := make([]*schema.ToolInfo, 0, len(inner))

	for _, it := range inner {
		info := it.Info()

		if info.Name == codeExecutionName || info.Name == "api_reference" {
			continue
		}

		funcs[info.Name] = loggingToolFunc(it, info.Name, sink, newID)
		descs = append(descs, info)
	}

	return funcs, descs
}

// innerResultDecision returns the audit decision to stamp on an inner result
// record: delegated for MCP, approved_session for a standing session grant, or approved.
func innerResultDecision(ctx context.Context) string {
	if audit.Delegated(ctx) {
		return audit.DecisionDelegated
	}
	if audit.SessionApproved(ctx) {
		return audit.DecisionApprovedSession
	}

	return audit.DecisionApproved
}

// loggingToolFunc wraps the base sandbox adapter so each inner tool call is
// audited (attempt before the action, result after). When sink is nil it only
// gives each call its own facts. A fatal audit-write error is latched on the
// context's Fatal so code_execution.Run can abort the whole run.
func loggingToolFunc(it schema.InvokableTool, name string, sink audit.Sink, newID func() string) sandbox.ToolFunc {
	base := invokerToToolFunc(it)
	if sink == nil {
		return func(ctx context.Context, argsJSON string) (string, error) {
			// Siblings run concurrently, so each call needs its own facts here too.
			call, _ := audit.WithResult(ctx)

			return base(call, argsJSON)
		}
	}

	return func(ctx context.Context, argsJSON string) (string, error) {
		fatal, _ := audit.FatalFrom(ctx)
		if err := fatal.Err(); err != nil {
			return "", err // A sibling already latched a fatal audit failure.
		}

		scope, _ := audit.ScopeFrom(ctx)
		rec := scope.ChildAttempt(newID(), audit.ViaCodeExecution, name, audit.RawArgs(argsJSON))
		if err := fatal.LogChild(sink, rec); err != nil {
			return "", err
		}

		out, err := runInnerCall(ctx, base, argsJSON, &rec)
		if logErr := fatal.LogChild(sink, rec); logErr != nil {
			return "", logErr
		}
		return out, err
	}
}

// runInnerCall fills the result phase from private recorders so concurrent
// siblings cannot affect the outcome or route of this call.
func runInnerCall(ctx context.Context, base sandbox.ToolFunc, args string, rec *audit.Record) (string, error) {
	inner, failure := audit.WithFailure(ctx)
	inner, route := audit.WithRoute(inner)
	inner, result := audit.WithResult(inner)
	out, err := base(inner, args)
	failure.Propagate(ctx)

	rec.Phase, rec.Decision = audit.PhaseResult, innerResultDecision(ctx)
	rec.Route, rec.Facts, rec.Result = route.Value(), result.Facts(), out
	rec.Outcome = audit.OutcomeOK
	if err != nil || failure.Failed() {
		rec.Outcome = audit.OutcomeError
	}
	if err != nil {
		rec.Facts.Reason = rec.Facts.ReasonCode(rec.Outcome, err)
		rec.Result = err.Error()
	}
	return out, err
}

// invokerToToolFunc adapts an InvokableTool to a sandbox.ToolFunc. When the tool
// also implements StructuredRunner, the sandbox-facing call uses the structured
// (JSON) result so the script receives an object; the tool's direct Run output is
// unchanged.
func invokerToToolFunc(it schema.InvokableTool) sandbox.ToolFunc {
	if sr, ok := it.(schema.StructuredRunner); ok {
		return sr.StructuredRun
	}
	return it.Run
}

// schemaJSON renders a parameter schema to a compact JSON string, or "{}".
func schemaJSON(p *jsonschema.Schema, marshal func(any) ([]byte, error)) string {
	if p == nil {
		return emptyObject
	}

	b, err := marshal(p)
	if err != nil {
		return emptyObject
	}

	return string(b)
}

// clampCodeTimeout bounds the requested timeout, falling back to the default.
func clampCodeTimeout(seconds int) time.Duration {
	if seconds < minCodeTimeoutSeconds || seconds > scriptworker.MaxTimeoutSeconds {
		seconds = defaultCodeTimeoutSeconds
	}

	return time.Duration(seconds) * time.Second
}

// codeDescription builds the tool description from the exposed functions.
func codeDescription(preamble string, descs []*schema.ToolInfo, marshal func(any) ([]byte, error)) string {
	var b strings.Builder

	b.WriteString(preamble)
	fmt.Fprintf(&b, codeCallLimit, sandbox.MaxInnerCalls)
	b.WriteString(codeFunctions)

	for _, d := range descs {
		fmt.Fprintf(
			&b,
			"\n- %s(args): %s\n  args JSON schema: %s\n",
			d.Name,
			d.Desc,
			schemaJSON(d.Params, marshal),
		)
	}

	return b.String()
}

// Compose both descriptions from the same runtime and helper reference.
// Output, redirect and state rules differ between the CLI and MCP.
const (
	codeExecPreamble = "Run JavaScript in a sandbox — the only way to execute code here. " + codeUsage +
		"Only what you console.log(...) is returned, plus any error diagnostics. Log whole values or parsed fields, never substrings cut from JSON text. " +
		"A tool result that is JSON arrives as an object, otherwise a string.\n\n" +
		codeRuntime +
		"Redirects are not followed; a 3xx resolves normally. " +
		"Follow headers.Location[0] with a new http_request if the target host is authorized. " +
		"An eligible signed Location is a handle that http_request accepts as url, " +
		"with the same auth_provider, later in the same turn while it is among the 64 newest.\n" +
		codeHelpers +
		"- State persists across code_execution calls ONLY via globalThis.x = …; top-level let/const/var/function " +
		"are scoped to a single call.\n"
	mcpCodePreamble = "Run JavaScript in a sandbox — the way to execute code within Cynative. " + codeUsage +
		"Only what you console.log(...) is returned, plus any error diagnostics; a tool result that is JSON arrives as an object, otherwise a string.\n\n" +
		codeRuntime + "Redirects are not followed. " + mcpLocationRule + "\n" +
		codeHelpers +
		"- Each call starts in a fresh sandbox. Client approval of a script covers every inner request.\n" +
		"- " + mcpCredentialRule + " " + mcpUntrustedRule + "\n"
)

const codeUsage = "Use it to (1) compute and " +
	"shape data: math, date/time calculations, parsing, transforming, filtering, aggregating, formatting; and " +
	"(2) drive the host tools below programmatically — call them in a loop, filter and chain their results, and " +
	"do many dependent calls in one script without a round-trip per call (feed list/describe results straight " +
	"into the follow-up calls). Answer directly when you already know the answer (well-known facts, trivial " +
	"arithmetic); use this tool to compute or transform values you don't have (the current date/time, " +
	"non-trivial or precision-sensitive math, parsing/reshaping data) and to orchestrate multi-step or " +
	"multi-call work — but for a single host-tool request with no computation, call that tool directly instead " +
	"of wrapping it in a script. "

const codeRuntime = "Runtime: the sobek engine — ECMAScript 5.1 plus most of ES2015 (ES6); arrow functions, let/const, " +
	"template strings, async/await, Promises, and top-level await all work. It is NOT Node or a browser: no " +
	"fetch, require, filesystem, timers, URLSearchParams, or Buffer — build query strings with " +
	"encodeURIComponent and use the tool functions for all I/O.\n" +
	"- Tool functions are ASYNC — await them. Run independent calls concurrently with mapConcurrent (below) " +
	"or await Promise.all([...]) for a small fixed set.\n" +
	"- api_reference is not available inside a script. Call it separately.\n" +
	"- http_request resolves to {status, statusText, headers, body, truncated, reason?}. " +
	"Check truncated before parsing. A reason of 'parse' means the response could not be safely read. " +
	"For a large read, request fewer items or raise max_response_body_size (default 32768, max 10485760 bytes). " +
	"A withheld response can follow a completed write. Verify its outcome before retrying. " +
	"Complete bodies are redacted strings. Use JSON.parse(resp.body) for JSON or xml.parse(resp.body) for XML. "

const codeHelpers = "- xml.parse(str) → object (SYNC; throws on bad input). Leaf text is always a STRING (<n>5</n> → " +
	"{n:\"5\"}, coerce with Number(...)); attributes use the -name key, text #text. A repeated tag is an " +
	"ARRAY but a single occurrence is an OBJECT — normalize, e.g. [].concat(parent.member ?? []).\n" +
	"- jmespath.search(data, expr) → value or null (SYNC; throws on bad input). Same language as aws --query; " +
	"e.g. jmespath.search(JSON.parse(resp.body), 'items[].name').\n" +
	"- mapConcurrent(items, fn, limit) → Promise of results in input order (ASYNC; await it). Runs " +
	"fn(item, index) with at most limit concurrent calls (omit limit for the host cap); stops launching after " +
	"the first failure and rethrows. Prefer it for fanning out over many resources.\n"

const codeCallLimit = "- One script gets %d tool call attempts. Failed and refused attempts count. " +
	"Later calls are refused and the script is reported as incomplete. Catch failures inside each " +
	"mapConcurrent callback, or one failure loses the whole result array. Split larger jobs across scripts " +
	"and print what remains.\n\n"

const codeFunctions = "Available functions (call as JS functions; each takes one arguments object and returns a Promise):\n"

package tools_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/sandbox"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/transport"
)

type mcpProgressTool struct{ echoTool }

func (mcpProgressTool) Run(ctx context.Context, _ string) (string, error) {
	audit.OperationRecorder(ctx, redact.New().Redact)("s3:GetObject")
	audit.MarkProgress(ctx)

	return "read", nil
}

func TestCodeExecution_MCPAudit(t *testing.T) {
	t.Parallel()

	sink := &refSink{}
	tool := newCodeToolWithFakeSandbox(t, sink, mcpProgressTool{},
		func(ctx context.Context, funcs map[string]sandbox.ToolFunc) (string, error) {
			out, err := funcs["http_request"](ctx, "{}")
			if err != nil {
				return "", err
			}

			return out + " then script failed", sandbox.ErrScript
		})
	outcome := invokeMCPTool(t, sink, tool, `{"code":"await http_request({}); throw Error()"}`)
	if !outcome.ScriptIncomplete || outcome.Progress != 1 || outcome.Failures != 1 ||
		outcome.Outcome != audit.OutcomeError || outcome.Decision != "delegated" || len(sink.recs) != 4 {
		t.Fatalf("outcome = %+v; records = %+v", outcome, sink.recs)
	}
	assertMCPChildPair(t, sink.recs[1:3], "http_request", audit.ViaCodeExecution, "delegated")
	assertMCPChildOperation(t, sink.recs, "http_request", "s3:GetObject")
}

func TestCodeExecution_MCPChildAuditFailureAbortsEnvelope(t *testing.T) {
	t.Parallel()

	sink := &refSink{failAt: 3}
	tool := newCodeToolWithFakeSandbox(t, sink, mcpProgressTool{},
		func(ctx context.Context, funcs map[string]sandbox.ToolFunc) (string, error) {
			_, _ = funcs["http_request"](ctx, "{}") // The sandbox can catch the inner error.

			return "partial", nil
		})
	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Sink: sink, Scope: audit.Scope{CallID: "outer", Origin: "mcp"},
		Tool: tool, Name: tool.Info().Name, Args: `{"code":"x"}`, Delegated: true,
	})
	if !errors.Is(err, audit.ErrLog) || reply != "" || !reflect.DeepEqual(outcome, toolcall.Outcome{}) ||
		len(sink.recs) != 3 {
		t.Fatalf("reply = %q; outcome = %+v; error = %v; records = %+v", reply, outcome, err, sink.recs)
	}
	assertMCPChildPair(t, sink.recs[1:], "http_request", audit.ViaCodeExecution, "delegated")
}

func TestAPIReference_MCPAudit(t *testing.T) {
	t.Parallel()

	p := &bothProvider{targetProvider: newTarget("eks", readsAndAnswers([]string{"/openapi/v3"}, nil))}
	var sent []bool
	p.lookup.resolve = bootstrapsThen([]bootstrapStep{{"eks", "DescribeCluster", "eks/us-east-1/c", nil}}, &sent)
	sink := &refSink{}
	executor := &fakeExec{}
	read := func(ctx context.Context, args string, providers []auth.Provider) (*transport.Response, error) {
		audit.OperationRecorder(ctx, redact.New().Redact)("get:/openapi*")
		return executor.exec(ctx, args, providers)
	}
	ids := 0
	tool := tools.NewAPIReferenceToolWithOpts([]auth.Provider{p}, nil, sink, tools.WithReferenceExecutor(read),
		tools.WithReferenceIDFunc(func() string { ids++; return fmt.Sprintf("child-%d", ids) }))

	public := invokeMCPTool(t, sink, tool, `{"connector":"eks","operation":"listCoreV1Namespace"}`)
	if public.Decision != "ungated" || len(sink.recs) != 2 {
		t.Fatalf("public outcome = %+v; records = %+v", public, sink.recs)
	}
	sink.recs = nil

	targeted := invokeMCPTool(t, sink, tool, eksLookup)
	if targeted.Decision != "unprompted" || targeted.Progress != 1 || len(sink.recs) != 6 ||
		len(sent) != 1 || !sent[0] {
		t.Fatalf("targeted outcome = %+v; records = %+v; bootstrap sent = %v", targeted, sink.recs, sent)
	}
	assertMCPChildPair(t, sink.recs[1:3], audit.ToolLookupBootstrap, audit.ViaAPIReference, "unprompted")
	assertMCPChildPair(t, sink.recs[3:5], audit.ToolLookupRead, audit.ViaAPIReference, "unprompted")
	assertMCPChildOperation(t, sink.recs, audit.ToolLookupRead, "get:/openapi*")
}

func assertMCPChildOperation(t *testing.T, records []audit.Record, tool, operation string) {
	t.Helper()
	for _, r := range records {
		var want []string
		if r.Tool == tool && r.Phase == audit.PhaseResult {
			want = []string{operation}
		}
		if got, truncated := r.Facts.Operations(); truncated || !slices.Equal(got, want) {
			t.Fatalf("%s %s operations = %q, truncated = %v, want %q", r.Tool, r.Phase, got, truncated, want)
		}
	}
}

func invokeMCPTool(t *testing.T, sink *refSink, tool schema.InvokableTool, args string) toolcall.Outcome {
	t.Helper()
	ctx := t.Context()
	scope := audit.Scope{SessionID: "S", RunID: "R", CallID: "outer", Origin: "mcp"}
	name := tool.Info().Name
	_, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Sink: sink, Scope: scope, Tool: tool, Name: name, Args: args, Delegated: true,
	})
	if err != nil || len(sink.recs) < 2 {
		t.Fatalf("Invoke = %v; records = %+v", err, sink.recs)
	}
	for _, rec := range sink.recs {
		if rec.Origin != scope.Origin || rec.SessionID != scope.SessionID || rec.RunID != scope.RunID {
			t.Fatalf("record has incorrect correlation: %+v", rec)
		}
	}
	attempt, result := sink.recs[0], sink.recs[len(sink.recs)-1]
	if attempt.CallID != scope.CallID || result.CallID != scope.CallID ||
		attempt.AdmissionContext != ctx || result.AdmissionContext != nil ||
		attempt.Phase != audit.PhaseAttempt || result.Phase != audit.PhaseResult || result.Decision != outcome.Decision {
		t.Fatalf("outer attempt = %+v, result = %+v", attempt, result)
	}

	return outcome
}

func assertMCPChildPair(t *testing.T, pair []audit.Record, tool, via, decision string) {
	t.Helper()
	a, r := pair[0], pair[1]
	if a.CallID == "" || a.CallID == "outer" || a.CallID != r.CallID ||
		a.ParentCallID != "outer" || r.ParentCallID != "outer" || a.Tool != tool || r.Tool != tool ||
		a.Via != via || r.Via != via || a.AdmissionContext != nil || r.AdmissionContext != nil ||
		a.Phase != audit.PhaseAttempt || r.Phase != audit.PhaseResult || r.Decision != decision {
		t.Fatalf("child pair = %+v", pair)
	}
}

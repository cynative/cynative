package tools_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/scriptworker"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/tools"
)

func TestMCP_ToolArgumentContract(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	httpTool := tools.NewHTTPRequestToolFor(nil, nil, tools.SurfaceMCP, r)
	ref := tools.NewAPIReferenceToolFor(nil, nil, nil, tools.SurfaceMCP, r)
	code := newMCPCodeTool(t, []schema.InvokableTool{httpTool}, nil, r)
	tests := []struct {
		name string
		tool schema.InvokableTool
		args string
		ok   bool
	}{
		{"HTTP omitted", httpTool, "", false},
		{"HTTP null", httpTool, "null", false},
		{"HTTP missing method", httpTool, `{"url":"https://example.com","auth_provider":"github"}`, false},
		{"HTTP unknown key", httpTool, `{"method":"GET","url":"x","auth_provider":"github","other":true}`, false},
		{"HTTP invalid method", httpTool, `{"method":"get","url":"x","auth_provider":"github"}`, false},
		{"HTTP null body", httpTool, `{"method":"GET","url":"x","auth_provider":"github","body":null}`, false},
		{"HTTP wrong case", httpTool, `{"Method":"GET","url":"x","auth_provider":"github"}`, false},
		{"HTTP duplicate", httpTool, `{"method":"GET","method":"POST","url":"x","auth_provider":"github"}`, false},
		{
			"HTTP integral seconds",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"github","timeout_seconds":2.0e1}`,
			true,
		},
		{"HTTP required block", httpTool, `{"method":"GET","url":"x","auth_provider":"aws"}`, false},
		{
			"HTTP required block field",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"aws","aws_auth":{}}`,
			false,
		},
		{
			"HTTP block unknown",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"gcp","gcp_auth":{"service":"x","extra":3}}`,
			false,
		},
		{
			"HTTP block case",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"gcp","gcp_auth":{"SERVICE":"x"}}`,
			false,
		},
		{"HTTP selected null", httpTool, `{"method":"GET","url":"x","auth_provider":"aws","aws_auth":null}`, false},
		{
			"HTTP optional null",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"kubernetes","kubernetes_auth":null}`,
			true,
		},
		{
			"HTTP headers required",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"github","headers":[{"key":"X-Example"}]}`,
			false,
		},
		{
			"HTTP valid shape",
			httpTool,
			`{"method":"GET","url":"x","auth_provider":"aws","aws_auth":{"service":"s3"}}`,
			true,
		},
		{"Reference AWS service required", ref, `{"connector":"AWS","operation":"x"}`, false},
		{"Reference Azure service required", ref, `{"connector":"azure","operation":"x"}`, false},
		{
			"Reference AWS opaque block",
			ref,
			`{"connector":"aws","operation":"x","service":"iam","aws_auth":false}`,
			true,
		},
		{"Reference required", ref, `{"connector":"github"}`, false},
		{"Reference null selector", ref, `{"connector":null,"operation":"x"}`, false},
		{"Reference wrong case", ref, `{"Connector":"github","operation":"x"}`, false},
		{
			"Reference ignored blocks",
			ref,
			`{"connector":"github","operation":"x","kubernetes_auth":{"extra":3},"aws_auth":[],"gcp_auth":null}`,
			true,
		},
		{"Reference selected required", ref, `{"connector":"kubernetes","model":"v1","operation":"x"}`, false},
		{
			"Reference selected null",
			ref,
			`{"connector":"kubernetes","model":"v1","operation":"x","kubernetes_auth":null}`,
			false,
		},
		{
			"Reference selected strict",
			ref,
			`{"connector":"kubernetes","model":"v1","operation":"x","kubernetes_auth":{"extra":3}}`,
			false,
		},
		{"Reference model required", ref, `{"connector":"kubernetes","operation":"x","kubernetes_auth":{}}`, false},
		{
			"Reference selected valid",
			ref,
			`{"connector":"kubernetes","model":"v1","operation":"x","kubernetes_auth":{},"eks_auth":false}`,
			true,
		},
		{
			"Reference selected content",
			ref,
			`{"connector":"eks","model":"v1","operation":"x","eks_auth":{"cluster_name":"fixture"}}`,
			true,
		},
		{"Code omitted", code, "", false},
		{"Code required", code, `{}`, false},
		{"Code null", code, `{"code":null}`, false},
		{"Code empty", code, `{"code":""}`, false},
		{"Code whitespace", code, `{"code":" \r\t\n\u2003"}`, false},
		{"Code extra", code, `{"code":"1","other":true}`, false},
		{"Code valid", code, `{"code":"console.log('ok')","timeout_seconds":100.0e-1}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			checkToolArguments(t, tt.tool, tt.args, tt.ok)
		})
	}

	ctx, failure := audit.WithFailure(t.Context())
	out, err := code.Run(
		ctx,
		`{"code":"try { await http_request({url:'https://example.com', auth_provider:'github'}); } catch (e) { console.log(e.message); }"}`,
	)
	if err != nil || !strings.Contains(out, "invalid arguments") || failure.Count() != 1 {
		t.Errorf("inner parser = %q, %v, failures %d", out, err, failure.Count())
	}

	desc := code.Info().Desc
	beforeSchema, _, found := strings.Cut(desc, "args JSON schema:")
	for _, fragment := range []string{"fresh sandbox", "every inner request", "within Cynative", "placeholder", "query", "UNTRUSTED DATA", "Never supply"} {
		if !found || !strings.Contains(beforeSchema, fragment) {
			t.Errorf("description before nested schema missing %q", fragment)
		}
	}
	if !strings.Contains(desc, "is returned, plus any error diagnostics; a tool result") ||
		strings.Contains(desc, "substrings cut from JSON") {
		t.Errorf("MCP description must omit the CLI logging rule: %s", desc)
	}
}

func checkToolArguments(t *testing.T, tool schema.InvokableTool, args string, accepted bool) {
	t.Helper()

	if err := schema.ValidateArguments(args, tool.Info().Params); (err == nil) != accepted {
		t.Errorf("advertised schema validation = %v, want accepted = %t", err, accepted)
	}
	ctx, failures := audit.WithFailure(t.Context())
	ctx, result := audit.WithResult(ctx)
	out, err := tool.Run(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	if !accepted && (failures.Count() != 1 || result.Facts().Reason != audit.ReasonRefused) {
		t.Errorf("invalid arguments recorded %d failures, facts = %+v", failures.Count(), result.Facts())
	}
	if rejected := strings.Contains(out, "invalid arguments") ||
		strings.Contains(out, "failed to parse"); rejected == accepted {
		t.Errorf("parser output = %q, want accepted = %t", out, accepted)
	}
}

func TestMCP_FreshSandbox(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	code := newMCPCodeTool(t, nil, nil, r)
	cli, buildErr := tools.NewCodeExecutionTool(nil, nil, 1, nil)
	if buildErr != nil {
		t.Fatal(buildErr)
	}

	for _, tt := range []struct {
		tool schema.InvokableTool
		want string
	}{
		{code, "undefined\n"},
		{cli, "string\n"},
	} {
		if out, err := tt.tool.Run(
			t.Context(),
			`{"code":"globalThis.fixture = 'previous'"}`,
		); out != "[script completed with no output]" ||
			err != nil {
			t.Fatalf("set state = %q, %v", out, err)
		}
		if out, err := tt.tool.Run(
			t.Context(),
			`{"code":"console.log(typeof globalThis.fixture)"}`,
		); out != tt.want ||
			err != nil {
			t.Errorf("read state = %q, %v, want %q", out, err, tt.want)
		}
	}
}

func newMCPCodeTool(
	t *testing.T, inner []schema.InvokableTool, sink audit.Sink, r *redact.Redactor,
) schema.InvokableTool {
	t.Helper()
	tool, err := tools.NewCodeExecutionToolFor(inner, nil, 1, sink, tools.SurfaceMCP, r)
	if err != nil {
		t.Fatal(err)
	}
	return tool
}

func TestMCP_SandboxBuildFollowsArgumentValidation(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	// Sobek rejects setting its read-only global undefined.
	inner := namedInnerTool{InvokableTool: echoTool{}, name: "undefined"}
	code := newMCPCodeTool(t, []schema.InvokableTool{inner}, nil, r)
	ctx, failures := audit.WithFailure(t.Context())

	if out, err := code.Run(ctx, `{"code":" "}`); out != "Error: invalid arguments" || err != nil {
		t.Fatalf("invalid arguments = %q, %v", out, err)
	}
	if out, err := code.Run(ctx, `{"code":"1"}`); !strings.Contains(out, "build sandbox") || err != nil {
		t.Fatalf("sandbox construction failure = %q, %v", out, err)
	}
	if !failures.ScriptIncomplete() {
		t.Fatal("sandbox construction failure should mark the script incomplete")
	}
}

type namedInnerTool struct {
	schema.InvokableTool

	name string
}

func (t namedInnerTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: t.name} }

func TestMCP_ValidatedArgumentsReachLookupAndAuditUnchanged(t *testing.T) {
	t.Parallel()

	providerName := named{name: "eks"}
	p := &targetProvider{
		named: providerName,
		lookup: &fakeLookup{resolve: func(_ context.Context) error {
			return errors.New("fixture selector failed")
		}},
	}
	sink := &captureSink{}
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	tool := tools.NewAPIReferenceToolFor([]auth.Provider{p}, nil, sink, tools.SurfaceMCP, r)
	const block = `{ "cluster_name" : "fixture\u002dname" }`
	const raw = ` { "eks_auth" : ` + block + `, "model":"v1", "connector":"eks", "operation":"x", "gke_auth":42 } `
	_, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Sink: sink, Tool: tool, Name: tool.Info().Name, Args: raw, Delegated: true, Redact: r.Redact,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.raw) != 1 || p.raw[0] != block {
		t.Fatalf("lookup received %q, want %s", p.raw, block)
	}
	if len(sink.recs) != 2 {
		t.Fatalf("audit recorded %d events, want 2", len(sink.recs))
	}
	for _, rec := range sink.recs {
		if string(rec.Arguments) != raw {
			t.Errorf("audit arguments = %q", rec.Arguments)
		}
	}
	if outcome.Decision != audit.DecisionUnprompted || !strings.Contains(outcome.Result, "fixture selector failed") {
		t.Errorf("targeted lookup outcome = %+v", outcome)
	}
}

func TestMCP_ScriptDeadline(t *testing.T) {
	t.Parallel()

	code := newMCPCodeTool(t, nil, nil, redact.NewMCP(auth.IsSignedRedirectHost))
	ctx, failures := audit.WithFailure(t.Context())
	ctx, result := audit.WithResult(ctx)
	out, err := code.Run(ctx, `{"code":"while (true) {}","timeout_seconds":1}`)
	if err != nil || out != "[execution timed out after 1s]" || result.Facts().Reason != audit.ReasonTimeout ||
		!failures.ScriptIncomplete() || !failures.Failed() {
		t.Fatalf("deadline = %q %v, facts = %+v", out, err, result.Facts())
	}
	if got, runErr := code.Run(t.Context(), `{"code":"console.log(42)"}`); runErr != nil || got != "42\n" {
		t.Fatalf("next script failed: %q %v", got, runErr)
	}
}

func TestMCP_WorkerPreservesAuditScope(t *testing.T) {
	t.Parallel()

	sink := &refSink{}
	code := newMCPCodeTool(t, []schema.InvokableTool{mcpProgressTool{}}, sink, redact.NewMCP(auth.IsSignedRedirectHost))
	out := invokeMCPTool(t, sink, code, `{"code":"console.log(await http_request({}))"}`)
	if out.Progress != 1 || out.Outcome != audit.OutcomeOK || !strings.Contains(out.Result, "read") ||
		len(sink.recs) != 4 {
		t.Fatalf("worker outcome = %+v, audit = %+v", out, sink.recs)
	}
	assertMCPChildPair(t, sink.recs[1:3], "http_request", audit.ViaCodeExecution, "delegated")
}

// TestMain routes re-exec of the test binary to the same private protocol.
// The built binary tests exercise the OS limits without the race runtime's
// address space reservations.
func TestMain(m *testing.M) {
	if scriptworker.IsCommand(os.Args) {
		if err := scriptworker.Serve(
			os.Stdin,
			os.Stdout,
			redact.NewMCP(auth.IsSignedRedirectHost).RedactUnit,
		); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

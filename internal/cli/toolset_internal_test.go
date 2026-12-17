package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/ui"
)

func TestToolSet_SharedFactories(t *testing.T) {
	t.Parallel()

	type factoryCall struct {
		surface  tools.Surface
		redactor *redact.Redactor
	}
	var httpCalls, codeCalls []factoryCall
	d := testDeps()
	d.newHTTPRequestTool = func(
		providers []auth.Provider, egress *auth.Egress, surface tools.Surface, r *redact.Redactor,
	) schema.InvokableTool {
		httpCalls = append(httpCalls, factoryCall{surface: surface, redactor: r})

		return tools.NewHTTPRequestToolFor(providers, egress, surface, r)
	}
	d.newCodeExecutionTool = func(
		inner []schema.InvokableTool, verbose io.Writer, maxConcurrency int, sink audit.Sink,
		surface tools.Surface, r *redact.Redactor,
	) (schema.InvokableTool, error) {
		codeCalls = append(codeCalls, factoryCall{surface: surface, redactor: r})
		if len(inner) != 1 || inner[0].Info().Name != "http_request" {
			t.Fatalf("surface %v: code_execution inner tools = %v, want only http_request", surface, inner)
		}

		return tools.NewCodeExecutionToolFor(inner, verbose, maxConcurrency, sink, surface, r)
	}
	cli, err := d.buildToolSet(nil, nil, validCfg(), researchFlags{}, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.ui = nil // Raw tools must run without a CLI prompter.
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	raw, err := d.buildRawToolSet(nil, nil, validCfg(), io.Discard, nil, tools.SurfaceMCP, r)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls := []factoryCall{{surface: tools.SurfaceCLI, redactor: nil}, {surface: tools.SurfaceMCP, redactor: r}}
	if !slices.Equal(httpCalls, wantCalls) || !slices.Equal(codeCalls, wantCalls) {
		t.Fatalf(
			"http_request calls = %v, code_execution calls = %v, want %v for both",
			httpCalls,
			codeCalls,
			wantCalls,
		)
	}
	names := func(set []schema.InvokableTool) []string {
		out := make([]string, 0, len(set))
		for _, tool := range set {
			out = append(out, tool.Info().Name)
		}
		return out
	}
	if got, want := names(raw), []string{"http_request", "code_execution", "api_reference"}; !slices.Equal(got, want) ||
		!slices.Equal(got, names(cli)) {
		t.Fatalf("raw = %v, CLI = %v, want %v", got, names(cli), want)
	}
	for _, set := range [][]schema.InvokableTool{raw, cli} {
		desc := set[1].Info().Desc
		if !strings.Contains(desc, "\n- http_request(args):") || strings.Contains(desc, "\n- api_reference(args):") {
			t.Errorf("unexpected nested tools in %q", desc)
		}
	}
	out, err := raw[1].Run(t.Context(), `{"code":"console.log(typeof http_request, typeof api_reference)"}`)
	if out != "function undefined\n" || err != nil {
		t.Errorf("raw sandbox = %q, %v", out, err)
	}
}

// TestToolSet_MCPSchemaKeywords fails when an MCP tool schema uses a keyword that
// schema.ValidateArguments does not enforce, so a constraint never silently goes unchecked.
func TestToolSet_MCPSchemaKeywords(t *testing.T) {
	t.Parallel()
	raw, err := testDeps().buildRawToolSet(
		nil, nil, validCfg(), io.Discard, nil, tools.SurfaceMCP, redact.NewMCP(auth.IsSignedRedirectHost),
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range raw {
		data, marshalErr := json.Marshal(tool.Info().Params)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		var node any
		if unmarshalErr := json.Unmarshal(data, &node); unmarshalErr != nil {
			t.Fatal(unmarshalErr)
		}
		checkSchemaKeywords(t, tool.Info().Name, "$", node)
	}
}

// checkSchemaKeywords reports every keyword in node, and in its subschemas, that
// is neither enforced by schema.ValidateArguments nor a pure annotation.
func checkSchemaKeywords(t *testing.T, tool, path string, node any) {
	t.Helper()
	obj, ok := node.(map[string]any)
	if !ok {
		return // A boolean schema has no keywords.
	}
	for key, child := range obj {
		switch key {
		case "$schema", "$id", "title", "description", "required", "enum", "const", "type",
			"minLength", "maxLength", "pattern":
		case "properties":
			props, _ := child.(map[string]any)
			for name, prop := range props {
				checkSchemaKeywords(t, tool, path+".properties."+name, prop)
			}
		case "allOf", "anyOf":
			subs, _ := child.([]any)
			for _, sub := range subs {
				checkSchemaKeywords(t, tool, path+"."+key, sub)
			}
		case "items", "additionalProperties", "if", "then", "else":
			checkSchemaKeywords(t, tool, path+"."+key, child)
		default:
			t.Errorf("%s: %s uses %q, which ValidateArguments ignores", tool, path, key)
		}
	}
}

// recordTool is a guarded tool stand-in that records the arguments it runs with.
type recordTool struct {
	name string
	got  *[]string
}

func (r recordTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: r.name} }

func (r recordTool) Run(_ context.Context, args string) (string, error) {
	*r.got = append(*r.got, args)

	return "ok", nil
}

// keyController answers every single-key approval with one decision.
type keyController struct{ dec tools.Decision }

func (keyController) Interrupted() bool { return false }

func (k keyController) BeginApproval() (<-chan tools.Decision, <-chan struct{}, func()) {
	dec := make(chan tools.Decision, 1)
	dec <- k.dec

	return dec, make(chan struct{}), func() {}
}

// approvalCall is one tool call made through the CLI tool set.
type approvalCall struct{ tool, args string }

// runApprovals builds the CLI tool set around recording stand-ins and a real
// UI writing to a buffer, runs calls in order, and returns what was printed,
// each call's reply and the arguments each stand-in received.
func runApprovals(
	t *testing.T, flags researchFlags, opts []ui.Option, calls []approvalCall,
) (string, []string, map[string][]string) {
	t.Helper()
	var buf bytes.Buffer
	got := map[string]*[]string{"http_request": {}, "code_execution": {}}
	d := testDeps()
	d.ui = ui.New(append([]ui.Option{ui.WithPromptWriter(&buf), ui.WithInput(strings.NewReader(""))}, opts...)...)
	d.newHTTPRequestTool = func([]auth.Provider, *auth.Egress, tools.Surface, *redact.Redactor) schema.InvokableTool {
		return recordTool{name: "http_request", got: got["http_request"]}
	}
	d.newCodeExecutionTool = func(
		[]schema.InvokableTool, io.Writer, int, audit.Sink, tools.Surface, *redact.Redactor,
	) (schema.InvokableTool, error) {
		return recordTool{name: "code_execution", got: got["code_execution"]}, nil
	}
	set, err := d.buildToolSet(nil, nil, validCfg(), flags, io.Discard, nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]schema.InvokableTool{}
	for _, tool := range set {
		byName[tool.Info().Name] = tool
	}
	replies := make([]string, 0, len(calls))
	for _, c := range calls {
		reply, runErr := byName[c.tool].Run(t.Context(), c.args)
		if runErr != nil {
			t.Fatal(runErr)
		}
		replies = append(replies, reply)
	}

	return buf.String(), replies, map[string][]string{
		"http_request": *got["http_request"], "code_execution": *got["code_execution"],
	}
}

// TestBuildToolSet_ApprovalOutput checks what each approval mode prints and
// that the tools still run with the arguments the model sent.
func TestBuildToolSet_ApprovalOutput(t *testing.T) {
	t.Parallel()
	const (
		token   = "fixture-0123456789abcdef0123456789abcdef01"
		ask     = "Execute? [y]es once / [a]ll this session / [N]o: "
		httpArg = `{"method":"GET","url":"https://api.example.com/v1/x?a=fixture-url-token&b=2",` +
			`"headers":[{"key":"X-Token","value":"fixture-header-token"}],"body":"fixture-body-token",` +
			`"auth_provider":"github"}`
		codeArg   = `{"code":"console.log(1)\nf()"}`
		signedArg = `{"code":"const u = 'https://codeload.github.com/o/r?token=` + token + `';\nconsole.log(u)"}`
		httpShown = "🔧 Tool Call: http_request\n\n" +
			"│ {\n" +
			"│   \"method\": \"GET\",\n" +
			"│   \"host\": \"api.example.com\",\n" +
			"│   \"path\": \"/v1/x\",\n" +
			"│   \"query_keys\": [\n" +
			"│     \"a\",\n" +
			"│     \"b\"\n" +
			"│   ],\n" +
			"│   \"header_names\": [\n" +
			"│     \"X-Token\"\n" +
			"│   ]\n" +
			"│ }\n\n"
		codeShown   = "🔧 Tool Call: code_execution\n\n│ console.log(1)\n│ f()\n\n"
		signedShown = "🔧 Tool Call: code_execution\n\n│ const u = 'https://codeload.github.com/o/r [redacted Location data]\n│ console.log(u)\n" + maskingNoteLine + "\n"
		httpEvent   = "🔧 http_request GET api.example.com\n"
		codeEvent   = "🔧 code_execution\n"
	)
	all := []approvalCall{{"http_request", httpArg}, {"code_execution", codeArg}, {"code_execution", signedArg}}
	for _, tc := range []struct {
		name  string
		flags researchFlags
		opts  []ui.Option
		calls []approvalCall
		want  string
	}{
		{
			name: "typed", opts: []ui.Option{ui.WithInput(strings.NewReader("y\ny\ny\n"))}, calls: all,
			want: httpShown + ask + codeShown + ask + signedShown + ask,
		},
		{
			name: "single key", opts: []ui.Option{ui.WithController(keyController{dec: tools.ApproveOnce})}, calls: all,
			want: httpShown + ask + "\n" + codeShown + ask + "\n" + signedShown + ask + "\n",
		},
		{
			name: "session grant", opts: []ui.Option{ui.WithInput(strings.NewReader("a\na\n"))},
			calls: []approvalCall{
				{"http_request", httpArg},
				{"code_execution", codeArg},
				{"http_request", httpArg},
				{"code_execution", signedArg},
			},
			want: httpShown + ask + codeShown + ask + httpEvent + codeEvent,
		},
		{
			name: "auto approve", flags: researchFlags{autoApprove: true}, calls: all,
			want: httpEvent + codeEvent + codeEvent,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, replies, got := runApprovals(t, tc.flags, tc.opts, tc.calls)
			if out != tc.want {
				t.Errorf("output = %q\nwant %q", out, tc.want)
			}
			for _, secret := range []string{"fixture-url-token", "fixture-header-token", "fixture-body-token", token} {
				if strings.Contains(out, secret) {
					t.Errorf("output holds %q: %q", secret, out)
				}
			}
			checkRanOriginal(t, tc.calls, replies, got)
		})
	}
}

// checkRanOriginal checks that every call replied ok and that each tool ran
// with the arguments the model sent, in order.
func checkRanOriginal(t *testing.T, calls []approvalCall, replies []string, got map[string][]string) {
	t.Helper()
	want := map[string][]string{}
	for i, c := range calls {
		want[c.tool] = append(want[c.tool], c.args)
		if replies[i] != "ok" {
			t.Errorf("call %d reply = %q, want ok", i, replies[i])
		}
	}
	for name, args := range want {
		if !slices.Equal(got[name], args) {
			t.Errorf("%s ran with %q, want %q", name, got[name], args)
		}
	}
}

// TestBuildToolSet_UnparsableURLApproval answers a request whose URL does not
// parse: no denies without running the tool, yes runs it with the original.
func TestBuildToolSet_UnparsableURLApproval(t *testing.T) {
	t.Parallel()
	const (
		args  = `{"method":"GET","url":"https://api.example.com/%zz?q=fixture-url-token","auth_provider":"github"}`
		shown = "🔧 Tool Call: http_request\n\n│ arguments could not be shown\n\n" +
			"Execute? [y]es once / [a]ll this session / [N]o: "
	)
	for _, tc := range []struct {
		answer, reply string
		ran           []string
	}{
		{"n\n", tools.DeniedMessage, nil},
		{"y\n", "ok", []string{args}},
	} {
		t.Run(tc.answer, func(t *testing.T) {
			t.Parallel()
			out, replies, got := runApprovals(t, researchFlags{},
				[]ui.Option{ui.WithInput(strings.NewReader(tc.answer))}, []approvalCall{{"http_request", args}})
			if out != shown || replies[0] != tc.reply || !slices.Equal(got["http_request"], tc.ran) {
				t.Errorf("output %q, reply %q, ran %q\nwant %q, %q, %q", out, replies[0], got["http_request"],
					shown, tc.reply, tc.ran)
			}
		})
	}
}

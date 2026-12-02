package cli

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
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

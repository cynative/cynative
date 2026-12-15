package agent_test

import (
	"context"
	"io"
	"maps"
	"testing"

	"github.com/cynative/cynative/internal/agent"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
)

type scopeKey struct{}

type scopeProbe func(context.Context, string)

func (scopeProbe) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: "scope_probe"} }

func (p scopeProbe) Run(ctx context.Context, args string) (string, error) {
	p(ctx, args)
	return "observed", nil
}

func (p scopeProbe) StructuredRun(ctx context.Context, _ string) (string, error) {
	p(ctx, "script")
	return `{"observed":true}`, nil
}

func TestRun_RunScopeSharedBySubRunsAndScripts(t *testing.T) {
	t.Parallel()

	steps := []*schema.Message{
		assistantCall("top", "scope_probe", `"top"`),
		assistantCall("task", "task", `{"description":"sub-run"}`),
		assistantCall("sub", "scope_probe", `"sub"`),
		schema.AssistantMessage("sub done", nil),
		assistantCall("js", "code_execution", `{"code":"await scope_probe({});"}`),
		schema.AssistantMessage("done", nil),
	}
	var calls int
	seen := make(map[string]any)
	probe := scopeProbe(func(ctx context.Context, path string) {
		seen[path] = ctx.Value(scopeKey{})
	})
	code, err := tools.NewCodeExecutionTool([]schema.InvokableTool{probe}, nil, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(t.Context(), agent.Config{
		Model:    &seqModel{msgs: append(steps, steps...)},
		Cfg:      config.Config{MaxIterations: len(steps), MaxSubagentIterations: len(steps)},
		Tools:    []schema.InvokableTool{probe, code},
		Renderer: capturingRenderer,
		RunScope: func(ctx context.Context) context.Context {
			calls++
			return context.WithValue(ctx, scopeKey{}, calls)
		},
	})
	for _, turn := range []int{1, 2} {
		clear(seen)
		if runErr := a.Run(t.Context(), "check scope", io.Discard); runErr != nil {
			t.Fatal(runErr)
		}
		want := map[string]any{`"top"`: turn, `"sub"`: turn, "script": turn}
		if calls != turn || !maps.Equal(seen, want) {
			t.Errorf("scope calls = %d, observations = %v, want %d and %v", calls, seen, turn, want)
		}
	}
}

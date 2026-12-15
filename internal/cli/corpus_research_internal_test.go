package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/redact/corpustest"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/ui"
)

// corpusModel replays scripted replies and keeps every request it received.
type corpusModel struct {
	mu    sync.Mutex
	reply []*schema.Message
	seen  []string
}

func (m *corpusModel) Generate(
	_ context.Context, msgs []*schema.Message, _ []*schema.ToolInfo,
) (schema.Generation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, _ := json.Marshal(msgs) //nolint:musttag,errchkjson // the request is only read back as text, and it marshals.
	m.seen = append(m.seen, string(raw))
	if len(m.seen) > len(m.reply) {
		return schema.Generation{Message: assistantMsg("done")}, nil
	}
	return schema.Generation{Message: m.reply[len(m.seen)-1]}, nil
}

func (*corpusModel) Shutdown() {}

func toolTurn(name, args string) *schema.Message {
	return schema.AssistantMessage("", []schema.ToolCallBlock{{ID: "c" + name, Name: name, Arguments: args}})
}

// corpusScriptTool stands in for code_execution and http_request: it counts its runs and returns out, or fails.
type corpusScriptTool struct {
	name, out string
	fail      bool
	runs      *atomic.Int32
}

func (c corpusScriptTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: c.name} }

func (c corpusScriptTool) Run(context.Context, string) (string, error) {
	c.runs.Add(1)
	if c.fail {
		return "", errors.New("script failed")
	}
	return c.out, nil
}

// corpusResearchRun is everything one scenario disclosed: the prompt, the verbose stream and the model requests.
type corpusResearchRun struct {
	prompt, errOut bytes.Buffer
	model          corpusModel
	tool           corpusScriptTool
	flags          researchFlags
	turns          int
}

// corpusResearchPlan scripts the model and the tool for the scenario and returns the answers typed at the prompt.
func corpusResearchPlan(n *corpustest.Named, d *deps, r *corpusResearchRun) string {
	r.tool = corpusScriptTool{name: "code_execution", out: "ok", runs: new(atomic.Int32)}
	call := toolTurn("code_execution", fmt.Sprintf(`{"code":%q}`, n.Input))
	input := "y\ny\n"
	switch n.Row + "/" + n.Name {
	case "b-stdin/model":
		d.stdinIsTTY, d.readStdin = false, func() (string, bool, error) { return n.Input, false, nil }
	case "b-api-reference-sdk/model":
		r.model.reply = []*schema.Message{toolTurn("http_request", `{}`)}
		r.tool.name, r.tool.out = "http_request", n.Input
	case "b-d11-verbose-previews/rejected":
		input, r.model.reply = "n\n", []*schema.Message{call}
	case "b-d11-verbose-previews/failed":
		r.tool.fail, r.model.reply = true, []*schema.Message{call}
	case "b-d11-verbose-previews/sub-run":
		r.model.reply = []*schema.Message{toolTurn("task", `{"description":"run it"}`), call}
	case "b-d11-verbose-previews/auto-approved":
		r.flags.autoApprove, r.model.reply = true, []*schema.Message{call}
	case "b-d11-verbose-previews/session-granted":
		input, r.model.reply = "a\n", []*schema.Message{call, call}
	default:
		r.model.reply = []*schema.Message{call}
	}
	return input
}

func corpusResearchExecute(t *testing.T, n *corpustest.Named) *corpusResearchRun {
	t.Helper()
	r, d := &corpusResearchRun{flags: researchFlags{verbose: true}}, testDeps()
	input := corpusResearchPlan(n, d, r)
	d.newChatModel = func(context.Context, config.Config, func(schema.Usage)) (chatModel, error) { return &r.model, nil }
	d.ui = ui.New(ui.WithPromptWriter(&r.prompt), ui.WithInput(strings.NewReader(input)))
	d.errOut, d.out, d.hasTerminal = &r.errOut, io.Discard, true
	d.newHTTPRequestTool = func([]auth.Provider, *auth.Egress, tools.Surface, *redact.Redactor) schema.InvokableTool {
		return r.tool
	}
	d.newCodeExecutionTool = func(
		[]schema.InvokableTool, io.Writer, int, audit.Sink, tools.Surface, *redact.Redactor,
	) (schema.InvokableTool, error) {
		return r.tool, nil
	}
	var err error
	if n.Row == "b-stdin" {
		err = d.runRoot(t.Context(), nil, true, r.flags)
	} else {
		err = d.runResearch(t.Context(), taskReq("go"), validCfg(), r.flags)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.turns = len(r.model.reply)
	return r
}

// corpusPreviewEvents checks that the verbose events match what ran: one per dispatched call, none for a refusal.
func corpusPreviewEvents(t *testing.T, n *corpustest.Named, r *corpusResearchRun) {
	t.Helper()
	want := [2]int{1, 1} // Events, then runs.
	switch n.Name {
	case "rejected":
		want[1] = 0
	case "session-granted":
		want = [2]int{2, 2}
	}
	events, ran := strings.Count(r.errOut.String(), "🔧 "+r.tool.name+"\n"), int(r.tool.runs.Load())
	if events != want[0] || ran != want[1] || n.Name == "sub-run" && !strings.Contains(r.errOut.String(), "🔧 task\n") {
		t.Errorf("events %d, runs %d, want %v:\n%s", events, ran, want, r.errOut.String())
	}
	if !r.flags.autoApprove && !strings.Contains(r.prompt.String(), n.Keep[0]) {
		t.Errorf("preview lost %q: %q", n.Keep[0], r.prompt.String())
	}
}

// corpusDisclosed is the text that the scenario's state is judged on. The preview body shows the sanitized script,
// so only script-literal pins what it holds and the other routes are judged on the rest of the prompt.
func corpusDisclosed(n *corpustest.Named, r *corpusResearchRun) string {
	switch {
	case n.Row != "b-d11-verbose-previews":
		return strings.Join(r.model.seen, "\n")
	case n.State == corpustest.Pass:
		lines := slices.DeleteFunc(
			strings.Split(r.prompt.String(), "\n"),
			func(l string) bool { return strings.HasPrefix(l, "│ ") },
		)
		return r.errOut.String() + strings.Join(lines, "\n")
	default:
		return r.errOut.String() + r.prompt.String()
	}
}

// corpusPinned fails unless every surviving plant sits where the table says: the tool result block of the model
// request, or the preview and nowhere in the verbose stream.
func corpusPinned(t *testing.T, n *corpustest.Named, r *corpusResearchRun, text string) {
	t.Helper()
	tool := strings.Index(text, `"Role":"tool"`)
	switch {
	case n.State == corpustest.Pending && (tool < 0 || strings.Index(text, n.Plants[0]) < tool):
		t.Errorf("the plant left the tool-result block: %s", text)
	case n.State == corpustest.Limit && (strings.Count(r.prompt.String(), n.Plants[0]) != 1 ||
		strings.Contains(r.errOut.String(), n.Plants[0])):
		t.Errorf("the plant left the preview: %q, %q", r.prompt.String(), r.errOut.String())
	}
}

func TestCorpusResearch(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusResearch", func(t *testing.T, n *corpustest.Named) {
		r := corpusResearchExecute(t, n)
		if n.Row == "b-d11-verbose-previews" {
			corpusPreviewEvents(t, n, r)
		} else if ran := int(r.tool.runs.Load()); ran != r.turns || !strings.Contains(corpusDisclosed(n, r), n.Keep[0]) {
			t.Errorf("tool ran %d times for %d scripted calls, or the request lost %q", ran, r.turns, n.Keep[0])
		}
		text := corpusDisclosed(n, r)
		corpustest.Check(t, n, text, corpustest.Pins(n, 1))
		corpusPinned(t, n, r, text)
		for _, out := range []string{r.errOut.String(), r.prompt.String(), r.model.seen[len(r.model.seen)-1]} { // Second pass.
			corpustest.Fixed(t, out, redact.New().Redact)
		}
	})
}

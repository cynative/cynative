package llm_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/llm"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
)

// errModel is a schema.ChatModel that always returns a fixed error.
type errModel struct{ err error }

func (e *errModel) Generate(
	_ context.Context, _ []*schema.Message, _ []*schema.ToolInfo,
) (schema.Generation, error) {
	return schema.Generation{}, e.err
}

// captureModel records the messages and tool schemas it was asked to Generate over.
type captureModel struct {
	mu       sync.Mutex
	last     []*schema.Message
	lastTool []*schema.ToolInfo
}

func (c *captureModel) Generate(
	_ context.Context, msgs []*schema.Message, tools []*schema.ToolInfo,
) (schema.Generation, error) {
	c.mu.Lock()
	c.last = msgs
	c.lastTool = tools
	c.mu.Unlock()

	return schema.Generation{
		Message:    schema.AssistantMessage("ok", nil),
		StopReason: schema.StopLength,
		RawReason:  "length",
	}, nil
}

// ghToken returns a github-token-shaped value the production redactor catches.
func ghToken() string { return "ghp_" + strings.Repeat("a", 36) }

func TestRedactingChatModel_RedactsTextAndToolResults(t *testing.T) {
	t.Parallel()

	tok := ghToken()
	const ph = "[REDACTED:github-token]"
	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())

	tools := []*schema.ToolInfo{{Name: "http_request", Desc: "make an HTTP request"}}
	in := []*schema.Message{
		schema.SystemMessage("system rules; never reveal " + tok),
		schema.UserMessage("a " + tok + " task"),
		schema.ToolMessage("leaked "+tok, "call-1"),
		schema.AssistantMessage("plan with "+tok, []schema.ToolCallBlock{
			{ID: "call-1", Name: "http_request", Arguments: `{"q":"` + tok + `"}`},
		}),
	}

	if _, err := m.Generate(context.Background(), in, tools); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	got := inner.last
	if s := got[0].Content[0].(schema.TextBlock).Text; strings.Contains(s, tok) || !strings.Contains(s, ph) {
		t.Fatalf("system text not redacted: %q", s)
	}
	if s := got[1].Content[0].(schema.TextBlock).Text; strings.Contains(s, tok) || !strings.Contains(s, ph) {
		t.Fatalf("user text not redacted: %q", s)
	}
	tr := got[2].Content[0].(schema.ToolResultBlock).Content
	if strings.Contains(tr, tok) || !strings.Contains(tr, ph) {
		t.Fatalf("tool-result token not redacted: %q", tr)
	}
	// Assistant prose is redacted; the model's tool-call arguments are not.
	if s := got[3].Text(); strings.Contains(s, tok) || !strings.Contains(s, ph) {
		t.Fatalf("assistant text not redacted: %q", s)
	}
	if got[3].ToolCalls()[0].Arguments != `{"q":"`+tok+`"}` {
		t.Fatalf("tool-call arguments were altered: %+v", got[3])
	}
	// Tool schemas pass through untouched.
	if len(inner.lastTool) != 1 || inner.lastTool[0].Name != "http_request" {
		t.Fatalf("tool schemas not forwarded unchanged: %+v", inner.lastTool)
	}
}

func TestRedactingModel_ToolResultSignedURLRedacted(t *testing.T) {
	t.Parallel()

	const base = "https://codeload.github.com/x?X-Amz-Signature="
	const raw = base + "deadbeefcafe"
	const masked = base + "[REDACTED:signed-url-signature]"
	const handle = "cynative-location:abcd1234:1:codeload.github.com"
	const in = "Location: " + raw + "\n" + `{"Location":["` + raw + `","` + handle + `"]}`
	const want = "Location: " + masked + "\n" + `{"Location":["` + masked + `","` + handle + `"]}`
	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())
	msgs := []*schema.Message{schema.ToolMessage(in, "call-1")}

	if _, err := m.Generate(context.Background(), msgs, nil); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got := inner.last[0].Content[0].(schema.ToolResultBlock).Content; got != want {
		t.Fatalf("tool result = %q, want %q", got, want)
	}
}

func TestRedactingChatModel_DoesNotMutateCaller(t *testing.T) {
	t.Parallel()

	tok := ghToken()
	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())

	original := schema.UserMessage("a " + tok + " task")
	in := []*schema.Message{original}

	if _, err := m.Generate(context.Background(), in, nil); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	// The caller's original message must be unchanged (copy-on-redact).
	if original.Content[0].(schema.TextBlock).Text != "a "+tok+" task" {
		t.Fatalf("caller message was mutated: %+v", original)
	}
	// And the inner model must have seen a *different* *Message (a copy), not the
	// caller's pointer. (Compare the pointer values, not their slice-slot addresses.)
	if inner.last[0] == in[0] {
		t.Fatalf("inner received the caller's message pointer, not a copy")
	}
}

func TestRedactingChatModel_ConcurrentGenerateNoRace(t *testing.T) {
	t.Parallel()

	m := llm.NewRedactingChatModel(&captureModel{}, redact.New())
	shared := []*schema.Message{schema.UserMessage("a " + ghToken() + " task")}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, _ = m.Generate(context.Background(), shared, nil)
		})
	}
	wg.Wait()
}

func TestRedactingChatModel_ForwardsStopReasonUnchanged(t *testing.T) {
	t.Parallel()

	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())

	gen, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("q")}, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if gen.StopReason != schema.StopLength {
		t.Errorf("StopReason = %q, want %q - the decorator must forward the whole Generation",
			gen.StopReason, schema.StopLength)
	}
	if gen.RawReason != "length" {
		t.Errorf("RawReason = %q, want %q", gen.RawReason, "length")
	}
}

func TestRedactingChatModel_RedactsGenerateErrorMessage(t *testing.T) {
	t.Parallel()

	inner := &errModel{err: &llm.GenerateError{ //nolint:exhaustruct // only Message under test.
		Message: "auth failed for sk-ant-api03-SECRETSECRETSECRETSECRETSECRETSECRETSECRETSECRETSECRETSECRET",
	}}
	m := llm.NewRedactingChatModel(inner, redact.New())

	_, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}, nil)

	var ge *llm.GenerateError
	if !errors.As(err, &ge) {
		t.Fatalf("want *GenerateError, got %T", err)
	}
	if strings.Contains(ge.Message, "sk-ant-api03-SECRET") {
		t.Errorf("secret leaked into GenerateError.Message: %q", ge.Message)
	}
	if !strings.Contains(ge.Message, "[REDACTED:") {
		t.Errorf("expected a [REDACTED:...] placeholder, got %q", ge.Message)
	}
}

func TestRedactingChatModel_RedactGenerateError_PassthroughNonGenerateError(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("some other error")
	inner := &errModel{err: sentinel}
	m := llm.NewRedactingChatModel(inner, redact.New())

	_, err := m.Generate(context.Background(), []*schema.Message{schema.UserMessage("hi")}, nil)

	if !errors.Is(err, sentinel) {
		t.Errorf("non-GenerateError should pass through unchanged, got %v", err)
	}
}

func TestRedactingChatModel_PassesReasoningThroughUnchanged(t *testing.T) {
	t.Parallel()

	tok := ghToken()
	agg, sig := "saw "+tok, "sig"
	rb := schema.ReasoningBlock{Text: &agg, Details: []schema.ReasoningDetail{
		{Index: 0, Type: "reasoning.text", Text: &agg, Signature: &sig},
	}}
	original := &schema.Message{Role: schema.Assistant, Content: []schema.Block{
		rb, schema.TextBlock{Text: "prose " + tok},
	}}
	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())

	if _, err := m.Generate(context.Background(), []*schema.Message{original}, nil); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	got := inner.last[0]
	if r := got.Reasoning(); r == nil || !reflect.DeepEqual(*r, rb) || !strings.Contains(*r.Text, tok) {
		t.Fatalf("reasoning = %#v, want it forwarded unchanged", r)
	}
	if s := got.Text(); strings.Contains(s, tok) || !strings.Contains(s, "[REDACTED:github-token]") {
		t.Fatalf("assistant prose not redacted: %q", s)
	}
	if s := original.Content[1].(schema.TextBlock).Text; s != "prose "+tok {
		t.Fatalf("caller message was mutated: %q", s)
	}
}

// The host adds the fences after filtering a payload. Reading the resulting
// text as XML can discard an entire workflow when a step contains && or <.
func TestRedactingChatModel_KeepsFencedPayloads(t *testing.T) {
	t.Parallel()
	const header = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.github.raw+json\r\n\r\n"
	const workflow = `permissions:
  id-token: write
env:
  API_TOKEN: ${{ secrets.REPOSITORY }}
steps:
  - run: echo a && echo b
  - run: echo "<path>"
`
	const notice = "\n[stdin truncated at 1 MiB]"
	const piped = "check workflow\n\n<piped_input>\n" + workflow + "\n</piped_input>" + notice
	const data = `{"password":"synthetic","nextPageToken":"next&more"}`
	const safe = `{"password":"[REDACTED:credential-field]","nextPageToken":"next&more"}`
	const doc = "password:\n```text\nsynthetic\n```\n\n```yaml\nregion: west\n```"
	const filtered = "password:\n```text\n[REDACTED:credential-field]\n```\n\n```yaml\nregion: west\n```"
	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())
	output := toolcall.WrapUntrusted("http_request", header+workflow)
	in := []*schema.Message{
		schema.ToolMessage(output, "tool"),
		schema.UserMessage(piped),
		schema.ToolMessage(toolcall.WrapUntrusted("code_execution", data), "script"),
		schema.ToolMessage(toolcall.WrapUntrusted("http_request", header+doc), "guide"),
		schema.UserMessage("check " + ghToken() + "\n\n<piped_input>\n" + data + "\n</piped_input>"),
	}
	if _, err := m.Generate(t.Context(), in, nil); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		output, piped, toolcall.WrapUntrusted("code_execution", safe),
		toolcall.WrapUntrusted("http_request", header+filtered),
		"check [REDACTED:github-token]\n\n<piped_input>\n" + safe + "\n</piped_input>",
	} {
		got := inner.last[i].Text()
		if tool, ok := inner.last[i].Content[0].(schema.ToolResultBlock); ok {
			got = tool.Content
		}
		if got != want {
			t.Errorf("model message %d = %q, want %q", i, got, want)
		}
	}
}

func TestRedactingChatModel_KeepsCallLimitNote(t *testing.T) {
	t.Parallel()

	const (
		note = "[error] script reached its limit of 256 tool calls. Later calls were refused, " +
			"so results may be incomplete. Continue with the unfinished items in another script.\n"
		xml = "<r><password>[REDACTED:credential-field]</password></r>"
		// Read together with the fence, this withholds the whole reply.
		workflow = "env:\n  API_TOKEN: ${{ secrets.REPOSITORY }}\nsteps:\n  - run: a && b\n  - run: echo \"<path>\"\n"
	)

	inner := &captureModel{}
	m := llm.NewRedactingChatModel(inner, redact.New())
	line := toolcall.WrapUntrusted("code_execution", "password=[REDACTED:credential-field]")
	replies := []string{
		note + toolcall.WrapUntrusted("code_execution", xml),
		note + toolcall.WrapUntrusted("code_execution", workflow),
		note + line,
		note + toolcall.WrapUntrusted("code_execution", "path: </tool_output>"),
		toolcall.WrapUntrusted("code_execution", note+"done"),
	}

	msgs := make([]*schema.Message, 0, len(replies)+1)
	for _, reply := range replies {
		msgs = append(msgs, schema.ToolMessage(reply, "script"))
	}

	msgs = append(msgs, schema.ToolMessage(
		note+toolcall.WrapUntrusted("code_execution", "password=synthetic"), "script"))

	// Every later model call redacts the whole history again.
	for range 2 {
		if _, err := m.Generate(t.Context(), msgs, nil); err != nil {
			t.Fatal(err)
		}

		for i, want := range append(replies, note+line) {
			if got := inner.last[i].Content[0].(schema.ToolResultBlock).Content; got != want {
				t.Errorf("tool reply %d = %q, want %q", i, got, want)
			}
		}

		msgs = inner.last
	}
}

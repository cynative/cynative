package llm_test

import (
	"io"
	"strings"
	"testing"

	bschemas "github.com/maximhq/bifrost/core/schemas"

	"github.com/cynative/cynative/internal/agent"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/llm"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/tools"
)

// Every chat provider, local ones included, gets the same hints from a failed
// script. The research loop, sandbox, redactor and message conversion are real.
func TestScriptHints_ReachEveryChatProvider(t *testing.T) {
	t.Parallel()

	for _, provider := range llm.ChatProviders() {
		t.Run(string(provider), func(t *testing.T) {
			t.Parallel()

			script := decodeOpenAIMessage(t, `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1",`+
				`"type":"function","function":{"name":"code_execution","arguments":"{\"code\":\"xml.parse('<a>')\"}"}}]}`)
			mock := &llm.BifrostBackendMock{ShutdownFunc: func() {}}
			mock.ChatCompletionRequestFunc = func(
				*bschemas.BifrostContext, *bschemas.BifrostChatRequest,
			) (*bschemas.BifrostChatResponse, *bschemas.BifrostError) {
				if len(mock.ChatCompletionRequestCalls()) == 1 {
					return messageResp(script), nil
				}

				return assistantResp("done"), nil
			}
			model, err := llm.NewBifrostChatModel(t.Context(), &llm.FileAccount{Entry: llm.ProviderEntry{
				Provider: string(provider), Model: "fixture", Keys: []bschemas.Key{newLiteralKey("k", "k")},
			}}, llm.WithBackend(mock))
			if err != nil {
				t.Fatalf("NewBifrostChatModel: %v", err)
			}
			code, err := tools.NewCodeExecutionTool(nil, nil, 1, nil)
			if err != nil {
				t.Fatalf("NewCodeExecutionTool: %v", err)
			}
			research := agent.New(t.Context(), agent.Config{
				Model:    llm.NewRedactingChatModel(model, redact.NewSignedText(auth.IsSignedRedirectHost)),
				Cfg:      config.Config{MaxIterations: 3},
				Tools:    []schema.InvokableTool{code},
				Renderer: func(*schema.Message, string, io.Writer) {},
			})
			if err = research.Run(t.Context(), "go", io.Discard); err != nil {
				t.Fatalf("Run: %v", err)
			}

			assertHintRequest(t, mock, provider)
		})
	}
}

func assertHintRequest(t *testing.T, mock *llm.BifrostBackendMock, provider bschemas.ModelProvider) {
	t.Helper()

	calls := mock.ChatCompletionRequestCalls()
	if len(calls) != 2 {
		t.Fatalf("model calls = %d, want 2", len(calls))
	}
	req := calls[1].Req
	last := req.Input[len(req.Input)-1]
	if req.Provider != provider || last.Role != bschemas.ChatMessageRoleTool {
		t.Fatalf("second request went to %q and ends with %q", req.Provider, last.Role)
	}

	var text strings.Builder
	if last.Content.ContentStr != nil {
		text.WriteString(*last.Content.ContentStr)
	}
	for _, block := range last.Content.ContentBlocks {
		text.WriteString(*block.Text)
	}
	want := "[hint] xml.parse or jmespath.search rejected its input. Check the input format or the expression.\n" +
		"[hint] api_reference is not available inside a script. Call it separately.\n" +
		toolcall.WrapUntrusted("code_execution", "\n[error] script execution failed")
	if text.String() != want {
		t.Errorf("tool message = %q, want %q", text.String(), want)
	}
}

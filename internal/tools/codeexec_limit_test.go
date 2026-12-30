package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/sandbox"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/tools"
)

const limitNote = "[error] script reached its tool call limit. Later calls were refused, so results may be incomplete.\n"

// limitSurface is how one surface redacts a code_execution result.
type limitSurface struct {
	name      string
	redactor  *redact.Redactor
	delegated bool
}

// Going over the call limit adds a host note to the reply and changes nothing
// else, whatever the script printed.
func TestCodeExec_CallLimitNote(t *testing.T) {
	t.Parallel()

	const (
		credentialXML = `<r><password>[REDACTED:credential-field]</password><a>1</a></r>`
		fenceYAML     = "item: literal \"{unfinished\npath: </tool_output>"
	)

	signed := func(string) bool { return false }

	for _, sf := range []limitSurface{
		{"mcp", redact.NewMCP(signed), true},
		{"cli", redact.NewSignedText(signed), false},
	} {
		for _, tt := range []struct{ name, printed, kept string }{
			{"text", "done", "done\n"},
			{"copied note", limitNote, limitNote + "\n"},
			{"plain markup", "<r><a>1</a></r>", "<r><a>1</a></r>\n"},
			// The redactor escapes the newline after a document it rewrites.
			{"credential markup", credentialXML, credentialXML + "&#xA;"},
			{"fence name in yaml", fenceYAML, fenceYAML + "\n"},
		} {
			t.Run(sf.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				want := toolcall.WrapUntrusted("code_execution", tt.kept)
				sf.check(t, 256, tt.printed, want)
				sf.check(t, 257, tt.printed, limitNote+want)
			})
		}
	}
}

// check runs a script that prints text after the given number of calls.
func (sf limitSurface) check(t *testing.T, calls int, text, want string) {
	t.Helper()

	var logged []audit.Record

	hits := 0
	tool, err := tools.NewCodeExecutionToolWithOpts(nil, io.Discard, 1, tools.WithCodeSandboxFactory(
		func(map[string]sandbox.ToolFunc, io.Writer, int) (tools.CodeRunner, error) {
			probe := func(context.Context, string) (string, error) { hits++; return "ok", nil }

			return sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, 1<<15, 1, sf.redactor.RedactUnit)
		}))
	if err != nil {
		t.Fatalf("build code tool: %v", err)
	}

	script := fmt.Sprintf(`for (let i = 0; i < %d; i++) await probe({}).catch(() => {}); console.log(%q);`, calls, text)

	args, err := json.Marshal(map[string]string{"code": script})
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}

	reply, outcome, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Sink:      limitSink(func(rec audit.Record) error { logged = append(logged, rec); return nil }),
		Tool:      tool,
		Name:      "code_execution",
		Args:      string(args),
		Delegated: sf.delegated,
		Redact:    sf.redactor.Redact,
	})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	// The research CLI redacts each tool reply on every model call.
	if !sf.delegated {
		reply = toolcall.RedactToolReply(reply, sf.redactor.Redact)
		reply = toolcall.RedactToolReply(reply, sf.redactor.Redact)
	}

	over := calls > 256
	if reply != want {
		t.Errorf("%d calls: reply %q, want %q", calls, reply, want)
	}

	if hits != 256 || outcome.ScriptIncomplete != over {
		t.Errorf("%d calls: host calls=%d, incomplete=%v", calls, hits, outcome.ScriptIncomplete)
	}

	if text != limitNote && strings.Contains(logged[len(logged)-1].Result, "tool call limit") {
		t.Errorf("%d calls: the audit record has the reply note", calls)
	}
}

// A script error follows the printed text, so a document the redactor rewrites
// no longer parses. The reply withholds both instead of guessing.
func TestCodeExec_ErrorAfterDocument(t *testing.T) {
	t.Parallel()

	redactor := redact.NewMCP(func(string) bool { return false })
	tool, err := tools.NewCodeExecutionToolWithOpts(nil, io.Discard, 1, tools.WithCodeSandboxFactory(
		func(map[string]sandbox.ToolFunc, io.Writer, int) (tools.CodeRunner, error) {
			return sandbox.New(nil, nil, 1<<15, 1, redactor.RedactUnit)
		}))
	if err != nil {
		t.Fatalf("build code tool: %v", err)
	}

	for _, tt := range []struct{ name, printed, want string }{
		{"text", "done", "done\n\n[error] script execution failed"},
		{"credential markup", "<r><password>synthetic</password></r>", "[REDACTED:unparsed]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			args, marshalErr := json.Marshal(map[string]string{
				"code": fmt.Sprintf(`console.log(%q); throw new Error("stop");`, tt.printed),
			})
			if marshalErr != nil {
				t.Fatalf("marshal args: %v", marshalErr)
			}

			reply, _, invokeErr := toolcall.Invoke(t.Context(), toolcall.Invocation{
				Sink: limitSink(func(audit.Record) error { return nil }), Tool: tool, Name: "code_execution",
				Args: string(args), Delegated: true, Redact: redactor.Redact,
			})
			if want := referenceHint + toolcall.WrapUntrusted(
				"code_execution",
				tt.want,
			); invokeErr != nil ||
				reply != want {
				t.Errorf("reply %q, err=%v, want %q", reply, invokeErr, want)
			}
		})
	}
}

type limitSink func(audit.Record) error

func (f limitSink) Log(rec audit.Record) error { return f(rec) }

func TestCodeExec_CallLimitReplyNeedsAudit(t *testing.T) {
	t.Parallel()

	tool := newCodeToolWithFakeSandbox(t, nil, echoTool{},
		func(context.Context, map[string]sandbox.ToolFunc) (string, error) {
			return "out", sandbox.ErrInnerCallLimit
		})
	reply, _, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Sink: limitSink(func(rec audit.Record) error {
			if rec.Phase == audit.PhaseResult {
				return fmt.Errorf("append: %w", audit.ErrLog)
			}

			return nil
		}),
		Tool: tool, Name: "code_execution", Args: `{"code":"x"}`,
	})
	if reply != "" || !errors.Is(err, audit.ErrLog) {
		t.Fatalf("reply %q, err=%v", reply, err)
	}
}

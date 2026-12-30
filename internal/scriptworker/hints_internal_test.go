package scriptworker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/sandbox"
)

func TestRunner_Hints(t *testing.T) {
	t.Parallel()

	const broken = `{"break":1}`
	r := New(map[string]sandbox.ToolFunc{
		"cut": func(ctx context.Context, _ string) (string, error) {
			audit.MarkHint(ctx, audit.HintCut)

			return "ok", nil
		},
		"withheld": func(ctx context.Context, _ string) (string, error) {
			audit.MarkHint(ctx, audit.HintCut) // The script never sees this response.

			return broken, nil
		},
	}, 1, func(text string, _ bool) string { return strings.ReplaceAll(text, broken, "{") })
	r.launch = pipeWorker

	for _, tc := range []struct {
		name, code string
		want       audit.Hints
	}{
		{"success", `console.log("ok");`, 0},
		{"seen by the worker", `throw 1;`, audit.HintUnknown},
		{"seen by the server", `await cut({}); console.log("ok");`, audit.HintCut},
		{"seen by both", `await cut({}); xml.parse("<a>");`, audit.HintCut | audit.HintHelper | audit.HintUnknown},
		{"withheld by the server", `await withheld({});`, audit.HintWithheld},
		{
			"over the call limit", `for (let i = 0; i < 257; i++) await cut({}).catch(() => {}); throw 1;`,
			audit.HintCut | audit.HintUnknown,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, hints := audit.WithHints(t.Context())
			out, err := r.Run(ctx, tc.code, 30*time.Second)
			if got := hints.Value(); got != tc.want {
				t.Errorf("hints = %b, want %b, output %q, err=%v", got, tc.want, out, err)
			}
		})
	}
}

// A worker can select only hints it can observe, and only by finishing cleanly.
func TestRunner_HintFrames(t *testing.T) {
	t.Parallel()

	crash := errors.New("exit status 2")
	for _, tc := range []struct {
		name  string
		final frame
		exit  error
		want  audit.Hints
		ok    bool
	}{
		{"defined", frame{kind: failed, hints: audit.HintPending, text: "out"}, nil, audit.HintPending, true},
		{"undefined", frame{kind: failed, hints: 1 << 31, text: "out"}, nil, 0, false},
		{"truncation", frame{kind: failed, hints: audit.HintCut, text: "out"}, nil, 0, false},
		{"arguments", frame{kind: failed, hints: audit.HintArguments, text: "out"}, nil, 0, false},
		{"on a call", frame{kind: call, id: 1, hints: audit.HintPending, text: "probe\x00{}"}, nil, 0, false},
		{"failed, then crashed", frame{kind: failed, hints: audit.HintHelper, text: "out"}, crash, 0, false},
		{"complete, then crashed", frame{kind: complete, hints: audit.HintHelper, text: "out"}, crash, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := New(map[string]sandbox.ToolFunc{"probe": func(context.Context, string) (string, error) {
				t.Error("unexpected dispatch")

				return "", nil
			}}, 1, unchanged)
			r.launch = finalWorker(tc.final, func(context.Context) error { return tc.exit })
			ctx, hints := audit.WithHints(t.Context())
			out, err := r.Run(ctx, "unused", 30*time.Second)
			if !errors.Is(err, sandbox.ErrScript) || (out == "out") != tc.ok || hints.Value() != tc.want {
				t.Errorf("reply %q, err=%v, hints=%b, want %b", out, err, hints.Value(), tc.want)
			}
		})
	}
}

// The server kills the worker at the deadline, so only its own hints are left.
func TestRunner_HintsAfterDeadline(t *testing.T) {
	t.Parallel()

	r := New(map[string]sandbox.ToolFunc{"cut": func(ctx context.Context, _ string) (string, error) {
		audit.MarkHint(ctx, audit.HintCut)

		return "ok", nil
	}}, 1, unchanged)
	r.launch = pipeWorker
	ctx, hints := audit.WithHints(t.Context())
	code := `await cut({}); try { xml.parse("<a>"); } catch (e) {} while (true) {}`
	out, err := r.Run(ctx, code, time.Second)
	if out != "[execution timed out after 1s]" || !errors.Is(err, context.DeadlineExceeded) ||
		hints.Value() != audit.HintCut {
		t.Errorf("reply %q, err=%v, hints=%b, want %b", out, err, hints.Value(), audit.HintCut)
	}
}

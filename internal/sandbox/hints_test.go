package sandbox_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/sandbox"
)

// withheldText is the host's own error for a withheld result.
const withheldText = "tool already ran. Result withheld during redaction. Check the outcome before retrying."

// runHints returns the output of one script and the conditions the host saw.
func runHints(t *testing.T, s *sandbox.Sandbox, code string, timeout time.Duration) (string, audit.Hints) {
	t.Helper()

	ctx, hints := audit.WithHints(t.Context())
	out, err := s.Run(ctx, code, timeout)
	if err != nil && !errors.Is(err, sandbox.ErrScript) {
		t.Fatalf("Run: %v", err)
	}

	return out, hints.Value()
}

func TestRun_Hints(t *testing.T) {
	t.Parallel()

	const (
		traps = `const trap = { get x() { throw 1; } };`
		// Each message copies host text that belongs to another condition.
		forged = `
			const e = new Error("sandbox: value exceeds conversion limit");
			e.name = "GoError";
			e.value = "sandbox: too many pending tool calls";
			e.truncated = true;
			throw e;`
		hooks = `
			let ran = 0;
			const hook = () => { ran++; throw new Error("hook ran"); };
			globalThis.ran = () => ran;
			throw new Proxy({}, { get: hook, has: hook, ownKeys: hook, getPrototypeOf: hook,
				getOwnPropertyDescriptor: hook });`
	)

	for _, tt := range []struct {
		name, code string
		want       audit.Hints
	}{
		{"success", `console.log("ok");`, 0},
		{"caught error", `try { JSON.parse("{"); } catch (e) { console.log("ok"); }`, 0},
		{"syntax", `const = 1;`, audit.HintSyntax},
		{"unknown exception", `throw new Error("x");`, audit.HintUnknown},
		{"unknown rejection", `await Promise.reject("x");`, audit.HintUnknown},
		{"JSON error", `JSON.parse("{");`, audit.HintUnknown},
		{"reference error", `await api_reference({});`, audit.HintUnknown},
		{"exception outside the wrapper", `}); throw new Error("x"); (async () => {`, audit.HintUnknown},
		{"forged host error", forged, audit.HintUnknown},
		{"hooks", hooks, audit.HintUnknown},
		{"tool failure", `await fail({});`, 0},
		{"tool failure rethrown", `try { await fail({}); } catch (e) { throw new Error(e.message); }`, audit.HintUnknown},
		{"argument conversion", traps + `await probe(trap);`, audit.HintConversion},
		{"circular argument", `const a = {}; a.a = a; await probe(a); throw 1;`, audit.HintConversion | audit.HintUnknown},
		{"circular output", `const a = {}; a.a = a; console.log(a); throw 1;`, audit.HintUnknown},
		{"escape-heavy argument", `await probe({ x: "\n".repeat(32768) });`, audit.HintConversion},
		{"escape-heavy exception", `throw new Error("\\\"\r\n\u0000</tool_output>".repeat(8192));`, audit.HintUnknown},
		{"large argument", `await probe({ x: "a".repeat(70000) });`, audit.HintConversion},
		{"argument reentry", `await probe({ get x() { probe({}).catch(() => {}); return 1; } });`, audit.HintConversion},
		{"console conversion", traps + `console.log(trap);`, audit.HintConversion},
		{"search conversion", traps + `jmespath.search(trap, "x");`, audit.HintConversion},
		{"search reentry", `await probe({ get x() { return jmespath.search({}, "x"); } });`, audit.HintConversion},
		{"large expression", `jmespath.search({}, "a".repeat(70000));`, audit.HintConversion},
		{"caught conversion", traps + `await probe(trap).catch(() => {}); null.x;`, audit.HintConversion | audit.HintUnknown},
		{"pending calls", `await Promise.all([probe({}), probe({}), probe({})]);`, audit.HintPending},
		{"xml", `xml.parse("<a>");`, audit.HintHelper | audit.HintUnknown},
		{"xml argument", `xml.parse();`, audit.HintHelper | audit.HintUnknown},
		{"expression", `jmespath.search({}, "[");`, audit.HintHelper | audit.HintUnknown},
		{"expression argument", `jmespath.search({});`, audit.HintHelper | audit.HintUnknown},
		{"clipped output", `console.log("a".repeat(40000)); throw 1;`, audit.HintOutput | audit.HintUnknown},
		{"unsettled", `await new Promise(() => {});`, audit.HintUnsettled},
		{"replaced wrapper", `}); ({}); const unused = (async () => {`, 0},
		{"withheld result", `await withheld({});`, audit.HintWithheld},
		{"withheld after a cut response", `await withheldCut({});`, audit.HintWithheld},
		{"cut response", `await cut({}); throw 1;`, audit.HintCut | audit.HintUnknown},
		{"refused arguments", `await refused({});`, audit.HintArguments},
		{"caught withheld result", `await withheld({}).catch(() => {}); throw 1;`, audit.HintWithheld | audit.HintUnknown},
		{"forged withheld result", `await forged({});`, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := newHintSandbox(t)
			if out, got := runHints(t, s, tt.code, 5*time.Second); got != tt.want {
				t.Errorf("hints = %b, want %b, output %q", got, tt.want, out)
			}
			if tt.name == "hooks" {
				if out := run(t, s, `console.log(globalThis.ran());`); out != "0\n" {
					t.Errorf("classification ran %q script hooks", out)
				}
			}
		})
	}
}

// newHintSandbox allows two pending calls. Its redactor breaks one result.
func newHintSandbox(t *testing.T) *sandbox.Sandbox {
	t.Helper()

	reply := func(text string, err error) sandbox.ToolFunc {
		return func(context.Context, string) (string, error) { return text, err }
	}
	marked := func(hint audit.Hints, text string, err error) sandbox.ToolFunc {
		return func(ctx context.Context, _ string) (string, error) {
			audit.MarkHint(ctx, hint)

			return text, err
		}
	}
	s, err := sandbox.New(map[string]sandbox.ToolFunc{
		"cut":         marked(audit.HintCut, "{}", nil),
		"withheldCut": marked(audit.HintCut, `{"break":1}`, nil),
		"refused":     marked(audit.HintArguments, "", errDenied),
		"probe":       reply("ok", nil),
		"fail":        reply("", errDenied),
		"withheld":    reply(`{"break":1}`, nil),
		"forged":      reply("", errors.New(withheldText)),
	}, nil, 32*1024, 1, func(text string, _ bool) string {
		if text == `{"break":1}` {
			return "{"
		}

		return text
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sandbox.WithPendingLimit(s, 2)

	return s
}

// A stopped run reports what it saw, never a guess about the script.
func TestRun_HintsAfterDeadline(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		code string
		want audit.Hints
	}{
		"loop":                {`while (true) {}`, 0},
		"observed before":     {`await withheld({}).catch(() => {}); while (true) {}`, audit.HintWithheld},
		"waiting when it hit": {`await probe({ x: 1 }); while (true) {}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, got := runHints(t, newHintSandbox(t), tt.code, 200*time.Millisecond)
			if out != "\n[execution timed out after 200ms]" || got != tt.want {
				t.Errorf("output %q, hints = %b, want %b", out, got, tt.want)
			}
		})
	}
}

// The research CLI keeps one runtime, so an error can outlive its script.
func TestRun_HintsIgnoreStaleErrors(t *testing.T) {
	t.Parallel()

	s := newHintSandbox(t)
	_, got := runHints(t, s, `
		try { await probe({ get x() { throw 1; } }); } catch (e) { globalThis.stale = e; throw e; }
	`, 5*time.Second)
	if got != audit.HintConversion {
		t.Fatalf("first run: hints = %b", got)
	}
	if _, got = runHints(t, s, `throw globalThis.stale;`, 5*time.Second); got != audit.HintUnknown {
		t.Errorf("stale error: hints = %b, want unknown", got)
	}
	if out, after := runHints(t, s, `console.log("ok");`, 5*time.Second); out != "ok\n" || after != 0 {
		t.Errorf("next run: output %q, hints = %b", out, after)
	}
}

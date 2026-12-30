package toolcall_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/toolcall"
)

// wantHints pins each message in reply order.
func wantHints() []struct {
	when audit.Hints
	line string
} {
	return []struct {
		when audit.Hints
		line string
	}{
		{
			audit.HintWithheld,
			"[hint] A tool result was withheld during parsing or redaction. Do not parse it. " +
				"The operation may have completed. Verify the outcome before retrying.\n",
		},
		{audit.HintCut, "[hint] A response was truncated. Check response.truncated before parsing. " +
			"For a read, request a smaller page or adjust max_response_body_size within the allowed limit.\n"},
		{audit.HintArguments, "[hint] A tool refused its arguments. Check them against the published schema.\n"},
		{audit.HintSyntax, "[hint] The script did not compile. Check the JavaScript syntax.\n"},
		{audit.HintConversion, "[hint] A value could not be converted or was too large. " +
			"Pass smaller, plain JSON values.\n"},
		{audit.HintPending, "[hint] Too many tool calls were pending. " +
			"Reduce concurrency and await outstanding requests.\n"},
		{audit.HintHelper, "[hint] xml.parse or jmespath.search rejected its input. " +
			"Check the input format or the expression.\n"},
		{audit.HintOutput, "[hint] Console output was clipped. Print fewer fields.\n"},
		{audit.HintUnsettled, "[hint] The script ended while waiting. Check that every awaited promise can settle.\n"},
		{audit.HintUnknown, "[hint] api_reference is not available inside a script. Call it separately.\n"},
	}
}

func hintReply(t *testing.T, hints audit.Hints, limited, delegated bool) (string, string) {
	t.Helper()

	var logged string
	reply, _, err := toolcall.Invoke(t.Context(), toolcall.Invocation{
		Sink: sinkFunc(func(rec audit.Record) error { logged = rec.Result; return nil }),
		Tool: testTool(func(ctx context.Context, _ string) (string, error) {
			audit.MarkScriptHints(ctx, hints)
			if limited {
				audit.MarkScriptCallLimit(ctx)
			}

			return "text", nil
		}),
		Name: "code_execution", Args: "{}", Delegated: delegated,
	})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	return reply, logged
}

func TestInvoke_ScriptHints(t *testing.T) {
	t.Parallel()

	var (
		all   audit.Hints
		lines strings.Builder
	)

	fence := toolcall.WrapUntrusted("code_execution", "text")
	for _, hint := range wantHints() {
		all |= hint.when
		lines.WriteString(hint.line)
		for _, delegated := range []bool{false, true} {
			reply, logged := hintReply(t, hint.when, false, delegated)
			if reply != hint.line+fence || logged != "text" {
				t.Errorf("hint %b: reply %q, audited %q", hint.when, reply, logged)
			}
		}
	}
	// A new condition needs a message here.
	if (all + 1).Valid() || !all.Valid() {
		t.Errorf("pinned hints %b do not cover every condition", all)
	}

	reply, _ := hintReply(t, all, true, true)
	if want := limitNote + lines.String() + fence; reply != want {
		t.Errorf("all hints: reply %q, want %q", reply, want)
	}
	if got := lines.Len(); got > 1<<10 {
		t.Errorf("all hints take %d bytes, want at most 1 KiB", got)
	}
}

func TestRedactToolReply_ScriptHints(t *testing.T) {
	t.Parallel()

	mask := strings.NewReplacer("password=synthetic", "[masked]", "Check", "[altered]").Replace
	fence, masked := toolcall.WrapUntrusted("code_execution", "password=synthetic"),
		toolcall.WrapUntrusted("code_execution", "[masked]")
	cut, output := wantHints()[1].line, wantHints()[7].line

	for _, tt := range []struct{ name, text, want string }{
		{"one hint", cut + fence, cut + masked},
		{"call limit and hints", limitNote + cut + output + fence, limitNote + cut + output + masked},
		{"wrong order", output + cut + fence, mask(output + cut + fence)},
		{"repeated", cut + cut + fence, mask(cut + cut + fence)},
		{"no fence", cut + "password=synthetic", mask(cut + "password=synthetic")},
		{"changed hint", cut[:9] + "x" + cut[9:] + fence, mask(cut[:9] + "x" + cut[9:] + fence)},
		{
			"printed by the script", toolcall.WrapUntrusted("code_execution", cut),
			toolcall.WrapUntrusted("code_execution", mask(cut)),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := toolcall.RedactToolReply(tt.text, mask); got != tt.want {
				t.Errorf("RedactToolReply = %q, want %q", got, tt.want)
			}
		})
	}
}

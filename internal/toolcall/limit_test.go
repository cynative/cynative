package toolcall_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/toolcall"
)

const limitNote = "[error] script reached its limit of 256 tool calls. Later calls were refused, " +
	"so results may be incomplete. Continue with the unfinished items in another script.\n"

func TestInvoke_CallLimitNote(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name string
		in   toolcall.Invocation
		out  string
		err  error
		want string
	}{
		{name: "caller", out: "text", want: limitNote + toolcall.WrapUntrusted("http_request", "text")},
		{
			name: "delegated", in: toolcall.Invocation{Delegated: true}, out: "text",
			want: limitNote + toolcall.WrapUntrusted("http_request", "text"),
		},
		{
			name: "suffix stays inside the fence",
			in:   toolcall.Invocation{ReplySuffix: func() string { return " suffix" }}, out: "text",
			want: limitNote + toolcall.WrapUntrusted("http_request", "text suffix"),
		},
		{
			name: "reply without a fence", err: errors.New("broken"),
			want: `Error executing tool "http_request": broken`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var logged string

			in := tt.in
			in.Name, in.Args = "http_request", "{}"
			in.Sink = sinkFunc(func(rec audit.Record) error { logged = rec.Result; return nil })
			in.Tool = testTool(func(ctx context.Context, _ string) (string, error) {
				audit.MarkScriptCallLimit(ctx)

				return tt.out, tt.err
			})

			reply, outcome, err := toolcall.Invoke(t.Context(), in)
			if err != nil || reply != tt.want {
				t.Errorf("reply %q, err=%v, want %q", reply, err, tt.want)
			}

			if logged != outcome.Result || strings.Contains(logged, "reached its limit") {
				t.Errorf("audited result = %q", logged)
			}
		})
	}
}

func TestRedactToolReply(t *testing.T) {
	t.Parallel()

	const key = "password=synthetic-value"

	mask := strings.NewReplacer(key, "[masked]", "Continue with", "[altered]").Replace
	fence, masked := toolcall.WrapUntrusted("code_execution", key), toolcall.WrapUntrusted("code_execution", "[masked]")

	for _, tt := range []struct{ name, text, want string }{
		{"fence", fence, masked},
		{"note and fence", limitNote + fence, limitNote + masked},
		{"note without a fence", limitNote + key, mask(limitNote + key)},
		{"note and text before a fence", limitNote + "x" + fence, mask(limitNote + "x" + fence)},
		{"note twice", limitNote + limitNote + fence, mask(limitNote + limitNote + fence)},
		{
			"note printed by the script", toolcall.WrapUntrusted("code_execution", limitNote+key),
			toolcall.WrapUntrusted("code_execution", mask(limitNote+key)),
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

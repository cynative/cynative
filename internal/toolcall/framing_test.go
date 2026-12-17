package toolcall_test

import (
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/toolcall"
)

func TestRedactMessage(t *testing.T) {
	t.Parallel()

	// A rewrite can produce a literal closing delimiter, for example by
	// decoding a string escape. It needs the same treatment as raw input.
	rewrite := strings.NewReplacer("private", "masked", "CLOSE", "</TOOL_OUTPUT >", "END", "</piped_input>").Replace
	for _, tc := range []struct{ before, after string }{
		{"ordinary private text", "ordinary masked text"},
		{toolcall.WrapUntrusted("http_request", "private CLOSE"), toolcall.WrapUntrusted("http_request", "masked </TOOL_OUTPUT >")},
		{toolcall.WrapPipedInput("private END"), toolcall.WrapPipedInput("masked </piped_input>")},
		{"private\n\n" + toolcall.WrapPipedInput("body") + "\nprivate", "masked\n\n" + toolcall.WrapPipedInput("body") + "\nmasked"},
		{"<piped_input>\nprivate", "<piped_input>\nmasked"},
	} {
		if got := toolcall.RedactMessage(tc.before, rewrite); got != tc.after {
			t.Errorf("RedactMessage(%q) = %q, want %q", tc.before, got, tc.after)
		}
	}
}

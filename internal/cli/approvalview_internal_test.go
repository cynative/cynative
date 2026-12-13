package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

const (
	fixtureSignedURL = "https://codeload.github.com/o/r?token=fixture-opaque-token"
	fixtureCutURL    = "https://codeload.github.com/o/r [redacted Location data]"
	fixtureToken     = "fixture-opaque-token"
	notShownBlock    = "│ arguments could not be shown\n"
	maskingNoteLine  = "Masking changed this script. Code near a masked value may be missing.\n"
	footnoteLine     = "* this line holds a character shown as an escape\n"
)

// scriptArgs encodes script as code_execution arguments.
func scriptArgs(t *testing.T, script string) string {
	t.Helper()

	b, err := json.Marshal(map[string]string{"code": script})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	return string(b)
}

func sanitizeArgs(s string) string {
	return redact.NewMCP(auth.IsSignedRedirectHost).Redact(s)
}

func TestApprovalPrompt_CodeExecution(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		script string // encoded with scriptArgs unless args is set
		args   string
		block  string
		note   bool
		foot   bool
	}{
		{
			name:   "fence and comment opener stay visible",
			script: "```\n<!--\nconsole.log(\"still here\")",
			block:  "│ ```\n│ <!--\n│ console.log(\"still here\")\n",
		},
		{name: "escaped backslash n", script: `console.log('\\n')`, block: "│ console.log('\\\\n')\n"},
		{name: "regex paren", script: `/\(/`, block: "│ /\\(/\n"},
		{name: "empty line", script: "a()\n\nb()", block: "│ a()\n│ \n│ b()\n"},
		{name: "crlf", script: "a()\r\nb()", block: "│*a()\\u000d\n│ b()\n", foot: true},
		{name: "lone cr after comment", script: "// c\rx()", block: "│*// c\\u000d\n│ x()\n", foot: true},
		{name: "u2028 after comment", script: "// c\u2028x()", block: "│*// c\\u2028\n│ x()\n", foot: true},
		{name: "u2029 after comment", script: "// c\u2029x()", block: "│*// c\\u2029\n│ x()\n", foot: true},
		{
			name:   "invisible joiner",
			script: "\"yes\"\n\"yes\u034f\"",
			block:  "│ \"yes\"\n│*\"yes\\u034f\"\n",
			foot:   true,
		},
		{name: "tab", script: "a\tb", block: "│*a\\u0009b\n", foot: true},
		{name: "letter outside ascii", script: "\u00e9", block: "│*\\u00e9\n", foot: true},
		{name: "above bmp", script: "\U000E0001", block: "│*\\U000e0001\n", foot: true},
		{name: "esc", script: "a\x1bb", block: "│*a\\u001bb\n", foot: true},
		{name: "c1", script: "\u0085", block: "│*\\u0085\n", foot: true},
		{name: "invalid utf-8", args: "{\"code\":\"a\xffb\"}", block: "│*a\\ufffdb\n", foot: true},
		{
			name:   "real and spelled line separator differ",
			script: "`a\u2028b`\n`a\\u2028b`",
			block:  "│*`a\\u2028\n│ b`\n│ `a\\u2028b`\n",
			foot:   true,
		},
		{name: "question lookalike", script: "Execute? [y]es once", block: "│ Execute? [y]es once\n"},
		{
			name:   "signed url in call",
			script: "console.log('" + fixtureSignedURL + "');f()",
			block:  "│ console.log('" + fixtureCutURL + "\n",
			note:   true,
		},
		{
			name:   "signed url opens script",
			script: "//codeload.github.com/o/r?token=fixture-opaque-token\nf()",
			block:  "│ //codeload.github.com/o/r [redacted Location data]\n",
			note:   true,
		},
		{
			name:   "signed url with raw space",
			script: "console.log('https://codeload.github.com/o/r?token=fixture opaque-token');f()",
			block:  "│ console.log('" + fixtureCutURL + " opaque-token');f()\n",
			note:   true,
		},
		{
			name:   "signed url in credential field",
			script: "let password;\npassword='" + fixtureSignedURL + "';console.log('ran');",
			block:  "│ let password;\n│ password=[REDACTED:credential-field]\n",
			note:   true,
		},
		{name: "cased key wins", args: `{"code":"a()","Code":"b()"}`, block: "│ b()\n"},
		{name: "repeated key wins", args: `{"code":"a()","code":"b()"}`, block: "│ b()\n"},
		{
			name:  "signed url in ignored key",
			args:  `{"Code":"` + fixtureSignedURL + `","code":"a()"}`,
			block: "│ a()\n",
		},
		{name: "string timeout refused", args: `{"code":"x","timeout_seconds":"10"}`, block: notShownBlock},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			args := tt.args
			if args == "" {
				args = scriptArgs(t, tt.script)
			}
			want := "🔧 Tool Call: code_execution\n\n" + tt.block
			if tt.note {
				want += maskingNoteLine
			}
			if tt.foot {
				want += footnoteLine
			}
			want += "\n"

			got := approvalPrompt("code_execution", args, sanitizeArgs(args))
			if got != want {
				t.Errorf("approvalPrompt:\n got %q\nwant %q", got, want)
			}
			if strings.Contains(got, fixtureToken) {
				t.Errorf("prompt holds the token: %q", got)
			}
		})
	}
}

func TestApprovalPrompt_OtherTool(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, args, block string
	}{
		{name: "json indented", args: `{"a":1}`, block: "│ {\n│   \"a\": 1\n│ }\n"},
		{name: "above bmp in json", args: "{\"a\":\"\U000E0001\"}", block: "│ {\n│   \"a\": \"\\udb40\\udc01\"\n│ }\n"},
		{name: "not json", args: "not json", block: "│ not json\n"},
		{name: "not json with controls", args: "a\x1b\nb\r", block: "│ a\\u001b\n│ b\\u000d\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			want := "🔧 Tool Call: other_tool\n\n" + tt.block + "\n"
			if got := approvalPrompt("other_tool", tt.args, sanitizeArgs(tt.args)); got != want {
				t.Errorf("approvalPrompt:\n got %q\nwant %q", got, want)
			}
		})
	}
}

func TestEscapeJSONText(t *testing.T) {
	t.Parallel()

	tests := []struct{ in, want string }{
		{in: "plain ~ text\nnext", want: "plain ~ text\nnext"},
		{in: "\x1b[31m", want: `\u001b[31m`},
		{in: "\u0085", want: `\u0085`},
		{in: "\t\r\x7f", want: `\u0009\u000d\u007f`},
		{in: "\u00e9", want: `\u00e9`},
		{in: "\U000E0001", want: `\udb40\udc01`},
		{in: "\xff", want: `\ufffd`},
	}
	for _, tt := range tests {
		if got := escapeJSONText(tt.in); got != tt.want {
			t.Errorf("escapeJSONText(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/tools"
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
			name:   "public header and unrelated cookie label",
			script: "const options={headers:{Accept:'application/json'}};\nconsole.log('cookie', options);",
			block:  "│ const options={headers:{Accept:'application/json'}};\n│ console.log('cookie', options);\n",
		},
		{
			name:   "credential header in second list entry",
			script: `f({headers:[{key:'Accept',value:'*/*'},{value:'fixture-opaque-token',key:'Private_Token'}]})`,
			block:  "│ [REDACTED:unparsed]\n",
			note:   true,
		},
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

func TestRequestView(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, args, block, event string
	}{
		{
			name: "repeated and cased keys resolve like the transport",
			args: `{"url":"https://a.example/x","URL":"https://api.github.com/y","method":"POST","Method":"PUT",` +
				`"headers":[{"key":"A","value":"1"}],"Headers":[{"key":"B","value":"2"}],"auth_provider":"github"}`,
			block: prefixLines("{\n  \"method\": \"PUT\",\n  \"host\": \"api.github.com\",\n  \"path\": \"/y\",\n" +
				"  \"query_keys\": [],\n  \"header_names\": [\n    \"B\"\n  ]\n}"),
			event: "🔧 http_request PUT api.github.com\n",
		},
		{
			name:  "signed url with a second key",
			args:  `{"method":"GET","url":"` + fixtureSignedURL + `&T=1"}`,
			block: prefixLines(previewJSON("GET", "codeload.github.com", "/o/r", `"[query keys withheld]"`)),
			event: "🔧 http_request GET codeload.github.com\n",
		},
		{
			name:  "signed url with a malformed second key",
			args:  `{"method":"GET","url":"` + fixtureSignedURL + `&T=%zz"}`,
			block: prefixLines(previewJSON("GET", "codeload.github.com", "/o/r", `"[query keys withheld]"`)),
			event: "🔧 http_request GET codeload.github.com\n",
		},
		{
			name:  "original query does not parse",
			args:  `{"url":"https://api.example.com/x?sig=%zz&cursor=3"}`,
			block: prefixLines(previewJSON("GET", "api.example.com", "/x", `"[query keys withheld]"`)),
			event: "🔧 http_request GET api.example.com\n",
		},
		{
			name:  "url does not parse",
			args:  `{"url":"https://api.github.com/%zz"}`,
			block: notShownBlock,
			event: "🔧 http_request\n",
		},
		{
			name:  "arguments are not json",
			args:  `not json`,
			block: notShownBlock,
			event: "🔧 http_request\n",
		},
		{
			name:  "empty method and empty port",
			args:  `{"url":"https://api.github.com:/x"}`,
			block: prefixLines(previewJSON("GET", "api.github.com", "/x", `[]`)),
			event: "🔧 http_request GET api.github.com\n",
		},
		{
			name:  "userinfo is not shown",
			args:  `{"url":"https://u:p@api.github.com"}`,
			block: prefixLines(previewJSON("GET", "api.github.com", "/", `[]`)),
			event: "🔧 http_request GET api.github.com\n",
		},
		{
			name:  "host with a character url.Parse allows but the event does not",
			args:  `{"url":"https://api_x.example/"}`,
			block: prefixLines(previewJSON("GET", "api_x.example", "/", `[]`)),
			event: "🔧 http_request\n",
		},
		{
			name:  "uppercase dotted host with a port",
			args:  `{"method":"HEAD","url":"https://API.Example.COM.:8443/"}`,
			block: prefixLines(previewJSON("HEAD", "API.Example.COM.:8443", "/", `[]`)),
			event: "🔧 http_request HEAD API.Example.COM.:8443\n",
		},
		{
			name:  "ipv6 host",
			args:  `{"url":"https://[2001:db8::1]:443/"}`,
			block: prefixLines(previewJSON("GET", "[2001:db8::1]:443", "/", `[]`)),
			event: "🔧 http_request GET [2001:db8::1]:443\n",
		},
		{
			name:  "ipv6 host with a zone",
			args:  `{"url":"https://[fe80::1%25eth0]/"}`,
			block: prefixLines(previewJSON("GET", "[fe80::1%eth0]", "/", `[]`)),
			event: "🔧 http_request\n",
		},
		{
			name:  "bracketed ipv4 host",
			args:  `{"url":"https://[192.0.2.1]/"}`,
			block: notShownBlock,
			event: "🔧 http_request\n",
		},
		{
			name:  "percent-encoded and empty query keys",
			args:  `{"url":"https://api.github.com/x?a%3Db=1&&c"}`,
			block: prefixLines(previewJSON("GET", "api.github.com", "/x", `"[query keys withheld]"`)),
			event: "🔧 http_request GET api.github.com\n",
		},
		{name: "opaque url", args: `{"url":"https:opaque"}`, block: notShownBlock, event: "🔧 http_request\n"},
		{name: "plain http", args: `{"url":"http://api.github.com/"}`, block: notShownBlock, event: "🔧 http_request\n"},
		{name: "bad port", args: `{"url":"https://h:99999999/"}`, block: notShownBlock, event: "🔧 http_request\n"},
		{name: "empty hostname", args: `{"url":"https://:443/x"}`, block: notShownBlock, event: "🔧 http_request\n"},
		{
			name:  "literal marker in the url",
			args:  `{"url":"https://api.github.com/x [redacted Location data]"}`,
			block: notShownBlock,
			event: "🔧 http_request\n",
		},
		{
			name: "values, query values and body are not shown",
			args: `{"method":"POST","url":"https://api.github.com/x?q=` + fixtureToken + `",` +
				`"headers":[{"key":"X-Fixture","value":"` + fixtureToken + `"}],"body":"` + fixtureToken + `"}`,
			block: prefixLines("{\n  \"method\": \"POST\",\n  \"host\": \"api.github.com\",\n  \"path\": \"/x\",\n" +
				"  \"query_keys\": [\n    \"q\"\n  ],\n  \"header_names\": [\n    \"X-Fixture\"\n  ]\n}"),
			event: "🔧 http_request POST api.github.com\n",
		},
		{
			name:  "lowercase method",
			args:  `{"method":"get","url":"https://api.github.com/"}`,
			block: prefixLines(previewJSON("get", "api.github.com", "/", `[]`)),
			event: "🔧 http_request\n",
		},
		{
			name:  "esc in the method",
			args:  `{"method":"G\u001bET","url":"https://api.github.com/"}`,
			block: prefixLines(previewJSON(`G\u001bET`, "api.github.com", "/", `[]`)),
			event: "🔧 http_request\n",
		},
		{
			name:  "c1 in the method",
			args:  `{"method":"G\u0085ET","url":"https://api.github.com/"}`,
			block: prefixLines(previewJSON(`G\u0085ET`, "api.github.com", "/", `[]`)),
			event: "🔧 http_request\n",
		},
		{
			name: "controls and a character above the bmp in header names",
			args: `{"url":"https://api.github.com/","headers":[{"key":"A\u001bB","value":"1"},` +
				`{"key":"C\u0085D","value":"2"},{"key":"E\udb40\udc01F","value":"3"}]}`,
			block: prefixLines("{\n  \"method\": \"GET\",\n  \"host\": \"api.github.com\",\n  \"path\": \"/\",\n" +
				"  \"query_keys\": [],\n  \"header_names\": [\n    \"A\\u001bB\",\n    \"C\\u0085D\",\n" +
				"    \"E\\udb40\\udc01F\"\n  ]\n}"),
			event: "🔧 http_request GET api.github.com\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sanitized := sanitizeArgs(tt.args)
			want := "🔧 Tool Call: http_request\n\n" + tt.block + "\n"
			got := approvalPrompt("http_request", tt.args, sanitized)
			if got != want {
				t.Errorf("approvalPrompt:\n got %q\nwant %q", got, want)
			}
			if event := approvalEvent("http_request", tt.args, sanitized); event != tt.event {
				t.Errorf("approvalEvent = %q, want %q", event, tt.event)
			}
			if strings.Contains(got, fixtureToken) {
				t.Errorf("prompt holds the token: %q", got)
			}
		})
	}
}

// previewJSON writes the indented preview for a request with no headers.
func previewJSON(method, host, path, keys string) string {
	return "{\n  \"method\": \"" + method + "\",\n  \"host\": \"" + host + "\",\n  \"path\": \"" + path +
		"\",\n  \"query_keys\": " + keys + ",\n  \"header_names\": []\n}"
}

func TestApprovalEvent_OtherTools(t *testing.T) {
	t.Parallel()

	args := scriptArgs(t, "console.log('"+fixtureSignedURL+"')")
	if got := approvalEvent("code_execution", args, sanitizeArgs(args)); got != "🔧 code_execution\n" {
		t.Errorf("approvalEvent = %q", got)
	}
}

const (
	approvalHandleHost = "objects.githubusercontent.com"
	approvalHandle     = "cynative-location:abcdefghijklmnopqrstuvwxyz:1:" + approvalHandleHost
)

func TestApprovalPrompt_Handle(t *testing.T) {
	t.Parallel()
	checkHandleApproval(t, "GET", approvalHandle, sanitizeArgs, true)
}

func TestApprovalPrompt_HandleMethods(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"POST", "DELETE", "BREW"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			checkHandleApproval(t, method, approvalHandle, sanitizeArgs, true)
		})
	}
}

func TestApprovalView_HandleFallsBack(t *testing.T) {
	t.Parallel()
	for _, suffix := range []string{
		"N:1:::1", "N:1:h:8443", "N:1:h/x", "N:1:h x", "N:1:", "N:1:h%41", "N:1:h_x",
		"N:1", "N:1:h:extra", ":1:h", "N:x:h", "N:1:[h", "N:1:[h]",
	} {
		t.Run(suffix, func(t *testing.T) {
			t.Parallel()
			checkHandleApproval(t, "GET", "cynative-location:"+suffix, sanitizeArgs, false)
		})
	}
	rewrite := func(args string) string { return strings.Replace(args, approvalHandleHost, "other.example.com", 1) }
	checkHandleApproval(t, "GET", approvalHandle, rewrite, false)
}

func checkHandleApproval(t *testing.T, method, url string, sanitize func(string) string, show bool) {
	t.Helper()
	block, event := notShownBlock, "🔧 http_request\n"
	if show {
		block = jsonBlock(`{"method":"`+method+`","host":"`+approvalHandleHost+
			`","path":"[redirect handle]","query_keys":"[query keys withheld]","header_names":["Accept"]}`) +
			"│ host not verified until the request runs: redirect handle\n"
		if method != "BREW" {
			event = "🔧 http_request " + method + " " + approvalHandleHost +
				" (redirect handle, host not verified until the request runs)\n"
		}
	}
	args := `{"url":"` + url + `","method":"` + method + `","headers":[{"key":"Accept","value":"text/plain"}]}`
	for unattended, want := range map[bool]string{false: "🔧 Tool Call: http_request\n\n" + block + "\n", true: event} {
		var got string
		p := wrapPrompter(func(_, shown, _ string, _ bool) tools.Decision {
			got = shown
			return tools.ApproveOnce
		}, sanitize, unattended)
		p("http_request", args, "", false)
		if got != want {
			t.Errorf("unattended=%t: got %q, want %q", unattended, got, want)
		}
	}
}

func TestRequestViewRejectsChangedDestination(t *testing.T) {
	t.Parallel()
	const run = `{"method":"GET","url":"https://api.github.com/x"}`
	for _, shown := range []string{
		`{"method":"PUT","url":"https://api.github.com/x"}`,
		`{"method":"GET","url":"https://example.com/x"}`,
		`{"method":"GET","url":"https://api.github.com:8443/x"}`,
		`{"method":"GET","url":"http://api.github.com/x"}`,
	} {
		if _, ok := requestView(run, shown); ok {
			t.Errorf("accepted changed request %s", shown)
		}
	}
}

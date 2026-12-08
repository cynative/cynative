package redact_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

// backslashed spells each ~ in s as a backslash, so JSON escapes read plainly.
func backslashed(s string) string {
	return strings.ReplaceAll(s, "~", `\`)
}

func TestRedact_URLUserinfo(t *testing.T) {
	t.Parallel()

	const masked = "https://redacted-userinfo@h.test/x"
	cases := map[string][2]string{
		"user and password": {"https://opaque-user:opaque-pass@h.test/x", masked},
		"user only":         {"https://opaque-user@h.test/x", masked},
		"escapes and quote": {"https://u:a%40b%2Fc'd@h.test/x", masked},
		"several at signs":  {"https://a@b@h.test/x", masked},
		"tab inside":        {"https://u:p\tq@h.test/x", masked},
		"any scheme":        {"git+ssh://opaque-user@h.test/x", "git+ssh://redacted-userinfo@h.test/x"},
		"scheme relative":   {"//u:p@h/x", "//redacted-userinfo@h/x"},
		"one slash":         {"https:/u:p@h", "https:/redacted-userinfo@h"},
		"backslashes":       {backslashed("HTTPS:~~u:p@h"), backslashed("HTTPS:~~redacted-userinfo@h")},
		"stops at space":    {"https://u@h p@q", "https://redacted-userinfo@h p@q"},
		"two URLs":          {"ws://u@a and ftp://v@b", "ws://redacted-userinfo@a and ftp://redacted-userinfo@b"},
		"escaped slashes": {
			backslashed(`{"u":"https:~/~/u:p@h~/x"}`),
			backslashed(`{"u":"https:~/~/redacted-userinfo@h~/x"}`),
		},
		"escaped scheme relative": {backslashed(`{"u":"~/~/u:p@h"}`), backslashed(`{"u":"~/~/redacted-userinfo@h"}`)},
		"escaped at sign": {
			backslashed(`{"u":"https://u:p~u0040h/x"}`),
			backslashed(`{"u":"https://redacted-userinfo~u0040h/x"}`),
		},
		"wrapped URL": {
			"https%3A%2F%2Fu%3Aopaque-pass%40codeload.github.com%2Fo%2Fr",
			"https%3A%2F%2Fredacted-userinfo@codeload.github.com%2Fo%2Fr",
		},
		"double wrapped": {
			"https%253A%252F%252Fu%253Ap%2540h.test%252Fx",
			"https%253A%252F%252Fredacted-userinfo@h.test%252Fx",
		},
		"one slash escaped":         {"https:%2F/u:p%40h.test/x", "https:%2F/redacted-userinfo@h.test/x"},
		"wrapped ends at sign":      {"see %2F%2Fu%40", "see %2F%2Fredacted-userinfo@"},
		"wrapped no userinfo":       {"https%3A%2F%2Fh.test%2Fa%40b", "https%3A%2F%2Fh.test%2Fa%40b"},
		"at in path query fragment": {"https://h.test/a@b?c=d@e#f@g", "https://h.test/a@b?c=d@e#f@g"},
		"percent at only":           {"https://h.test%40x/y", "https://h.test%40x/y"},
		"scp":                       {"git@github.com:o/r", "git@github.com:o/r"},
		"email":                     {"write to a@b.test", "write to a@b.test"},
		"mailto":                    {"mailto:a@b.test", "mailto:a@b.test"},
		"other scheme one slash":    {"ssh:/u@h x/u@h", "ssh:/u@h x/u@h"},
		"quote ends authority":      {`"https://h" x@y`, `"https://h" x@y`},
		"angle ends authority":      {"<https://h>@x", "<https://h>@x"},
		"backtick ends authority":   {"`https://h`@x", "`https://h`@x"},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, redact.New().Redact, values[0], values[1])
			assertMCPRedaction(t, redact.NewMCP(auth.IsSignedRedirectHost).Redact, values[0], values[1])
		})
	}
}

func TestRedact_URLUserinfoSignedHost(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	cases := map[string][2]string{
		"userinfo and query": {
			"https://u:p@codeload.github.com/o/r?token=fixture-opaque",
			"https://redacted-userinfo@codeload.github.com/o/r [redacted Location data]",
		},
		"no path": {
			`{"url":"https://codeload.github.com?token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/ [redacted Location data]"}`,
		},
		"no path with port": {
			`{"url":"https://codeload.github.com:443#fixture-opaque"}`,
			`{"url":"https://codeload.github.com:443/ [redacted Location data]"}`,
		},
		"with path": {
			`{"url":"https://codeload.github.com/o/r?token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/o/r [redacted Location data]"}`,
		},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
			got := strings.TrimSuffix(strings.TrimPrefix(r.Redact(values[0]), `{"url":"`), `"}`)
			u, err := url.Parse(got)
			if err != nil || strings.Contains(got, "fixture-opaque") || u.Host == "" {
				t.Fatalf("url.Parse(%q) = %v, %v", got, u, err)
			}
		})
	}
}

func TestMCP_SignedJSONURL(t *testing.T) {
	t.Parallel()

	const hidden = " [redacted Location data]"
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	cases := map[string][2]string{
		"space in path": {
			`{"url":"https://codeload.github.com/a b?token=fixture-opaque","n":[1e999,"x"]}`,
			`{"url":"https://codeload.github.com/a b` + hidden + `","n":[1e999,"x"]}`,
		},
		"angle in path": {
			`{"url":"https://codeload.github.com/a<b?token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/a<b` + hidden + `"}`,
		},
		"no path": {
			`{"url":"https://codeload.github.com?token=fixture opaque"}`,
			`{"url":"https://codeload.github.com/` + hidden + `"}`,
		},
		"escaped spelling": {
			backslashed(`{"url":"https:~/~/codeload.github.com~/a b~u003ftoken=fixture-opaque"}`),
			backslashed(`{"url":"https:~/~/codeload.github.com~/a b` + hidden + `"}`),
		},
		"fragment and port": {
			`["https://CODELOAD.github.com.:443/a b#fixture-opaque"]`,
			`["https://CODELOAD.github.com.:443/a b` + hidden + `"]`,
		},
		"other host": {`{"url":"https://example.test/a b?token=fixture-opaque"}`, ""},
		"not a URL":  {`{"q":"a b?c#d codeload.github.com","r":"%zz?x"}`, ""},
		"no query":   {`{"url":"https://codeload.github.com/a b"}`, ""},
		"unclosed string": {
			`{"url":"https://codeload.github.com/a b?token`,
			`{"url":"https://codeload.github.com/a b?token`,
		},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := values[1]
			if want == "" {
				want = values[0]
			}
			assertMCPRedaction(t, r.Redact, values[0], want)
		})
	}
}

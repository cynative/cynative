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
		"list":              {"proxies=[//u:p@h/x]", "proxies=[//redacted-userinfo@h/x]"},
		"parentheses":       {"proxy=(//u:p@h/x)", "proxy=(//redacted-userinfo@h/x)"},
		"encoded list cursor": {
			"https://h.test/items?cursor=%5B%2F%2Fb%3Ac%40d%5D",
			"https://h.test/items?cursor=%5B%2F%2Fb%3Ac%40d%5D",
		},
		"literal list cursor": {
			"https://h.test/items?cursor=[//b:c@d/x]",
			"https://h.test/items?cursor=[//redacted-userinfo@d/x]",
		},
		"proxy list in query": {
			"https://h.test/x?proxies=[//u:p@h/x]",
			"https://h.test/x?proxies=[//redacted-userinfo@h/x]",
		},
		"one slash":         {"https:/u:p@h", "https:/redacted-userinfo@h"},
		"scheme after path": {"a/b HTtPs:/u:p@h", "a/b HTtPs:/redacted-userinfo@h"},
		"scheme suffix":     {"git+https:/a@b", "git+https:/a@b"},
		"backslashes":       {backslashed("HTTPS:~~u:p@h"), backslashed("HTTPS:~~redacted-userinfo@h")},
		"stops at space":    {"https://u@h p@q", "https://redacted-userinfo@h p@q"},
		"two URLs":          {"ws://u@a and ftp://v@b", "ws://redacted-userinfo@a and ftp://redacted-userinfo@b"},
		"escaped slashes": {
			backslashed(`{"u":"https:~/~/u:p@h~/x"}`),
			`{"u":"https://redacted-userinfo@h/x"}`,
		},
		"escaped scheme relative": {backslashed(`{"u":"~/~/u:p@h"}`), `{"u":"//redacted-userinfo@h"}`},
		"escaped at sign": {
			backslashed(`{"u":"https://u:p~u0040h/x"}`),
			`{"u":"https://redacted-userinfo@h/x"}`,
		},
		"at in path query fragment": {"https://h.test/a@b?c=d@e#f@g", "https://h.test/a@b?c=d@e#f@g"},
		"percent at only":           {"https://h.test%40x/y", "https://h.test%40x/y"},
		"encoded Markdown link": {
			"see [docs](%2F%2Fopaque-user%40h.test/x)",
			"see [docs](%2F%2Fredacted-userinfo@h.test/x)",
		},
		"parenthesized URL": {"(%2F%2Fopaque-user%40h.test/x)", "(%2F%2Fredacted-userinfo@h.test/x)"},
		"encoded cursor": {
			"https://h.test/items?cursor=%2F%2Fb%40c",
			"https://h.test/items?cursor=%2F%2Fb%40c",
		},
		"colon in encoded cursor": {
			"https://h.test/items?cursor=%2F%2Fb%3Ac%40d",
			"https://h.test/items?cursor=%2F%2Fb%3Ac%40d",
		},
		"colon before slashes in cursor": {
			"https://h.test/items?cursor=%3A%2F%2Fb%3Ac%40d",
			"https://h.test/items?cursor=%3A%2F%2Fb%3Ac%40d",
		},
		"colon before slashes in path": {
			"https://h.test/items/%3A%2F%2Fb%3Ac%40d",
			"https://h.test/items/%3A%2F%2Fb%3Ac%40d",
		},
		"encoded punctuation inside cursor": {
			"https://h.test/items?cursor=%20%28%2F%2Fb%3Ac%40d",
			"https://h.test/items?cursor=%20%28%2F%2Fb%3Ac%40d",
		},
		"colon in encoded path": {
			"https://h.test/items/%2F%2Fb%3Ac%40d",
			"https://h.test/items/%2F%2Fb%3Ac%40d",
		},
		"encoded URL in query": {
			"https://h.test/?next=https%3A%2F%2Fu%3Ap%40h.test%2Fx",
			"https://h.test/?next=https%3A%2F%2Fredacted-userinfo@h.test%2Fx",
		},
		"encoded custom scheme in query": {
			"https://h.test/?next=git%2Bssh%3A%2F%2Fu%40h.test%2Fx",
			"https://h.test/?next=git%2Bssh%3A%2F%2Fredacted-userinfo@h.test%2Fx",
		},
		"encoded scheme relative in assignment": {
			"proxy=%2F%2Fu%3Ap%40h.test",
			"proxy=%2F%2Fredacted-userinfo@h.test",
		},
		"semicolon between assignments": {
			"endpoint=https://h.test/;proxy=%2F%2Fu%3Ap%40e.test",
			"endpoint=https://h.test/;proxy=%2F%2Fredacted-userinfo@e.test",
		},
		"escaped delimiters in assigned credentials": {
			"endpoint=https://h.test/;proxy=https://u:p%2Fq%3Fr%23s@e.test/a",
			"endpoint=https://h.test/;proxy=https://redacted-userinfo@e.test/a",
		},
		"semicolon in path": {
			"https://h.test/items;proxy=%2F%2Fb%3Ac%40d",
			"https://h.test/items;proxy=%2F%2Fb%3Ac%40d",
		},
		"semicolon in cursor": {
			"https://h.test/?cursor=part;next=%2F%2Fb%3Ac%40d",
			"https://h.test/?cursor=part;next=%2F%2Fb%3Ac%40d",
		},
		"encoded semicolon in assignment": {
			"endpoint=https://h.test/?cursor=part%3Bnext=%2F%2Fb%3Ac%40d",
			"endpoint=https://h.test/?cursor=part%3Bnext=%2F%2Fb%3Ac%40d",
		},
		"encoded path":            {"https://h.test/items/%2F%2Fb%40c", "https://h.test/items/%2F%2Fb%40c"},
		"encoded URL":             {"https%3A%2F%2Fu%40h.test%2Fx", "https%3A%2F%2Fredacted-userinfo@h.test%2Fx"},
		"scp":                     {"git@github.com:o/r", "git@github.com:o/r"},
		"email":                   {"write to a@b.test", "write to a@b.test"},
		"mailto":                  {"mailto:a@b.test", "mailto:a@b.test"},
		"other scheme one slash":  {"ssh:/u@h x/u@h", "ssh:/u@h x/u@h"},
		"quote ends authority":    {`"https://h" x@y`, `"https://h" x@y`},
		"angle ends authority":    {"<https://h>@x", "<https://h>@x"},
		"backtick ends authority": {"`https://h`@x", "`https://h`@x"},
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
			`{"url":"https://codeload.github.com/a b` + hidden + `"}`,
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
			withheldUnit,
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

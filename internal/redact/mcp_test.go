package redact_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestMCP_SignedHostRedaction(t *testing.T) {
	t.Parallel()

	const base = "https://codeload.github.com:443/a%2Fb"
	const raw = base + "?unknown=fixture-value&another=fixture-tail#fixture-fragment"
	const safe = base + " [redacted Location data]"
	const jsonPrefix = `{"url":"`
	const jsonSuffix = `","other":"unchanged"}`
	inner := jsonPrefix + raw + jsonSuffix
	wantInner := jsonPrefix + safe + jsonSuffix
	r := redact.NewMCP(auth.IsSignedRedirectHost)

	cases := map[string][2]string{
		"arguments": {inner, wantInner},
		"encoded ampersand": {
			jsonPrefix + base + `?unknown=fixture-value\u0026another=fixture-tail` + jsonSuffix,
			wantInner,
		},
		"nested JSON": {jsonString(inner), jsonString(wantInner)},
		"encoded URL": {
			`{"url":"https:\/\/codeload.github.com:443\/a%2Fb\u003funknown=fixture-value\u0023fixture-fragment"}`,
			`{"url":"https:\/\/codeload.github.com:443\/a%2Fb [redacted Location data]"}`,
		},
		"prose error":     {`Get "` + raw + `": upstream rejected it`, `Get "` + safe + `": upstream rejected it`},
		"nested URL":      {`https://other.example/?next=` + raw, `https://other.example/?next=` + safe},
		"multiple":        {raw + " then " + raw, safe + " then " + safe},
		"raw punctuation": {base + "?unknown=abc(def)'ghi#fixture-fragment", safe},
		"scheme relative": {
			"//abc.blob.core.windows.net/path#fixture-fragment",
			"//abc.blob.core.windows.net/path [redacted Location data]",
		},
		"case and root label": {
			"https://CODELOAD.GITHUB.COM./a?unknown=fixture-value",
			"https://CODELOAD.GITHUB.COM./a [redacted Location data]",
		},
		"empty query":    {base + "?", safe},
		"empty fragment": {base + "#", safe},
		"plain path":     {base, base},
		"lookalike": {
			"https://codeload.github.com.example/a?unknown=fixture-value",
			"https://codeload.github.com.example/a?unknown=fixture-value",
		},
		"malformed authority": {"https://[broken/a?unknown=fixture-value", "https://[broken/a?unknown=fixture-value"},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
		})
	}

	t.Run("header trailer and sandbox", func(t *testing.T) {
		t.Parallel()
		h := http.Header{"Location": {raw}, "X-Echo": {raw}}
		r.RedactHeader(h)
		r.RedactHeader(h)
		if h.Get("Location") != safe || h.Get("X-Echo") != safe {
			t.Fatalf("headers = %v", h)
		}
		trailer := http.Header{"Location": {raw}}
		r.RedactTrailer(trailer)
		r.RedactTrailer(trailer)
		if trailer.Get("Location") != safe {
			t.Fatalf("trailer = %v", trailer)
		}
		assertMCPRedaction(t, r.RedactPreservingLocation, "Location: "+raw, "Location: "+safe)
	})
}

func assertMCPRedaction(t *testing.T, redactText func(string) string, raw, want string) {
	t.Helper()
	if once, twice := redactText(raw), redactText(redactText(raw)); once != want || twice != want {
		t.Fatalf("redaction = %q then %q, want %q", once, twice, want)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s) // A string always marshals.

	return string(b)
}

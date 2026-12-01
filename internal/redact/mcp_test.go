package redact_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestMCP_SignedHostRedaction(t *testing.T) {
	t.Parallel()

	const base = "https://codeload.github.com:443/a%2Fb"
	const raw = base + "?unknown=fixture-value&another=fixture-tail#fixture-fragment"
	const hidden = " [redacted Location data]"
	const safe = base + hidden
	const percentURL = "https%3A%2F%2Fcodeload.github.com%2Fo%2Fr"
	const doubleURL = "https%253A%252F%252FCODELOAD.GITHUB.COM.%253A443%252Fo%252Fr"
	const mixedURL = "https%3a%2F%252fcodeload.github.com%2fo/r"
	const otherURL = "https%3A%2F%2Fcodeload.github.com%2eexample%2Fo%2Fr%3Fzzq%3Dfixture-other"
	const malformed = "https%3A%2F%2Fcodeload.github.com%zz%3Fzzq%3Dfixture-malformed"
	deepEscape := "%" + strings.Repeat("25", 64)
	deepURL := "https" + deepEscape + "3A" + deepEscape + "2F" + deepEscape + "2Fcodeload.github.com"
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
		"percent encoded URL": {
			"next=" + percentURL + "%3Fzzq%3Dfixture-single trailing text",
			"next=" + percentURL + hidden + " trailing text",
		},
		"double percent encoded URL": {
			`{"url":"` + doubleURL + `%253Fzzq%253Dfixture-double%2523fixture-fragment"}`,
			`{"url":"` + doubleURL + hidden + `"}`,
		},
		"mixed percent escapes": {
			mixedURL + "%2523fixture-fragment%3fzzq%3Dfixture-tail",
			mixedURL + hidden,
		},
		"literal query in encoded URL":     {percentURL + "?zzq=fixture-query#fixture-fragment", percentURL + hidden},
		"literal fragment in encoded URL":  {percentURL + "#fixture-fragment", percentURL + hidden},
		"many percent layers":              {deepURL + deepEscape + "3ffoo=fixture-deep", deepURL + hidden},
		"percent encoded other host":       {otherURL, otherURL},
		"percent encoded path only":        {percentURL, percentURL},
		"percent authority only":           {"https%3A%2F%2Fcodeload.github.com", "https%3A%2F%2Fcodeload.github.com"},
		"malformed encoded authority":      {malformed, malformed},
		"ordinary text":                    {"unchanged", "unchanged"},
		"percent URL inside literal query": {base + "?next=" + percentURL + "%3Fzzq%3Dfixture-nested", safe},
		"percent URL inside literal path": {
			base + "/" + percentURL + "%3Fzzq%3Dfixture-nested",
			base + "/" + percentURL + hidden,
		},
		"prose error": {
			`Get "` + raw + `": upstream rejected it`,
			`Get "` + safe + `": upstream rejected it`,
		},
		"nested URL": {
			`https://other.example/?next=` + raw,
			`https://other.example/?next=` + safe,
		},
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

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
	wantInner := jsonPrefix + safe
	r := redact.NewMCP(auth.IsSignedRedirectHost)

	cases := map[string][2]string{
		"arguments": {inner, wantInner},
		"encoded ampersand": {
			jsonPrefix + base + `?unknown=fixture-value\u0026another=fixture-tail` + jsonSuffix,
			wantInner + jsonSuffix,
		},
		"nested JSON": {jsonString(inner), jsonString(wantInner)},
		"encoded URL": {
			`{"url":"https:\/\/codeload.github.com:443\/a%2Fb\u003funknown=fixture-value\u0023fixture-fragment"}`,
			`{"url":"https:\/\/codeload.github.com:443\/a%2Fb [redacted Location data]"}`,
		},
		"percent encoded URL": {
			"next=" + percentURL + "%3Fzzq%3Dfixture-single trailing text",
			"next=" + percentURL + hidden,
		},
		"double percent encoded URL": {
			`{"url":"` + doubleURL + `%253Fzzq%253Dfixture-double%2523fixture-fragment"}`,
			`{"url":"` + doubleURL + hidden,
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
		"malformed encoded authority":      {malformed, "https%3A%2F%2Fcodeload.github.com%zz" + hidden},
		"ordinary text":                    {"unchanged", "unchanged"},
		"percent URL inside literal query": {base + "?next=" + percentURL + "%3Fzzq%3Dfixture-nested", safe},
		"percent URL inside literal path": {
			base + "/" + percentURL + "%3Fzzq%3Dfixture-nested",
			base + "/" + percentURL + hidden,
		},
		"prose error": {
			`Get "` + raw + `": upstream rejected it`,
			`Get "` + safe,
		},
		"nested URL": {
			`https://other.example/?next=` + raw,
			`https://other.example/?next=` + safe,
		},
		"multiple":        {raw + " then " + raw, safe},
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

func TestMCP_NormalizedSignedHostRedaction(t *testing.T) {
	t.Parallel()

	const hidden = " [redacted Location data]"
	const encodedURL = "https%3A%2F%2Fcodeload.github.com%2Fo"
	const path = "https://codeload.github.com/o"
	const prefixLookalike = "https://evilcodeload.github.com/o?zzq=public"
	const suffixLookalike = "https://codeload.github.com.evil.example/o?zzq=public"
	const encodedPrefixLookalike = "https://evil%63odeload%2egithub%2ecom/o%3Fzzq=public"
	const encodedSuffixLookalike = "https://codeload%2egithub%2ecom%2eevil%2eexample/o%3Fzzq=public"
	const twoRootDots = "https://codeload.github.com../o?zzq=public"
	const malformedEscapes = path + "/%Zf%4Z%1%"
	r := redact.NewMCP(auth.IsSignedRedirectHost)

	cases := map[string][2]string{
		"nested in another host's path": {
			"https://proxy.example//" + encodedURL + "%3Fzzq%3DSWALLOW1",
			"https://proxy.example//" + encodedURL + hidden,
		},
		"nested in a signed host's path": {
			"https://codeload.github.com:443/a//" + encodedURL + "%3Fzzq%3DSWALLOW2",
			"https://codeload.github.com:443/a//" + encodedURL + hidden,
		},
		"leading double slash": {"//" + encodedURL + "%3Fzzq%3DSWALLOW3", "//" + encodedURL + hidden},
		"literal slashes": {
			"https%3A//codeload.github.com/o%3Fzzq%3DPYQUOTE",
			"https%3A//codeload.github.com/o" + hidden,
		},
		"literal colon": {
			"https:%2F%2Fcodeload.github.com%2Fo%3Fzzq=COLONLIT",
			"https:%2F%2Fcodeload.github.com%2Fo" + hidden,
		},
		"encoded scheme relative": {
			"%2F%2Fcodeload.github.com%2Fo%3Fzzq%3DSCHEMEREL",
			"%2F%2Fcodeload.github.com%2Fo" + hidden,
		},
		"literal backslash": {`https://codeload.github.com\o?zzq=BACKSLASH1`, `https://codeload.github.com\o` + hidden},
		"encoded backslash": {
			"https%3A%2F%2Fcodeload.github.com%5Co%3Fzzq%3DBACKSLASH2",
			"https%3A%2F%2Fcodeload.github.com%5Co" + hidden,
		},
		"assembled escape in value": {path + "?zzq=%25%33%46", path + hidden},
		"assembled escape in host": {
			"c%25%36%66deload.github.com/o?zzq=ASSEMBLED",
			"c%25%36%66deload.github.com/o" + hidden,
		},
		"assembled delimiter": {path + "%25%33%66zzq=fixture-assembled", path + hidden},
		"all hostname dots escaped": {
			"codeload%2egithub%2ecom/o%3fzzq=fixture-dots",
			"codeload%2egithub%2ecom/o" + hidden,
		},
		"literal prefix lookalike": {prefixLookalike, prefixLookalike},
		"literal suffix lookalike": {suffixLookalike, suffixLookalike},
		"encoded prefix lookalike": {encodedPrefixLookalike, encodedPrefixLookalike},
		"encoded suffix lookalike": {encodedSuffixLookalike, encodedSuffixLookalike},
		"two root dots":            {twoRootDots, twoRootDots},
		"clean signed path":        {path, path},
		// A question mark later in the same prose unit can cost unrelated text.
		// That over-redaction is intentional.
		"host in prose": {
			"Ask codeload.github.com for help? then continue",
			"Ask codeload.github.com for help" + hidden,
		},
		"caller marker": {path + "?zzq=before" + hidden + " fixture-after", path + hidden},
		"delimiters on either side of a host": {
			"?# " + path + "%23first?second https://release-assets.githubusercontent.com/?third",
			"?# " + path + hidden,
		},
		"release assets host": {
			"https://release-assets.githubusercontent.com/o?zzq=fixture-release",
			"https://release-assets.githubusercontent.com/o" + hidden,
		},
		"results receiver host": {
			"https://results-receiver.actions.githubusercontent.com/o#fixture-results",
			"https://results-receiver.actions.githubusercontent.com/o" + hidden,
		},
		"malformed and incomplete escapes": {malformedEscapes + "?zzq=fixture-malformed", malformedEscapes + hidden},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
		})
	}
}

func TestMCP_LargePercentInput(t *testing.T) {
	t.Parallel()

	const halfMiB = 1 << 19
	const path = "https://codeload.github.com/o"
	const hidden = " [redacted Location data]"
	r := redact.NewMCP(auth.IsSignedRedirectHost)

	// A dense input tests stack capacity. A deeply wrapped delimiter tests that
	// normalizing it needs only one pass over the original bytes.
	densePath := path + "/" + strings.Repeat("%25", halfMiB)
	if want := densePath + hidden; r.Redact(densePath+"%3Fzzq=dense") != want || r.Redact(want) != want {
		t.Fatal("dense percent input did not redact to the original path and a stable marker")
	}
	deepSuffix := "%" + strings.Repeat("25", halfMiB) + "3Fzzq=deep"
	assertMCPRedaction(t, r.Redact, path+deepSuffix, path+hidden)
}

func assertMCPRedaction(t *testing.T, redactText func(string) string, raw, want string) {
	t.Helper()
	once := redactText(raw)
	if twice := redactText(once); once != want || twice != want {
		t.Fatalf("redaction = %q then %q, want %q", once, twice, want)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s) // A string always marshals.

	return string(b)
}

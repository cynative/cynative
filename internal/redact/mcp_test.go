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
		"many percent layers":              {deepURL + deepEscape + "3ffoo=fixture-deep", deepURL + "/" + hidden},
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
			`Get "` + safe + `": upstream rejected it`,
		},
		"nested URL": {
			`https://other.example/?next=` + raw,
			`https://other.example/?next=` + safe,
		},
		"whole URL with trailing text": {raw + " then " + raw, safe},
		"raw punctuation":              {base + "?unknown=abc(def)'ghi#fixture-fragment", safe},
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
		"host in prose": {
			"Ask codeload.github.com for help? then continue",
			"Ask codeload.github.com for help? then continue",
		},
		"caller marker": {
			"see " + path + "?zzq=before" + hidden + " fixture-after",
			"see " + path + hidden + hidden + " fixture-after",
		},
		"delimiters on either side of a host": {
			"?# " + path + "%23first?second https://release-assets.githubusercontent.com/?third",
			"?# " + path + hidden + " https://release-assets.githubusercontent.com/" + hidden,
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

func TestMCP_SignedLocationCutBounds(t *testing.T) {
	t.Parallel()

	const path = "https://codeload.github.com/o"
	const release = "https://release-assets.githubusercontent.com/o"
	const hidden = " [redacted Location data]"
	const safe = path + hidden
	const note = `{"headers":{"X-Note":"codeload.github.com`
	const auditTail = `"},"method":"GET","url":"https://api.github.com/repos/o/r/contents/private",` +
		`"auth_provider":"github"}`
	const blob = "Content-Security-Policy: img-src https://copilotprodattachments.blob.core.windows.net/x/"
	const headers = "\r\nLocation: cynative-location:n0nce:1:codeload.github.com\r\n" +
		`Report-To: {"url":"https://r.example/?a=1"}` + "\r\n\r\n"
	const page = `{"value":[{"primaryEndpoints":{"blob":"https://acct.blob.core.windows.net/"}}],` +
		`"nextLink":"https://management.azure.com/list?api-version=2023-01-01&$skipToken=fixture-page"}`
	r := redact.NewMCP(auth.IsSignedRedirectHost)

	cases := map[string][2]string{
		"audit arguments": {note + "?" + auditTail, note + "/" + hidden + auditTail},
		"two signed URLs": {
			"see " + path + "?zzq=first " + release + "#second",
			"see " + safe + " " + release + hidden,
		},
		"CRLF headers":   {blob + "?zzq=first" + headers, blob + hidden + headers},
		"Azure nextLink": {page, page},
		"encoded stops": {
			"see " + path + "%3Fzzq=one%22two%20three%0Afour%3Cfive%3Esix%7Fseven tail",
			"see " + safe + " tail",
		},
		"whole URL value": {path + "%3Fzzq=one%20two tail", safe},
		"no stop byte":    {path + "?zzq=no-stop#fixture-fragment", safe},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
		})
	}
}

func TestMCP_SignedLocationRawStopBytes(t *testing.T) {
	t.Parallel()

	const path = "https://codeload.github.com/o"
	const hidden = " [redacted Location data]"
	const stops = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f" +
		"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f \"<>\x7f"
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	for i := range len(stops) {
		tail := stops[i:i+1] + "tail"
		assertMCPRedaction(t, r.Redact, "see "+path+"?zzq=fixture"+tail, "see "+path+hidden+tail)
	}
}

const (
	signedQueryEscapedSpace = `{"url":"https://codeload.github.com/a?label=demo\u0020extra&token=fixture-opaque"}`
	signedQueryEscapedQuote = `{"body":"see https://codeload.github.com/a\u0020b?note=x\"tail","headers":[` +
		`{"key":"Authorization","value":"fixture-opaque"}]}`
	signedQueryClosingQuote = `{"body":"see https://codeload.github.com/a\u0020b?note=x\\","headers":[` +
		`{"key":"Authorization","value":"fixture-opaque"}]}`
)

func TestMCP_SignedURLJSONEscapes(t *testing.T) {
	t.Parallel()

	const redactedHeaders = `","headers":[{"key":"Authorization","value":"[REDACTED:header]"}]}`
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	cases := map[string][2]string{
		"escaped space in query": {
			signedQueryEscapedSpace,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"escaped quote after query": {
			signedQueryEscapedQuote,
			`{"body":"see https://codeload.github.com/a\u0020b [redacted Location data]\"tail` + redactedHeaders,
		},
		"closing quote after escaped backslash": {
			signedQueryClosingQuote,
			`{"body":"see https://codeload.github.com/a\u0020b [redacted Location data]` + redactedHeaders,
		},
		"tab in query": {
			`{"url":"https://codeload.github.com/a?label=demo\textra&token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"escaped tab in query": {
			`{"url":"https://codeload.github.com/a?label=demo\u0009extra&token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"CRLF in query": {
			`{"url":"https://codeload.github.com/a?label=demo\r\nextra&token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"space and trailing LF": {
			`{"url":"https://codeload.github.com/a?label=demo\u0020extra&token=fixture-opaque\n"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"leading space": {
			`{"url":" https://codeload.github.com/a?label=demo\u0020extra&token=fixture-opaque"}`,
			`{"url":" https://codeload.github.com/a [redacted Location data]"}`,
		},
		"literal space and trailing LF": {
			`{"url":"https://codeload.github.com/a?label=demo extra&token=fixture-opaque\n"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"encoded delimiter": {
			`{"url":"https://codeload.github.com/a%3Flabel=demo\u0020extra&token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/a [redacted Location data]"}`,
		},
		"no path with tab": {
			`{"url":"https://codeload.github.com?x=1\ty&token=fixture-opaque"}`,
			`{"url":"https://codeload.github.com/ [redacted Location data]"}`,
		},
		"tab inside host": {
			`{"url":"https://code\tload.github.com?x=1 y&token=fixture-opaque"}`,
			`{"url":"https://code\tload.github.com/ [redacted Location data]"}`,
		},
		"port without scheme": {
			`{"url":"codeload.github.com:443/a?x y&token=fixture-opaque"}`,
			`{"url":"codeload.github.com:443/a [redacted Location data]"}`,
		},
		"encoded dot in host": {
			`{"url":"https://codeload%2egithub.com/a?q=demo tail"}`,
			`{"url":"https://codeload%2egithub.com/a [redacted Location data]"}`,
		},
		"userinfo without scheme": {
			`{"a":"x@codeload.github.com?q=1 tail"}`,
			`{"a":"x@codeload.github.com/ [redacted Location data]"}`,
		},
		"prose keeps text scan": {
			`{"body":"see https://codeload.github.com/a?x=1\textra"}`,
			`{"body":"see https://codeload.github.com/a [redacted Location data]\textra"}`,
		},
		"whole input with encoded dot": {
			`https://codeload%2egithub.com/a?q=demo tail`,
			`https://codeload%2egithub.com/a [redacted Location data]`,
		},
		"prose without path": {
			`see https://codeload.github.com?x=1 tail`,
			`see https://codeload.github.com/ [redacted Location data] tail`,
		},
		"whole input without delimiter": {`codeload.github.com`, `codeload.github.com`},
		"whole input with port": {
			`codeload.github.com:443/a?x y`,
			`codeload.github.com:443/a [redacted Location data]`,
		},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
		})
	}
}

// A content rule that rewrites an escape inside a JSON string must not keep
// the header pass from reading the object.
func TestMCP_HeadersBeforeContentRules(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	cases := map[string][2]string{
		"header": {
			`{"x":"\u002eyJfoo.eyJbar","headers":[{"key":"Authorization","value":"v1secret"}]}`,
			`{"x":"[REDACTED:jwt]","headers":[{"key":"Authorization","value":"[REDACTED:header]"}]}`,
		},
		"marker-shaped header": {
			`{"headers":[{"key":"Authorization","value":"[REDACTED:fixture-opaque]"}]}`,
			`{"headers":[{"key":"Authorization","value":"[REDACTED:header]"}]}`,
		},
		"credential field": {
			`{"x":"\u002eyJfoo.eyJbar","password":"v1secret"}`,
			`{"x":"[REDACTED:jwt]","password":"[REDACTED:credential-field]"}`,
		},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
		})
	}
}

// A content rule match that starts inside a JSON \uXXXX escape replaces the
// whole escape, so valid JSON arguments stay valid JSON.
func TestMCP_MatchInsideEscape(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	cases := map[string][2]string{
		"jwt":     {`{"x":"a\u002eyJfoo.eyJbar"}`, `{"x":"a[REDACTED:jwt]"}`},
		"aws key": {`{"x":"\u004AKIAABCDEFGHIJKLMNOP"}`, `{"x":"[REDACTED:aws-access-key-id]"}`},
		"two matches": {
			`{"x":"\u002eyJa.eyJb \u002eyJc.eyJd"}`,
			`{"x":"[REDACTED:jwt] [REDACTED:jwt]"}`,
		},
		"escaped backslash": {`{"x":"\\u002eyJfoo.eyJbar"}`, `{"x":"[REDACTED:jwt]"}`},
		"even backslashes":  {`{"x":"\\\\u002eyJfoo.eyJbar"}`, `{"x":"\\\\u002[REDACTED:jwt]"}`},
		"no backslash":      {`{"x":"u002eyJfoo.eyJbar"}`, `{"x":"u002[REDACTED:jwt]"}`},
		"not hex":           {`{"x":"\\u0zeyJa.eyJb"}`, `{"x":"\\u0z[REDACTED:jwt]"}`},
		"far from u":        {`\u0000eyJa.eyJb`, `\u0000[REDACTED:jwt]`},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assertMCPRedaction(t, r.Redact, values[0], values[1])
			if json.Valid([]byte(values[0])) && !json.Valid([]byte(values[1])) {
				t.Fatalf("output %q is not valid JSON", values[1])
			}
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

	const cuts = 1 << 12
	many := "see " + strings.Repeat(path+"%3Fzzq=many ", cuts)
	want := "see " + strings.Repeat(path+hidden+" ", cuts)
	if once := r.Redact(many); once != want || r.Redact(once) != want {
		t.Fatal("repeated signed URLs did not all redact to stable markers")
	}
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

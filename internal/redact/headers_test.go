package redact_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/cynative/cynative/internal/redact"
)

func TestCredentialHeaders_ExactSet(t *testing.T) {
	t.Parallel()

	want := []string{
		"Authorization", "Proxy-Authorization", "X-Http-Authorization", "X-Ms-Authorization-Auxiliary",
		"Private-Token", "Job-Token", "Deploy-Token", "X-Gitlab-Static-Object-Token",
		"Cookie", "Set-Cookie", "X-Amz-Security-Token",
	}
	got := redact.CredentialHeaders()
	if len(got) != 11 || !slices.Equal(got, want) {
		t.Fatalf("CredentialHeaders() = %q, want %q", got, want)
	}
	got[0] = "Changed"
	if redact.CredentialHeaders()[0] != "Authorization" {
		t.Error("CredentialHeaders must return a copy")
	}
}

func TestIsCredentialHeader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, canon string
		ok          bool
	}{
		{"authorization", "Authorization", true},
		{"X_HTTP_AUTHORIZATION", "X-Http-Authorization", true},
		{"x-http_authorization", "X-Http-Authorization", true},
		{"set_cookie", "Set-Cookie", true},
		{"X-AMZ-SECURITY-TOKEN", "X-Amz-Security-Token", true},
		{"Content-Type", "", false},
		{"Authorization-Extra", "", false},
	}
	for _, tc := range cases {
		canon, ok := redact.IsCredentialHeader(tc.name)
		if canon != tc.canon || ok != tc.ok {
			t.Errorf("IsCredentialHeader(%q) = %q, %v; want %q, %v", tc.name, canon, ok, tc.canon, tc.ok)
		}
	}
}

func TestRedactHeader_EveryCredentialHeader(t *testing.T) {
	t.Parallel()

	h := http.Header{"X-Http_authorization": {"opaque-user:opaque-pass"}}
	for _, name := range redact.CredentialHeaders() {
		h[name] = []string{"synthetic-opaque-value"}
	}
	redact.New().RedactHeader(h)
	for name, vals := range h {
		if vals[0] != "[REDACTED:header]" {
			t.Errorf("%s = %q, want masked", name, vals[0])
		}
	}
}

func TestRedactHeader_LocationSignatureMasked(t *testing.T) {
	t.Parallel()

	const host = "acct.blob.core.windows.net"
	const base = "https://" + host + "/c/b"
	const raw = base + "?sv=2024-01-01&sig=abcdEFGHijkl%2Bmnop%3D"
	cases := []struct {
		name string
		r    *redact.Redactor
		want string
	}{
		{"CLI", redact.New(), base + "?sv=2024-01-01&sig=[REDACTED:signed-url-signature]"},
		{"MCP", redact.NewMCP(func(h string) bool { return h == host }), base + " [redacted Location data]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			want := tc.r.Redact(raw)
			if want != tc.want {
				t.Fatalf("Redact(Location) = %q, want %q", want, tc.want)
			}
			resp := http.Response{
				Header:  http.Header{"Location": {raw}},
				Trailer: http.Header{"Location": {raw}},
			}
			tc.r.RedactHeader(resp.Header)
			tc.r.RedactHeader(resp.Trailer)
			if got := resp.Header.Get("Location"); got != want {
				t.Errorf("Location header = %q, want %q", got, want)
			}
			if got := resp.Trailer.Get("Location"); got != want {
				t.Errorf("Location trailer = %q, want %q", got, want)
			}
		})
	}
}

func TestRedact_HeaderEntries(t *testing.T) {
	t.Parallel()

	const m = `[REDACTED:header]`
	cases := []struct{ name, in, want string }{
		{
			"Unicode folding and whitespace",
			`{"headerſ":[{"Key":"Set-Cookie ","value":"sid=fixture"}]}`,
			`{"headerſ":[{"Key":"Set-Cookie ","value":"[REDACTED:header]"}]}`,
		},
		{
			"HAR name preserves public values",
			`{"headers":[{"name":"Accept","value":"text/plain"},{"value":"fixture","name":"Authorization"}]}`,
			`{"headers":[{"name":"Accept","value":"text/plain"},{"value":"[REDACTED:header]","name":"Authorization"}]}`,
		},
		{
			"mixed HAR and request keys",
			`{"headers":[{"name":"Accept","key":"X-Trace","value":"fixture"}]}`,
			`{"headers":[{"name":"Accept","key":"X-Trace","value":"[REDACTED:header]"}]}`,
		},
		{
			"list shape keeps Content-Type",
			`{"method":"PATCH","headers":[{"key":"Content-Type","value":"application/json"},` +
				`{"key":"Authorization","value":"synthetic-opaque-value"}]}`,
			`{"method":"PATCH","headers":[{"key":"Content-Type","value":"application/json"},` +
				`{"key":"Authorization","value":"` + m + `"}]}`,
		},
		{
			"cut inside an Authorization value",
			`{"headers":[{"key":"Accept","value":"text/plain"},{"key":"Authorization","value":"synthetic-opa`,
			withheldUnit,
		},
		{
			"reversed member order",
			`{"headers":[{"value":"synthetic-opaque-value","key":"authorization"},{"value":"text/plain","key":"Accept"}]}`,
			`{"headers":[{"value":"` + m + `","key":"authorization"},{"value":"text/plain","key":"Accept"}]}`,
		},
		{
			"escaped spellings",
			`{"he\u0061ders":[{"k\u0065y":"Author\u0069zation","v\u0061lue":"synthetic-opaque-value"}]}`,
			`{"he\u0061ders":[{"k\u0065y":"Author\u0069zation","v\u0061lue":"` + m + `"}]}`,
		},
		{
			"duplicate Authorization entries",
			`{"headers":[{"key":"Authorization","value":"opaque-a"},{"key":"AUTHORIZATION","value":"opaque-b"}]}`,
			`{"headers":[{"key":"Authorization","value":"` + m + `"},{"key":"AUTHORIZATION","value":"` + m + `"}]}`,
		},
		{
			"split headers members",
			`{"headers":[{"key":"Accept","value":"text/plain"}],"HEADERS":[{"key":"X-Trace","value":"opaque-a"}]}`,
			`{"headers":[{"key":"Accept","value":"` + m + `"}],"HEADERS":[{"key":"X-Trace","value":"` + m + `"}]}`,
		},
		{
			"value with no key",
			`{"headers":[{"value":"synthetic-opaque-value"}]}`,
			`{"headers":[{"value":"` + m + `"}]}`,
		},
		{
			"repeated key or value member, or a key that is not a string",
			`{"headers":[{"key":"Accept","value":"a","key":"Authorization"},{"key":"Accept","value":"b","VALUE":"c"},` +
				`{"key":1,"value":"d"}]}`,
			`{"headers":[{"key":"Accept","value":"` + m + `","key":"Authorization"},` +
				`{"key":"Accept","value":"` + m + `","VALUE":"` + m + `"},{"key":1,"value":"` + m + `"}]}`,
		},
		{
			"map shape",
			`{"headers":{"Content-Type":"application/json","Authorization":"opaque-a","Accept":["text/plain","b"],` +
				`"accept":"c","X-Trace":["d"]}}`,
			`{"headers":{"Content-Type":"application/json","Authorization":"` + m + `","Accept":["` + m + `","` + m +
				`"],"accept":"` + m + `","X-Trace":["d"]}}`,
		},
		{
			"duplicates use Unicode case folding while unrelated values survive",
			`{"headers":{"X-K":"first","x-K":"second","Accept":"application/json"}}`,
			`{"headers":{"X-K":"` + m + `","x-K":"` + m + `","Accept":"application/json"}}`,
		},
		{
			"strings Go cannot bind as a header value",
			`{"headers":[{"key":"Accept","value":{"x":"opaque-a"},"extra":"opaque-b"},"opaque-c",[{"y":"opaque-d"}],` +
				`{"key":"A","value":"opaque-e","headers":[{"key":"B","value":"opaque-f"}]}],"h":{"headers":"opaque-g"}}`,
			"",
		},
		{
			"tool schema shape",
			`{"headers":{"type":"array","description":"d","items":{"type":"object",` +
				`"properties":{"key":{"type":"string"},"value":{"type":"string"}},"required":["key","value"]}}}`,
			"",
		},
		{
			"cut inside a map member value",
			`{"headers":{"Accept":"text/plain","Authorization": "synthetic-opa`,
			withheldUnit,
		},
		{
			"cut inside a list string",
			`{"headers":["a", "synthetic-opa`,
			withheldUnit,
		},
		{
			"cut inside a string headers member",
			`{"headers": "synthetic-opa`,
			withheldUnit,
		},
		{
			"malformed list between entries",
			`{"headers":[{"key":"Accept","value":"text/plain"}, oops "tail"`,
			withheldUnit,
		},
		{
			"cut inside a header name",
			`{"headers":{"Accept":"text/plain","Autho`,
			withheldUnit,
		},
		{
			"credential key-value pair outside headers",
			`{"key":"Authorization","value":"opaque-a","items":["opaque-b"]}`,
			`{"key":"Authorization","value":"[REDACTED:credential-field]","items":["opaque-b"]}`,
		},
	}
	r := redact.New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			want := tc.want
			if want == "" {
				want = tc.in
			}
			got := r.Redact(tc.in)
			if got != want {
				t.Fatalf("Redact(%s)\n got %s\nwant %s", tc.in, got, want)
			}
			if again := r.Redact(got); again != got {
				t.Fatalf("second Redact changed %s to %s", got, again)
			}
		})
	}
}

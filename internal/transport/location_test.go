package transport_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/authtest"
	githubauth "github.com/cynative/cynative/internal/auth/github"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/redact/corpustest"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/transport"
)

const (
	locationIssuer  = "https://api.github.com/repos/example/project/tarball/main"
	locationHost    = "codeload.github.com"
	locationBase    = "https://" + locationHost + "/example/project/legacy.tar.gz/main%2Fedge"
	locationURL     = locationBase + "?token=TESTFIXTURE0123456789ALPHA"
	locationMarker  = "cynative-location:fixture:1:" + locationHost
	locationHidden  = " [redacted Location data]"
	locationHeading = "\n\nSigned download URLs\n"
)

type locationRoundTrip func(*http.Request) (*http.Response, error)

func (f locationRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type locationProvider struct {
	authtest.LoopbackProvider

	hosts     func(string) bool
	authorize func(context.Context, authreq.View, authreq.ProviderArgs) error
	eligible  func(context.Context, authreq.View, int, string) bool
	advisory  func(http.Header)
	calls     *locationCalls
}

type locationCalls struct {
	host                                   string
	hostChecks, actions, injections, hints int
}

func (p *locationProvider) AuthorizesHost(_ context.Context, host string, _ authreq.ProviderArgs) (bool, error) {
	if p.calls != nil {
		p.calls.host = host
		p.calls.hostChecks++
	}
	return p.hosts == nil || p.hosts(host), nil
}

func (p *locationProvider) AuthorizeAction(ctx context.Context, v authreq.View, args authreq.ProviderArgs) error {
	if p.calls != nil {
		p.calls.actions++
	}
	if p.authorize != nil {
		return p.authorize(ctx, v, args)
	}
	return nil
}

func (p *locationProvider) InjectAuth(req *http.Request, args authreq.ProviderArgs) error {
	if p.calls != nil {
		p.calls.injections++
	}
	return p.LoopbackProvider.InjectAuth(req, args)
}

func (*locationProvider) Reference(context.Context, apiref.Query) apiref.Result {
	return apiref.Result{}
}

func (p *locationProvider) Hint(context.Context, authreq.View, *authreq.UnmatchedRequestError) apiref.Hint {
	if p.calls != nil {
		p.calls.hints++
	}
	return apiref.Hint{}
}

func (p *locationProvider) EligibleRedirect(ctx context.Context, v authreq.View, status int, raw string) bool {
	return p.eligible != nil && p.eligible(ctx, v, status, raw)
}

func (p *locationProvider) AuditResponse(_ authreq.AuditView, h http.Header) {
	if p.advisory != nil {
		p.advisory(h)
	}
}

func newLocationClient(r *redact.Redactor, trip locationRoundTrip) *transport.Client {
	return transport.NewClient(transport.WithMCPResponses(r), transport.WithResponseTransport(
		func(http.RoundTripper) http.RoundTripper { return trip },
	))
}

func requestArgsForLocation(t *testing.T, rawURL string, maxBytes int) string {
	t.Helper()
	args, err := json.Marshal(transport.RequestArgs{
		URL: rawURL, Method: http.MethodGet, AuthProvider: "loopback", MaxResponseBodySize: maxBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(args)
}

func executeLocation(
	ctx context.Context, c *transport.Client, args string, p auth.Provider, structured bool,
) (string, error) {
	if !structured {
		out, _, err := c.Execute(ctx, args, []auth.Provider{p})
		return out, err
	}
	resp, err := c.ExecuteStructured(ctx, args, []auth.Provider{p})
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(resp)
	return string(b), err
}

func invokeLocation(
	ctx context.Context, r *redact.Redactor, args string, run func(context.Context, string) (string, error),
	suffix func() string,
) (string, string, error) {
	var log bytes.Buffer
	reply, _, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Sink: audit.New(&log, audit.WithTextRedactor(r.Redact), audit.WithArgumentRedactor(r.Redact)),
		Name: "http_request",
		Args: args, Delegated: true, Redact: r.Redact, ScopedRun: run, ReplySuffix: suffix,
	})
	return reply, log.String(), err
}

func rawLocationWire(wire string) locationRoundTrip {
	return func(req *http.Request) (*http.Response, error) {
		// The HTTP/1 parser consumes raw status and MIME fields here and parses chunked
		// trailers on body read. The fixture requires no socket or TLS setup.
		return http.ReadResponse(bufio.NewReader(strings.NewReader(wire)), req)
	}
}

func framedLocationWire(wire string) locationRoundTrip {
	return func(req *http.Request) (*http.Response, error) {
		// Run the standard HTTP/1 wire transport over an in-memory connection.
		// Only this test adapter changes the request to plaintext.
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				client, peer := net.Pipe()
				go func() {
					defer peer.Close()
					if _, err := http.ReadRequest(bufio.NewReader(peer)); err == nil {
						_, _ = io.WriteString(peer, wire)
					}
				}()
				return client, nil
			},
		}
		plain := req.Clone(req.Context())
		plain.URL.Scheme = "http"
		return tr.RoundTrip(plain)
	}
}

type locationWireCase struct {
	wire, want string
	fails      bool
}

func TestMCP_LocationWireFailures(t *testing.T) {
	t.Parallel()

	const sensitive = "fixture-unknown-wire-secret"
	const prefix = "HTTP/1.1 302 Found\r\n"
	const chunked = prefix + "Transfer-Encoding: chunked\r\nTrailer: Location, X-Report\r\n\r\n3\r\nabc\r\n0\r\n"
	cases := map[string]locationWireCase{
		"invalid Location": {
			prefix + "Location: https://[broken/" + sensitive + "\r\n\r\n",
			"[invalid Location]",
			false,
		},
		"malformed field": {
			prefix + "Location //example.org/?unknown=" + sensitive + "\r\n\r\n",
			"http request failed",
			true,
		},
		"malformed trailer": {
			chunked + "Location //example.org/?unknown=" + sensitive + "\r\n\r\n",
			"http request failed", true,
		},
		"valid trailer": {
			chunked + "Location: https://example.org/?unknown=" + sensitive + "\r\nX-Report: survived\r\n\r\n",
			"abc", false,
		},
		"space before colon": {prefix + "Location : https://example.org/?unknown=" + sensitive +
			"\r\nX-Report: survived\r\n\r\n", "survived", false},
	}
	for name, tc := range cases {
		for _, structured := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/structured=%t", name, structured), func(t *testing.T) {
				t.Parallel()
				assertWireLocation(t, tc, structured, sensitive)
			})
		}
	}
}

func assertWireLocation(t *testing.T, tc locationWireCase, structured bool, sensitive string) {
	t.Helper()
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, framedLocationWire(tc.wire))
	var diagnostics string
	p := &locationProvider{advisory: func(h http.Header) { diagnostics = fmt.Sprint(h) }}
	ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
	args := requestArgsForLocation(t, locationIssuer, 0)
	reply, log, err := invokeLocation(ctx, r, args, func(ctx context.Context, args string) (string, error) {
		out, runErr := executeLocation(ctx, c, args, p, structured)
		if tc.fails && (runErr == nil || runErr.Error() != tc.want) {
			t.Fatalf("transport error = %v, want %q", runErr, tc.want)
		}
		if !tc.fails && runErr != nil {
			t.Fatalf("transport error: %v", runErr)
		}
		return out, runErr
	}, suffix)
	if err != nil || !strings.Contains(reply, tc.want) || suffix() != "" {
		t.Fatalf("reply = %q, suffix = %q, err = %v", reply, suffix(), err)
	}
	assertLocationAbsent(t, reply+log+diagnostics, sensitive, "Trailer: Location", "unknown=")
}

func TestCLI_LocationWire(t *testing.T) {
	t.Parallel()
	const start = "HTTP/1.1 302 Found\r\n"
	const badField = "Location //example.org/?unknown=fixture-wire"
	const badMIME = `malformed MIME header: missing colon: "` + badField + `"`
	const sendError = `http request failed: Get "` + locationIssuer +
		`": net/http: HTTP/1.x transport connection broken: ` + badMIME
	const chunked = start + "Transfer-Encoding: chunked\r\nTrailer: Location, X-Report\r\n\r\n1\r\nx\r\n0\r\n"
	const trailer = chunked + "Location : /trailer?unknown=fixture-wire\r\nX-Report: survived\r\n\r\n"
	for name, tc := range map[string]struct {
		wire, text, structured string
		fails                  bool
	}{
		"duplicate": {start + "Location: /first\r\nLocation: /second?unknown=fixture-wire\r\n\r\n", "/first", "/first", false},
		"invalid Location": {
			start + "Location: https://[broken/fixture-wire\r\n\r\n",
			"[invalid Location]", "[invalid Location]", false,
		},
		"trailer":         {trailer, "X-Report: survived", `"body":"x"`, false},
		"malformed field": {start + badField + "\r\n\r\n", sendError, sendError, true},
		"malformed trailer": {
			chunked + badField + "\r\n\r\n",
			"failed to read response body: " + badMIME, "transport: read response body: " + badMIME, true,
		},
	} {
		for _, scoped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/scoped=%t", name, scoped), func(t *testing.T) {
				t.Parallel()
				c := newCLILocationClient(framedLocationWire(tc.wire))
				p := new(locationProvider)
				ctx, target := t.Context(), locationIssuer
				if scoped {
					ctx = transport.WithRunRedirects(ctx)
				}
				wants := []string{tc.text, tc.structured}
				follow := scoped && tc.fails
				if follow {
					target = requireRunHandle(ctx, t, runHandleURL, p.Name())
					wants = []string{fixedLocationFailure, fixedLocationFailure}
				}
				args := requestArgsForLocation(t, target, 0)
				for form, want := range wants {
					out, err := executeLocation(ctx, c, args, p, form == 1)
					assertCLILocationWire(t, tc.fails, follow, out, want, err)
				}
			})
		}
	}
}

func assertCLILocationWire(t *testing.T, fails, follow bool, out, want string, err error) {
	t.Helper()
	if fails {
		if err == nil || err.Error() != want || (follow && errors.Unwrap(err) != nil) {
			t.Fatalf("error = %v, want %q", err, want)
		}
		return
	}
	if err != nil || !strings.Contains(out, want) {
		t.Fatalf("output = %q, err = %v, want %q", out, err, want)
	}
	assertLocationAbsent(t, out, "/second", "fixture-wire", "Trailer: Location")
}

func TestMCP_LocationReplies(t *testing.T) {
	t.Parallel()

	t.Run("eligible text and structured", testEligibleLocationReplies)
	t.Run("clipped dump", testClippedLocationReply)
	t.Run("safe forms", testSafeLocations)
	t.Run("bounded suffix", testLocationBounds)
	t.Run("wire and body errors", testLocationErrors)
	t.Run("diagnostic headers and status", testLocationDiagnostics)
	t.Run("trailer declarations", testLocationTrailerDeclarations)
	t.Run("request error", testLocationRequestError)
	t.Run("CLI responses", testCLILocation)
	t.Run("CLI structured limits", testCLIStructuredLimits)
	t.Run("dial guard", testLocationDialGuard)
}

func testCLILocation(t *testing.T) {
	t.Parallel()
	errWire := errors.New("CLI fixture failure")
	trip := locationRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == locationIssuer {
			return wireRedirect(req, locationURL)
		}
		return nil, errWire
	})
	c := transport.NewClient(transport.WithResponseTransport(func(http.RoundTripper) http.RoundTripper { return trip }))
	p := &locationProvider{eligible: eligibleLocation}
	args := requestArgsForLocation(t, locationIssuer, 0)
	for _, structured := range []bool{false, true} {
		out, err := executeLocation(t.Context(), c, args, p, structured)
		if err != nil || !strings.Contains(out, locationBase+locationHidden) {
			t.Fatalf("CLI structured=%t output = %q, err = %v", structured, out, err)
		}
		assertLocationAbsent(t, out, "?token=", "TESTFIXTURE0123456789ALPHA")
	}
	_, _, err := c.Execute(t.Context(), requestArgsForLocation(t, secondIssuer, 0), []auth.Provider{p})
	const want = `http request failed: Get "` + secondIssuer + `": CLI fixture failure`
	if !errors.Is(err, errWire) || err.Error() != want {
		t.Fatalf("CLI error = %v, want %q with original cause", err, want)
	}
}

func testCLIStructuredLimits(t *testing.T) {
	t.Parallel()
	const rawBody = `{"password":"x"}`
	errRead := errors.New("CLI fixture read failure")
	trip := locationRoundTrip(func(req *http.Request) (*http.Response, error) {
		resp, err := rawLocationWire("HTTP/1.1 200 OK\r\n\r\n" + rawBody)(req)
		if req.URL.String() == secondIssuer && err == nil {
			resp.Body = locationErrorBody{ReadCloser: resp.Body, cause: errRead}
		}
		if req.Body != nil {
			_ = req.Body.Close()
			if req.Header.Get("Content-Type") != "application/json" {
				return nil, errors.New("request body missing its JSON content type")
			}
		}
		return resp, err
	})
	c := transport.NewClient(transport.WithResponseTransport(func(http.RoundTripper) http.RoundTripper { return trip }))
	providers := []auth.Provider{new(locationProvider)}
	const aboveLimit = (10 << 20) + 1
	args := strings.TrimSuffix(requestArgsForLocation(t, locationIssuer, aboveLimit), "}") + `,"body":"{}"}`
	if _, err := c.ExecuteStructured(t.Context(), args, providers); err != nil {
		t.Fatalf("large limit with request body: %v", err)
	}
	const bodyCap = 3
	r := redact.New()
	for limit, want := range map[int]string{bodyCap: rawBody[:bodyCap], len(rawBody): r.Redact(rawBody)[:len(rawBody)]} {
		resp, err := c.ExecuteStructured(t.Context(), requestArgsForLocation(t, locationIssuer, limit), providers)
		if err != nil || !resp.Truncated || resp.Body != want {
			t.Fatalf("structured limit=%d response = %+v, err = %v, want body %q", limit, resp, err, want)
		}
	}
	_, err := c.ExecuteStructured(t.Context(), requestArgsForLocation(t, secondIssuer, 0), providers)
	if !errors.Is(err, errRead) || err.Error() != "transport: read response body: CLI fixture read failure" {
		t.Fatalf("CLI response body error = %v", err)
	}
}

func testLocationDialGuard(t *testing.T) {
	t.Parallel()
	guard := transport.DialGuardForTest("failing", []auth.Provider{new(authtest.FailingProvider)}, nil)
	if err := guard(t.Context(), "tcp", "127.0.0.1:443", nil); !errors.Is(err, auth.ErrAddrNotAuthorized) {
		t.Fatalf("dial guard = %v, want ErrAddrNotAuthorized", err)
	}
}

func testEligibleLocationReplies(t *testing.T) {
	t.Parallel()
	for _, structured := range []bool{false, true} {
		t.Run(fmt.Sprintf("structured=%t", structured), func(t *testing.T) {
			t.Parallel()
			const extra = "https://other.example/extra?unknown=extra-fixture-secret"
			r := redact.NewMCP(auth.IsSignedRedirectHost)
			c := newLocationClient(r, rawLocationWire("HTTP/1.1 302 Found\r\nLocation: "+locationURL+
				"\r\nLocation: "+extra+"\r\n\r\n"))
			var wireAudit []string
			p := &locationProvider{
				eligible: func(_ context.Context, _ authreq.View, status int, raw string) bool {
					return status == http.StatusFound && raw == locationURL
				},
				advisory: func(h http.Header) { wireAudit = h.Values("Location") },
			}
			ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
			args := requestArgsForLocation(t, locationIssuer, 0)
			reply, log, err := invokeLocation(ctx, r, args, func(ctx context.Context, args string) (string, error) {
				out, runErr := executeLocation(ctx, c, args, p, structured)
				assertLocationAbsent(t, out, locationURL, extra)
				if !strings.Contains(out, locationMarker) {
					t.Fatalf("output missing marker: %q", out)
				}
				return out, runErr
			}, suffix)
			wantSuffix := locationHeading + "1: " + locationURL + "\n"
			if err != nil || suffix() != wantSuffix || !strings.HasSuffix(reply, wantSuffix+"\n</tool_output>") ||
				strings.Count(reply, locationURL) != 1 || len(wireAudit) != 1 || wireAudit[0] != locationMarker {
				t.Fatalf("reply = %q, advisory = %v, suffix = %q, err = %v", reply, wireAudit, suffix(), err)
			}
			assertLocationAbsent(t, reply+log, extra, "extra-fixture-secret")
			assertLocationAbsent(t, log, locationURL, "TESTFIXTURE0123456789ALPHA")
		})
	}
}

func testClippedLocationReply(t *testing.T) {
	t.Parallel()
	const wire = "HTTP/1.1 302 Found\r\nTransfer-Encoding: chunked\r\n" +
		"Trailer: Location, X-Report\r\nLocation: " + locationURL + "\r\n\r\n" +
		"14\r\nabcdefghijklmnopqrst\r\n0\r\nLocation: /trailer?unknown=fixture-trailer\r\n\r\n"
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, rawLocationWire(wire))
	p := &locationProvider{eligible: func(context.Context, authreq.View, int, string) bool { return true }}
	ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
	out, err := executeLocation(ctx, c, requestArgsForLocation(t, locationIssuer, 16), p, false)
	if err != nil || !strings.Contains(out, "[Response truncated at 16 bytes]") ||
		suffix() != locationHeading+"1: "+locationURL+"\n" {
		t.Fatalf("clipped output = %q, suffix = %q, err = %v", out, suffix(), err)
	}
	assertLocationAbsent(t, out, locationURL, "fixture-trailer")
}

func testSafeLocations(t *testing.T) {
	t.Parallel()
	const other = "https://other.example:8443/a%2Fb"
	cases := map[string][2]string{
		"absolute":              {other, other},
		"relative":              {"/a%2Fb", "/a%2Fb"},
		"unlisted signing key":  {other + "?unknown=a-value#frag", other + locationHidden},
		"signed-host rejection": {locationURL + "&unexpected=fixture-query", locationBase + locationHidden},
		"userinfo":              {"https://fixture:secret@other.example:8443/a%2Fb", other + locationHidden},
		"empty query":           {"/a?", "/a" + locationHidden},
		"empty fragment":        {"/a#", "/a" + locationHidden},
		"relative query":        {"?unknown=fixture-query", "[redacted Location data]"},
		"empty Location":        {"", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := redact.NewMCP(auth.IsSignedRedirectHost)
			c := newLocationClient(r, rawLocationWire("HTTP/1.1 302 Found\r\nLocation: "+tc[0]+"\r\n\r\n"))
			ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
			p := new(locationProvider)
			result, err := c.ExecuteStructured(ctx, requestArgsForLocation(t, locationIssuer, 0), []auth.Provider{p})
			if err != nil {
				t.Fatal(err)
			}
			if got := result.Headers["Location"]; len(got) != 1 || got[0] != tc[1] || suffix() != "" {
				t.Fatalf("Location = %q, want %q, suffix = %q", got, tc[1], suffix())
			}
		})
	}
}

func testLocationBounds(t *testing.T) {
	t.Parallel()
	const maxBytes = 4096
	const maxURLs = 8
	const urlPrefix = "https://" + locationHost + "/"
	const query = "?token=TESTFIXTURE0123456789ALPHA"
	atLimit := urlPrefix + strings.Repeat("a", maxBytes-len(urlPrefix)-len(query)) + query
	oversize := atLimit + "A"
	raw := oversize
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, func(req *http.Request) (*http.Response, error) {
		return rawLocationWire("HTTP/1.1 302 Found\r\nLocation: " + raw + "\r\n\r\n")(req)
	})
	p := &locationProvider{eligible: func(context.Context, authreq.View, int, string) bool { return true }}
	ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
	args := requestArgsForLocation(t, locationIssuer, 0)
	check := func(want string) {
		t.Helper()
		result, err := c.ExecuteStructured(ctx, args, []auth.Provider{p})
		if err != nil || result.Headers["Location"][0] != want {
			t.Fatalf("bounded Location differs from expected %q: %v", want, err)
		}
	}
	check(strings.TrimSuffix(atLimit, query) + locationHidden)
	if suffix() != "" {
		t.Fatal("oversized URL entered suffix")
	}
	raw = atLimit
	check(locationMarker)
	raw = locationURL
	for i := 2; i <= maxURLs; i++ {
		check(fmt.Sprintf("cynative-location:fixture:%d:%s", i, locationHost))
	}
	check(locationBase + locationHidden)
	if got := suffix(); !strings.HasPrefix(got, locationHeading+"1: "+atLimit+"\n") ||
		strings.Count(got, locationURL) != maxURLs-1 || strings.Contains(got, "\n9:") {
		t.Fatal("suffix did not retain exactly eight eligible URLs")
	}
}

func testLocationDiagnostics(t *testing.T) {
	t.Parallel()
	const echo = locationBase + "?unknown=fixture-echo#fixture-fragment"
	const wire = "HTTP/1.1 302 Found " + echo + "\r\nLocation: " + locationURL + "\r\nX-Echo: " + echo + "\r\n\r\n"
	var gotDiagnostic string
	p := &locationProvider{
		eligible: func(context.Context, authreq.View, int, string) bool { return true },
		advisory: func(h http.Header) { gotDiagnostic = h.Get("X-Echo") },
	}
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, rawLocationWire(wire))
	result, err := c.ExecuteStructured(t.Context(), requestArgsForLocation(t, locationIssuer, 0), []auth.Provider{p})
	const want = locationBase + locationHidden
	if err != nil || result.StatusText != "302 Found "+want || result.Headers["Location"][0] != want ||
		gotDiagnostic != want {
		t.Fatalf("result = %+v, diagnostic = %q, err = %v", result, gotDiagnostic, err)
	}
}

func testLocationTrailerDeclarations(t *testing.T) {
	t.Parallel()
	for _, structured := range []bool{false, true} {
		t.Run(fmt.Sprintf("structured=%t", structured), func(t *testing.T) {
			t.Parallel()
			const wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Location, X-Report\r\n\r\n" +
				"1\r\nx\r\n0\r\nLocation : /path?unknown=fixture-trailer\r\nX-Report: survived\r\n\r\n"
			r := redact.NewMCP(auth.IsSignedRedirectHost)
			c := newLocationClient(r, func(req *http.Request) (*http.Response, error) {
				resp, err := rawLocationWire(wire)(req)
				if err == nil {
					resp.Header.Add("Trailer", "location, X-Report")
					resp.Header.Add("Trailer ", "Location")
				}
				return resp, err
			})
			out, err := executeLocation(t.Context(), c, requestArgsForLocation(t, locationIssuer, 0),
				new(locationProvider), structured)
			if err != nil || !strings.Contains(out, "X-Report") || (!structured && !strings.Contains(out, "survived")) {
				t.Fatalf("output = %q, err = %v", out, err)
			}
			assertLocationAbsent(t, out, "Location", "location", "fixture-trailer")
		})
	}
}

func testLocationRequestError(t *testing.T) {
	t.Parallel()
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	sends := 0
	c := newLocationClient(r, func(*http.Request) (*http.Response, error) {
		sends++
		return nil, errors.New("invalid request reached the transport")
	})
	const badPath = "https://" + locationHost + "/bad%zz"
	args := requestArgsForLocation(t, badPath+"?unknown=fixture-request#fixture-fragment", 0)
	_, err := executeLocation(t.Context(), c, args, new(locationProvider), false)
	const want = `failed to create http request: parse "` + badPath + locationHidden + `": invalid URL escape "%zz"`
	if sends != 0 || err == nil || err.Error() != want || errors.Unwrap(err) != nil {
		t.Fatalf("request error = %v, want %q without raw cause, sends = %d", err, want, sends)
	}
	assertLocationAbsent(t, err.Error(), "fixture-request", "fixture-fragment")
}

func assertLocationAbsent(t *testing.T, out string, forbidden ...string) {
	t.Helper()
	for _, value := range forbidden {
		if strings.Contains(out, value) {
			t.Fatalf("output contains forbidden fixture %q: %q", value, out)
		}
	}
}

type privateLocationAlertError struct{}

func (privateLocationAlertError) Error() string { return "private TLS alert: " + locationURL }

func testLocationErrors(t *testing.T) {
	t.Parallel()

	const generic = "http request failed"
	const tlsFailed = "http request TLS failed"
	const dialBlocked = "http request blocked by dial guard"
	errOpaque := errors.New(locationURL)
	cases := map[string]struct {
		cause error
		want  string
	}{
		"address guard":       {auth.ErrAddrNotAuthorized, dialBlocked},
		"proxy guard":         {auth.ErrProxyDialMismatch, dialBlocked},
		"alert":               {tls.AlertError(40), tlsFailed},
		"record":              {tls.RecordHeaderError{Msg: locationURL}, tlsFailed},
		"verification":        {&tls.CertificateVerificationError{Err: errOpaque}, tlsFailed},
		"unknown authority":   {x509.UnknownAuthorityError{}, tlsFailed},
		"hostname":            {x509.HostnameError{Certificate: &x509.Certificate{}}, tlsFailed},
		"invalid certificate": {x509.CertificateInvalidError{Cert: &x509.Certificate{}}, tlsFailed},
		"ECH rejection":       {&tls.ECHRejectionError{}, tlsFailed},
		"timeout":             {context.DeadlineExceeded, "http request timed out"},
		"cancellation":        {context.Canceled, generic},
		"other":               {errOpaque, generic},
		"private alert":       {&net.OpError{Op: "remote error", Err: privateLocationAlertError{}}, generic},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, readErr := range []bool{false, true} {
				for _, structured := range []bool{false, true} {
					assertLocationError(t, tc.cause, tc.want, readErr, structured)
				}
			}
		})
	}
}

func assertLocationError(t *testing.T, cause error, want string, readErr, structured bool) {
	t.Helper()
	errWire := errors.New("unexpected replacement transport invocation")
	injected := fmt.Errorf("fixture detail %s: %w", locationURL, cause)
	sends := 0
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, func(req *http.Request) (*http.Response, error) {
		sends++
		if !readErr {
			return nil, injected
		}
		resp, err := rawLocationWire("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")(req)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errWire, err)
		}
		resp.Body = locationErrorBody{ReadCloser: resp.Body, cause: injected}
		return resp, nil
	})
	p := new(locationProvider)
	_, got := executeLocation(t.Context(), c, requestArgsForLocation(t, locationIssuer, 0), p, structured)
	if sends != 1 || got == nil || got.Error() != want || errors.Is(got, cause) || errors.Is(got, errWire) ||
		errors.Unwrap(got) != nil {
		t.Fatalf("body error=%t structured=%t sends=%d: got %v, want exactly %q without a cause",
			readErr, structured, sends, got, want)
	}
}

type locationErrorBody struct {
	io.ReadCloser

	cause error
}

func (b locationErrorBody) Read([]byte) (int, error) { return 0, b.cause }

const (
	secondIssuer = "https://api.github.com/repos/example/project/zipball/edge"
	graphIssuer  = "https://api.github.com/repos/example/project/zipball/graphql"
	graphTarget  = "https://" + locationHost + "/graphql?token=TESTFIXTURE0123456789ALPHA"
	secondTarget = locationBase + "?token=TESTFIXTURE0123456789OMEGA"
)

func TestMCP_LocationFollow(t *testing.T) {
	t.Parallel()
	t.Run("concurrent calls", testConcurrentLocationFollow)
	t.Run("scope and gate denials", testLocationFollowDenials)
	t.Run("later audit arguments", testLocationLaterAudit)
}

func testConcurrentLocationFollow(t *testing.T) {
	t.Parallel()
	var proofs sync.Map
	p := &locationProvider{
		authorize: func(ctx context.Context, v authreq.View, args authreq.ProviderArgs) error {
			if v.Hostname == locationHost {
				return checkLocationFollowBlock(v, args)
			}
			proofs.Store(ctx, v.EscapedPath)
			return nil
		},
		eligible: func(ctx context.Context, v authreq.View, status int, _ string) bool {
			path, ok := proofs.Load(ctx)
			return ok && path == v.EscapedPath && status == http.StatusFound
		},
	}
	firstOnWire := make(chan struct{})
	secondOnWire := make(chan struct{})
	allowSecond := make(chan struct{})
	releaseSecond := sync.OnceFunc(func() { close(allowSecond) })
	defer releaseSecond()
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	c := newLocationClient(r, func(req *http.Request) (*http.Response, error) {
		switch req.URL.String() {
		case locationIssuer:
			close(firstOnWire)
			<-secondOnWire
			return wireRedirect(req, locationURL)
		case secondIssuer:
			close(secondOnWire)
			<-allowSecond
			return wireRedirect(req, secondTarget)
		case locationURL:
			releaseSecond()
			return rawLocationWire("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nfollowed")(req)
		default:
			return nil, errors.New("unexpected request URL")
		}
	})
	ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
	first := startLocationRequest(ctx, t, c, p, locationIssuer)
	<-firstOnWire
	second := startLocationRequest(ctx, t, c, p, secondIssuer)
	assertLocationResult(t, <-first, locationMarker)
	follow := `{"url":"` + locationMarker + `","auth_provider":"loopback","loopback_auth":{"check":"preserved"}}`
	reply, log, err := invokeLocation(ctx, r, follow, func(ctx context.Context, args string) (string, error) {
		return executeLocation(ctx, c, args, p, true)
	}, nil)
	if err != nil || !strings.Contains(reply, "followed") || !strings.Contains(log, `"url":"`+locationMarker+`"`) {
		t.Fatalf("follow reply = %q, audit = %s, err = %v", reply, log, err)
	}
	assertLocationAbsent(t, reply+log, locationURL, secondTarget)
	assertLocationResult(t, <-second, "cynative-location:fixture:2:"+locationHost)
	if want := locationHeading + "1: " + locationURL + "\n2: " + secondTarget + "\n"; suffix() != want {
		t.Fatalf("suffix = %q, want %q", suffix(), want)
	}
}

func checkLocationFollowBlock(v authreq.View, args authreq.ProviderArgs) error {
	type block struct {
		Check string `json:"check"`
	}
	got, err := authreq.Parse[block](args)
	if err != nil || got == nil || got.Check != "preserved" || v.RawQuery != "token=TESTFIXTURE0123456789ALPHA" {
		return errors.New("resolved request or provider block changed before authorization")
	}
	return nil
}

func wireRedirect(req *http.Request, location string) (*http.Response, error) {
	return rawLocationWire("HTTP/1.1 302 Found\r\nLocation: " + location + "\r\n\r\n")(req)
}

type locationResult struct {
	resp *transport.Response
	err  error
}

func startLocationRequest(
	ctx context.Context, t *testing.T, c *transport.Client, p auth.Provider, target string,
) <-chan locationResult {
	t.Helper()
	args := requestArgsForLocation(t, target, 0)
	ch := make(chan locationResult, 1)
	go func() {
		resp, err := c.ExecuteStructured(ctx, args, []auth.Provider{p})
		ch <- locationResult{resp: resp, err: err}
	}()
	return ch
}

func assertLocationResult(t *testing.T, result locationResult, want string) {
	t.Helper()
	if result.err != nil || result.resp.Headers["Location"][0] != want {
		t.Fatalf("result = %+v, error = %v, want Location %q", result.resp, result.err, want)
	}
}

func testLocationFollowDenials(t *testing.T) {
	t.Parallel()
	p := &locationProvider{
		authorize: func(_ context.Context, v authreq.View, _ authreq.ProviderArgs) error {
			if githubauth.IsGraphQLEndpoint(v.EscapedPath) {
				return githubauth.ErrGraphQLUnsupported
			}
			return nil
		},
		eligible: func(context.Context, authreq.View, int, string) bool { return true },
	}
	sends := 0
	c := newLocationClient(redact.NewMCP(auth.IsSignedRedirectHost), func(req *http.Request) (*http.Response, error) {
		sends++
		if req.URL.String() == graphIssuer {
			return wireRedirect(req, graphTarget)
		}
		return nil, errors.New("follow should have been denied")
	})
	ctx, _ := transport.WithRedirects(t.Context(), "fixture")
	other, _ := transport.WithRedirects(t.Context(), "different-call")
	resp, err := c.ExecuteStructured(ctx, requestArgsForLocation(t, graphIssuer, 0), []auth.Provider{p})
	assertLocationResult(t, locationResult{resp: resp, err: err}, locationMarker)
	for _, tc := range []struct {
		ctx context.Context
		url string
	}{
		{ctx, locationMarker + ".forged"}, {other, locationMarker}, {t.Context(), locationMarker},
	} {
		_, _, denyErr := c.Execute(tc.ctx, requestArgsForLocation(t, tc.url, 0), []auth.Provider{p})
		if denyErr == nil || denyErr.Error() != `http_request requires an https URL, got scheme "cynative-location"` {
			t.Fatalf("unissued marker error = %v", denyErr)
		}
	}
	_, err = c.ExecuteStructured(ctx, requestArgsForLocation(t, locationMarker, 0), []auth.Provider{p})
	if !errors.Is(err, githubauth.ErrGraphQLUnsupported) || sends != 1 {
		t.Fatalf("denied follow error = %v, total sends = %d", err, sends)
	}
	assertLocationAbsent(t, err.Error(), graphTarget, "TESTFIXTURE0123456789ALPHA")
}

func testLocationLaterAudit(t *testing.T) {
	t.Parallel()
	const raw = locationBase + "?unknown=unique-audit-fixture#unique-fragment-fixture"
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	args := requestArgsForLocation(t, raw, 0)
	reply, log, err := invokeLocation(t.Context(), r, args, func(_ context.Context, got string) (string, error) {
		if got != args {
			t.Fatal("tool did not receive original arguments")
		}
		return raw, nil
	}, nil)
	const want = locationBase + locationHidden
	const wantReply = "<tool_output tool=\"http_request\">\n" + want + "\n</tool_output>"
	const wantArguments = `{"method":"GET","url":"` + want + `","auth_provider":"loopback"}`
	if err != nil || reply != wantReply {
		t.Fatalf("later-call reply = %q, want %q, err = %v", reply, wantReply, err)
	}
	dec := json.NewDecoder(strings.NewReader(log))
	for _, phase := range []string{audit.PhaseAttempt, audit.PhaseResult} {
		var rec audit.Record
		decodeErr := dec.Decode(&rec)
		if decodeErr != nil || rec.Phase != phase || string(rec.Arguments) != wantArguments {
			t.Fatalf("audit %s = (%q, %q), want (%q, %q), decode error = %v",
				phase, rec.Phase, rec.Arguments, phase, wantArguments, decodeErr)
		}
	}
	assertLocationAbsent(t, reply+log, "unique-audit-fixture", "unique-fragment-fixture")
}

func TestCorpusStructuredLimits(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusStructuredLimits", func(t *testing.T, n *corpustest.Named) {
		// The cap equals the input in the cut case: the raw body fits and only redaction pushes it over.
		limit, wantBody, truncated := 0, `{"note":"ok#521","password":"[REDACTED:credential-field]"}`, false
		switch n.Row + "/" + n.Name {
		case "json-cut-body/grows-after-redaction":
			limit, wantBody, truncated = len(n.Input), `{"note":"ok#521","password":"[REDACTED`, true
		case "b-structured-header/default":
		default:
			t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)
		}
		c := newCLILocationClient(rawLocationWire("HTTP/1.1 200 OK\r\nX-Echo: " + n.Input + "\r\n\r\n" + n.Input))
		args := requestArgsForLocation(t, locationIssuer, limit)
		resp, err := c.ExecuteStructured(t.Context(), args, []auth.Provider{new(locationProvider)})
		if err != nil {
			t.Fatal(err)
		}
		echo := http.Header(resp.Headers).Get("X-Echo")
		if resp.Body != wantBody || resp.Truncated != truncated || !strings.Contains(echo, n.Keep[0]) {
			t.Fatalf("response = %+v, err = %v, want body %q truncated %t", resp, err, wantBody, truncated)
		}
		assertLocationAbsent(t, resp.Body+echo, n.Plants...)
		if again := redact.New().Redact(echo); again != echo {
			t.Fatalf("second pass changed the header: %q", again)
		}
	})
}

func TestCorpusHandles(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusHandles", func(t *testing.T, n *corpustest.Named) {
		p := &locationProvider{eligible: eligibleLocation}
		trip := rawLocationWire("HTTP/1.1 302 Found\r\nLocation: " + n.Input + "\r\n\r\n")
		switch n.Row + "/" + n.Name {
		case "b-d10-handles/cli":
			ctx := transport.WithRunRedirects(t.Context())
			for _, structured := range []bool{false, true} {
				out := cliLocation(ctx, t, newCLILocationClient(trip), p, structured)
				assertLocationAbsent(t, out, n.Plants...)
				if !strings.HasPrefix(out, transport.HandlePrefix) || redact.New().Redact(out) != out {
					t.Fatalf("handle = %q", out)
				}
			}
		case "b-d10-handles/mcp":
			r := redact.NewMCP(auth.IsSignedRedirectHost)
			ctx, suffix := transport.WithRedirects(t.Context(), "fixture")
			args := requestArgsForLocation(t, locationIssuer, 0)
			reply, _, err := invokeLocation(ctx, r, args, func(ctx context.Context, args string) (string, error) {
				return executeLocation(ctx, newLocationClient(r, trip), args, p, false)
			}, suffix)
			rest := strings.Replace(reply, n.Input, "", 1)
			decoded, _ := url.QueryUnescape(rest)
			if err != nil || strings.Count(reply, n.Input) != 1 || !strings.HasSuffix(reply, "\n</tool_output>") {
				t.Fatalf("reply = %q, err = %v", reply, err)
			}
			assertLocationAbsent(t, rest+decoded, n.Plants...)
		default:
			t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)
		}
	})
}

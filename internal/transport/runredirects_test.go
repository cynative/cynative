package transport_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/transport"
)

const (
	runHandleHost     = "objects.githubusercontent.com"
	runHandleURL      = "https://" + runHandleHost + "/download"
	runHandleProvider = "github"
)

func TestRunHandles_Syntax(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	first := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	pattern := regexp.MustCompile(`^cynative-location:[a-z2-7]{26}:1:objects\.githubusercontent\.com$`)
	if !pattern.MatchString(first) {
		t.Fatalf("first handle = %q, want a match for %s", first, pattern)
	}
	second := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	const secondIndex = 2
	if got := runHandleIndex(t, second); got != secondIndex {
		t.Fatalf("second handle index = %d, want %d", got, secondIndex)
	}
}

func TestRunHandles_SurviveRedaction(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	handle := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	r := redact.NewSignedText(auth.IsSignedRedirectHost)
	if got := r.Redact(handle); got != handle {
		t.Fatalf("Redact(%q) = %q, want unchanged", handle, got)
	}
	h := http.Header{"Location": {handle}}
	r.RedactHeader(h)
	if got := h.Get("Location"); got != handle {
		t.Fatalf("RedactHeader Location = %q, want %q", got, handle)
	}
}

func TestRunHandles_EvictOldest(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const mintCount = 66
	var handles, urls [mintCount]string
	for i := range handles {
		urls[i] = fmt.Sprintf("%s?download=%d&file=a%%2Fb", runHandleURL, i+1)
		handles[i] = requireRunHandle(ctx, t, urls[i], runHandleProvider)
	}
	for _, index := range []int{1, 2} {
		if _, ok := transport.LookupRunHandle(ctx, handles[index-1], runHandleProvider); ok {
			t.Errorf("evicted handle %d resolved", index)
		}
	}
	for _, index := range []int{3, 4, 65, 66} {
		got, ok := transport.LookupRunHandle(ctx, handles[index-1], runHandleProvider)
		if !ok || got != urls[index-1] {
			t.Errorf("handle %d resolved to (%q, %t), want (%q, true)", index, got, ok, urls[index-1])
		}
	}
	next := requireRunHandle(ctx, t, runHandleURL, runHandleProvider)
	if got := runHandleIndex(t, next); got != mintCount+1 {
		t.Fatalf("next handle index = %d, want %d", got, mintCount+1)
	}
}

func TestRunHandles_ProviderBinding(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	for _, providers := range [][2]string{{"GitHub", "github"}, {"github", "GITHUB"}} {
		handle := requireRunHandle(ctx, t, runHandleURL, providers[0])
		if got, ok := transport.LookupRunHandle(ctx, handle, providers[1]); !ok || got != runHandleURL {
			t.Errorf("handle minted for %q resolved for %q to (%q, %t)", providers[0], providers[1], got, ok)
		}
		if _, ok := transport.LookupRunHandle(ctx, handle, "gitlab"); ok {
			t.Errorf("handle minted for %q resolved for gitlab", providers[0])
		}
	}
}

func TestRunHandles_SizeLimit(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const maxURLBytes = 4096
	const padding = "é"
	atLimit := runHandleURL + strings.Repeat(padding, (maxURLBytes-len(runHandleURL))/len(padding))
	if len(atLimit) != maxURLBytes {
		t.Fatalf("URL fixture is %d bytes, want %d", len(atLimit), maxURLBytes)
	}
	requireRunHandle(ctx, t, atLimit, runHandleProvider)
	if _, ok := transport.MintRunHandle(ctx, runHandleHost, atLimit+"x", runHandleProvider); ok {
		t.Fatalf("minted a URL of %d bytes", maxURLBytes+1)
	}
}

func TestRunHandles_ScopesAreIsolated(t *testing.T) {
	t.Parallel()
	scopeA := transport.WithRunRedirects(t.Context())
	scopeB := transport.WithRunRedirects(t.Context())
	handleA := requireRunHandle(scopeA, t, runHandleURL, runHandleProvider)
	const urlB = runHandleURL + "?scope=b"
	handleB := requireRunHandle(scopeB, t, urlB, runHandleProvider)
	if indexA, indexB := runHandleIndex(t, handleA), runHandleIndex(t, handleB); indexA != 1 || indexB != 1 {
		t.Fatalf("first indexes in scopes A and B = %d and %d, want 1 and 1", indexA, indexB)
	}
	if handleA == handleB {
		t.Fatalf("both scopes minted %q", handleA)
	}
	if _, ok := transport.LookupRunHandle(scopeB, handleA, runHandleProvider); ok {
		t.Error("scope B resolved a handle from scope A")
	}
	if got, ok := transport.LookupRunHandle(scopeB, handleB, runHandleProvider); !ok || got != urlB {
		t.Fatalf("scope B resolved its handle to (%q, %t), want (%q, true)", got, ok, urlB)
	}
}

func TestRunHandles_ConcurrentMints(t *testing.T) {
	t.Parallel()
	ctx := transport.WithRunRedirects(t.Context())
	const mintCount, liveCount = 200, 64
	var handles [mintCount]string
	var workers sync.WaitGroup
	start := make(chan struct{})
	for i := range handles {
		workers.Go(func() {
			<-start
			target := runHandleURL + "?item=" + strconv.Itoa(i)
			handle, ok := transport.MintRunHandle(ctx, runHandleHost, target, runHandleProvider)
			if !ok {
				t.Errorf("mint %d failed", i)
			}
			// Other writers may already have evicted this entry.
			if got, live := transport.LookupRunHandle(ctx, handle, runHandleProvider); live && got != target {
				t.Errorf("handle %q read %q, want %q", handle, got, target)
			}
			handles[i] = handle
		})
	}
	close(start)
	workers.Wait()

	seen := make(map[int]bool, mintCount)
	resolved := 0
	for _, handle := range handles {
		index := runHandleIndex(t, handle)
		if index < 1 || index > mintCount || seen[index] {
			t.Fatalf("duplicate or out-of-range handle index %d", index)
		}
		seen[index] = true
		_, ok := transport.LookupRunHandle(ctx, handle, runHandleProvider)
		if ok {
			resolved++
		}
		if want := index > mintCount-liveCount; ok != want {
			t.Errorf("handle %d resolved = %t, want %t", index, ok, want)
		}
	}
	if resolved != liveCount {
		t.Fatalf("resolved %d handles, want %d", resolved, liveCount)
	}
}

func TestRunHandles_NoScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if _, ok := transport.MintRunHandle(ctx, runHandleHost, runHandleURL, runHandleProvider); ok {
		t.Error("mint succeeded without a run scope")
	}
	const handle = "cynative-location:ABCDEFGHIJKLMNOPQRSTUVWXYZ:1:" + runHandleHost
	if _, ok := transport.LookupRunHandle(ctx, handle, runHandleProvider); ok {
		t.Error("lookup succeeded without a run scope")
	}
}

func requireRunHandle(ctx context.Context, t *testing.T, exactURL, provider string) string {
	t.Helper()
	handle, ok := transport.MintRunHandle(ctx, runHandleHost, exactURL, provider)
	if !ok {
		t.Fatalf("mint failed for %q with a %d-byte URL", provider, len(exactURL))
	}
	return handle
}

func runHandleIndex(t *testing.T, handle string) int {
	t.Helper()
	const fieldCount = 4
	parts := strings.SplitN(handle, ":", fieldCount)
	if len(parts) != fieldCount {
		t.Fatalf("handle %q has %d fields, want %d", handle, len(parts), fieldCount)
	}
	index, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatalf("handle %q: %v", handle, err)
	}
	return index
}

const (
	wantUnknownHandle = "http_request: redirect handle is unknown, expired or bound to another connector; " +
		"request the original URL again to get a new handle"
	wantFollowRefused    = "http_request: redirect follow refused before sending"
	wantHTTPS            = `http_request requires an https URL, got scheme "cynative-location"`
	fixedLocationFailure = "http request failed"
)

func newCLILocationClient(trip locationRoundTrip, opts ...transport.Option) *transport.Client {
	return transport.NewClient(append(opts, transport.WithResponseTransport(
		func(http.RoundTripper) http.RoundTripper { return trip },
	))...)
}

func eligibleLocation(_ context.Context, _ authreq.View, status int, _ string) bool {
	return status == http.StatusFound
}

func cliLocation(ctx context.Context, t *testing.T, c *transport.Client, p auth.Provider, structured bool) string {
	t.Helper()
	out, err := executeLocation(ctx, c, requestArgsForLocation(t, locationIssuer, 0), p, structured)
	if err != nil {
		t.Fatal(err)
	}
	assertLocationAbsent(t, out, "?token=", "TESTFIXTURE0123456789ALPHA", "?sig=", "TESTSIG")
	pattern := regexp.MustCompile(transport.HandlePrefix + `[^"\r\n ]+`)
	return pattern.FindString(out)
}

func TestCLI_HandleFollowPermitted(t *testing.T) {
	t.Parallel()
	for _, structured := range []bool{false, true} {
		t.Run(fmt.Sprintf("structured=%t", structured), func(t *testing.T) {
			t.Parallel()
			ctx := transport.WithRunRedirects(t.Context())
			var sent []string
			c := newCLILocationClient(func(req *http.Request) (*http.Response, error) {
				sent = append(sent, req.URL.String())
				if req.URL.String() == locationIssuer {
					return wireRedirect(req, locationURL)
				}
				return rawLocationWire("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")(req)
			})
			p := &locationProvider{eligible: eligibleLocation}
			handle := cliLocation(ctx, t, c, p, structured)
			p.calls = new(locationCalls)
			_, err := executeLocation(ctx, c, requestArgsForLocation(t, handle, 0), p, structured)
			if err != nil || !slices.Equal(sent, []string{locationIssuer, locationURL}) {
				t.Fatalf("requests = %q, err = %v", sent, err)
			}
			assertLocationCalls(t, p.calls, locationCalls{host: locationHost, hostChecks: 1, actions: 1, injections: 1})
		})
	}
}

func TestCLI_HandleFollowDeniedByHostGate(t *testing.T) {
	t.Parallel()
	const host = "fixtureaccount7.blob.core.windows.net"
	p := &locationProvider{hosts: func(h string) bool { return !strings.HasSuffix(h, ".blob.core.windows.net") }}
	testCLIHandleDenial(t, p, "https://"+host+"/actions-results/x?sig=TESTSIG", host, 0, audit.ReasonRefused)
}

func TestCLI_HandleFollowPortDenied(t *testing.T) {
	t.Parallel()
	p := &locationProvider{authorize: func(_ context.Context, v authreq.View, _ authreq.ProviderArgs) error {
		if v.Port == "8443" {
			return errors.New("non-standard download port")
		}
		return nil
	}}
	testCLIHandleDenial(
		t,
		p,
		"https://"+locationHost+":8443/download?sig=TESTSIG",
		locationHost,
		1,
		audit.ReasonGateDenied,
	)
}

func TestCLI_HandleFollowActionDenied(t *testing.T) {
	t.Parallel()
	const path = "/unmatched"
	p := &locationProvider{
		authorize: func(_ context.Context, v authreq.View, _ authreq.ProviderArgs) error {
			if v.EscapedPath == path {
				return &authreq.UnmatchedRequestError{Err: errors.New("fixture operation not found")}
			}
			return nil
		},
	}
	testCLIHandleDenial(t, p, "https://api.github.com"+path, "api.github.com", 1, audit.ReasonGateDenied)
}

func testCLIHandleDenial(t *testing.T, p *locationProvider, target, host string, actions int, reason audit.Reason) {
	t.Helper()
	sends := 0
	c := newCLILocationClient(func(req *http.Request) (*http.Response, error) {
		sends++
		return wireRedirect(req, target)
	})
	p.eligible = eligibleLocation
	ctx, result := audit.WithResult(transport.WithRunRedirects(t.Context()))
	handle := cliLocation(ctx, t, c, p, true)
	p.calls = new(locationCalls)
	_, err := executeLocation(ctx, c, requestArgsForLocation(t, handle, 0), p, true)
	if !errors.Is(err, transport.ErrRedirectFollowRefused) || err.Error() != wantFollowRefused ||
		result.Facts().Reason != reason || sends != 1 {
		t.Fatalf("error = %v, facts = %+v, sends = %d", err, result.Facts(), sends)
	}
	assertLocationCalls(t, p.calls, locationCalls{host: host, hostChecks: 1, actions: actions})
}

func assertLocationCalls(t *testing.T, got *locationCalls, want locationCalls) {
	t.Helper()
	if *got != want {
		t.Fatalf("calls = %+v, want %+v", *got, want)
	}
}

func TestCLI_UnknownHandle(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"wrong nonce", "edited host", "unknown index", "evicted", "other connector", "no scope", "MCP marker"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var calls locationCalls
			p := &locationProvider{calls: &calls}
			other := &locationProvider{calls: &calls}
			other.ProviderName = "other"
			providers := []auth.Provider{p, other}
			scope := transport.WithRunRedirects(t.Context())
			handle := requireRunHandle(scope, t, locationURL, p.Name())
			switch name {
			case "wrong nonce":
				handle = strings.Replace(handle, transport.HandlePrefix, transport.HandlePrefix+"x", 1)
			case "edited host":
				handle = strings.Replace(handle, runHandleHost, "example.com", 1)
			case "unknown index":
				handle = strings.Replace(handle, ":1:", ":2:", 1)
			case "evicted":
				const newerHandles = 64
				for range newerHandles {
					requireRunHandle(scope, t, locationURL, p.Name())
				}
			case "other connector":
				p = other
			case "no scope":
				scope = t.Context()
			case "MCP marker":
				scope, _ = transport.WithRedirects(scope, "fixture")
				handle = locationMarker
			}
			ctx, result := audit.WithResult(scope)
			sends := 0
			c := newCLILocationClient(func(*http.Request) (*http.Response, error) {
				sends++
				return nil, errors.New("unknown handle reached wire")
			})
			args := strings.Replace(requestArgsForLocation(t, handle, 0), `"loopback"`, fmt.Sprintf("%q", p.Name()), 1)
			_, err := c.ExecuteStructured(ctx, args, providers)
			if sends != 0 || !errors.Is(err, transport.ErrRedirectHandle) || err.Error() != wantUnknownHandle ||
				errors.Unwrap(err) != nil || result.Facts().Reason != audit.ReasonRefused {
				t.Fatalf("error = %v, facts = %+v, sends = %d", err, result.Facts(), sends)
			}
			assertLocationCalls(t, &calls, locationCalls{})
		})
	}
}

func TestClient_HandleTablesBySurface(t *testing.T) {
	t.Parallel()
	ctx, suffix := transport.WithRedirects(transport.WithRunRedirects(t.Context()), "fixture")
	p := &locationProvider{eligible: eligibleLocation}
	trip := rawLocationWire("HTTP/1.1 302 Found\r\nLocation: " + locationURL + "\r\n\r\n")
	handle := cliLocation(ctx, t, newCLILocationClient(trip), p, true)
	if got, ok := transport.LookupRunHandle(ctx, handle, p.Name()); !ok || got != locationURL || suffix() != "" {
		t.Fatalf("CLI Location %q did not resolve in its own table, MCP suffix = %q", handle, suffix())
	}
	mcp := newLocationClient(redact.NewMCP(auth.IsSignedRedirectHost), trip)
	marker := cliLocation(ctx, t, mcp, p, true)
	if _, ok := transport.LookupRunHandle(ctx, marker, p.Name()); ok ||
		marker != locationMarker || suffix() != locationHeading+"1: "+locationURL+"\n" {
		t.Fatalf("MCP Location = %q, suffix = %q, CLI lookup succeeded = %t", marker, suffix(), ok)
	}
	_, err := executeLocation(ctx, mcp, requestArgsForLocation(t, handle, 0), p, false)
	if err == nil || err.Error() != wantHTTPS {
		t.Fatalf("MCP follow of CLI handle = %v, want %q", err, wantHTTPS)
	}
	_, err = executeLocation(ctx, newCLILocationClient(trip), requestArgsForLocation(t, marker, 0), p, false)
	if !errors.Is(err, transport.ErrRedirectHandle) {
		t.Fatalf("CLI follow of a live MCP marker = %v", err)
	}
}

func TestCLI_LocationOn200(t *testing.T) {
	t.Parallel()
	c := newCLILocationClient(rawLocationWire("HTTP/1.1 200 OK\r\nLocation: " + locationURL + "\r\n\r\n"))
	p := &locationProvider{eligible: eligibleLocation}
	ctx := transport.WithRunRedirects(t.Context())
	resp, err := c.ExecuteStructured(ctx, requestArgsForLocation(t, locationIssuer, 0), []auth.Provider{p})
	assertLocationResult(t, locationResult{resp: resp, err: err}, locationBase+locationHidden)
}

type followErrorCase struct {
	cause  error
	want   string
	reason audit.Reason
}

func TestCLI_FollowSendErrorIsFixed(t *testing.T) {
	t.Parallel()
	const handshakeFailure = 40
	testCLIFollowErrors(t, false, map[string]followErrorCase{
		"dial guard": {auth.ErrAddrNotAuthorized, "http request blocked by dial guard", audit.ReasonRefused},
		"TLS":        {tls.AlertError(handshakeFailure), "http request TLS failed", audit.ReasonTransportError},
		"timeout":    {context.DeadlineExceeded, "http request timed out", audit.ReasonCancelled},
		"plain":      {errors.New("fixture send failed"), fixedLocationFailure, audit.ReasonTransportError},
	})
}

func TestCLI_FollowReadErrorIsFixed(t *testing.T) {
	t.Parallel()
	testCLIFollowErrors(t, true, map[string]followErrorCase{
		"deadline": {context.DeadlineExceeded, "http request timed out", audit.ReasonCancelled},
		"plain":    {errors.New("fixture read failed"), fixedLocationFailure, audit.ReasonTransportError},
	})
}

func testCLIFollowErrors(t *testing.T, read bool, cases map[string]followErrorCase) {
	t.Helper()
	const bare, signed = "ghs_PLANTEDbare000", "sig%3DPLANTEDSIG"
	for name, tc := range cases {
		for _, structured := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/structured=%t", name, structured), func(t *testing.T) {
				t.Parallel()
				cause := fmt.Errorf("%s %s: %w", bare, signed, tc.cause)
				c := newCLILocationClient(func(*http.Request) (*http.Response, error) {
					if !read {
						return nil, cause
					}
					body := locationErrorBody{ReadCloser: http.NoBody, cause: cause}
					return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
				})
				ctx, result := audit.WithResult(transport.WithRunRedirects(t.Context()))
				p := new(locationProvider)
				handle := requireRunHandle(ctx, t, locationURL, p.Name())
				_, err := executeLocation(ctx, c, requestArgsForLocation(t, handle, 0), p, structured)
				if err == nil || err.Error() != tc.want || errors.Unwrap(err) != nil ||
					errors.Is(err, cause) || errors.Is(err, tc.cause) || result.Facts().Reason != tc.reason {
					t.Fatalf("error = %v, facts = %+v, want %q with reason %q and no cause",
						err, result.Facts(), tc.want, tc.reason)
				}
				assertLocationAbsent(t, err.Error(), bare, signed)
			})
		}
	}
}

func TestCLI_FreshRedirectProofPerRequest(t *testing.T) {
	t.Parallel()
	type sequenceKey struct{}
	var sequence int
	proofs := make(map[any]bool)
	c := newCLILocationClient(rawLocationWire("HTTP/1.1 302 Found\r\nLocation: "+locationURL+"\r\n\r\n"),
		transport.WithRedirectCheckFunc(func(ctx context.Context) context.Context {
			sequence++
			return context.WithValue(auth.WithRedirectCheck(ctx), sequenceKey{}, sequence)
		}))
	p := &locationProvider{
		authorize: func(ctx context.Context, _ authreq.View, _ authreq.ProviderArgs) error {
			if key := ctx.Value(sequenceKey{}); key == 1 {
				proofs[key] = true
			}
			return nil
		},
		eligible: func(ctx context.Context, _ authreq.View, _ int, _ string) bool {
			return proofs[ctx.Value(sequenceKey{})]
		},
	}
	ctx := transport.WithRunRedirects(t.Context())
	handle := cliLocation(ctx, t, c, p, true)
	if _, ok := transport.LookupRunHandle(ctx, handle, p.Name()); !ok {
		t.Errorf("first Location %q was not a live handle", handle)
	}
	resp, err := c.ExecuteStructured(ctx, requestArgsForLocation(t, locationIssuer, 0), []auth.Provider{p})
	assertLocationResult(t, locationResult{resp: resp, err: err}, locationBase+locationHidden)
	if sequence != 2 {
		t.Fatalf("redirect check ran %d times, want 2", sequence)
	}
}

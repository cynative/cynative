package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/redact"
)

const (
	maxSignedURLs     = 8
	maxSignedURLBytes = 4096
	maxRunHandles     = 64
	locationHeader    = "Location"
	trailerHeader     = "Trailer"
)

// HandlePrefix starts both run-scoped handles and MCP markers.
const HandlePrefix = "cynative-location:"

// ErrRedirectHandle indicates that a run-scoped handle cannot be resolved for the connector.
var ErrRedirectHandle = errors.New("http_request: redirect handle is unknown, expired or bound to another connector; " +
	"request the original URL again to get a new handle")

// WithMCPResponses enables MCP Location handling and uses the [redact.NewMCP]
// redactor supplied by the caller.
func WithMCPResponses(r *redact.Redactor) Option {
	return func(c *Client) {
		c.mcpResponses = true
		c.redactor = r
	}
}

type redirectKey struct{}

type redirectState struct {
	mu      sync.Mutex
	nonce   string
	markers map[string]string
	urls    []string
}

// WithRedirects creates the redirect state for one invocation and its inner calls.
// The caller supplies a URL-safe, invocation-unique nonce and passes the suffix
// builder to toolcall.Invocation.ReplySuffix, which keeps it out of the audit.
func WithRedirects(ctx context.Context, nonce string) (context.Context, func() string) {
	state := &redirectState{nonce: nonce, markers: make(map[string]string)}
	return context.WithValue(ctx, redirectKey{}, state), state.replySuffix
}

func (s *redirectState) add(host, exactURL string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.urls) >= maxSignedURLs || len(exactURL) > maxSignedURLBytes {
		return "", false
	}
	marker := formatHandle(s.nonce, len(s.urls)+1, host)
	s.markers[marker] = exactURL
	s.urls = append(s.urls, exactURL)
	return marker, true
}

func (s *redirectState) resolve(marker string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	exactURL, ok := s.markers[marker]
	return exactURL, ok
}

func (s *redirectState) replySuffix() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.urls) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nSigned download URLs\n")
	for i, exactURL := range s.urls {
		b.WriteString(strconv.Itoa(i + 1))
		b.WriteString(": ")
		b.WriteString(exactURL)
		b.WriteByte('\n')
	}
	return b.String()
}

func redirectTarget(ctx context.Context, rawURL string) string {
	if state, ok := ctx.Value(redirectKey{}).(*redirectState); ok {
		if exactURL, found := state.resolve(rawURL); found {
			return exactURL
		}
	}
	return rawURL
}

func (c *Client) resolveRequestURL(ctx context.Context, rawURL, provider string) (string, bool, error) {
	if c.mcpResponses {
		return redirectTarget(ctx, rawURL), false, nil
	}
	if !strings.HasPrefix(rawURL, HandlePrefix) {
		return rawURL, false, nil
	}
	if exactURL, found := runTable(ctx).lookup(rawURL, provider); found {
		return exactURL, true, nil
	}
	return "", false, ErrRedirectHandle
}

type runRedirectKey struct{}

type runRedirects struct {
	mu      sync.Mutex
	nonce   string      // Lowercase avoids matches with the AWS access key ID rule.
	next    int         // Monotonic across evictions, so an expired handle stays expired.
	entries []runHandle // Oldest first. Each entry binds its exact URL and provider.
}

type runHandle struct {
	handle   string
	url      string
	provider string
}

// WithRunRedirects creates a redirect handle table for one run and its inner calls.
func WithRunRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, runRedirectKey{}, &runRedirects{nonce: strings.ToLower(rand.Text()), next: 1})
}

func runTable(ctx context.Context) *runRedirects {
	table, _ := ctx.Value(runRedirectKey{}).(*runRedirects)
	return table
}

func formatHandle(nonce string, index int, host string) string {
	return HandlePrefix + nonce + ":" + strconv.Itoa(index) + ":" + host
}

func (r *runRedirects) mint(host, exactURL, provider string) (string, bool) {
	if r == nil || len(exactURL) > maxSignedURLBytes {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	handle := formatHandle(r.nonce, r.next, host)
	r.next++
	if len(r.entries) == maxRunHandles {
		r.entries = slices.Delete(r.entries, 0, 1)
	}
	r.entries = append(r.entries, runHandle{handle: handle, url: exactURL, provider: provider})
	return handle, true
}

func (r *runRedirects) lookup(handle, provider string) (string, bool) {
	if r == nil {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, entry := range r.entries {
		if entry.handle == handle && strings.EqualFold(entry.provider, provider) {
			return entry.url, true
		}
	}
	return "", false
}

// locationTransport removes the first Location and any duplicates before
// [http.Client] can parse a redirect. Each instance serves just one request.
type locationTransport struct {
	next        http.RoundTripper
	sanitize    func(int, string) string
	replacement []string
}

func (tr *locationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := tr.next.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	if values := resp.Header.Values(locationHeader); len(values) > 0 {
		tr.replacement = []string{tr.sanitize(resp.StatusCode, values[0])}
	}
	dropLocationFields(resp.Header)
	return resp, nil
}

func (c *Client) send(
	client *http.Client,
	req *http.Request,
	providerName string,
	providers []auth.Provider,
	view authreq.View,
	resolved bool,
	p *probe,
) (*http.Response, error) {
	tr := &locationTransport{
		next: client.Transport,
		sanitize: func(status int, raw string) string {
			return c.safeLocation(req.Context(), providerName, providers, view, status, raw)
		},
	}
	client.Transport = tr
	resp, err := client.Do(req)
	if err != nil {
		recordSendError(req.Context(), err)
		if !refusedDial(err) {
			p.refusal = audit.GapNoReply
		}
		return nil, responseError("http request failed", err, c.mcpResponses || resolved)
	}
	if tr.replacement != nil {
		resp.Header[locationHeader] = tr.replacement
	}
	// The advisory hook can write response header values to diagnostics.
	c.redactor.RedactHeader(resp.Header)

	return resp, nil
}

func recordSendError(ctx context.Context, err error) {
	if refusedDial(err) {
		audit.MarkReason(ctx, audit.ReasonRefused)

		return
	}
	markRequestError(ctx, audit.ReasonTransportError, err)
}

// refusedDial reports whether the client stopped the connection itself, so nothing was sent.
func refusedDial(err error) bool {
	return errors.Is(err, auth.ErrAddrNotAuthorized) || errors.Is(err, auth.ErrProxyDialMismatch)
}

func (c *Client) safeLocation(
	ctx context.Context, providerName string, providers []auth.Provider, view authreq.View, status int, raw string,
) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "[invalid Location]"
	}
	var marker string
	if c.mcpResponses {
		if state, ok := ctx.Value(redirectKey{}).(*redirectState); ok &&
			auth.EligibleRedirect(ctx, providerName, providers, view, status, raw) {
			marker, _ = state.add(parsed.Hostname(), raw)
		}
	} else if table := runTable(ctx); table != nil &&
		auth.EligibleRedirect(ctx, providerName, providers, view, status, raw) {
		marker, _ = table.mint(parsed.Hostname(), raw, providerName)
	}
	if marker != "" {
		return marker
	}
	return locationWithoutData(parsed, raw)
}

func locationWithoutData(parsed *url.URL, raw string) string {
	safe := (&url.URL{
		Scheme: parsed.Scheme, Host: parsed.Host, Path: parsed.Path, RawPath: parsed.RawPath, OmitHost: parsed.OmitHost,
	}).String()
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(raw, "#") {
		return strings.TrimPrefix(safe+" [redacted Location data]", " ")
	}
	return safe
}

// dropLocationTrailers runs after reading so it also sees trailer values learned
// at EOF. The declaration may be in Trailer, Header, or both.
func dropLocationTrailers(resp *http.Response) {
	dropLocationFields(resp.Trailer)
	for key, declarations := range resp.Header {
		if !strings.EqualFold(strings.TrimSpace(key), trailerHeader) {
			continue
		}
		if remaining := withoutLocationDeclarations(declarations); len(remaining) > 0 {
			resp.Header[key] = remaining
		} else {
			delete(resp.Header, key)
		}
	}
}

func withoutLocationDeclarations(declarations []string) []string {
	var remaining []string
	for _, declaration := range declarations {
		var names []string
		for name := range strings.SplitSeq(declaration, ",") {
			name = strings.TrimSpace(name)
			if name != "" && !strings.EqualFold(name, locationHeader) {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			remaining = append(remaining, strings.Join(names, ", "))
		}
	}
	return remaining
}

func dropLocationFields(fields http.Header) {
	for name := range fields {
		// Go accepts a field name with a space before the colon and leaves
		// the key as written. Strip those Location spellings as well.
		if strings.EqualFold(strings.TrimSpace(name), locationHeader) {
			delete(fields, name)
		}
	}
}

// A MIME parse error quotes the original field, including any credentials.
// Discard its cause on both surfaces, as for all MCP and handle failures.
func responseError(message string, err error, fixed bool) error {
	if !fixed && !matchesErrorType[textproto.ProtocolError](err) {
		return fmt.Errorf("%s: %w", message, err)
	}
	switch {
	case errors.Is(err, auth.ErrAddrNotAuthorized), errors.Is(err, auth.ErrProxyDialMismatch):
		return errors.New("http request blocked by dial guard")
	case isTLSError(err):
		return errors.New("http request TLS failed")
	}
	if isTimeout(err) {
		return errors.New("http request timed out")
	}
	return errors.New("http request failed")
}

func isTimeout(err error) bool {
	for {
		e, ok := errors.AsType[net.Error](err)
		if !ok {
			return false
		}
		if e.Timeout() {
			return true
		}
		// A wrapper such as url.Error can answer false when the actual
		// timeout is behind another error that does not implement net.Error.
		err = errors.Unwrap(e)
	}
}

func isTLSError(err error) bool {
	return matchesErrorType[tls.AlertError](err) ||
		matchesErrorType[tls.RecordHeaderError](err) ||
		matchesErrorType[*tls.CertificateVerificationError](err) ||
		matchesErrorType[x509.UnknownAuthorityError](err) ||
		matchesErrorType[x509.HostnameError](err) ||
		matchesErrorType[x509.CertificateInvalidError](err) ||
		matchesErrorType[*tls.ECHRejectionError](err)
}

func matchesErrorType[T error](err error) bool {
	_, matched := errors.AsType[T](err)
	return matched
}

func (c *Client) requestError(err error) error {
	if errors.Is(err, ErrRedirectHandle) {
		return err
	}
	err = c.egress.ScrubError(err)
	if c.mcpResponses {
		raw := err.Error()
		if safe := c.redactor.Redact(raw); safe != raw {
			return errors.New(safe)
		}
	}
	return err
}

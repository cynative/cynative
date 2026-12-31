// Package transport handles HTTP request execution, TLS configuration, and response formatting.
package transport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
)

const (
	defaultMaxResponseBytes  = 32 * 1024        // 32 KB
	absoluteMaxResponseBytes = 10 * 1024 * 1024 // 10 MB
)

const (
	minTimeoutSeconds     = 1
	maxTimeoutSeconds     = 60
	defaultTimeoutSeconds = 20
)

const (
	defaultDialTimeout   = 30 * time.Second
	defaultDialKeepAlive = 30 * time.Second
)

// Transport knobs mirroring [http.DefaultTransport]'s documented defaults. We
// build a fresh transport rather than cloning the mutable global so an embedding
// process cannot inject a DialTLS/DialTLSContext hook that would bypass the
// dial-time IP guard, and so the only Proxy the transport carries is the one the
// egress policy binds for the selected route.
const (
	defaultMaxIdleConns          = 100
	defaultIdleConnTimeout       = 90 * time.Second
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultExpectContinueTimeout = 1 * time.Second
)

// providerNames joins the available provider names for error messages.
func providerNames(providers []auth.Provider) string {
	names := make([]string, len(providers))
	for i, p := range providers {
		names[i] = p.Name()
	}

	return strings.Join(names, ", ")
}

// ErrReservedHeader is returned when the model supplies a header whose value the
// transport owns. Today that is Host: Go derives the wire authority from the URL,
// and letting the model set it separately would split the authority the auth
// gates classify from the authority actually sent.
var ErrReservedHeader = errors.New("http_request: reserved header")

// ErrRedirectFollowRefused is returned when a resolved redirect fails before sending.
var ErrRedirectFollowRefused = errors.New("http_request: redirect follow refused before sending")

// certPoolFunc is the type of a function that returns the system certificate pool.
type certPoolFunc func() (*x509.CertPool, error)

// readAllFunc is the type of a function that reads all bytes from a reader.
type readAllFunc func(io.Reader) ([]byte, error)

// redactor is the transport's view of the redaction capability (satisfied by
// *redact.Redactor). A small local interface lets tests inject a fake.
type redactor interface {
	Redact(s string) string
	RedactBody(text, contentType string, cut bool) redact.Body
	RedactHeader(h http.Header)
}

// Option configures a Client.
type Option func(*Client)

// Client holds the injectable seams for transport execution.
type Client struct {
	systemCertPool        certPoolFunc
	readAll               readAllFunc
	redactor              redactor
	egress                *auth.Egress
	redirectCheck         func(context.Context) context.Context
	mcpResponses          bool
	wrapResponseTransport func(http.RoundTripper) http.RoundTripper
}

// NewClient constructs a Client with production defaults.
func NewClient(opts ...Option) *Client {
	c := &Client{
		systemCertPool: x509.SystemCertPool,
		readAll:        io.ReadAll,
		redactor:       redact.NewSignedText(auth.IsSignedRedirectHost),
		egress:         auth.NoProxy(),
		redirectCheck:  auth.WithRedirectCheck,
	}

	for _, o := range opts {
		o(c)
	}

	return c
}

// WithEgress installs the operator's outbound routing policy. A nil policy
// keeps the direct default, so a caller without one (tests, tools built
// before the policy exists) stays on today's behavior.
func WithEgress(e *auth.Egress) Option {
	return func(c *Client) {
		if e != nil {
			c.egress = e
		}
	}
}

// KeyValue represents a key-value pair for HTTP headers and query parameters.
type KeyValue struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RequestArgs defines the parameters for an HTTP request, including authentication
// and TLS overrides. The jsonschema tags are consumed by the tool schema generator.
type RequestArgs struct {
	Method string `json:"method" jsonschema:"enum=GET,enum=POST,enum=PUT,enum=DELETE,enum=PATCH,enum=HEAD,enum=OPTIONS" jsonschema_description:"The HTTP method to use."` //nolint:lll // struct tags are indivisible

	URL string `json:"url" jsonschema_description:"The full URL to request (e.g. \"https://api.example.com/v1/users?q=hello\"). Must not embed userinfo (user:pass@): credentials are injected automatically by the auth_provider and model-supplied ones are rejected. The host must be ASCII; write an internationalized host in its punycode (xn--) form. github, aws, gcp and azure require the default https port 443; gitlab and the Kubernetes connectors accept the port their connector is configured with. Write a port in its canonical form (:443, never :0443), since the port is matched as written."` //nolint:lll // struct tags are indivisible

	Headers []KeyValue `json:"headers,omitempty" jsonschema_description:"List of HTTP headers. Omit if none. Never include Host: the request authority is derived from url, and a model-supplied Host header is rejected. Never include credential headers such as Authorization or Cookie. The auth_provider injects credentials and rejects model-supplied credentials."` //nolint:lll // struct tags are indivisible
	Body    string     `json:"body,omitempty"    jsonschema_description:"The request body as a string. Omit if none."`

	TimeoutSeconds      int `json:"timeout_seconds,omitempty"        jsonschema_description:"Request timeout in seconds (1-60, default 20)."`
	MaxResponseBodySize int `json:"max_response_body_size,omitempty" jsonschema_description:"Maximum size in bytes for the full response (status line, headers, and body combined). Default 32768."` //nolint:lll // struct tags are indivisible

	AuthProvider string `json:"auth_provider" jsonschema_description:"REQUIRED. Name of the authentication provider to use; one of 'github', 'gitlab', 'aws', 'eks', 'gcp', 'gke', 'azure', 'aks', 'kubernetes'. The request URL must be https and its host must belong to this provider. Available providers are communicated in developer messages."` //nolint:lll // struct tags are indivisible

	AWSAuth        *auth.AWSAuthArgs        `json:"aws_auth,omitempty"        jsonschema_description:"AWS-specific auth config. Required when auth_provider is 'aws'."`                                                           //nolint:lll // struct tags are indivisible
	EKSAuth        *auth.EKSAuthArgs        `json:"eks_auth,omitempty"        jsonschema_description:"EKS-specific auth config. Required when auth_provider is 'eks'."`                                                           //nolint:lll // struct tags are indivisible
	GKEAuth        *auth.GKEAuthArgs        `json:"gke_auth,omitempty"        jsonschema_description:"GKE-specific auth config. Required when auth_provider is 'gke'."`                                                           //nolint:lll // struct tags are indivisible
	GCPAuth        *auth.GCPAuthArgs        `json:"gcp_auth,omitempty"        jsonschema_description:"GCP-specific auth config. Required when auth_provider is 'gcp'."`                                                           //nolint:lll // struct tags are indivisible
	AzureAuth      *auth.AzureAuthArgs      `json:"azure_auth,omitempty"      jsonschema_description:"Azure-specific auth config. Required when auth_provider is 'azure'."`                                                       //nolint:lll // struct tags are indivisible
	AKSAuth        *auth.AKSAuthArgs        `json:"aks_auth,omitempty"        jsonschema_description:"AKS-specific auth config. Required when auth_provider is 'aks'."`                                                           //nolint:lll // struct tags are indivisible
	KubernetesAuth *auth.KubernetesAuthArgs `json:"kubernetes_auth,omitempty" jsonschema_description:"Self-managed Kubernetes auth config. Optional when auth_provider is 'kubernetes' (targets the single configured cluster)."` //nolint:lll // struct tags are indivisible
}

// decodeRequestArgs preserves the original JSON for connector argument
// projection while decoding the MCP schema's integer fields.
func (c *Client) decodeRequestArgs(raw string, args *RequestArgs) error {
	if !c.mcpResponses {
		return json.Unmarshal([]byte(raw), args) //nolint:wrapcheck // do supplies the tool context.
	}
	mcp := struct {
		*RequestArgs

		Timeout schema.ArgumentInteger `json:"timeout_seconds"`
		BodyCap schema.ArgumentInteger `json:"max_response_body_size"`
	}{RequestArgs: args}
	err := json.Unmarshal([]byte(raw), &mcp)
	args.TimeoutSeconds = int(mcp.Timeout)
	args.MaxResponseBodySize = int(mcp.BodyCap)

	return err //nolint:wrapcheck // do supplies the tool context.
}

// Response is the structured form of an HTTP response handed to the sandbox.
// Body is the sanitized response as a string. Truncated is true for clipped
// text and omitted documents. Reason distinguishes a size limit ("cut")
// from a document the redactor could not safely process ("parse").
type Response struct {
	Status     int                 `json:"status"`
	StatusText string              `json:"statusText"`
	Headers    map[string][]string `json:"headers"`
	Body       string              `json:"body"`
	Truncated  bool                `json:"truncated"`
	Reason     string              `json:"reason,omitempty"`
	structured bool
	withheld   bool // The body was not empty and no part of it is delivered.
}

// bodyForRequest derives the two representations of a request body from one
// value: the reader net/http sends, and the string the authorization gates
// judge. Both come from here so no edit can change one and miss the other.
//
// An empty body yields a nil reader rather than an empty [strings.Reader],
// preserving what the code this replaced did: net/http leaves the request body
// nil, and the SigV4 payload hash takes its empty-payload path.
func bodyForRequest(body string) (io.Reader, string) {
	if body == "" {
		return nil, ""
	}

	return strings.NewReader(body), body
}

func setRequestHeaders(req *http.Request, headers []KeyValue) error {
	req.Header.Set("User-Agent", "Cynative-Research/1.0")

	// Go derives the wire authority from the URL. Accept-Encoding is dropped
	// so Go handles decompression. Add preserves duplicates in other fields.
	for _, h := range headers {
		if strings.EqualFold(h.Key, "Host") {
			return fmt.Errorf(
				"%w: %q is derived from the url and cannot be set; put the authority in url",
				ErrReservedHeader, h.Key)
		}
		if !strings.EqualFold(h.Key, "Accept-Encoding") {
			req.Header.Add(h.Key, h.Value)
		}
	}
	return nil
}

// do parses arguments, clamps limits, builds and sends the HTTP request, and
// returns the live [*http.Response], the clamped max-bytes limit, whether a handle
// resolved, and a cleanup func that releases idle connections. cleanup is
// always non-nil; the caller must close resp.Body and then run cleanup (defer it
// before resp.Body.Close so LIFO closes the body first, idling the connection so
// cleanup actually closes it rather than no-opping on an in-use connection).
func (c *Client) do(
	ctx context.Context,
	arguments string,
	providers []auth.Provider,
	p *probe,
) (*http.Response, int, bool, func(), error) {
	noop := func() {}
	audit.MarkReason(ctx, audit.ReasonRefused)

	var args RequestArgs

	if err := c.decodeRequestArgs(arguments, &args); err != nil {
		return nil, 0, false, noop, fmt.Errorf("failed to parse http_request arguments: %w", err)
	}

	args.clampLimits()
	if args.AuthProvider == "" {
		return nil, 0, false, noop, fmt.Errorf("auth_provider is required (available: %s)", providerNames(providers))
	}

	// The action gate and the redirect proof must see the same request context.
	ctx = c.redirectCheck(c.withOperations(ctx, p))
	target, resolved, err := c.resolveRequestURL(ctx, args.URL, args.AuthProvider)
	if err != nil {
		return nil, 0, false, noop, err
	}
	reqBody, viewBody := bodyForRequest(args.Body)

	req, err := http.NewRequestWithContext(ctx, args.Method, target, reqBody)
	if err != nil {
		return nil, 0, resolved, noop, followError(resolved, fmt.Errorf("failed to create http request: %w", err))
	}

	if headerErr := setRequestHeaders(req, args.Headers); headerErr != nil {
		return nil, 0, resolved, noop, followError(resolved, headerErr)
	}

	if reqBody != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	if req.URL.Scheme != "https" {
		schemeErr := fmt.Errorf("http_request requires an https URL, got scheme %q", req.URL.Scheme)
		return nil, 0, resolved, noop, followError(resolved, schemeErr)
	}

	// Checked on the raw hostname, before anything lower-cases it: Go's case
	// mapping and the IDNA conversion the client applies before it dials do not
	// agree on every host, and an IP zone identifier is matched exactly rather
	// than case-insensitively, so a host normalized here could be classified as
	// a name, or an interface, that the wire never reaches. Same class as #243
	// and #247.
	if admitErr := auth.AdmitHost(req.URL.Hostname()); admitErr != nil {
		return nil, 0, resolved, noop, followError(resolved, fmt.Errorf("http_request: %w", admitErr))
	}

	// rawArgs is needed by AuthorizeHost, auth.Inject, and configureTransport,
	// so it is computed once here.
	rawArgs, v := json.RawMessage(arguments), authreq.NewView(req, viewBody)
	p.start(args.AuthProvider, rawArgs, v)

	if hostErr := auth.AuthorizeHost(ctx, args.AuthProvider, v.Hostname, providers, rawArgs); hostErr != nil {
		p.refused(ctx, audit.ReasonRefused, hostErr)
		return nil, 0, resolved, noop, followError(resolved, hostErr)
	}

	if actionErr := auth.AuthorizeAction(ctx, args.AuthProvider, v, providers, rawArgs); actionErr != nil {
		p.refused(ctx, audit.ReasonGateDenied, actionErr)
		if !resolved {
			actionErr = auth.ExplainUnmatched(ctx, args.AuthProvider, v, providers, actionErr)
		}
		return nil, 0, resolved, noop, followError(resolved, actionErr)
	}

	if authErr := auth.Inject(req, args.AuthProvider, providers, rawArgs); authErr != nil {
		p.refused(ctx, audit.ReasonRefused, authErr)
		return nil, 0, resolved, noop, followError(resolved, authErr)
	}

	httpClient := noRedirectClient(args.TimeoutSeconds)
	cleanup, err := c.configureTransport(ctx, httpClient, req.URL, args.AuthProvider, providers, rawArgs)
	if err != nil {
		p.refused(ctx, audit.ReasonRefused, err)
		return nil, 0, resolved, noop, followError(resolved, err)
	}

	resp, err := c.send(httpClient, req, args.AuthProvider, providers, v, resolved, p)
	if err != nil {
		return nil, 0, resolved, cleanup, err
	}
	audit.MarkReason(ctx, "")

	// Post-response, advisory: lets a provider compare the response against its
	// classification (e.g. GitHub's X-Accepted-GitHub-Permissions). No-op for
	// providers without the capability; never blocks, never consumes the body.
	auth.AuditResponse(args.AuthProvider, authreq.NewAuditView(req), resp.Header, providers)

	return resp, args.MaxResponseBodySize, resolved, cleanup, nil
}

// withOperations reports the names the gate matches to p. The audit log records them for MCP only.
func (c *Client) withOperations(ctx context.Context, p *probe) context.Context {
	var record func(string)
	if c.mcpResponses {
		record = audit.OperationRecorder(ctx, c.redactor.Redact)
	}

	return authreq.WithOperationRecorder(ctx, p.observe(record, c.redactor.Redact))
}

func (args *RequestArgs) clampLimits() {
	if args.TimeoutSeconds < minTimeoutSeconds || args.TimeoutSeconds > maxTimeoutSeconds {
		args.TimeoutSeconds = defaultTimeoutSeconds
	}

	switch {
	case args.MaxResponseBodySize < 1:
		args.MaxResponseBodySize = defaultMaxResponseBytes
	case args.MaxResponseBodySize > absoluteMaxResponseBytes:
		args.MaxResponseBodySize = absoluteMaxResponseBytes
	}
}

func followError(resolved bool, err error) error {
	if resolved {
		return ErrRedirectFollowRefused
	}
	return err
}

func markRequestError(ctx context.Context, reason audit.Reason, err error) {
	audit.MarkReason(ctx, (audit.ResultFacts{Reason: reason}).ReasonCode(audit.OutcomeError, err))
}

func noRedirectClient(timeoutSeconds int) *http.Client {
	return &http.Client{
		Timeout: time.Duration(timeoutSeconds) * time.Second,
		// Each request passes the full gate chain. A followed hop would bypass it.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Execute performs the request and returns the dumped, truncated response text
// and the HTTP status code (0 on a transport-level error).
func (c *Client) Execute(ctx context.Context, arguments string, providers []auth.Provider) (string, int, error) {
	p := new(probe)
	resp, maxBytes, resolved, cleanup, err := c.do(ctx, arguments, providers, p)
	// cleanup is always non-nil; defer it unconditionally and before resp.Body.Close
	// so LIFO closes the body — idling the connection — before cleanup releases it.
	defer cleanup()
	if err != nil {
		p.failed(ctx)

		return "", 0, c.requestError(err)
	}
	defer resp.Body.Close()

	out, err := c.readResponse(ctx, resp, maxBytes, c.mcpResponses || resolved)
	if err != nil {
		p.brokeOff(ctx, resp)

		return "", resp.StatusCode, c.egress.ScrubError(err)
	}
	c.markAnswer(ctx, resp, arguments)
	// Formatting can withhold a body that fit on its own.
	body, clipped := out.Body, out.Truncated
	text := formatResponse(ctx, resp, out, maxBytes)
	p.answered(ctx, resp, body, clipped, out.withheld)

	return text, resp.StatusCode, nil
}

// ExecuteStructured performs the request and returns a structured Response. The
// body is capped at the clamped max-bytes limit. Cut text keeps its prefix.
// A structured body is delivered whole or replaced with a fixed marker.
func (c *Client) ExecuteStructured(
	ctx context.Context,
	arguments string,
	providers []auth.Provider,
) (*Response, error) {
	p := new(probe)
	resp, maxBytes, resolved, cleanup, err := c.do(ctx, arguments, providers, p)
	defer cleanup() // always non-nil; see Execute for the defer-ordering rationale.
	if err != nil {
		p.failed(ctx)

		return nil, c.requestError(err)
	}
	defer resp.Body.Close()

	out, err := c.readResponse(ctx, resp, maxBytes, c.mcpResponses || resolved)
	if err != nil {
		p.brokeOff(ctx, resp)

		return nil, c.egress.ScrubError(err)
	}
	p.answered(ctx, resp, out.Body, out.Truncated, out.withheld)
	audit.MarkHTTP(ctx, resp.StatusCode, len(out.Body), out.Truncated)
	audit.MarkHint(ctx, out.hint())
	c.markAnswer(ctx, resp, arguments)
	return out, nil
}

// markAnswer records an error response that is a result in itself. The key covers what
// the request asked for, however the JSON was written, and leaves out the limits on
// reading the reply. It is a digest, so the recorder holds no request text.
func (c *Client) markAnswer(ctx context.Context, resp *http.Response, arguments string) {
	if !isAnswer(resp) {
		return
	}
	var args RequestArgs
	_ = c.decodeRequestArgs(arguments, &args) // do has already decoded these arguments.
	args.TimeoutSeconds, args.MaxResponseBodySize = 0, 0
	raw, _ := json.Marshal(args) // RequestArgs holds only strings and integers, so it always marshals.
	key := sha256.Sum256(raw)
	audit.MarkAnswered(ctx, string(key[:]))
}

// isAnswer reports whether an error response tells the caller something about the
// resource: it is absent or gone, its state rules out the read (GitHub sends 409 for an
// empty repository), or the credential cannot reach it. Other errors describe the
// request or the service. That includes 400, although some AWS protocols send it for a
// missing resource too. GitHub can send its rate limit as a 403. A throttled 403 that
// says so only in the body passes for an answer.
func isAnswer(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusConflict, http.StatusGone:
		return true
	case http.StatusForbidden:
		return !auth.RateLimited(resp.StatusCode, resp.Header)
	default:
		return false
	}
}

// readResponse is shared by the dump and JavaScript exits. Consume at most one
// extra byte to distinguish an exact fit from a prefix missing its final fields.
func (c *Client) readResponse(
	ctx context.Context,
	resp *http.Response,
	maxBytes int,
	fixedErrors bool,
) (*Response, error) {
	body, err := c.readAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		audit.MarkHTTP(ctx, resp.StatusCode, 0, false)
		markRequestError(ctx, audit.ReasonTransportError, err)
		return nil, responseError("transport: read response body", err, fixedErrors)
	}
	dropLocationTrailers(resp)
	c.redactor.RedactHeader(resp.Trailer)
	// Never repeat an upstream reason phrase, even for unknown status codes.
	resp.Status = strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	cut := len(body) > maxBytes
	raw := string(body[:min(len(body), maxBytes)])
	text := strings.ToValidUTF8(raw, "�")
	safe := c.redactor.RedactBody(text, resp.Header.Get("Content-Type"), cut)
	// Repairs are for display text only. Structured consumers such as the
	// Kubernetes metadata reader require valid UTF-8 in the original document.
	withheld := safe.Withheld || safe.Structured && text != raw
	result := &Response{
		Status: resp.StatusCode, StatusText: resp.Status, Headers: resp.Header, Body: safe.Text,
		Truncated: cut, structured: safe.Structured,
	}
	switch {
	case withheld && !cut:
		result.omit("parse", maxBytes)
	case withheld || len(safe.Text) > maxBytes && safe.Structured:
		result.omit("cut", maxBytes)
	case len(safe.Text) > maxBytes:
		result.Body = clip(safe.Text, maxBytes)
		result.Truncated = true
	}
	result.withheld = result.withheld || len(body) > 0 && result.Body == ""
	// HEAD and 304 can report the size of the selected representation.
	if len(body) > 0 && resp.Header.Get("Content-Length") != "" {
		resp.Header.Set("Content-Length", strconv.Itoa(len(result.Body)))
	}
	return result, nil
}

// hint names the condition a script should check before it parses the body. It
// uses only fields the script can read. Telling apart a body that outgrew the
// limit during redaction would reveal the size of the original.
func (r *Response) hint() audit.Hints {
	switch {
	case r.Reason == "parse":
		return audit.HintWithheld
	case r.Truncated:
		return audit.HintCut
	default:
		return 0
	}
}

// omit replaces the whole body with a fixed marker.
func (r *Response) omit(reason string, limit int) {
	r.Truncated = true
	r.withheld = true
	r.Reason = reason
	r.Body = "[REDACTED:unparsed]"
	if len(r.Body) > limit {
		r.Body = ""
	}
}

func clip(s string, limit int) string {
	return strings.ToValidUTF8(s[:min(limit, len(s))], "")
}

// dialGuard returns a net.Dialer.ControlContext hook that authorizes the
// DNS-resolved IP via auth.AuthorizeAddr before the connection is established.
// Go fires Control on every dial, including IP-literal targets, so it is the
// universal chokepoint for DNS-rebinding / TOCTOU SSRF defense.
func dialGuard(
	providerName string,
	providers []auth.Provider,
	rawArgs json.RawMessage,
) func(ctx context.Context, network, address string, c syscall.RawConn) error {
	return func(ctx context.Context, _, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("transport: split dial address %q: %w", address, err)
		}

		ipAddr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("transport: parse dial address %q: %w", host, err)
		}

		return auth.AuthorizeAddr(ctx, providerName, ipAddr, providers, rawArgs)
	}
}

// configureTransport always installs a per-request [*http.Transport] built fresh
// from scratch (never the shared [http.DefaultTransport]) whose dialer runs the
// dial-time IP guard, even when no CA / client cert is supplied. When the active
// provider supplies a CA and/or client cert, the TLS material is set on that same
// transport. It selects the egress route, records it for the audit result, and
// applies the optional work gate to the finished transport. It returns a cleanup
// function that must be deferred by the caller to release idle connections.
func (c *Client) configureTransport(
	ctx context.Context,
	client *http.Client,
	target *url.URL,
	providerName string,
	providers []auth.Provider,
	rawArgs json.RawMessage,
) (func(), error) {
	noop := func() {}

	caData, caErr := auth.GetCACertData(ctx, providerName, providers, rawArgs)
	if caErr != nil {
		return noop, caErr
	}

	clientCertData, clientKeyData, certErr := auth.GetClientCertData(ctx, providerName, providers, rawArgs)
	if certErr != nil {
		return noop, certErr
	}

	serverName, snErr := auth.GetServerNameData(ctx, providerName, providers, rawArgs)
	if snErr != nil {
		return noop, snErr
	}

	// Select the route once and record it for the audit result, whether or not
	// the connection then succeeds: a TLS or CONNECT failure still names the
	// route it took. Selection is the last step before the dial, so a request
	// denied above never reaches it.
	route := c.egress.Route(target)
	audit.MarkRoute(ctx, route.Proxied())

	// Build a fresh, known transport instead of cloning the mutable global
	// [http.DefaultTransport], and let the egress policy bind its Proxy and
	// DialContext: a direct route keeps the dial-time IP guard in the dialer's
	// ControlContext, a proxied route may only dial the proxy's own authority.
	// No DialTLS/DialTLSContext is ever set, so the guard cannot be skipped by
	// an embedding process that customized the global transport.
	base := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          defaultMaxIdleConns,
		IdleConnTimeout:       defaultIdleConnTimeout,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ExpectContinueTimeout: defaultExpectContinueTimeout,
	}
	c.egress.ConfigureTransport(base, route, &net.Dialer{
		Timeout:        defaultDialTimeout,
		KeepAlive:      defaultDialKeepAlive,
		ControlContext: dialGuard(providerName, providers, rawArgs),
	})

	tr, err := c.tlsTransport(base, caData, clientCertData, clientKeyData, serverName)
	if err != nil {
		return noop, err
	}

	var wire http.RoundTripper = tr
	if c.wrapResponseTransport != nil {
		wire = c.wrapResponseTransport(wire)
	}
	client.Transport = c.egress.ChargeHTTP(wire)

	return tr.CloseIdleConnections, nil
}

// tlsTransport installs on base a TLS config built by [auth.BuildTLSConfig]:
// system roots (via the injected systemCertPool seam) plus the given custom CA,
// and optionally a client certificate/key pair for mTLS. The data parameters
// must be base64-encoded PEM. configureTransport, the only caller, always passes
// a fresh base with no TLSClientConfig, so the built config is set wholesale.
func (c *Client) tlsTransport(
	base *http.Transport,
	caData, clientCertData, clientKeyData, serverName string,
) (*http.Transport, error) {
	tlsCfg, err := auth.BuildTLSConfig(c.systemCertPool, caData, clientCertData, clientKeyData, serverName)
	if err != nil {
		return nil, err
	}

	base.TLSClientConfig = tlsCfg

	return base, nil
}

// FormatResponse redacts, dumps, and truncates an HTTP response. It masks the
// headers first, the step the client does in send before its advisory hook.
// The body is then read so net/http populates resp.Trailer (trailer values are
// only filled once the body reaches EOF); trailers and body are redacted before
// the dump, so no credential material reaches the model.
func FormatResponse(resp *http.Response, maxBytes int, r redactor) (string, error) {
	r.RedactHeader(resp.Header)
	c := Client{readAll: io.ReadAll, redactor: r}
	result, err := c.readResponse(context.Background(), resp, maxBytes, false)
	if err != nil {
		return "", err
	}

	return formatResponse(context.Background(), resp, result, maxBytes), nil
}

// formatResponse renders a response that readResponse has already redacted.
func formatResponse(ctx context.Context, resp *http.Response, result *Response, maxBytes int) string {
	dump := dumpResponse(resp, result.Body)
	if len(dump) > maxBytes && result.structured && !result.Truncated {
		result.omit("cut", maxBytes)
		dump = dumpResponse(resp, result.Body)
	}
	result.Truncated = result.Truncated || len(dump) > maxBytes
	audit.MarkHTTP(ctx, resp.StatusCode, len(result.Body), result.Truncated)
	// The limit covers the headers too, so it can end before the body starts.
	room := max(0, maxBytes-(len(dump)-len(result.Body)))
	result.withheld = result.withheld || result.Body != "" && clip(result.Body, room) == ""
	dump = clip(dump, maxBytes)
	if result.Truncated {
		if result.Reason != "" {
			dump += "\n[body withheld: " + result.Reason + "]"
		}
		dump += fmt.Sprintf("\n\n... [Response truncated at %d bytes]", maxBytes)
	}
	return dump
}

func dumpResponse(resp *http.Response, body string) string {
	// Display the decoded document directly. A wire dump would reapply
	// chunk framing and lose representation lengths on bodyless responses.
	headers := make(http.Header, len(resp.Header)+len(resp.Trailer))
	maps.Copy(headers, resp.Header)
	headers.Del("Transfer-Encoding")
	headers.Del("Trailer")
	if body != "" {
		headers.Set("Content-Length", strconv.Itoa(len(body)))
	}
	for name, values := range resp.Trailer {
		key := "Trailer-" + name
		headers[key] = slices.Concat(headers[key], values)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	// Header.Write sanitizes line breaks. A strings.Builder write cannot fail.
	_ = headers.Write(&out)
	out.WriteString("\r\n")
	out.WriteString(body)
	return out.String()
}

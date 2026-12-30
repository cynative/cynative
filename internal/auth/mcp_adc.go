package auth

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/cynative/cynative/internal/auth/cloudauth"
	gcphardening "github.com/cynative/cynative/internal/auth/gcp"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpMetadataProbeTimeout   = 500 * time.Millisecond
	mcpMetadataRequestTimeout = 2 * time.Second
	mcpMetadataBodyBytes      = 64 << 10
	mcpMetadataRefreshTimeout = 5 * time.Second
	mcpMetadataReuseExpiry    = 30 * time.Second
)

var (
	errMCPMetadataRedirect = errors.New("cynative mcp: Google metadata redirected")
	errMCPMetadataFlavor   = errors.New("cynative mcp: invalid Google metadata flavor")
	errMCPMetadataProject  = errors.New("cynative mcp: Google metadata did not return a project")
	errMCPMetadataToken    = errors.New("cynative mcp: invalid Google metadata token")
)

// ADCFinder finds Google Application Default Credentials with the supplied scopes.
type ADCFinder func(context.Context, ...string) (*google.Credentials, error)

type adcInputs struct {
	lookup    func(string) (string, bool)
	readFile  func(string) ([]byte, error)
	homeDir   func() string
	goos      string
	transport func(http.RoundTripper) http.RoundTripper
}

func (e *Egress) adcFinder() ADCFinder {
	switch {
	case e.WorkGate() != nil:
		return e.findMCPADC
	case !e.adc.anchored():
		return findComputeADC
	default:
		return e.findCLIADC
	}
}

// anchored reports whether the SDK's ADC search stays out of the working
// directory: the operator named a file, or the well-known path is absolute.
func (a adcInputs) anchored() bool {
	return envSet(a.lookup, "GOOGLE_APPLICATION_CREDENTIALS") || a.wellKnownPath() != ""
}

func (e *Egress) withMCPRefreshClient(ctx context.Context) context.Context {
	tr := e.Transport()
	tr.ResponseHeaderTimeout = gcpTokenRefreshResponseHeaderTimeout
	hc := &http.Client{
		Transport: e.ChargeHTTP(e.adc.transport(tr)), Timeout: gcpTokenRefreshOverallTimeout,
	}

	return context.WithValue(ctx, oauth2.HTTPClient, hc)
}

func (e *Egress) findMCPADC(ctx context.Context, scopes ...string) (*google.Credentials, error) {
	explicit, _ := e.adc.lookup("GOOGLE_APPLICATION_CREDENTIALS")
	if explicit != "" {
		raw, err := e.adc.readFile(explicit)
		return e.parseMCPADC(ctx, raw, err, scopes)
	}

	if path := e.adc.wellKnownPath(); path != "" {
		raw, err := e.adc.readFile(path)
		if !errors.Is(err, fs.ErrNotExist) {
			return e.parseMCPADC(ctx, raw, err, scopes)
		}
	}

	return e.findMetadataADC(ctx, scopes)
}

// wellKnownPath returns "" unless the base directory is absolute. An empty or
// relative base would read credentials from the working directory.
func (a adcInputs) wellKnownPath() string {
	base := filepath.Join(a.homeDir(), ".config")
	if a.goos == "windows" {
		base, _ = a.lookup("APPDATA")
	}
	if !filepath.IsAbs(base) {
		return ""
	}

	return filepath.Join(base, "gcloud", "application_default_credentials.json")
}

func (e *Egress) parseMCPADC(
	ctx context.Context, raw []byte, readErr error, scopes []string,
) (*google.Credentials, error) {
	if readErr != nil {
		return nil, withFailure(
			&scrubbedError{text: "cynative mcp: could not read Google ADC file", err: readErr},
			ConnectorFailure{Step: StepAuthentication, Cause: CauseUnreadable},
		)
	}
	var cfg adcCredentialFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, invalidMCPADC(err)
	}
	if cfg.usesExecutable() {
		return nil, ErrMCPCredentialHelper
	}

	creds, err := parseADCFile(e.withMCPRefreshClient(ctx), raw, scopes)
	if err != nil {
		return nil, invalidMCPADC(err)
	}
	creds.TokenSource = mcpFileTokenSource{gate: e.WorkGate(), inner: creds.TokenSource}

	return creds, nil
}

func invalidMCPADC(err error) error {
	return withFailure(
		&scrubbedError{text: "cynative mcp: invalid Google ADC file", err: err},
		ConnectorFailure{Step: StepAuthentication, Cause: CauseUnreadable},
	)
}

// adcCredentialFile mirrors the pinned SDK's nested source and executable fields.
type adcCredentialFile struct {
	Type             string `json:"type"`
	CredentialSource struct {
		Executable *struct{} `json:"executable"`
	} `json:"credential_source"`
	Source *adcCredentialFile `json:"source_credentials"`
}

func (f *adcCredentialFile) usesExecutable() bool {
	for f != nil && f.Type == "impersonated_service_account" {
		f = f.Source
	}

	return f != nil && f.Type == "external_account" && f.CredentialSource.Executable != nil
}

type mcpFileTokenSource struct {
	gate  *workgate.Gate
	inner oauth2.TokenSource
}

func (s mcpFileTokenSource) Token() (*oauth2.Token, error) {
	return s.TokenWithContext(s.gate.Root())
}

func (s mcpFileTokenSource) TokenWithContext(ctx context.Context) (*oauth2.Token, error) {
	release, err := s.gate.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	token, err := s.inner.Token()
	if err != nil {
		return nil, &scrubbedError{text: "cynative mcp: Google ADC token acquisition failed", err: err}
	}

	// A separate OAuth reuse layer updates the expiry buffer on the returned token.
	// Keep that layer from mutating the SDK's cached token.
	cloned := *token
	return &cloned, nil
}

func tokenForContext(ctx context.Context, ts oauth2.TokenSource) (*oauth2.Token, error) {
	return gcphardening.TokenForContext(ctx, ts)
}

func (e *Egress) googleMetadataClient() *metadata.Client { return e.metadata }

func (e *Egress) newGoogleMetadataClient() *metadata.Client {
	if e.WorkGate() == nil {
		return nil
	}
	tr := e.Transport()
	tr.Proxy = nil
	// The probe must have only one wire attempt, including stale connection retries.
	tr.DisableKeepAlives = true
	bounded := metadataTransport{wire: e.ChargeHTTP(e.adc.transport(tr))}

	return newMetadataClient(&http.Client{Timeout: mcpMetadataRequestTimeout, Transport: bounded})
}

type metadataProbeKey struct{}

// metadataProbe is local to a single synchronous SDK GetWithContext call.
type metadataProbe struct {
	cancel context.CancelFunc
	sent   bool
	err    error
}

func (p *metadataProbe) roundTrip(req *http.Request, next func(*http.Request) (*http.Response, error)) (
	*http.Response, error,
) {
	if p.sent {
		return nil, errMCPMetadataProject
	}
	p.sent = true
	resp, err := next(req)
	if err == nil && resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		err = &probeStatusError{err: errMCPMetadataProject, status: resp.StatusCode}
	}
	if err != nil {
		p.err = err
		p.cancel()
		return nil, err
	}

	return resp, nil
}

type metadataTransport struct{ wire http.RoundTripper }

func (tr metadataTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if probe, ok := req.Context().Value(metadataProbeKey{}).(*metadataProbe); ok {
		return probe.roundTrip(req, tr.roundTrip)
	}

	return tr.roundTrip(req)
}

func (tr metadataTransport) roundTrip(req *http.Request) (*http.Response, error) {
	resp, err := tr.wire.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)
	if resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		return nil, errMCPMetadataRedirect
	}
	if resp.Header.Get("Metadata-Flavor") != "Google" {
		return nil, errMCPMetadataFlavor
	}
	body, err := cloudauth.ReadBounded(resp.Body, mcpMetadataBodyBytes)
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))

	return resp, nil
}

func (e *Egress) findMetadataADC(ctx context.Context, scopes []string) (*google.Credentials, error) {
	client := e.googleMetadataClient()
	project, err := probeMetadataProject(ctx, client)
	if err != nil {
		scrubbed := &scrubbedError{text: "cynative mcp: Google metadata project probe failed", err: err}
		if metadataAbsent(err) {
			return nil, withFailure(scrubbed, ConnectorFailure{Step: StepAuthentication, Cause: CauseNoCredentials})
		}
		return nil, scrubbed
	}
	source := mcpMetadataTokenSource{gate: e.WorkGate(), client: client, suffix: metadataTokenSuffix(scopes)}

	return &google.Credentials{
		ProjectID:   project,
		TokenSource: mcpMetadataADCSource{TokenSource: source.reuse(), refresh: source},
	}, nil
}

func probeMetadataProject(ctx context.Context, client *metadata.Client) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, mcpMetadataProbeTimeout)
	defer cancel()
	probe := &metadataProbe{cancel: cancel}
	project, getErr := client.GetWithContext(context.WithValue(ctx, metadataProbeKey{}, probe), "project/project-id")
	if err := cmp.Or(probe.err, getErr); err != nil {
		return "", err
	}
	if project = strings.TrimSpace(project); project == "" {
		return "", errMCPMetadataProject
	}

	return project, nil
}

// metadataAbsent reports whether the project probe showed that this machine has
// no Google metadata server: something else answered, or nothing listens there.
func metadataAbsent(err error) bool {
	return isAny(errMCPMetadataFlavor, errMCPMetadataRedirect)(err) || probeStatus(err) == http.StatusNotFound ||
		cloudauth.NothingListens(err)
}

func metadataTokenSuffix(scopes []string) string {
	const endpoint = "instance/service-accounts/default/token"
	if len(scopes) == 0 {
		return endpoint
	}
	query := url.Values{"scopes": {strings.Join(scopes, ",")}}

	return endpoint + "?" + query.Encode()
}

type mcpMetadataTokenSource struct {
	gate   *workgate.Gate
	caller context.Context
	client *metadata.Client
	suffix string
}

func (s mcpMetadataTokenSource) reuse() oauth2.TokenSource {
	return oauth2.ReuseTokenSourceWithExpiry(nil, s, mcpMetadataReuseExpiry)
}

type mcpMetadataADCSource struct {
	oauth2.TokenSource

	refresh mcpMetadataTokenSource
}

// apiADCTokenSource lets oauth2.NewClient reuse the metadata cache with its
// configured expiry buffer. An additional reuse layer would change that buffer.
func apiADCTokenSource(ts oauth2.TokenSource) oauth2.TokenSource {
	if metadata, ok := ts.(mcpMetadataADCSource); ok {
		return metadata.TokenSource
	}
	return ts
}

// startupADCTokenSource binds the disposable metadata source used by each
// startup probe to that probe's caller. The registered source keeps its root.
func startupADCTokenSource(ctx context.Context, source oauth2.TokenSource) oauth2.TokenSource {
	if metadata, ok := source.(mcpMetadataADCSource); ok {
		metadata.refresh.caller = ctx
		return metadata.refresh.reuse()
	}
	return source
}

func (s mcpMetadataTokenSource) Token() (*oauth2.Token, error) {
	root := s.gate.Root()
	parent := s.caller
	if parent == nil {
		parent = root
	}
	ctx, cancel := workgate.LinkedContext(parent, root, mcpMetadataRefreshTimeout)
	defer cancel()
	value, err := s.client.GetWithContext(ctx, s.suffix)
	if err != nil {
		return nil, &scrubbedError{
			text: "cynative mcp: Google metadata token fetch failed", err: cmp.Or(s.gate.Reason(), err),
		}
	}
	var token oauth2.Token
	if json.Unmarshal([]byte(value), &token) != nil {
		return nil, errMCPMetadataToken
	}
	if token.AccessToken == "" || token.ExpiresIn <= 0 || token.ExpiresIn > math.MaxInt64/int64(time.Second) {
		return nil, errMCPMetadataToken
	}
	token.Expiry = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second)

	return &token, nil
}

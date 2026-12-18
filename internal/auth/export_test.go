package auth

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/cynative/cynative/internal/workgate"
)

// WithADCInputs sets the inputs used to find ADC and send credential requests.
func WithADCInputs(
	e *Egress, lookup func(string) (string, bool), readFile func(string) ([]byte, error),
	homeDir string, transport http.RoundTripper,
) *Egress {
	out := *e
	out.adc.lookup = lookup
	out.adc.readFile = readFile
	out.adc.homeDir = func() string { return homeDir }
	out.adc.transport = func(http.RoundTripper) http.RoundTripper { return transport }

	return out.WithWorkGate(out.WorkGate())
}

// WithADCGOOSForTest selects the platform without changing the process environment.
func WithADCGOOSForTest(e *Egress, goos string) *Egress {
	out := *e
	out.adc.goos = goos

	return &out
}

// FindGCPADCForTest uses the production registration finder.
func FindGCPADCForTest(ctx context.Context, e *Egress) (*google.Credentials, error) {
	return buildRegistrationDeps(HardeningConfig{Egress: e}).findGCP(ctx)
}

// ProbeGCPADCForTest calls the independent startup probe.
func ProbeGCPADCForTest(ctx context.Context, e *Egress) error {
	return buildRegistrationDeps(HardeningConfig{Egress: e}).probeGCP(ctx)
}

// ValidateGCPRoleForTest calls the production role loader.
func ValidateGCPRoleForTest(ctx context.Context, e *Egress) error {
	return buildRegistrationDeps(HardeningConfig{Egress: e, GCP: GCPHardeningConfig{Role: "roles/viewer"}}).
		validateGCPRole(ctx, "roles/viewer")
}

// GCPRegistrationForTest exercises the actual GCP registrar in isolation.
func GCPRegistrationForTest(ctx context.Context, e *Egress) ([]Provider, []ConnectorStatus) {
	out := buildRegistrationDeps(HardeningConfig{Egress: e}).registerGCP(ctx, false)
	return out.providers, out.statuses
}

// GCPIdentityForTest calls the registration identity probe.
func GCPIdentityForTest(ctx context.Context, e *Egress, creds *google.Credentials) string {
	return buildRegistrationDeps(HardeningConfig{Egress: e}).gcpIdentity(ctx, creds)
}

// LazyGCPProviderForTest builds the production provider with its real lazy resolution.
func LazyGCPProviderForTest(e *Egress, token oauth2.TokenSource) Provider {
	return buildHardenedGCPProvider(token, GCPHardeningConfig{Role: "roles/viewer"}, e)
}

// GCPAPIClientForTest returns the API client's ordinary OAuth reuse layer.
func GCPAPIClientForTest(ctx context.Context, e *Egress, token oauth2.TokenSource) *http.Client {
	return e.apiClient(ctx, apiADCTokenSource(token))
}

var (
	ReadMCPADCFileForTest  = readRegularCredentialFile //nolint:gochecknoglobals // test export.
	TokenForContextForTest = tokenForContext           //nolint:gochecknoglobals // test export.
)

// TestBootstrapCache exposes the bootstrap cache's ordinary get path to tests.
type TestBootstrapCache[T any] struct{ cache syncCache[T] }

// NewTestBootstrapCache configures a cache with test limits and ownership.
func NewTestBootstrapCache[T any](
	root context.Context, gate *workgate.Gate, timeout time.Duration, capacity int,
) *TestBootstrapCache[T] {
	return &TestBootstrapCache[T]{
		cache: syncCache[T]{root: root, gate: gate, timeout: timeout, capacity: capacity},
	}
}

// WithBootstrapClock injects the clock before the cache is used.
func WithBootstrapClock[T any](c *TestBootstrapCache[T], clock workgate.Clock) {
	c.cache.clock = clock
}

// Get returns the result of the ordinary bootstrap lookup.
func (c *TestBootstrapCache[T]) Get(
	ctx context.Context,
	key string,
	fetch func(context.Context) (T, error),
) (T, error) {
	return c.cache.get(ctx, key, fetch)
}

// TestBootstrapRoot counts the cancellation links registered on its root.
type TestBootstrapRoot struct {
	context.Context

	Callbacks atomic.Int32
}

// Value hides the underlying cancel context so [context.AfterFunc] uses the hook.
func (*TestBootstrapRoot) Value(any) any { return nil }

// AfterFunc counts the registration until it is stopped or called.
func (r *TestBootstrapRoot) AfterFunc(fn func()) func() bool {
	r.Callbacks.Add(1)
	stop := context.AfterFunc(r.Context, func() {
		r.Callbacks.Add(-1)
		fn()
	})

	return func() bool {
		if !stop() {
			return false
		}
		r.Callbacks.Add(-1)

		return true
	}
}

// WithAWSConfigSources sets the SDK preflight loaders for one Egress policy.
func WithAWSConfigSources(
	e *Egress,
	env func() (awsconfig.EnvConfig, error),
	profile func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error),
) *Egress {
	out := *e
	out.awsSources.env = env
	out.awsSources.profile = profile

	return &out
}

// WithAWSFinalLoader injects the final SDK configuration load.
func WithAWSFinalLoader(
	e *Egress, load func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error),
) *Egress {
	out := *e
	out.awsSources.load = load

	return &out
}

// WithAWSTransport injects the wire beneath the finished SDK transport.
func WithAWSTransport(e *Egress, wire func(*http.Transport, *net.Dialer) http.RoundTripper) *Egress {
	out := *e
	out.awsTransport = wire

	return &out
}

// WithAWSCAOpener injects the opener that reads the selected CA bundle.
func WithAWSCAOpener(e *Egress, open func(string) (io.ReadCloser, error)) *Egress {
	out := *e
	out.awsSources.openCA = open

	return &out
}

// WithAWSPlaceholderCA injects the throwaway bundle used when none is selected.
func WithAWSPlaceholderCA(e *Egress, placeholder func() ([]byte, error)) *Egress {
	out := *e
	out.awsSources.placeholderCA = placeholder

	return &out
}

// AWSMCPOptionsForTest applies the MCP load options and returns the charged main client.
func AWSMCPOptionsForTest(
	e *Egress, pool *x509.CertPool, caPEM []byte, sources ...any,
) (awsconfig.LoadOptions, *http.Client, error) {
	options, main, _ := e.awsMCPOptions(sources, pool, caPEM)
	var opts awsconfig.LoadOptions
	for _, option := range options {
		if err := option(&opts); err != nil {
			return opts, main, err
		}
	}

	return opts, main, nil
}

// AWSChargedClientForTest exercises the finished transport without a socket.
func AWSChargedClientForTest(e *Egress, timeout time.Duration) *http.Client {
	return e.awsChargedClient(0, 0, timeout, nil)
}

// AWSPlaceholderClientForTest returns the client the SDK holds but never sends through.
func AWSPlaceholderClientForTest(e *Egress) *awshttp.BuildableClient {
	return e.awsPlaceholderClient()
}

// NewMCPChargedSendForTest builds the terminal send middleware over client.
func NewMCPChargedSendForTest(client smithyhttp.ClientDo) middleware.DeserializeMiddleware {
	return mcpChargedSend{client: client}
}

// AddMCPChargedSendForTest returns the API option that installs the shim.
func AddMCPChargedSendForTest(client *http.Client) func(*middleware.Stack) error {
	return addMCPChargedSend(client)
}

// AWSBoundCredentialsForTest uses the same wait wrapper as registration.
func AWSBoundCredentialsForTest(
	e *Egress,
	inner aws.CredentialsProvider,
	timeout time.Duration,
) aws.CredentialsProvider {
	bound := e.boundAWSCredentials(inner)
	if mcp, ok := bound.(mcpAWSCredentials); ok && timeout > 0 {
		mcp.timeout = timeout

		return mcp
	}

	return bound
}

// AWSRegistrationForTest exercises AWS and EKS registration with no live credential retrieval.
func AWSRegistrationForTest(ctx context.Context, e *Egress, beforeRetrieve func()) ([]Provider, []ConnectorStatus) {
	d := stubDeps()
	d.egress = e
	d.loadAWS = func(ctx context.Context) (aws.Config, error) { return loadAWSDefaultConfig(ctx, e) }
	d.retrieveAWS = func(context.Context, aws.Config) error {
		beforeRetrieve()

		return nil
	}
	out := d.registerAWS(ctx, false)

	return out.providers, out.statuses
}

// LoadAWSSDKConfigForTest runs the production configuration load.
//
//nolint:gochecknoglobals // Test alias.
var LoadAWSSDKConfigForTest = loadAWSDefaultConfig // test export.

// LoadAWSSharedProfileForTest uses the SDK parser with the injected paths.
//
//nolint:gochecknoglobals // Test alias.
var LoadAWSSharedProfileForTest = loadAWSSharedProfile // test export.

// ValidateAWSProfileForTest applies the effective source policy.
//
//nolint:gochecknoglobals // Test alias.
var ValidateAWSProfileForTest = validateAWSProfile // test export.

// GithubCredentialForTest runs discovery through the production worker and gate.
//
//nolint:gochecknoglobals // Test alias.
var GithubCredentialForTest = githubCredential // test export.

// GlabCredentialsForTest shares one launch scope between startup and refresh.
func GlabCredentialsForTest(
	gate *workgate.Gate,
	launch func(context.Context) ([]byte, error),
) (
	func(context.Context) (glabCredential, error),
	func(glabCredential) oauth2.TokenSource,
) {
	const host = "gitlab.com"
	helper := &glabHelper{
		lock: make(credentialLock, 1),
		launch: func(ctx context.Context, _, _, _ string) glabOutput {
			out, err := launch(ctx)

			return glabOutput{stdout: out, err: err}
		},
	}
	egress := NoProxy().WithWorkGate(gate)
	return func(ctx context.Context) (glabCredential, error) {
			return helper.discover(ctx, gate, "glab", host, host, true)
		}, func(cred glabCredential) oauth2.TokenSource {
			return newTokenSource(&gitlabProvider{egress: egress}, cred)
		}
}

// ReadMCPAWSRoots reads the selected CA bundle into a pool.
func ReadMCPAWSRoots(
	open func(string) (io.ReadCloser, error), env awsconfig.EnvConfig, profile *awsconfig.SharedConfig,
) (*x509.CertPool, error) {
	roots := newMCPAWSRoots(env, profile)
	if err := roots.load(open); err != nil {
		return nil, err
	}
	return roots.pool, nil
}

// RemoveMCPChargedSendForTest strips the shim from one stack.
//
//nolint:gochecknoglobals // test export.
var RemoveMCPChargedSendForTest = removeMCPChargedSend

// MCPChargedSendID names the shim in the deserialize step.
const MCPChargedSendID = mcpChargedSendID

// ErrMCPAWSPlaceholderSendForTest is the placeholder client's refusal.
var ErrMCPAWSPlaceholderSendForTest = errMCPAWSPlaceholderSend

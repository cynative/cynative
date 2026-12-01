package auth

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/workgate"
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

// AWSLoadOptionsForTest applies the same options as the registration loader.
func AWSLoadOptionsForTest(e *Egress, sources ...any) (awsconfig.LoadOptions, error) {
	options := e.awsConfigOptions()
	if len(sources) != 0 {
		options = e.awsMCPOptions(sources)
	}
	var opts awsconfig.LoadOptions
	for _, option := range options {
		if err := option(&opts); err != nil {
			return opts, err
		}
	}

	return opts, nil
}

// AWSChargedClientForTest exercises the finished transport without a socket.
func AWSChargedClientForTest(e *Egress, timeout time.Duration) *http.Client {
	return e.awsChargedClient(0, 0, timeout)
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

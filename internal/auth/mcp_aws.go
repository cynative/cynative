package auth

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/smithy-go/logging"
	"github.com/aws/smithy-go/middleware"

	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpAWSHTTPTimeout     = 20 * time.Second
	mcpAWSRetrieveTimeout = 10 * time.Second
	mcpIMDSDialTimeout    = 250 * time.Millisecond
	mcpIMDSHeaderTimeout  = 500 * time.Millisecond
	mcpIMDSHTTPTimeout    = 1 * time.Second
)

var (
	ErrMCPCredentialHelper = errors.New("cynative mcp: executable credential helpers are unavailable")
	ErrMCPAWSCA            = errors.New("cynative mcp: the custom AWS CA bundle could not be loaded")
	errMCPAWSRefresh       = errors.New("cynative mcp: AWS credential refresh failed")
	errMCPAWSConfig        = errors.New("cynative mcp: AWS configuration could not be loaded")
)

type awsConfigSources struct {
	env     func() (awsconfig.EnvConfig, error)
	profile func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error)
	load    func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error)
	newIMDS func(aws.Config, ...func(*imds.Options)) *imds.Client
	// openCA opens the selected CA bundle for the preflight read.
	openCA func(string) (io.ReadCloser, error)
	// placeholderCA keeps the SDK from opening a CA file or retaining any
	// operator-provided bundle bytes in its configuration sources.
	placeholderCA func() ([]byte, error)
}

// awsMCPOptions returns the MCP load options and the charged client every
// service call sends through. The SDK's own HTTP client during the load is the
// placeholder; the shim routes service sends to main, and the IMDS and
// container credential providers get their own charged clients. caPEM is
// handed to the SDK as a reader so it never opens the CA file, and pool is the
// trust the charged clients use.
func (e *Egress) awsMCPOptions(
	sources []any, pool *x509.CertPool, caPEM []byte,
) ([]func(*awsconfig.LoadOptions) error, *http.Client) {
	main := e.awsChargedClient(0, 0, mcpAWSHTTPTimeout, pool)
	// The SDK never applies the custom bundle to the container credential
	// endpoint, which may be HTTPS on any host, so it keeps system roots as in
	// the research CLI.
	container := e.awsChargedClient(0, 0, mcpAWSHTTPTimeout, nil)
	metadata := e.awsSources.newIMDS(aws.Config{
		HTTPClient:    e.awsChargedClient(mcpIMDSDialTimeout, mcpIMDSHeaderTimeout, mcpIMDSHTTPTimeout, pool),
		Logger:        logging.Nop{},
		ConfigSources: sources,
	})

	return []func(*awsconfig.LoadOptions) error{
		awsconfig.WithLogger(logging.Nop{}),
		awsconfig.WithHTTPClient(e.awsPlaceholderClient()),
		awsconfig.WithCustomCABundle(bytes.NewReader(caPEM)),
		awsconfig.WithAPIOptions([]func(*middleware.Stack) error{addMCPChargedSend(main)}),
		awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) {
			o.HTTPClient = container
			o.APIOptions = append(slices.Clip(o.APIOptions), removeMCPChargedSend)
		}),
		awsconfig.WithEC2RoleCredentialOptions(func(o *ec2rolecreds.Options) { o.Client = metadata }),
		// An empty mode leaves the SDK's environment and shared-profile selection intact.
		awsconfig.WithDefaultsMode("", func(o *awsconfig.DefaultsModeOptions) { o.IMDSClient = metadata }),
	}, main
}

func (e *Egress) awsChargedClient(dial, headers, overall time.Duration, pool *x509.CertPool) *http.Client {
	builder := e.awsHTTPClient()
	if dial > 0 {
		builder = builder.WithDialerOptions(func(d *net.Dialer) { d.Timeout = dial })
	}
	tr := builder.GetTransport()
	tr.ResponseHeaderTimeout = headers
	if pool != nil {
		tr.TLSClientConfig.RootCAs = pool
	}

	return &http.Client{
		Timeout: overall,
		Transport: e.ChargeHTTP(awsRedirectTransport{
			RoundTripper: e.awsTransport(tr, builder.GetDialer()),
			closeIdle:    tr.CloseIdleConnections,
		}),
	}
}

type awsRedirectTransport struct {
	http.RoundTripper

	closeIdle func()
}

func (tr awsRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := tr.RoundTripper.RoundTrip(req)
	if err == nil && resp.StatusCode >= http.StatusMultipleChoices && resp.StatusCode < http.StatusBadRequest {
		resp.Header.Del("Location")
	}

	return resp, err
}

func (tr awsRedirectTransport) CloseIdleConnections() { tr.closeIdle() }

func (e *Egress) loadMCPAWS(ctx context.Context, sources awsConfigSources) (aws.Config, error) {
	env, err := sources.env()
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}

	profile, err := sources.profile(ctx, env)
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}
	if policyErr := validateAWSProfile(env, profile); policyErr != nil {
		return aws.Config{}, policyErr
	}
	_, pool, err := readMCPAWSRoots(sources.openCA, env, profile)
	if err != nil {
		return aws.Config{}, err
	}
	// Only the charged clients need real trust roots. Even a valid bundle can
	// contain unrelated material that should not live in the SDK's reader.
	caPEM, err := sources.placeholderCA()
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}

	return e.loadCheckedAWS(ctx, sources.load, env, profile, pool, caPEM)
}

func (e *Egress) loadCheckedAWS(
	ctx context.Context,
	load func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error),
	env awsconfig.EnvConfig,
	profile *awsconfig.SharedConfig,
	pool *x509.CertPool,
	caPEM []byte,
) (aws.Config, error) {
	configSources := []any{env}
	var profileName string
	if profile != nil {
		configSources = append(configSources, *profile)
		profileName = profile.Profile
	}

	processSelected := false
	opts, main := e.awsMCPOptions(configSources, pool, caPEM)
	opts = append(
		opts,
		awsconfig.WithSharedConfigFiles(awsSharedFiles(env.SharedConfigFile, awsconfig.DefaultSharedConfigFiles)),
		awsconfig.WithSharedCredentialsFiles(
			awsSharedFiles(env.SharedCredentialsFile, awsconfig.DefaultSharedCredentialsFiles),
		),
		awsconfig.WithProcessCredentialOptions(func(*processcreds.Options) { processSelected = true }),
	)
	cfg, err := load(ctx, opts...)
	if processSelected {
		return aws.Config{}, ErrMCPCredentialHelper
	}
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}
	if loadedAWSProfile(cfg) != profileName {
		return aws.Config{}, ErrMCPCredentialHelper
	}
	if caErr := checkAWSCASelection(cfg, env, profile); caErr != nil {
		return aws.Config{}, caErr
	}
	// The shim stays in cfg.APIOptions, so a client built later from cfg also
	// sends through main, an IMDS client included.
	cfg.HTTPClient = main

	cfg.Credentials = e.boundAWSCredentials(cfg.Credentials)

	return cfg, nil
}

func awsSharedFiles(path string, defaults []string) []string {
	if path != "" {
		return []string{path}
	}

	return defaults
}

func loadedAWSProfile(cfg aws.Config) string {
	for _, source := range cfg.ConfigSources {
		if profile, ok := source.(awsconfig.SharedConfig); ok {
			return profile.Profile
		}
	}

	return ""
}

func validateAWSProfile(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) error {
	for ; profile != nil; profile = profile.Source {
		// Env keys and web identity precede the shared credential chain.
		// Source profiles precede credential settings on their parent.
		if profile.Source == nil && profile.CredentialProcess != "" &&
			!env.Credentials.HasKeys() && env.WebIdentityTokenFilePath == "" && profileUsesProcess(profile) {
			return ErrMCPCredentialHelper
		}
	}

	return nil
}

func profileUsesProcess(profile *awsconfig.SharedConfig) bool {
	// Match the sources that precede credential_process in the pinned resolver.
	return !profile.Credentials.HasKeys() &&
		profile.CredentialSource == "" && profile.WebIdentityTokenFile == "" &&
		profile.SSOSessionName == "" && profile.SSORegion == "" && profile.SSOStartURL == "" &&
		profile.SSOAccountID == "" && profile.SSORoleName == "" && profile.LoginSession == ""
}

func (e *Egress) boundAWSCredentials(inner aws.CredentialsProvider) aws.CredentialsProvider {
	if e.WorkGate() == nil {
		return inner
	}

	return mcpAWSCredentials{inner: inner, root: e.WorkGate().Root(), timeout: mcpAWSRetrieveTimeout}
}

type mcpAWSCredentials struct {
	inner   aws.CredentialsProvider
	root    context.Context
	timeout time.Duration
}

func (c mcpAWSCredentials) Retrieve(ctx context.Context) (aws.Credentials, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	stop := context.AfterFunc(c.root, cancel)
	defer stop()
	if c.root.Err() != nil {
		cancel()
	}

	creds, err := c.inner.Retrieve(ctx)
	if err == nil {
		return creds, nil
	}

	// SDK errors can contain arbitrary endpoint bodies, TLS certificate
	// subjects and proxy messages. Preserve only server-owned error classes.
	for _, reason := range []error{
		workgate.ErrAuditFailure, workgate.ErrShutdown, context.Canceled, context.DeadlineExceeded,
	} {
		if errors.Is(err, reason) {
			return aws.Credentials{}, reason
		}
	}
	return aws.Credentials{}, errMCPAWSRefresh
}

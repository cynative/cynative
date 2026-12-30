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
	// openCA opens the bundle after the SDK confirms the selection.
	openCA func(string) (io.ReadCloser, error)
	// placeholderCA keeps the SDK from opening a CA file or retaining any
	// operator-provided bundle bytes in its configuration sources.
	placeholderCA func() ([]byte, error)
}

// awsMCPOptions gives the SDK a throwaway CA and a placeholder that refuses
// sends. Service requests use main. Credential providers use the appropriate
// charged client for their endpoint.
func (e *Egress) awsMCPOptions(
	sources []any, pool *x509.CertPool, caPEM []byte,
) ([]func(*awsconfig.LoadOptions) error, *http.Client, *imds.Client) {
	main := e.awsChargedClient(0, 0, mcpAWSHTTPTimeout, pool)
	// The SDK never applies the custom bundle to the container credential
	// endpoint, which may be HTTPS on any host, so it keeps system roots as in
	// the research CLI.
	container := e.awsChargedClient(0, 0, mcpAWSHTTPTimeout, nil)
	metaConfig := aws.Config{
		HTTPClient:    e.awsChargedClient(mcpIMDSDialTimeout, mcpIMDSHeaderTimeout, mcpIMDSHTTPTimeout, pool),
		Logger:        logging.Nop{},
		ConfigSources: sources,
	}
	metadata := e.awsSources.newIMDS(metaConfig)
	// Let the SDK resolve the mode and environment, but defer the automatic
	// region probe until the selected profile and trust roots are verified.
	disabled := e.awsSources.newIMDS(metaConfig, func(o *imds.Options) { o.ClientEnableState = imds.ClientDisabled })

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
		awsconfig.WithDefaultsMode("", func(o *awsconfig.DefaultsModeOptions) { o.IMDSClient = disabled }),
	}, main, metadata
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

func (e *Egress) loadMCPAWS(ctx context.Context) (aws.Config, error) {
	sources := e.awsSources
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
	// Only the charged clients need real trust roots. Even a valid bundle can
	// contain unrelated material that should not live in the SDK's reader.
	caPEM, err := sources.placeholderCA()
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}

	return e.loadCheckedAWS(ctx, env, profile, caPEM)
}

func (e *Egress) loadCheckedAWS(
	ctx context.Context,
	env awsconfig.EnvConfig,
	profile *awsconfig.SharedConfig,
	caPEM []byte,
) (aws.Config, error) {
	configSources := []any{env}
	var profileName string
	if profile != nil {
		configSources = append(configSources, *profile)
		profileName = profile.Profile
	}

	processSelected := false
	roots := newMCPAWSRoots(env, profile)
	opts, main, metadata := e.awsMCPOptions(configSources, roots.pool, caPEM)
	opts = append(
		opts,
		awsconfig.WithSharedConfigFiles(awsSharedFiles(env.SharedConfigFile, awsconfig.DefaultSharedConfigFiles)),
		awsconfig.WithSharedCredentialsFiles(
			awsSharedFiles(env.SharedCredentialsFile, awsconfig.DefaultSharedCredentialsFiles),
		),
		awsconfig.WithProcessCredentialOptions(func(*processcreds.Options) { processSelected = true }),
	)
	cfg, err := e.awsSources.load(ctx, opts...)
	if processSelected {
		return aws.Config{}, ErrMCPCredentialHelper
	}
	if err != nil {
		return aws.Config{}, errMCPAWSConfig
	}
	if err = checkAWSSelection(cfg, profileName, roots.path); err != nil {
		return aws.Config{}, err
	}
	if err = roots.load(e.awsSources.openCA); err != nil {
		return aws.Config{}, err
	}
	if cfg.DefaultsMode == aws.DefaultsModeAuto {
		// Match the SDK's best-effort probe. A cancelled load still fails.
		region, probeErr := metadata.GetRegion(ctx, &imds.GetRegionInput{})
		if ctx.Err() != nil {
			return aws.Config{}, errMCPAWSConfig
		}
		if probeErr == nil {
			cfg.RuntimeEnvironment.EC2InstanceMetadataRegion = region.Region
		}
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
	ctx, cancel := workgate.LinkedContext(ctx, c.root, c.timeout)
	defer cancel()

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
	failure := classifyFailure(StepAuthentication, err)
	if isTransientProbeErr(err) {
		return aws.Credentials{}, withFailure(transientProbeError{errMCPAWSRefresh}, failure)
	}
	return aws.Credentials{}, withFailure(errMCPAWSRefresh, failure)
}

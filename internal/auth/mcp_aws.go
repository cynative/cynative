package auth

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/smithy-go/logging"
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
	ErrMCPAWSCA            = errors.New("cynative mcp: custom AWS CA bundles are unavailable")
	errMCPAWSConfig        = errors.New("cynative mcp: AWS configuration could not be loaded")
)

type awsConfigSources struct {
	env     func() (awsconfig.EnvConfig, error)
	profile func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error)
	load    func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error)
	newIMDS func(aws.Config, ...func(*imds.Options)) *imds.Client
}

func (e *Egress) mcpAWSOptions() []func(*awsconfig.LoadOptions) error {
	return e.awsMCPOptions(nil)
}

func (e *Egress) awsMCPOptions(sources []any) []func(*awsconfig.LoadOptions) error {
	client := e.awsChargedClient(0, 0, mcpAWSHTTPTimeout)
	metadata := e.awsSources.newIMDS(aws.Config{
		HTTPClient:    e.awsChargedClient(mcpIMDSDialTimeout, mcpIMDSHeaderTimeout, mcpIMDSHTTPTimeout),
		Logger:        logging.Nop{},
		ConfigSources: sources,
	})

	return []func(*awsconfig.LoadOptions) error{
		awsconfig.WithLogger(logging.Nop{}),
		awsconfig.WithHTTPClient(client),
		awsconfig.WithEndpointCredentialOptions(func(o *endpointcreds.Options) { o.HTTPClient = client }),
		awsconfig.WithEC2RoleCredentialOptions(func(o *ec2rolecreds.Options) { o.Client = metadata }),
		// An empty mode leaves the SDK's environment and shared-profile selection intact.
		awsconfig.WithDefaultsMode("", func(o *awsconfig.DefaultsModeOptions) { o.IMDSClient = metadata }),
	}
}

func (e *Egress) awsChargedClient(dial, headers, overall time.Duration) *http.Client {
	builder := e.awsHTTPClient()
	if dial > 0 {
		builder = builder.WithDialerOptions(func(d *net.Dialer) { d.Timeout = dial })
	}
	tr := builder.GetTransport()
	tr.ResponseHeaderTimeout = headers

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
	if env.CustomCABundle != "" {
		return aws.Config{}, ErrMCPAWSCA
	}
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

	return e.loadCheckedAWS(ctx, sources.load, env, profile)
}

func (e *Egress) loadCheckedAWS(
	ctx context.Context,
	load func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error),
	env awsconfig.EnvConfig,
	profile *awsconfig.SharedConfig,
) (aws.Config, error) {
	configSources := []any{env}
	var profileName string
	if profile != nil {
		configSources = append(configSources, *profile)
		profileName = profile.Profile
	}

	processSelected := false
	opts := append(
		e.awsMCPOptions(configSources),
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
		return aws.Config{}, normalizeMCPAWSLoadError(err)
	}
	if loadedAWSProfile(cfg) != profileName {
		return aws.Config{}, ErrMCPCredentialHelper
	}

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

func normalizeMCPAWSLoadError(err error) error {
	// v1.33.22 returns CA file read errors directly. Its shared-file parser
	// wraps parse failures in SharedConfigLoadError. A readable late CA
	// reaches the SDK's untyped unsupported-client error.
	const unsupportedCA = "unable to add custom RootCAs HTTPClient, has no WithTransportOptions, *http.Client"
	//nolint:errorlint // SharedConfigLoadError is not a direct CA file read error.
	if _, directRead := err.(*fs.PathError); directRead || err.Error() == unsupportedCA {
		return ErrMCPAWSCA
	}

	return errMCPAWSConfig
}

func validateAWSProfile(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) error {
	if env.CustomCABundle != "" {
		return ErrMCPAWSCA
	}

	for ; profile != nil; profile = profile.Source {
		if profile.CustomCABundle != "" {
			return ErrMCPAWSCA
		}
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

	return c.inner.Retrieve(ctx)
}

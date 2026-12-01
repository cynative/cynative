package auth_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/sso"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

type mcpAWSWire func(*http.Request) (*http.Response, error)

func (fn mcpAWSWire) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func mcpAWSReply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func mcpAWSGate(t *testing.T, wire mcpAWSWire) (*workgate.Gate, *auth.Egress) {
	t.Helper()
	gate := workgate.New(t.Context(), workgate.Config{})

	return gate, auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate),
		func(*http.Transport, *net.Dialer) http.RoundTripper { return wire })
}

func awsSDKOptions(t *testing.T, e *auth.Egress, sources ...any) awsconfig.LoadOptions {
	t.Helper()
	opts, err := auth.AWSLoadOptionsForTest(e, sources...)
	if err != nil {
		t.Fatal(err)
	}

	return opts
}

func TestMCP_AWSHTTPBoundary(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"service retry, STS and SSO", testMCPAWSServiceClients},
		{"container and IMDS", testMCPAWSMetadataClients},
		{"redirects", testMCPAWSRedirects},
		{"timeouts and refresh", testMCPAWSRefresh},
		{"CA refusal", testMCPAWSCA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.run(t)
		})
	}
}

func testMCPAWSServiceClients(t *testing.T) {
	ctx := t.Context()
	var sends int
	gate := workgate.New(ctx, workgate.Config{WireBurst: 3, WireRate: 0.001})
	wire := mcpAWSWire(func(req *http.Request) (*http.Response, error) {
		sends++
		switch sends {
		case 1:
			return mcpAWSReply(http.StatusInternalServerError, "<ErrorResponse/>"), nil
		case 2:
			return mcpAWSReply(http.StatusOK, `<GetCallerIdentityResponse><GetCallerIdentityResult>`+
				`<Account>000000000000</Account><Arn>arn:aws:iam::000000000000:user/test</Arn>`+
				`<UserId>fixture</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`), nil
		default:
			if req.URL.Path != "/federation/credentials" {
				t.Errorf("SSO operation used path %q", req.URL.Path)
			}

			return mcpAWSReply(http.StatusOK, `{"roleCredentials":{}}`), nil
		}
	})
	e := auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate),
		func(*http.Transport, *net.Dialer) http.RoundTripper { return wire })
	opts := awsSDKOptions(t, e)
	cfg := aws.Config{
		Region: "us-east-1", HTTPClient: opts.HTTPClient,
		Credentials: credentials.NewStaticCredentialsProvider("fixture-key", "fixture-secret", ""),
		Retryer: func() aws.Retryer {
			return retry.NewStandard(func(o *retry.StandardOptions) {
				o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			})
		},
	}
	if _, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.NewFromConfig(cfg).GetRoleCredentials(ctx, &sso.GetRoleCredentialsInput{
		AccessToken: aws.String("fixture-token"), AccountId: aws.String("000000000000"), RoleName: aws.String("role"),
	}); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := gate.Begin(bounded); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SDK calls did not debit all three wire tokens: %v", err)
	}
	gate.Close(workgate.ErrAuditFailure)
	client := sts.NewFromConfig(cfg)
	if _, err := client.GetCallerIdentity(
		ctx,
		&sts.GetCallerIdentityInput{},
	); !errors.Is(
		err,
		workgate.ErrAuditFailure,
	) {
		t.Fatalf("closed STS call returned %v", err)
	}
	if sends != 3 {
		t.Fatalf("made %d sends, want a retry and a single SSO send", sends)
	}
	if err := gate.Wait(ctx); err != nil {
		t.Fatal(err)
	}
}

func testMCPAWSMetadataClients(t *testing.T) {
	var sends []string
	gate := workgate.New(t.Context(), workgate.Config{})
	e := auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate),
		func(tr *http.Transport, dial *net.Dialer) http.RoundTripper {
			if tr.ResponseHeaderTimeout != 0 &&
				(tr.ResponseHeaderTimeout != 500*time.Millisecond || dial.Timeout != 250*time.Millisecond) {
				t.Fatalf("IMDS header/dial settings = %v/%v", tr.ResponseHeaderTimeout, dial.Timeout)
			}

			return mcpAWSWire(func(req *http.Request) (*http.Response, error) {
				checkMCPAWSMetadataDeadline(t, req)
				sends = append(sends, req.URL.Path)
				return mcpAWSMetadataReply(req.URL.Path), nil
			})
		})
	opts := awsSDKOptions(t, e, awsconfig.EnvConfig{
		EC2IMDSClientEnableState: imds.ClientEnabled,
		EC2IMDSEndpoint:          "http://metadata.test",
	})
	client, ok := opts.HTTPClient.(*http.Client)
	if !ok || client.Timeout != 20*time.Second {
		t.Fatalf("MCP HTTP client = %T, want 20s standard client", opts.HTTPClient)
	}
	t.Cleanup(client.CloseIdleConnections)
	var endpoint endpointcreds.Options
	opts.EndpointCredentialOptions(&endpoint)
	if endpoint.HTTPClient != client {
		t.Fatal("container credential client differs from the service client")
	}
	var ec2 ec2rolecreds.Options
	opts.EC2RoleCredentialOptions(&ec2)
	if opts.DefaultsModeOptions.IMDSClient != ec2.Client || opts.DefaultsModeOptions.Mode != "" {
		t.Fatal("defaults-mode must use the same fast client and leave SDK mode selection intact")
	}
	if _, err := endpointcreds.New("http://container.test/token", opts.EndpointCredentialOptions).
		Retrieve(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := ec2rolecreds.New(opts.EC2RoleCredentialOptions).Retrieve(t.Context()); err != nil {
		t.Fatalf("IMDS credentials: %v (wire paths %v)", err, sends)
	}
	region, regionErr := opts.DefaultsModeOptions.IMDSClient.GetRegion(t.Context(), &imds.GetRegionInput{})
	if regionErr != nil || region.Region != "us-east-1" {
		t.Fatalf("auto-mode IMDS region = %v, error = %v", region, regionErr)
	}
	// The default-mode probe shares the role provider's cached v2 API token.
	if len(sends) != 5 {
		t.Fatalf("wire paths = %v, want container token, IMDS token, role, credentials and region", sends)
	}
	gate.Close(workgate.ErrAuditFailure)
	if _, err := endpointcreds.New("http://container.test/token", opts.EndpointCredentialOptions).
		Retrieve(t.Context()); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("closed container request returned %v", err)
	}
}

func checkMCPAWSMetadataDeadline(t *testing.T, req *http.Request) {
	t.Helper()
	if !strings.HasPrefix(req.URL.Path, "/latest/") {
		return
	}
	deadline, ok := req.Context().Deadline()
	if !ok || time.Until(deadline) > time.Second {
		t.Error("fast IMDS HTTP call did not carry its 1s bound")
	}
}

func mcpAWSMetadataReply(path string) *http.Response {
	const creds = `{"Code":"Success","AccessKeyId":"fixture-key","SecretAccessKey":"fixture-secret","Token":"fixture",` +
		`"Expiration":"2099-01-02T03:04:05Z"}`
	switch path {
	case "/latest/api/token":
		res := mcpAWSReply(http.StatusOK, "metadata-token")
		res.Header.Set("X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "21600")

		return res
	case "/latest/meta-data/iam/security-credentials/":
		return mcpAWSReply(http.StatusOK, "role")
	case "/latest/dynamic/instance-identity/document":
		return mcpAWSReply(http.StatusOK, `{"region":"us-east-1"}`)
	default:
		return mcpAWSReply(http.StatusOK, creds)
	}
}

func testMCPAWSRedirects(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			var gate *workgate.Gate
			var sends int
			gate, egress := mcpAWSGate(t, func(*http.Request) (*http.Response, error) {
				sends++
				gate.Close(workgate.ErrAuditFailure)
				res := mcpAWSReply(status, "redirect")
				res.Header.Set("Location", "https://other.test/")

				return res, nil
			})
			client := awsSDKOptions(t, egress).HTTPClient
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://sts.test/", nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatalf("redirect should reach the SDK: %v", err)
			}
			defer res.Body.Close()
			if res.StatusCode != status || res.Header.Get("Location") != "" || sends != 1 {
				t.Fatalf("status=%d location=%q sends=%d", res.StatusCode, res.Header.Get("Location"), sends)
			}
		})
	}
}

type stalledAWSBody struct {
	ctx     context.Context
	started chan<- struct{}
	stopped chan<- struct{}
	start   sync.Once
}

func (b *stalledAWSBody) Read([]byte) (int, error) {
	b.start.Do(func() { close(b.started) })
	<-b.ctx.Done()

	return 0, b.ctx.Err()
}

func (b *stalledAWSBody) Close() error {
	close(b.stopped)

	return nil
}

func testMCPAWSRefresh(t *testing.T) {
	t.Run("header stall", func(t *testing.T) {
		t.Parallel()
		gate, e := mcpAWSGate(t, func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()

			return nil, req.Context().Err()
		})
		client := auth.AWSChargedClientForTest(e, 40*time.Millisecond)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://header.test/", nil)
		if _, err := client.Do(req); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled header returned %v", err)
		}
		if err := gate.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	})

	for _, stop := range []string{"http deadline", "root cancellation"} {
		t.Run(stop, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				testMCPAWSDetachedBody(t, stop == "root cancellation")
			})
		})
	}
}

func testMCPAWSDetachedBody(t *testing.T, cancelRoot bool) {
	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate := workgate.New(root, workgate.Config{})
	started, stopped := make(chan struct{}), make(chan struct{})
	e := auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate),
		func(*http.Transport, *net.Dialer) http.RoundTripper {
			return mcpAWSWire(func(req *http.Request) (*http.Response, error) {
				res := mcpAWSReply(http.StatusOK, "")
				res.Body = &stalledAWSBody{ctx: req.Context(), started: started, stopped: stopped}

				return res, nil
			})
		})
	timeout := 500 * time.Millisecond
	if cancelRoot {
		timeout = 20 * time.Second
	}
	client := auth.AWSChargedClientForTest(e, timeout)
	cache := aws.NewCredentialsCache(endpointcreds.New("http://container.test/token", func(o *endpointcreds.Options) {
		o.HTTPClient = client
		o.Retryer = aws.NopRetryer{}
	}))
	longWaiter, stopWaiting := context.WithCancel(t.Context())
	defer stopWaiting()
	first := make(chan error, 1)
	go func() {
		_, err := cache.Retrieve(longWaiter)
		first <- err
	}()
	awaitMCPTest(t, started)
	short := auth.AWSBoundCredentialsForTest(e, cache, 10*time.Millisecond)
	if _, err := short.Retrieve(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("short waiter returned %v", err)
	}
	wait, stopWait := context.WithCancel(t.Context())
	stopWait()
	if err := gate.Wait(wait); !errors.Is(err, context.Canceled) {
		t.Fatalf("refresh should still own the HTTP body, gate wait: %v", err)
	}
	stopWaiting()
	if err := awaitMCPTest(t, first); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled waiter returned %v", err)
	}
	if cancelRoot {
		cancel()
	}
	awaitMCPTest(t, stopped)
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func awaitMCPTest[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	select {
	case value := <-result:
		return value
	case <-ctx.Done():
		t.Fatal("timed out waiting for test handshake")

		return *new(T)
	}
}

func TestMCP_DeclinesCredentialHelpers(t *testing.T) {
	t.Parallel()

	const helper = "unavailable-test-helper --private-argument"
	for name, config := range map[string]string{
		"selected": "[profile chosen]\ncredential_process = " + helper + "\n",
		"nested": "[profile chosen]\nrole_arn = arn:aws:iam::000000000000:role/outer\nsource_profile = inner\n" +
			"[profile inner]\ncredential_process = " + helper + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := awsProfileFixture(t, config, "chosen")
			reject := auth.WithAWSFinalLoader(awsPreflight(t, env),
				func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
					t.Fatal("preflight handed a process profile to the SDK loader")

					return aws.Config{}, nil
				})
			assertAWSRegistrationRefused(t, reject, auth.ErrMCPCredentialHelper,
				"cynative mcp: executable credential helpers are unavailable")
		})
	}
	t.Run("SDK selection changes", func(t *testing.T) {
		t.Parallel()
		testMCPAWSProfileChange(t)
	})
	t.Run("unused process profiles", func(t *testing.T) {
		t.Parallel()
		testMCPAWSUnusedProfiles(t, helper)
	})
	t.Run("ambient without a shared profile", func(t *testing.T) {
		t.Parallel()
		testMCPAWSAmbient(t)
	})
	t.Run("Google ADC", func(t *testing.T) {
		t.Parallel()
		testMCPExecutableADC(t)
	})
}

func awsProfileFixture(t *testing.T, content, selected string) awsconfig.EnvConfig {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return awsconfig.EnvConfig{
		SharedConfigProfile: selected, SharedConfigFile: path, SharedCredentialsFile: filepath.Join(dir, "credentials"),
	}
}

func awsPreflight(t *testing.T, env awsconfig.EnvConfig) *auth.Egress {
	t.Helper()
	gate := workgate.New(t.Context(), workgate.Config{})

	return auth.WithAWSConfigSources(auth.NoProxy().WithWorkGate(gate),
		func() (awsconfig.EnvConfig, error) { return env, nil }, auth.LoadAWSSharedProfileForTest)
}

func assertAWSRegistrationRefused(t *testing.T, e *auth.Egress, sentinel error, diagnostic string) {
	t.Helper()
	providers, statuses := auth.AWSRegistrationForTest(t.Context(), e, func() {
		t.Fatal("registration retrieved credentials after a refusal")
	})
	if len(providers) != 0 || len(statuses) != 1 || statuses[0].Reason != diagnostic {
		t.Fatalf("registered %d providers with status %+v, want refusal %q", len(providers), statuses, diagnostic)
	}
	if _, err := auth.LoadAWSSDKConfigForTest(t.Context(), e); !errors.Is(err, sentinel) || err.Error() != diagnostic {
		t.Fatalf("load returned %v, want %q", err, diagnostic)
	}
}

func testMCPAWSCA(t *testing.T) {
	const diagnostic = "cynative mcp: custom AWS CA bundles are unavailable"
	env := awsProfileFixture(t, "[profile chosen]\nca_bundle = /unavailable/private-ca.pem\n", "chosen")
	assertAWSRegistrationRefused(t, awsPreflight(t, env), auth.ErrMCPAWSCA, diagnostic)
	env.CustomCABundle = "/private/environment-ca.pem"
	if err := auth.ValidateAWSProfileForTest(env, nil); !errors.Is(err, auth.ErrMCPAWSCA) {
		t.Fatalf("ambient profile with AWS_CA_BUNDLE returned %v", err)
	}
	assertAWSRegistrationRefused(t, awsPreflight(t, env), auth.ErrMCPAWSCA, diagnostic)
	e := awsPreflight(t, awsProfileFixture(t, "", ""))
	for _, err := range []error{
		&fs.PathError{Op: "open", Path: "/private/late-ca.pem", Err: fs.ErrNotExist},
		errors.New("unable to add custom RootCAs HTTPClient, has no WithTransportOptions, *http.Client"),
	} {
		withError := auth.WithAWSFinalLoader(
			e,
			func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
				return aws.Config{}, err
			},
		)
		assertAWSRegistrationRefused(t, withError, auth.ErrMCPAWSCA, diagnostic)
	}
}

func testMCPAWSProfileChange(t *testing.T) {
	const diagnostic = "cynative mcp: executable credential helpers are unavailable"
	e := awsPreflight(t, awsProfileFixture(t, "[profile chosen]\nregion = us-east-1\n", "chosen"))
	for _, process := range []bool{false, true} {
		checked := auth.WithAWSFinalLoader(
			e,
			func(_ context.Context, options ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
				var opts awsconfig.LoadOptions
				for _, option := range options {
					if err := option(&opts); err != nil {
						return aws.Config{}, err
					}
				}
				if opts.SharedConfigProfile != "" || len(opts.SharedConfigFiles) != 1 ||
					len(opts.SharedCredentialsFiles) != 1 {
					t.Fatal("preflight must pin the selected files and preserve environment profile selection")
				}
				profile := "changed"
				if process {
					opts.ProcessCredentialOptions(&processcreds.Options{})
					profile = "chosen"
				}

				return aws.Config{ConfigSources: []any{awsconfig.SharedConfig{Profile: profile}}}, nil
			},
		)
		assertAWSRegistrationRefused(t, checked, auth.ErrMCPCredentialHelper, diagnostic)
	}
}

func testMCPAWSUnusedProfiles(t *testing.T, helper string) {
	env := awsProfileFixture(t, "[profile unused]\ncredential_process = "+helper+"\n"+
		"[profile chosen]\nregion = us-east-1\n", "chosen")
	profile, parseErr := auth.LoadAWSSharedProfileForTest(t.Context(), env)
	if parseErr != nil || profile == nil || profile.Profile != "chosen" {
		t.Fatalf("loaded profile = %v, %v", profile, parseErr)
	}
	e := auth.WithAWSFinalLoader(awsPreflight(t, env),
		func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
			return aws.Config{ConfigSources: []any{*profile}}, nil
		})
	if _, err := auth.LoadAWSSDKConfigForTest(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	env.Credentials = aws.Credentials{AccessKeyID: "fixture-key", SecretAccessKey: "fixture-secret"}
	if err := auth.ValidateAWSProfileForTest(env, &awsconfig.SharedConfig{CredentialProcess: helper}); err != nil {
		t.Fatalf("environment credentials take precedence: %v", err)
	}
	cli := awsSDKOptions(t, auth.NoProxy())
	if client, ok := cli.HTTPClient.(*awshttp.BuildableClient); !ok || client.GetTimeout() != 0 {
		t.Fatalf("CLI changed its default AWS HTTP client %T", cli.HTTPClient)
	}
	t.Run("sanitized errors", func(t *testing.T) {
		t.Parallel()
		assertMCPAWSLoadErrors(t, env)
	})
}

func assertMCPAWSLoadErrors(t *testing.T, env awsconfig.EnvConfig) {
	inputError := fmt.Errorf("path %q contains an invalid setting", "/private/test")
	for _, e := range []*auth.Egress{
		auth.WithAWSConfigSources(awsPreflight(t, env),
			func() (awsconfig.EnvConfig, error) { return env, inputError }, nil),
		auth.WithAWSConfigSources(awsPreflight(t, env),
			func() (awsconfig.EnvConfig, error) { return env, nil },
			func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error) { return nil, inputError }),
		auth.WithAWSFinalLoader(awsPreflight(t, env),
			func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
				return aws.Config{}, inputError
			}),
	} {
		if _, err := auth.LoadAWSSDKConfigForTest(t.Context(), e); err == nil ||
			err.Error() != "cynative mcp: AWS configuration could not be loaded" {
			t.Fatalf("unexpected load diagnostic: %v", err)
		}
	}
}

func TestWorkGate_CachedCredentials(t *testing.T) {
	t.Parallel()

	t.Run("Google ADC", func(t *testing.T) {
		t.Parallel()
		testCachedADC(t)
	})

	root, cancelRoot := context.WithCancel(t.Context())
	t.Cleanup(cancelRoot)
	gate := workgate.New(root, workgate.Config{WireBurst: 1, WireRate: 0.001})
	var sends atomic.Int32
	e := auth.WithAWSTransport(auth.NoProxy().WithWorkGate(gate),
		func(*http.Transport, *net.Dialer) http.RoundTripper {
			return mcpAWSWire(func(*http.Request) (*http.Response, error) {
				sends.Add(1)

				return mcpAWSReply(http.StatusOK, `{"AccessKeyId":"fixture","SecretAccessKey":"test"}`), nil
			})
		})
	opts := awsSDKOptions(t, e)
	base := aws.NewCredentialsCache(endpointcreds.New("http://container.test/token", opts.EndpointCredentialOptions))
	creds := auth.AWSBoundCredentialsForTest(e, base, 0)
	if _, err := creds.Retrieve(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	t.Cleanup(cancel)
	if _, err := creds.Retrieve(ctx); err != nil {
		t.Fatalf("cache hit consumed a work unit: %v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://wire.test/", nil)
	if _, err := opts.HTTPClient.Do(req); !errors.Is(err, context.DeadlineExceeded) || sends.Load() != 1 {
		t.Fatalf("next wire request returned %v, total sends = %d", err, sends.Load())
	}
	cancelRoot()
	if _, err := creds.Retrieve(t.Context()); err != nil {
		t.Fatalf("cache hit after root cancellation: %v", err)
	}
	if cli := auth.AWSBoundCredentialsForTest(auth.NoProxy(), base, 0); cli != base {
		t.Fatal("CLI AWS credentials changed")
	}
}

func testMCPAWSAmbient(t *testing.T) {
	t.Helper()

	env := awsconfig.EnvConfig{
		Credentials: aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture"},
	}
	e := auth.WithAWSConfigSources(auth.NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{})),
		func() (awsconfig.EnvConfig, error) { return env, nil },
		func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error) {
			return &awsconfig.SharedConfig{}, nil
		},
	)
	e = auth.WithAWSFinalLoader(e, func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
		return aws.Config{Credentials: mcpAWSDeadlineProbe{t}}, nil
	})
	cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	if _, retrieveErr := cfg.Credentials.Retrieve(t.Context()); retrieveErr != nil {
		t.Fatal(retrieveErr)
	}
}

type mcpAWSDeadlineProbe struct{ t *testing.T }

func (p mcpAWSDeadlineProbe) Retrieve(ctx context.Context) (aws.Credentials, error) {
	p.t.Helper()
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 10*time.Second {
		p.t.Fatal("the published config lacks the 10s credential wait bound")
	}

	return aws.Credentials{}, nil
}

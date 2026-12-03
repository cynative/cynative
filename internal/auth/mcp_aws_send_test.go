package auth_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/endpointcreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpAWSRegion           = "us-east-1"
	mcpAWSCallerIdentityOK = `<GetCallerIdentityResponse><GetCallerIdentityResult>` +
		`<Account>000000000000</Account><Arn>arn:aws:iam::000000000000:user/test</Arn>` +
		`<UserId>fixture</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`
	mcpAWSAssumeRoleOK = `<AssumeRoleResponse><AssumeRoleResult><Credentials>` +
		`<AccessKeyId>fixture-assumed</AccessKeyId><SecretAccessKey>fixture-secret</SecretAccessKey>` +
		`<SessionToken>fixture-token</SessionToken><Expiration>2099-01-02T03:04:05Z</Expiration>` +
		`</Credentials><AssumedRoleUser><Arn>arn:aws:sts::000000000000:assumed-role/fixture/s</Arn>` +
		`<AssumedRoleId>fixture:s</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>`
	mcpAWSStaticProfile = "[profile chosen]\naws_access_key_id = fixture-key\naws_secret_access_key = fixture-secret\n"
)

// realAWSLoader runs the SDK loader on the production options. The SDK reads
// the process environment, not the fixture the preflight sees, so it pins the
// fixture's profile and region and reports the fixture env as its env source.
func realAWSLoader(
	env awsconfig.EnvConfig, region string,
) func(context.Context, ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
	return func(ctx context.Context, options ...func(*awsconfig.LoadOptions) error) (aws.Config, error) {
		options = append(options,
			awsconfig.WithSharedConfigProfile(env.SharedConfigProfile), awsconfig.WithRegion(region))
		cfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
		for i, source := range cfg.ConfigSources {
			if _, ok := source.(awsconfig.EnvConfig); ok {
				cfg.ConfigSources[i] = env
			}
		}

		return cfg, err
	}
}

// mcpAWSRealEgress wires the fixture env, the real loader and a counting wire
// onto one gate.
func mcpAWSRealEgress(
	t *testing.T, env awsconfig.EnvConfig, gate *workgate.Gate, wire mcpAWSWire,
) *auth.Egress {
	t.Helper()
	e := auth.WithAWSConfigSources(auth.NoProxy().WithWorkGate(gate),
		func() (awsconfig.EnvConfig, error) { return env, nil }, auth.LoadAWSSharedProfileForTest)
	e = auth.WithAWSFinalLoader(e, realAWSLoader(env, mcpAWSRegion))

	return auth.WithAWSTransport(e, func(*http.Transport, *net.Dialer) http.RoundTripper { return wire })
}

func countingSTSWire(sends *atomic.Int32, body string) mcpAWSWire {
	return func(*http.Request) (*http.Response, error) {
		sends.Add(1)

		return mcpAWSReply(http.StatusOK, body), nil
	}
}

func assertMCPGateExhausted(t *testing.T, gate *workgate.Gate) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := gate.Begin(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the send did not debit the gate's only token: %v", err)
	}
}

type failingAWSClient struct{ t *testing.T }

func (c failingAWSClient) Do(*http.Request) (*http.Response, error) {
	c.t.Error("the SDK sent through its configured HTTP client instead of the charged shim")

	return nil, errors.New("unexpected send")
}

func TestMCPAWSPlaceholder_Refuses(t *testing.T) {
	t.Parallel()

	placeholder := auth.AWSPlaceholderClientForTest(auth.NoProxy())
	tr := placeholder.GetTransport()
	if tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 {
		t.Fatal("the placeholder must not negotiate HTTP/2")
	}
	copied := placeholder.WithDialerOptions(func(d *net.Dialer) {
		d.Control = func(string, string, syscall.RawConn) error {
			t.Error("the placeholder dialed")

			return errors.New("unexpected dial")
		}
	})
	for name, client := range map[string]interface {
		Do(*http.Request) (*http.Response, error)
	}{"placeholder": placeholder, "dialer copy": copied} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://sts.amazonaws.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, doErr := client.Do(req); !errors.Is(doErr, auth.ErrMCPAWSPlaceholderSendForTest) {
			t.Fatalf("%s returned %v", name, doErr)
		}
	}
}

// chargedSendOnce runs the shim once over a client that returns reply and
// sendErr, and fails the test unless it sent exactly once and skipped next.
func chargedSendOnce(t *testing.T, reply *http.Response, sendErr error) (middleware.DeserializeOutput, error) {
	t.Helper()
	var calls int
	shim := auth.NewMCPChargedSendForTest(smithyhttp.ClientDoFunc(func(*http.Request) (*http.Response, error) {
		calls++

		return reply, sendErr
	}))
	if shim.ID() != auth.MCPChargedSendID {
		t.Fatalf("shim ID = %q", shim.ID())
	}
	req := smithyhttp.NewStackRequest().(*smithyhttp.Request)
	req.URL = &url.URL{Scheme: "https", Host: "sts.test", Path: "/"}
	out, _, err := shim.HandleDeserialize(t.Context(), middleware.DeserializeInput{Request: req},
		middleware.DeserializeHandlerFunc(func(context.Context, middleware.DeserializeInput) (
			middleware.DeserializeOutput, middleware.Metadata, error,
		) {
			t.Error("the shim called the next handler")

			return middleware.DeserializeOutput{}, middleware.Metadata{}, nil
		}))
	if calls != 1 {
		t.Fatalf("the shim sent %d times", calls)
	}

	return out, err
}

func TestMCPChargedSend_Contract(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("fixture send failure")
	for _, sendErr := range []error{nil, sentinel} {
		t.Run(func() string {
			if sendErr == nil {
				return "success"
			}

			return "send error"
		}(), func(t *testing.T) {
			t.Parallel()
			reply := mcpAWSReply(http.StatusOK, "")
			out, err := chargedSendOnce(t, reply, sendErr)
			raw, ok := out.RawResponse.(*smithyhttp.Response)
			if !ok || raw.Response != reply || out.Result != nil {
				t.Fatalf("raw response = %#v, result = %v", out.RawResponse, out.Result)
			}
			if sendErr == nil {
				if err != nil {
					t.Fatal(err)
				}

				return
			}
			if _, isSend := errors.AsType[*smithyhttp.RequestSendError](err); !isSend || !errors.Is(err, sentinel) {
				t.Fatalf("send error = %v", err)
			}
		})
	}
}

func TestRemoveMCPChargedSend(t *testing.T) {
	t.Parallel()

	stack := middleware.NewStack("fixture", smithyhttp.NewStackRequest)
	if err := auth.AddMCPChargedSendForTest(&http.Client{})(stack); err != nil {
		t.Fatal(err)
	}
	if _, ok := stack.Deserialize.Get(auth.MCPChargedSendID); !ok {
		t.Fatal("the shim was not added")
	}
	for range 2 {
		if err := auth.RemoveMCPChargedSendForTest(stack); err != nil {
			t.Fatal(err)
		}
		if _, ok := stack.Deserialize.Get(auth.MCPChargedSendID); ok {
			t.Fatal("the shim survived removal")
		}
	}
}

func TestMCPAWS_ContainerEndpointWithoutShim(t *testing.T) {
	t.Parallel()

	opts, main, err := auth.AWSMCPOptionsForTest(
		auth.NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{})),
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.APIOptions) != 1 {
		t.Fatalf("API options = %d, want the shim alone", len(opts.APIOptions))
	}
	orig := make([]func(*middleware.Stack) error, 1, 2)
	orig[0] = opts.APIOptions[0]
	endpoint := endpointcreds.Options{APIOptions: orig}
	opts.EndpointCredentialOptions(&endpoint)
	if orig[:2][1] != nil {
		t.Fatal("the container option wrote into the shared API option list")
	}
	stack := middleware.NewStack("container", smithyhttp.NewStackRequest)
	for _, apply := range endpoint.APIOptions {
		if applyErr := apply(stack); applyErr != nil {
			t.Fatal(applyErr)
		}
	}
	if _, ok := stack.Deserialize.Get(auth.MCPChargedSendID); ok {
		t.Fatal("the container credential stack kept the shim")
	}
	client, ok := endpoint.HTTPClient.(*http.Client)
	if !ok || client == main || client.Timeout != 20*time.Second {
		t.Fatalf("container client = %T, want its own 20s client", endpoint.HTTPClient)
	}
}

func TestMCPAWS_ShimRoutesServiceClients(t *testing.T) {
	t.Parallel()

	t.Run("credential flow", func(t *testing.T) {
		t.Parallel()
		env := awsProfileFixture(t, "[profile chosen]\nrole_arn = arn:aws:iam::000000000000:role/fixture\n"+
			"source_profile = base\n[profile base]\naws_access_key_id = fixture-key\n"+
			"aws_secret_access_key = fixture-secret\n")
		gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
		var sends atomic.Int32
		cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(),
			mcpAWSRealEgress(t, env, gate, countingSTSWire(&sends, mcpAWSAssumeRoleOK)))
		if err != nil {
			t.Fatal(err)
		}
		if _, retrieveErr := cfg.Credentials.Retrieve(t.Context()); retrieveErr != nil || sends.Load() != 1 {
			t.Fatalf("assume role: %v after %d sends", retrieveErr, sends.Load())
		}
		assertMCPGateExhausted(t, gate)
	})
	t.Run("post-load service client", func(t *testing.T) {
		t.Parallel()
		cfg, gate, sends := loadStaticMCPAWS(t)
		client := sts.NewFromConfig(cfg, func(o *sts.Options) { o.HTTPClient = failingAWSClient{t} })
		if _, err := client.GetCallerIdentity(t.Context(), &sts.GetCallerIdentityInput{}); err != nil ||
			sends.Load() != 1 {
			t.Fatalf("post-load call: %v after %d sends", err, sends.Load())
		}
		assertMCPGateExhausted(t, gate)
		bare := sts.NewFromConfig(cfg, func(o *sts.Options) {
			o.HTTPClient = auth.AWSPlaceholderClientForTest(auth.NoProxy())
			o.APIOptions = nil
			o.Retryer = aws.NopRetryer{}
		})
		if _, err := bare.GetCallerIdentity(
			t.Context(), &sts.GetCallerIdentityInput{},
		); !errors.Is(err, auth.ErrMCPAWSPlaceholderSendForTest) || sends.Load() != 1 {
			t.Fatalf("placeholder call: %v after %d sends", err, sends.Load())
		}
	})
	t.Run("post-load HTTP client", func(t *testing.T) {
		t.Parallel()
		cfg, gate, sends := loadStaticMCPAWS(t)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://sts.us-east-1.amazonaws.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := cfg.HTTPClient.Do(req)
		if err != nil || sends.Load() != 1 {
			t.Fatalf("config HTTP client: %v after %d sends", err, sends.Load())
		}
		_ = res.Body.Close()
		assertMCPGateExhausted(t, gate)
	})
	t.Run("closed gate", func(t *testing.T) {
		t.Parallel()
		cfg, gate, sends := loadStaticMCPAWS(t)
		gate.Close(workgate.ErrAuditFailure)
		if _, err := sts.NewFromConfig(cfg).GetCallerIdentity(
			t.Context(), &sts.GetCallerIdentityInput{},
		); !errors.Is(err, workgate.ErrAuditFailure) || sends.Load() != 0 {
			t.Fatalf("closed gate: %v after %d sends", err, sends.Load())
		}
	})
}

func loadStaticMCPAWS(t *testing.T) (aws.Config, *workgate.Gate, *atomic.Int32) {
	t.Helper()
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
	sends := new(atomic.Int32)
	env := awsProfileFixture(t, mcpAWSStaticProfile)
	cfg, err := auth.LoadAWSSDKConfigForTest(t.Context(),
		mcpAWSRealEgress(t, env, gate, countingSTSWire(sends, mcpAWSCallerIdentityOK)))
	if err != nil {
		t.Fatal(err)
	}

	return cfg, gate, sends
}

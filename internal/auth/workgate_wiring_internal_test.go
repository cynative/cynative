package auth

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/workgate"
)

func TestWorkGate_HTTPClientWiring(t *testing.T) {
	t.Parallel()

	for _, tc := range workGateHTTPClients() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gate := workgate.New(t.Context(), workgate.Config{})
			gate.Close(workgate.ErrAuditFailure)
			base := NoProxy()
			egress := base.WithWorkGate(gate)
			if egress == base || base.WorkGate() != nil || egress.WorkGate() != gate {
				t.Fatal("attaching the gate must copy Egress")
			}
			if err := tc.send(t.Context(), egress); !errors.Is(err, workgate.ErrAuditFailure) {
				t.Fatalf("production request returned %v, want the work gate's audit failure", err)
			}
		})
	}
}

func TestWorkGate_GoogleClientRouting(t *testing.T) {
	t.Parallel()

	e := mustEgress(
		t,
		map[string]string{"HTTP_PROXY": "http://proxy.test:3128", "HTTPS_PROXY": "http://proxy.test:3128"},
	).WithWorkGate(nil)
	if e.adcFinder() == nil || e.googleMetadataClient() != nil {
		t.Fatal("CLI should have a finder and delegate metadata to the SDK")
	}
	var transports []*http.Transport
	e.adc.transport = func(tr http.RoundTripper) http.RoundTripper {
		transports = append(transports, tr.(*http.Transport))
		return tr
	}
	e = e.WithWorkGate(workgate.New(t.Context(), workgate.Config{}))
	_ = e.withMCPRefreshClient(t.Context())
	if len(transports) != 2 || transports[0].Proxy != nil || !transports[0].DisableKeepAlives {
		t.Fatal("metadata requires a direct transport without stale connection retries")
	}
	refresh := transports[1]
	req := httptest.NewRequest(http.MethodPost, "https://oauth.test/token", nil)
	if proxy, err := refresh.Proxy(req); err != nil || proxy == nil || proxy.Host != "proxy.test:3128" {
		t.Fatalf("ADC file refresh route = %v, error = %v", proxy, err)
	}
	if suffix := metadataTokenSuffix(nil); suffix != "instance/service-accounts/default/token" {
		t.Fatalf("unscoped metadata token path = %q", suffix)
	}
}

func TestWorkGate_GoogleMetadataProbeSendsOnce(t *testing.T) {
	t.Parallel()

	probe := metadataProbe{sent: true}
	req := httptest.NewRequest(http.MethodGet, "http://metadata.test/", nil)
	next := func(*http.Request) (*http.Response, error) {
		t.Error("probe dispatched a second request")
		return nil, errors.New("unexpected second dispatch")
	}
	if _, err := probe.roundTrip(req, next); !errors.Is(err, errMCPMetadataProject) {
		t.Fatalf("second probe dispatch returned %v", err)
	}
}

type workGateClientCase struct {
	name string
	send func(context.Context, *Egress) error
}

func workGateHTTPClients() []workGateClientCase {
	return []workGateClientCase{
		{"AWS SDK client", func(ctx context.Context, e *Egress) error {
			var opts awsconfig.LoadOptions
			for _, option := range e.awsConfigOptions() {
				if err := option(&opts); err != nil {
					return err
				}
			}

			return sendWorkGateProbe(ctx, opts.HTTPClient)
		}},
		{"generic and public catalog client", func(ctx context.Context, e *Egress) error {
			return sendWorkGateProbe(ctx, e.HTTPClient(0))
		}},
		{"Azure SDK client", func(ctx context.Context, e *Egress) error {
			return sendWorkGateProbe(ctx, e.azureClientOptions(cloud.AzurePublic).Transport)
		}},
		{"OAuth refresh client", func(ctx context.Context, e *Egress) error {
			return sendWorkGateProbe(ctx, e.withRefreshClient(ctx).Value(oauth2.HTTPClient).(*http.Client))
		}},
		{"MCP Google ADC refresh client", func(ctx context.Context, e *Egress) error {
			return sendWorkGateProbe(ctx, e.withMCPRefreshClient(ctx).Value(oauth2.HTTPClient).(*http.Client))
		}},
		{"Google metadata client", func(ctx context.Context, e *Egress) error {
			_, err := e.googleMetadataClient().GetWithContext(ctx, "instance/service-accounts/default/email")
			return err
		}},
		{"Google metadata ADC discovery", func(ctx context.Context, e *Egress) error {
			e.adc.lookup = func(string) (string, bool) { return "", false }
			e.adc.readFile = func(string) ([]byte, error) { return nil, fs.ErrNotExist }
			_, err := e.adcFinder()(ctx)
			return err
		}},
		{"Google API client", func(ctx context.Context, e *Egress) error {
			token := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test"})
			return sendWorkGateProbe(ctx, e.apiClient(ctx, token))
		}},
		{"GitHub probe", func(ctx context.Context, e *Egress) error {
			return sendWorkGateProbe(ctx, guardedGithubClient(e))
		}},
		{"GitLab probe", func(ctx context.Context, e *Egress) error {
			hc, err := buildProbeClient(&gitlabProvider{host: "gitlab.test", egress: e})
			if err != nil {
				return err
			}

			return sendWorkGateProbe(ctx, hc)
		}},
		{"GitHub bootstrap spec", func(ctx context.Context, e *Egress) error {
			_, err := newGithubOpenAPIFetcher(e)(ctx)

			return err
		}},
		{"GitLab bootstrap spec", func(ctx context.Context, e *Egress) error {
			_, err := newGitLabOpenAPIFetcher(e)(ctx)

			return err
		}},
		{"GitLab release bootstrap spec", func(ctx context.Context, e *Egress) error {
			_, err := newGitLabOpenAPIRefFetcher(e, "v18.0.0-ee")(ctx)

			return err
		}},
		{"pinned Kubernetes client", func(ctx context.Context, e *Egress) error {
			hc, err := pinnedHTTPClient("", "", "", "", e, e.Route(mustURL("https://cluster.test")), nil)
			if err != nil {
				return err
			}

			return sendWorkGateProbe(ctx, hc)
		}},
	}
}

type workGateRequester interface {
	Do(*http.Request) (*http.Response, error)
}

func sendWorkGateProbe(ctx context.Context, client workGateRequester) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://wire.test/", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}

	return resp.Body.Close()
}

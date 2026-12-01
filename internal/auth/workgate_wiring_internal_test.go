package auth

import (
	"context"
	"errors"
	"net/http"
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

package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	awshardening "github.com/cynative/cynative/internal/auth/aws"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
	"github.com/cynative/cynative/internal/workgate"
)

// fakeTokenCred is a no-op azcore.TokenCredential for tests.
type fakeTokenCred struct{}

func (fakeTokenCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{}, nil
}

// wantQuietSkip fails unless out is a skipped (no-provider) outcome whose single
// status is not visible (ambient-quiet).
func wantQuietSkip(t *testing.T, out connectorOutcome) {
	t.Helper()
	if len(out.providers) != 0 || out.visible[0] {
		t.Fatalf("out=%+v, want quiet skip", out)
	}
}

// wantLoudSkip fails unless out is a skipped (no-provider) outcome whose single
// status is visible (loud).
func wantLoudSkip(t *testing.T, out connectorOutcome) {
	t.Helper()
	if len(out.providers) != 0 || !out.visible[0] {
		t.Fatalf("out=%+v, want loud skip", out)
	}
}

// stubDeps returns a registrationDeps whose seams all succeed and whose builders
// return non-nil stub providers. Individual tests override the fields they probe.
func stubDeps() *registrationDeps {
	return &registrationDeps{ //nolint:exhaustruct // posture labels default empty; diagnostics set to Discard.
		diagnostics:    io.Discard,
		egress:         NoProxy(),
		lookupEnv:      envFrom(nil),
		fileExists:     func(string) bool { return false },
		homeDir:        "/home/u",
		tokenForHost:   func(context.Context) (string, bool, error) { return "tok", true, nil },
		validateGithub: func(context.Context, string) (string, error) { return "@octocat", nil },
		discoverGitLab: func(context.Context, string, string, *workgate.Gate) (glabCredential, error) {
			return glabCredential{AccessToken: "glpat-x"}, nil //nolint:exhaustruct // env PAT.
		},
		buildGitLab: func(GitLabHardeningConfig, string, glabCredential) (*gitlabProvider, error) {
			return &gitlabProvider{ //nolint:exhaustruct // bare.
				tokenSource: oauth2.StaticTokenSource(
					&oauth2.Token{AccessToken: "glpat-x"},
				), //nolint:exhaustruct // access.
			}, nil
		},
		validateGitLab:      func(context.Context, *gitlabProvider) (string, error) { return "alice", nil },
		fetchGitLabMetadata: func(context.Context, *gitlabProvider) metadataOutcome { return metadataOutcome{} },
		loadAWS:             func(context.Context) (aws.Config, error) { return aws.Config{}, nil }, //nolint:exhaustruct // zero cfg.
		retrieveAWS:         func(context.Context, aws.Config) error { return nil },
		validateAWS: func(context.Context, aws.Config) (string, string, string, error) {
			return "123 · arn:aws:iam::123:user/u", "arn:aws:iam::123:user/u", "123", nil
		},
		resolveScopeAWS: func(context.Context, string, string, aws.Config) (awshardening.ScopeResult, aws.CredentialsProvider) {
			return awshardening.ScopeResult{Mode: awshardening.CredScopeDisabled}, nil //nolint:exhaustruct // bare.
		},
		buildAWS: func(aws.Config, aws.CredentialsProvider) (*awsProvider, *eksProvider) {
			return &awsProvider{}, &eksProvider{} //nolint:exhaustruct // bare.
		},
		findGCP:           func(context.Context) (*google.Credentials, error) { return &google.Credentials{}, nil }, //nolint:exhaustruct // zero.
		probeGCP:          func(context.Context) error { return nil },
		gcpIdentity:       func(context.Context, *google.Credentials) string { return "proj · me@x" },
		buildGCP:          func(*google.Credentials) (*gcpProvider, *gkeProvider) { return &gcpProvider{}, &gkeProvider{} }, //nolint:exhaustruct // bare.
		newAzure:          func() (azcore.TokenCredential, error) { return fakeTokenCred{}, nil },
		probeAzure:        func(context.Context, azcore.TokenCredential) error { return nil },
		azureIdentity:     func(context.Context, azcore.TokenCredential) string { return "me@tenant" },
		buildAzure:        func(azcore.TokenCredential) (*azureProvider, *aksProvider) { return &azureProvider{}, &aksProvider{} }, //nolint:exhaustruct // bare.
		loadKube:          func() (resolvedCluster, error, error) { return resolvedCluster{}, nil, nil },                           //nolint:exhaustruct // zero.
		buildKube:         func(resolvedCluster) *kubernetesProvider { return &kubernetesProvider{} },                              //nolint:exhaustruct // bare.
		probeKube:         func(context.Context, *kubernetesProvider) error { return nil },
		validateAWSPolicy: func(context.Context, aws.Config, string) error { return nil },
		validateGCPRole:   func(context.Context, string) error { return nil },
		validateAzureRole: func(context.Context, azcore.TokenCredential, string) (string, error) {
			return "acdd72a7-3385-48ef-bd42-f606fba81ae7", nil
		},
	}
}

func TestRegisterAWS_MCPRefreshRetry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		cause error
		calls int
	}{
		{"server error", statusError{http.StatusServiceUnavailable}, 2},
		{"rate limited", statusError{http.StatusTooManyRequests}, 2},
		{"timeout", timeoutError{}, 2},
		{"denied", statusError{http.StatusForbidden}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := stubDeps()
			d.egress = d.egress.WithWorkGate(workgate.New(t.Context(), workgate.Config{}))
			var calls int
			firstErr := fmt.Errorf("private endpoint text: %w", tc.cause)
			inner := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				calls++
				if calls == 1 {
					return aws.Credentials{AccessKeyID: "partial"}, firstErr
				}
				return aws.Credentials{}, nil
			})
			provider := d.egress.boundAWSCredentials(inner)
			d.retrieveAWS = func(ctx context.Context, _ aws.Config) error {
				creds, err := provider.Retrieve(ctx)
				if calls == 1 && (creds.AccessKeyID != "" || err == nil || err.Error() != errMCPAWSRefresh.Error() ||
					errors.Is(err, tc.cause)) {
					t.Fatalf("failed refresh exposed credentials or provider diagnostics")
				}
				return err
			}
			out := d.registerAWS(t.Context(), false)
			if calls != tc.calls || out.statuses[0].Available != (tc.calls == 2) {
				t.Fatalf("retrieved %d times, outcome %+v", calls, out)
			}
		})
	}
}

func TestRegisterAWS_Success(t *testing.T) {
	t.Parallel()
	out := stubDeps().registerAWS(context.Background(), false)
	if len(out.providers) != 2 || len(out.statuses) != 1 || len(out.visible) != 1 || !out.visible[0] {
		t.Fatalf("out=%+v, want 2 providers + 1 visible folded status", out)
	}
	if !out.statuses[0].Available || out.statuses[0].Identity != "123 · arn:aws:iam::123:user/u" {
		t.Fatalf("out=%+v, want aws identity", out)
	}
	if out.statuses[0].Managed != eksProviderName {
		t.Fatalf("aws status Managed=%q, want %q", out.statuses[0].Managed, eksProviderName)
	}
}

func TestRegisterAWS_Outcome(t *testing.T) {
	t.Parallel()

	t.Run("retrieve fail ambient quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.retrieveAWS = func(context.Context, aws.Config) error { return errors.New("no creds") }
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || out.visible[0] {
			t.Fatalf("out=%+v, want quiet skip", out)
		}
	})

	t.Run("retrieve fail ambient verbose loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.retrieveAWS = func(context.Context, aws.Config) error { return errors.New("no creds") }
		out := d.registerAWS(context.Background(), true)
		if !out.visible[0] || out.statuses[0].Reason != "aws_hardening: skipped (no usable credentials): no creds" {
			t.Fatalf("out=%+v, want loud verbose skip with reason", out)
		}
	})

	t.Run("retrieve fail explicit loud by default", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"AWS_PROFILE": "dev"})
		d.retrieveAWS = func(context.Context, aws.Config) error { return errors.New("no creds") }
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || !out.visible[0] {
			t.Fatalf("out=%+v, want explicit loud skip", out)
		}
	})

	t.Run("load fail loud and skips retrieve", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		retrieved := false
		d.loadAWS = func(context.Context) (aws.Config, error) { return aws.Config{}, errors.New("bad") } //nolint:exhaustruct // zero.
		d.retrieveAWS = func(context.Context, aws.Config) error { retrieved = true; return nil }
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || retrieved || !out.visible[0] {
			t.Fatalf("out=%+v retrieved=%v", out, retrieved)
		}
	})

	t.Run("retrieve fail explicit via default-profile config loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.awsDefaultProfileCreds = true // creds in ~/.aws/config [default], no env selector.
		d.retrieveAWS = func(context.Context, aws.Config) error { return errors.New("sso token expired") }
		out := d.registerAWS(context.Background(), false)
		if !out.visible[0] {
			t.Fatal("default-profile-config AWS retrieve-fail must be loud by default (no silent drop)")
		}
	})
}

// TestRegisterAWS_Liveness covers the STS GetCallerIdentity liveness check, the
// transient-error escalation, and the bounded probe context.
func TestRegisterAWS_Liveness(t *testing.T) {
	t.Parallel()

	t.Run("retrieve ok but STS validate fail ambient quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
			return "", "", "", errors.New("InvalidClientTokenId")
		}
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || out.visible[0] {
			t.Fatalf("out=%+v (revoked key must skip, quiet when ambient)", out)
		}
	})

	t.Run("retrieve ok but STS validate fail explicit loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"AWS_PROFILE": "dev"})
		d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
			return "", "", "", errors.New("InvalidClientTokenId")
		}
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || !out.visible[0] {
			t.Fatalf("out=%+v (revoked explicit key must skip+loud)", out)
		}
	})

	t.Run("transient validate fail loud even ambient", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
			return "", "", "", context.DeadlineExceeded
		}
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 || !out.visible[0] {
			t.Fatalf("out=%+v (transient ambient must be loud)", out)
		}
	})

	t.Run("validate not called when retrieve fails", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.retrieveAWS = func(context.Context, aws.Config) error { return errors.New("no creds") }
		validated := false
		d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
			validated = true
			return "", "", "", nil
		}
		d.registerAWS(context.Background(), false)
		if validated {
			t.Fatal("validateAWS must not run when retrieve already failed")
		}
	})

	t.Run("probe ctx deadline is ~credentialProbeTimeout", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var remaining time.Duration
		var hadDeadline bool
		d.retrieveAWS = func(ctx context.Context, _ aws.Config) error {
			if dl, ok := ctx.Deadline(); ok {
				hadDeadline = true
				remaining = time.Until(dl)
			}

			return nil
		}
		d.registerAWS(context.Background(), false)
		// Pin the actual value (not just existence): a wrong const is caught.
		if !hadDeadline || remaining <= 4*time.Second || remaining > 5*time.Second {
			t.Fatalf("hadDeadline=%v remaining=%v, want in (4s, 5s]", hadDeadline, remaining)
		}
	})
}

func TestRegisterGCP_Outcome(t *testing.T) {
	t.Parallel()

	t.Run("ambient probe failure is quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeGCP = func(context.Context) error { return errors.New("denied") }
		wantQuietSkip(t, d.registerGCP(context.Background(), false))
	})

	t.Run("explicit probe failure is loud with reason", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "/k"})
		d.probeGCP = func(context.Context) error { return errors.New("denied") }
		out := d.registerGCP(context.Background(), false)
		wantLoudSkip(t, out)
		if out.statuses[0].Reason == "" {
			t.Fatalf("out=%+v, want loud skip with reason", out)
		}
	})

	t.Run("ambient find failure is quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.findGCP = func(context.Context) (*google.Credentials, error) { return nil, errors.New("no adc") }
		wantQuietSkip(t, d.registerGCP(context.Background(), false))
	})

	t.Run("ambient find failure verbose loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.findGCP = func(context.Context) (*google.Credentials, error) { return nil, errors.New("no adc") }
		wantLoudSkip(t, d.registerGCP(context.Background(), true))
	})

	t.Run("ambient transient probe failure is loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeGCP = func(context.Context) error { return context.DeadlineExceeded }
		wantLoudSkip(t, d.registerGCP(context.Background(), false))
	})

	t.Run("success registers with identity", func(t *testing.T) {
		t.Parallel()
		out := stubDeps().registerGCP(context.Background(), false)
		if len(out.providers) != 2 || len(out.statuses) != 1 || len(out.visible) != 1 || !out.visible[0] ||
			!out.statuses[0].Available || out.statuses[0].Identity != "proj · me@x" {
			t.Fatalf("out=%+v, want 2 providers + gcp identity", out)
		}
		if out.statuses[0].Managed != gkeProviderName {
			t.Fatalf("gcp status Managed=%q, want %q", out.statuses[0].Managed, gkeProviderName)
		}
	})

	t.Run("probe ctx carries a deadline", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var hadDeadline bool
		d.probeGCP = func(ctx context.Context) error { _, hadDeadline = ctx.Deadline(); return nil }
		d.registerGCP(context.Background(), false)
		if !hadDeadline {
			t.Fatal("registerGCP must bound the probe ctx with a deadline")
		}
	})

	t.Run("findGCP ctx is unbounded (registered source not poisoned)", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var findHadDeadline bool
		d.findGCP = func(ctx context.Context) (*google.Credentials, error) {
			_, findHadDeadline = ctx.Deadline()

			return &google.Credentials{}, nil //nolint:exhaustruct // zero creds.
		}
		d.registerGCP(context.Background(), false)
		// The returned TokenSource retains this ctx for the session, so it must
		// NOT be the bounded/cancelled probe ctx.
		if findHadDeadline {
			t.Fatal("findGCP must receive an unbounded ctx (its TokenSource is retained for the session)")
		}
	})
}

func TestRegisterAzure_Outcome(t *testing.T) {
	t.Parallel()

	t.Run("explicit probe failure loud with reason", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"AZURE_TENANT_ID": "t"})
		d.probeAzure = func(context.Context, azcore.TokenCredential) error { return errors.New("arm denied") }
		out := d.registerAzure(context.Background(), false)
		wantLoudSkip(t, out)
		if out.statuses[0].Reason != "azure_hardening: skipped (no usable credentials): arm denied" {
			t.Fatalf("out=%+v, want loud skip with reason", out)
		}
	})

	t.Run("chain failure ambient quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.newAzure = func() (azcore.TokenCredential, error) { return nil, errors.New("no chain") }
		wantQuietSkip(t, d.registerAzure(context.Background(), false))
	})

	t.Run("chain failure explicit loud by default", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"AZURE_TENANT_ID": "t"})
		d.newAzure = func() (azcore.TokenCredential, error) { return nil, errors.New("no chain") }
		wantLoudSkip(t, d.registerAzure(context.Background(), false))
	})

	t.Run("chain failure ambient verbose loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.newAzure = func() (azcore.TokenCredential, error) { return nil, errors.New("no chain") }
		wantLoudSkip(t, d.registerAzure(context.Background(), true))
	})

	t.Run("ambient probe failure is quiet (no optimistic registration)", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeAzure = func(context.Context, azcore.TokenCredential) error {
			return errors.New("no managed identity")
		}
		wantQuietSkip(t, d.registerAzure(context.Background(), false))
	})

	t.Run("ambient transient probe failure is loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeAzure = func(context.Context, azcore.TokenCredential) error { return context.DeadlineExceeded }
		wantLoudSkip(t, d.registerAzure(context.Background(), false))
	})

	t.Run("success registers with identity", func(t *testing.T) {
		t.Parallel()
		out := stubDeps().registerAzure(context.Background(), false)
		if len(out.providers) != 2 || len(out.statuses) != 1 || len(out.visible) != 1 || !out.visible[0] ||
			!out.statuses[0].Available || out.statuses[0].Identity != "me@tenant" {
			t.Fatalf("out=%+v, want 2 providers + azure identity", out)
		}
		if out.statuses[0].Managed != aksProviderName {
			t.Fatalf("azure status Managed=%q, want %q", out.statuses[0].Managed, aksProviderName)
		}
	})

	t.Run("probe ctx carries a deadline", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var hadDeadline bool
		d.probeAzure = func(ctx context.Context, _ azcore.TokenCredential) error {
			_, hadDeadline = ctx.Deadline()

			return nil
		}
		d.registerAzure(context.Background(), false)
		if !hadDeadline {
			t.Fatal("registerAzure must bound the probe ctx with a deadline")
		}
	})
}

func TestRegisterKube_Outcome(t *testing.T) {
	t.Parallel()

	t.Run("no-current-context ambient quiet", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.loadKube = func() (resolvedCluster, error, error) { //nolint:exhaustruct // zero cluster.
			return resolvedCluster{}, nil, ErrNoCurrentContext
		}
		out := d.registerKube(t.Context(), false)
		if len(out.providers) != 0 || out.visible[0] {
			t.Fatalf("out=%+v, want quiet skip", out)
		}
	})

	t.Run("no-current-context explicit (KUBECONFIG) loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.lookupEnv = envFrom(map[string]string{"KUBECONFIG": "/k"})
		d.loadKube = func() (resolvedCluster, error, error) { //nolint:exhaustruct // zero cluster.
			return resolvedCluster{}, nil, ErrNoCurrentContext
		}
		out := d.registerKube(t.Context(), false)
		if !out.visible[0] {
			t.Fatal("explicit KUBECONFIG no-current-context must be loud")
		}
	})

	t.Run("no-current-context ambient verbose loud", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.loadKube = func() (resolvedCluster, error, error) { //nolint:exhaustruct // zero cluster.
			return resolvedCluster{}, nil, ErrNoCurrentContext
		}
		out := d.registerKube(t.Context(), true)
		if !out.visible[0] {
			t.Fatal("ambient no-current-context must be shown under --verbose")
		}
	})

	t.Run("structural loud even ambient", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.loadKube = func() (resolvedCluster, error, error) { //nolint:exhaustruct // zero cluster.
			return resolvedCluster{}, nil, errors.New("kubernetes: read CA: open /x")
		}
		out := d.registerKube(t.Context(), false)
		if len(out.providers) != 0 || !out.visible[0] {
			t.Fatalf("out=%+v, want loud skip", out)
		}
	})

	// The identity is published verbatim, because it is what the operator reads in
	// the inventory and one of the two places the model learns the cluster's base
	// URL: rebuilding it from the host and port would drop the brackets an IPv6
	// cluster needs (cynative#308).
	for _, tc := range []struct{ name, host, authority, port string }{
		{"dns cluster on 6443", "k8s.example", "k8s.example:6443", "6443"},
		{"ipv6 cluster on 6443", "2001:db8::1", "[2001:db8::1]:6443", "6443"},
		{"cluster on the https default", "k8s.example", "k8s.example", ""},
	} {
		t.Run("success publishes the authority as the identity: "+tc.name, func(t *testing.T) {
			t.Parallel()
			d := stubDeps()
			d.loadKube = func() (resolvedCluster, error, error) {
				return resolvedCluster{host: tc.host, authority: tc.authority, port: tc.port}, nil, nil
			}
			out := d.registerKube(t.Context(), false)
			if len(out.providers) != 1 || !out.statuses[0].Available || out.statuses[0].Identity != tc.authority {
				t.Fatalf("out=%+v, want 1 provider with identity %q", out, tc.authority)
			}
		})
	}
}

func TestRegisterKube_Eager(t *testing.T) {
	t.Parallel()

	t.Run("build + probe success → registered", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		got := d.registerKube(t.Context(), false)
		if len(got.providers) != 1 || !got.statuses[0].Available {
			t.Fatalf("want registered, got %+v", got)
		}
	})

	t.Run("probe fail ambient → quiet unavailable", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeKube = func(context.Context, *kubernetesProvider) error { return errors.New("unreachable") }
		got := d.registerKube(t.Context(), false)
		if len(got.providers) != 0 || got.statuses[0].Available || got.visible[0] {
			t.Fatalf("want quiet unavailable, got %+v", got)
		}
	})

	t.Run("probe fail verbose → loud with cluster validation failed", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.probeKube = func(context.Context, *kubernetesProvider) error { return errors.New("unreachable") }
		got := d.registerKube(t.Context(), true)
		if len(got.providers) != 0 || got.statuses[0].Available || !got.visible[0] {
			t.Fatalf("want loud unavailable, got %+v", got)
		}
		if !strings.Contains(got.statuses[0].Reason, "cluster validation failed") {
			t.Fatalf("want 'cluster validation failed' reason, got %q", got.statuses[0].Reason)
		}
	})

	t.Run("transient probe error → retried twice, loud even ambient", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var calls int
		d.probeKube = func(context.Context, *kubernetesProvider) error {
			calls++

			return context.DeadlineExceeded
		}
		got := d.registerKube(t.Context(), false)
		if calls != 2 || !got.visible[0] || got.statuses[0].Available {
			t.Fatalf("want 2 calls + loud unavailable, got calls=%d %+v", calls, got)
		}
	})

	t.Run("probe receives a bounded ctx", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var hasDeadline bool
		d.probeKube = func(ctx context.Context, _ *kubernetesProvider) error {
			_, hasDeadline = ctx.Deadline()

			return nil
		}
		_ = d.registerKube(t.Context(), false)
		if !hasDeadline {
			t.Fatal("probeKube must receive a deadline-bounded ctx")
		}
	})
}

func TestBoundedIdentity(t *testing.T) {
	t.Parallel()

	t.Run("returns fn result before timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			got := boundedIdentity(t.Context(), nil, time.Second, func(context.Context) string { return "id" })
			if got != "id" {
				t.Errorf("got %q, want id", got)
			}
		})
	})

	t.Run("returns empty when fn outruns the timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			// fn ignores ctx and returns only after the check, so boundedIdentity must not wait.
			got := boundedIdentity(t.Context(), nil, time.Minute, func(context.Context) string {
				<-release

				return "late"
			})
			if got != "" {
				t.Errorf("got %q, want empty (hard-bounded)", got)
			}
		})
	})
}

// wantHiddenStatus requires a status that even a verbose inventory leaves out.
func wantHiddenStatus(t *testing.T, got connectorOutcome) {
	t.Helper()
	if len(got.providers) != 0 || len(got.statuses) != 1 || len(got.visible) != 1 || got.visible[0] ||
		got.statuses[0].Result != ResultNotConfigured {
		t.Fatalf("want one hidden status, got %+v", got)
	}
}

func TestGithubOutcome(t *testing.T) {
	t.Parallel()

	t.Run("absent token → hidden status", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.tokenForHost = func(context.Context) (string, bool, error) { return "", false, nil }
		wantHiddenStatus(t, d.githubOutcome(context.Background(), GithubHardeningConfig{}, true))
	})

	t.Run("resolution error → loud skip", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.tokenForHost = func(context.Context) (string, bool, error) { return "", false, errors.New("keyring") }
		got := d.githubOutcome(context.Background(), GithubHardeningConfig{}, false)
		if len(got.providers) != 0 || len(got.visible) != 1 || !got.visible[0] || got.statuses[0].Available {
			t.Fatalf("want loud unavailable skip, got %+v", got)
		}
	})

	t.Run("valid (baseline) → registered with identity, quiet posture", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		got := d.githubOutcome(context.Background(), GithubHardeningConfig{}, false)
		if len(got.providers) != 1 || !got.statuses[0].Available ||
			got.statuses[0].Identity != "@octocat" || got.statuses[0].Warn {
			t.Fatalf("want registered+@octocat, quiet, got %+v", got)
		}
	})

	t.Run("valid + default:write → registered with loud exposure posture", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		cfg := GithubHardeningConfig{Permissions: map[string]string{"default": "write"}}
		got := d.githubOutcome(context.Background(), cfg, false)
		wantPosture, _ := githubPosture(githubhardening.BuildExposure(cfg.Permissions), cfg.Permissions)
		if len(got.providers) != 1 || !got.statuses[0].Available ||
			!got.statuses[0].Warn || got.statuses[0].Posture != wantPosture {
			t.Fatalf("want registered + Warn=true + Posture=%q, got %+v", wantPosture, got)
		}
	})

	t.Run("invalid (non-transient) → loud skip", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.validateGithub = func(context.Context, string) (string, error) {
			return "", &githubStatusError{code: http.StatusUnauthorized}
		}
		got := d.githubOutcome(context.Background(), GithubHardeningConfig{}, false)
		if len(got.providers) != 0 || !got.visible[0] || got.statuses[0].Available {
			t.Fatalf("want loud skip, got %+v", got)
		}
	})

	t.Run("transient → retried twice then loud skip", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var calls int
		d.validateGithub = func(context.Context, string) (string, error) {
			calls++

			return "", &githubStatusError{code: http.StatusServiceUnavailable}
		}
		got := d.githubOutcome(context.Background(), GithubHardeningConfig{}, false)
		if calls != 2 || len(got.providers) != 0 || !got.visible[0] {
			t.Fatalf("want 2 calls + loud skip, got calls=%d %+v", calls, got)
		}
	})
}

func TestGitlabOutcome(t *testing.T) {
	t.Parallel()

	t.Run("valid → registered with @username identity", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		got := d.gitlabOutcome(context.Background(), GitLabHardeningConfig{}, false) //nolint:exhaustruct // zero cfg.
		if len(got.providers) != 1 || !got.statuses[0].Available || got.statuses[0].Identity != "@alice" {
			t.Fatalf("want registered+@alice, got %+v", got)
		}
	})

	t.Run("self-managed → @username · host identity", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		cfg := GitLabHardeningConfig{APIHost: "gitlab.internal"} //nolint:exhaustruct // only api_host.
		got := d.gitlabOutcome(context.Background(), cfg, false)
		if got.statuses[0].Identity != "@alice · gitlab.internal" {
			t.Fatalf("want '@alice · gitlab.internal', got %q", got.statuses[0].Identity)
		}
	})

	t.Run("valid + default:write permissions → loud posture", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		//nolint:exhaustruct // only permissions.
		cfg := GitLabHardeningConfig{Permissions: map[string]string{"default": "write"}}
		got := d.gitlabOutcome(context.Background(), cfg, false)
		wantPosture, _ := gitlabPosture(gitlabclass.BuildExposure(cfg.Permissions), cfg.Permissions)
		if !got.statuses[0].Warn || got.statuses[0].Posture != wantPosture {
			t.Fatalf("want Warn=true + Posture=%q, got %+v", wantPosture, got)
		}
	})

	// An expired/dead glab session arrives as errGitLabHelperUnavailable from the token
	// source through validateGitLab → the existing wrapper renders a loud, unavailable
	// skip whose Reason carries both the wrapper text and the precise operator steer.
	t.Run("dead glab session → loud skip with precise reason", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.validateGitLab = func(context.Context, *gitlabProvider) (string, error) {
			return "", fmt.Errorf("gitlab: resolve access token: %w", errGitLabHelperUnavailable)
		}
		got := d.gitlabOutcome(context.Background(), GitLabHardeningConfig{}, false) //nolint:exhaustruct // zero cfg.
		if len(got.providers) != 0 || len(got.visible) != 1 || !got.visible[0] || got.statuses[0].Available {
			t.Fatalf("want loud unavailable skip, got %+v", got)
		}
		reason := got.statuses[0].Reason
		if !strings.Contains(reason, "token validation failed") ||
			!strings.Contains(reason, "run `glab auth login`") {
			t.Fatalf("reason %q must carry wrapper text + the operator steer", reason)
		}
	})
}

func TestGitlabOutcome_Skips(t *testing.T) {
	t.Parallel()

	t.Run("absent token → hidden status", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.discoverGitLab = func(context.Context, string, string, *workgate.Gate) (glabCredential, error) {
			return glabCredential{}, nil //nolint:exhaustruct // absent.
		}
		wantHiddenStatus(
			t,
			d.gitlabOutcome(context.Background(), GitLabHardeningConfig{}, true),
		) //nolint:exhaustruct // zero cfg.
	})

	// Discovery error (malformed glab config), build error (ca_cert), and invalid
	// token (non-transient) all yield a loud, visible, unavailable skip.
	loudCases := map[string]func(*registrationDeps){
		"discovery error": func(d *registrationDeps) {
			d.discoverGitLab = func(context.Context, string, string, *workgate.Gate) (glabCredential, error) {
				return glabCredential{}, errors.New("parse glab config") //nolint:exhaustruct // err.
			}
		},
		"build error": func(d *registrationDeps) {
			d.buildGitLab = func(GitLabHardeningConfig, string, glabCredential) (*gitlabProvider, error) {
				return nil, errors.New("ca_cert unreadable")
			}
		},
		"invalid token (non-transient)": func(d *registrationDeps) {
			d.validateGitLab = func(context.Context, *gitlabProvider) (string, error) { return "", errors.New("401") }
		},
	}
	for name, mut := range loudCases {
		t.Run(name+" → loud skip", func(t *testing.T) {
			t.Parallel()
			d := stubDeps()
			mut(d)
			got := d.gitlabOutcome(
				context.Background(),
				GitLabHardeningConfig{},
				false,
			) //nolint:exhaustruct // zero cfg.
			if len(got.providers) != 0 || len(got.visible) != 1 || !got.visible[0] || got.statuses[0].Available {
				t.Fatalf("want loud unavailable skip, got %+v", got)
			}
		})
	}

	t.Run("transient → retried twice then loud skip", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		var calls int
		d.validateGitLab = func(context.Context, *gitlabProvider) (string, error) {
			calls++

			return "", context.DeadlineExceeded
		}
		got := d.gitlabOutcome(context.Background(), GitLabHardeningConfig{}, false) //nolint:exhaustruct // zero cfg.
		if calls != 2 || len(got.providers) != 0 || !got.visible[0] {
			t.Fatalf("want 2 calls + loud skip, got calls=%d %+v", calls, got)
		}
	})
}

// TestGitlabOutcome_HostAdmissionPrecedesDiscovery pins where the served
// authority is admitted, not only that it is. discoverGitLab hands that
// authority to glab as GITLAB_API_HOST, and glabLoginHost passes it as
// GITLAB_HOST too whenever the config host is the default, so a check that ran
// only inside buildGitLab would let the operator's credential store be queried
// for a host this system will not talk to.
//
// The rejected shape is paired with an api_host as well as with a host,
// because api_host is the served authority whenever it is set and
// glabLoginHost forwards that same api_host as the login host whenever the
// configured host is empty or the gitlab.com default. Rows that populate only
// host cannot tell validateGitLabHosts(host, glCfg.APIHost) apart from
// validateGitLabHosts(host, ""), and the second restores the bug this call
// site exists to fix.
//
// The discovery stub records the call rather than failing inside itself, so
// each way of getting this wrong fails on its own assertion: move the check
// back below discovery and discovered goes true; delete it and the default
// stubs carry the run through to an Available status.
func TestGitlabOutcome_HostAdmissionPrecedesDiscovery(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, host, apiHost, wantKey string
	}{
		{"non-ASCII host", "g\u0130tlab.example", "", "connectors.gitlab.host"},
		{"zoned host", "[fe80::1%eth0]:8443", "", "connectors.gitlab.host"},
		// host unset: resolveGitLabHost defaults it to gitlab.com and
		// glabLoginHost hands glab the api_host instead.
		{"non-ASCII api host, no host", "", "api.g\u0130tlab.example", "connectors.gitlab.api_host"},
		{"zoned api host, no host", "", "[fe80::1%eth0]:8443", "connectors.gitlab.api_host"},
		// host written out as the default it would have defaulted to.
		{"non-ASCII api host, default host", "gitlab.com", "api.g\u0130tlab.example", "connectors.gitlab.api_host"},
		// No port on the literal: [net.SplitHostPort] fails on it, so only
		// unbracketing reaches the address underneath.
		{"zoned api host with no port", "gitlab.com", "[fe80::1%25eth0]", "connectors.gitlab.api_host"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := stubDeps()

			discovered := false
			d.discoverGitLab = func(context.Context, string, string, *workgate.Gate) (glabCredential, error) {
				discovered = true

				return glabCredential{AccessToken: "glpat-x"}, nil //nolint:exhaustruct // env PAT.
			}

			//nolint:exhaustruct // the two hosts are the whole configuration under test.
			cfg := GitLabHardeningConfig{Host: tc.host, APIHost: tc.apiHost}
			got := d.gitlabOutcome(context.Background(), cfg, false)

			wantLoudSkip(t, got)
			if discovered {
				t.Fatalf("host %q / api_host %q reached the credential store before it was admitted",
					tc.host, tc.apiHost)
			}
			reason := got.statuses[0].Reason
			if !strings.Contains(reason, "host admission failed") {
				t.Fatalf("reason %q must name the admission failure", reason)
			}
			if !strings.Contains(reason, tc.wantKey) {
				t.Fatalf("reason %q must name the rejected key %q", reason, tc.wantKey)
			}
		})
	}
}

// TestGitlabOutcome_AdmittedHostStillDiscovers is the false-denial half: the
// admission call added above must not turn an ordinary configuration away. A
// self-managed instance on a non-default port is the case with the most moving
// parts, since the served authority carries a port that the host itself does
// not.
func TestGitlabOutcome_AdmittedHostStillDiscovers(t *testing.T) {
	t.Parallel()

	d := stubDeps()
	ctx := t.Context()
	gate := workgate.New(ctx, workgate.Config{})
	d.egress = d.egress.WithWorkGate(gate)
	d.discoverGitLab = func(caller context.Context, loginHost, apiHost string, gotGate *workgate.Gate) (glabCredential, error) {
		if caller != ctx || gotGate != gate || loginHost != "gitlab.internal" || apiHost != "api.gitlab.internal:8443" {
			t.Fatalf("glab discovery passed unexpected caller, gate or host: %q %q", loginHost, apiHost)
		}

		return glabCredential{AccessToken: "fixture"}, nil
	}
	//nolint:exhaustruct // the two hosts are the whole configuration under test.
	cfg := GitLabHardeningConfig{Host: "gitlab.internal:8443", APIHost: "api.gitlab.internal:8443"}
	got := d.gitlabOutcome(ctx, cfg, false)

	if len(got.providers) != 1 || !got.statuses[0].Available {
		t.Fatalf("want an available gitlab provider, got %+v", got)
	}
}

func TestRegisterAWS_ScopeDegraded_rendersDisabledStillAvailable(t *testing.T) {
	t.Parallel()
	d := stubDeps()
	d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
		return "123 · arn:aws:sts::123:assumed-role/SSO/sess", "arn:aws:sts::123:assumed-role/SSO/sess", "123", nil
	}
	d.resolveScopeAWS = func(context.Context, string, string, aws.Config) (awshardening.ScopeResult, aws.CredentialsProvider) {
		return awshardening.ScopeResult{ //nolint:exhaustruct // mode+reason only.
			Mode:   awshardening.CredScopeDisabled,
			Reason: "assume_role_unavailable",
		}, nil
	}
	out := d.registerAWS(context.Background(), false)
	if len(out.providers) != 2 || !out.statuses[0].Available {
		t.Fatalf("degrade must keep AWS available: %+v", out)
	}
	if !strings.Contains(out.statuses[0].Posture, "enforced=client ·") {
		t.Fatalf("posture=%q, want enforced=client · …", out.statuses[0].Posture)
	}
}

func TestRegisterAWS_ScopeAssumeRole_rendersEnforcedLabel(t *testing.T) {
	t.Parallel()
	d := stubDeps()
	d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
		return "123 · arn:aws:iam::123:user/u", "arn:aws:iam::123:user/u", "123", nil
	}
	d.resolveScopeAWS = func(context.Context, string, string, aws.Config) (awshardening.ScopeResult, aws.CredentialsProvider) {
		return awshardening.ScopeResult{ //nolint:exhaustruct // mode+verified only.
			Mode:     awshardening.CredScopeAssumeRole,
			Verified: true,
		}, nil
	}
	out := d.registerAWS(context.Background(), false)
	if !strings.Contains(out.statuses[0].Posture, "enforced=client+aws ·") {
		t.Fatalf("posture=%q, want enforced=client+aws · …", out.statuses[0].Posture)
	}
}

func TestRegisterAWS_CeilingValidationFails_Skips(t *testing.T) {
	t.Parallel()

	d := stubDeps()
	d.validateAWSPolicy = func(context.Context, aws.Config, string) error {
		return errors.New("AccessDenied: iam:GetPolicy echoed ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	}

	out := d.registerAWS(context.Background(), true)

	if len(out.providers) != 0 {
		t.Fatalf("expected no providers on ceiling-validation failure, got %d", len(out.providers))
	}
	if got := out.statuses[0].Reason; got != "aws_hardening: skipped (policy validation failed)" {
		t.Errorf("reason = %q, want a policy-validation reason", got)
	}
	if out.statuses[0].Available {
		t.Errorf("connector should be unavailable")
	}
}

func TestRegisterGCP_CeilingValidationFails_Skips(t *testing.T) {
	t.Parallel()

	d := stubDeps()
	d.validateGCPRole = func(context.Context, string) error {
		return errors.New("roles/viewer not found or access denied")
	}

	out := d.registerGCP(context.Background(), true)

	if len(out.providers) != 0 {
		t.Fatalf("expected no providers on ceiling-validation failure, got %d", len(out.providers))
	}
	if got := out.statuses[0].Reason; !strings.Contains(got, "role") {
		t.Errorf("reason = %q, want a role-validation reason", got)
	}
	if out.statuses[0].Available {
		t.Errorf("connector should be unavailable")
	}
}

// TestCeilingValidationLoudWhenAmbient proves that a post-credential-success
// ceiling-validation failure is LOUD (visible) even when explicit=false and
// verbose=false. This is a credential-present-but-ceiling-broken case — never
// an ambient absence — so it must always be shown.
func TestCeilingValidationLoudWhenAmbient(t *testing.T) {
	t.Parallel()

	t.Run("shouldEmit(emitAlways, false, false) is true", func(t *testing.T) {
		t.Parallel()
		if !shouldEmit(emitAlways, false, false) {
			t.Fatal("shouldEmit(emitAlways, false, false) must be true")
		}
	})

	t.Run("aws ceiling failure is loud when ambient and quiet (not verbose)", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		// No explicit env: ambient (explicit=false). verbose=false.
		d.validateAWSPolicy = func(context.Context, aws.Config, string) error {
			return errors.New("AccessDenied: iam:SimulateCustomPolicy")
		}
		out := d.registerAWS(context.Background(), false)
		if len(out.providers) != 0 {
			t.Fatalf("expected no providers, got %d", len(out.providers))
		}
		if !out.visible[0] {
			t.Fatal("ceiling-validation failure must be visible even when ambient and non-verbose")
		}
		if !strings.Contains(out.statuses[0].Reason, "policy") {
			t.Fatalf("reason=%q, want a policy-validation reason", out.statuses[0].Reason)
		}
	})

	t.Run("gcp ceiling failure is loud when ambient and quiet (not verbose)", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		// No explicit env: ambient (explicit=false). verbose=false.
		d.validateGCPRole = func(context.Context, string) error {
			return errors.New("roles/viewer not found")
		}
		out := d.registerGCP(context.Background(), false)
		if len(out.providers) != 0 {
			t.Fatalf("expected no providers, got %d", len(out.providers))
		}
		if !out.visible[0] {
			t.Fatal("ceiling-validation failure must be visible even when ambient and non-verbose")
		}
		if !strings.Contains(out.statuses[0].Reason, "role") {
			t.Fatalf("reason=%q, want a role-validation reason", out.statuses[0].Reason)
		}
	})

	t.Run("azure ceiling failure is loud when ambient and quiet (not verbose)", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		// No explicit env: ambient (explicit=false). verbose=false.
		d.validateAzureRole = func(context.Context, azcore.TokenCredential, string) (string, error) {
			return "", errors.New("role definition not found")
		}
		out := d.registerAzure(context.Background(), false)
		if len(out.providers) != 0 {
			t.Fatalf("expected no providers, got %d", len(out.providers))
		}
		if !out.visible[0] {
			t.Fatal("ceiling-validation failure must be visible even when ambient and non-verbose")
		}
		if !strings.Contains(out.statuses[0].Reason, "role") {
			t.Fatalf("reason=%q, want a role-definition-validation reason", out.statuses[0].Reason)
		}
	})
}

func TestAWSScopeDegraded(t *testing.T) {
	t.Parallel()

	assumeDecision := awshardening.CredScopeDecision{
		Mode: awshardening.CredScopeAssumeRole,
	} //nolint:exhaustruct // mode only.
	disabledDecision := awshardening.CredScopeDecision{
		Mode: awshardening.CredScopeDisabled,
	} //nolint:exhaustruct // mode only.
	degraded := awshardening.ScopeResult{ //nolint:exhaustruct // mode+reason.
		Mode:   awshardening.CredScopeDisabled,
		Reason: "assume_role_unavailable",
	}

	if msg, emit := awsScopeDegraded(
		assumeDecision,
		degraded,
	); !emit ||
		!strings.Contains(msg, "assume_role_unavailable") {
		t.Errorf("degrade not reported: %q %v", msg, emit)
	}
	if _, emit := awsScopeDegraded(disabledDecision, degraded); emit {
		t.Errorf("iam-user/root should not report a degrade")
	}
	inForce := awshardening.ScopeResult{Mode: awshardening.CredScopeAssumeRole} //nolint:exhaustruct // mode only.
	if _, emit := awsScopeDegraded(assumeDecision, inForce); emit {
		t.Errorf("in-force scope should not report a degrade")
	}
}

func TestRegisterAWS_StartupScopeDegrade_Notifies(t *testing.T) {
	t.Parallel()

	d := stubDeps()
	// Force an assumed-role identity whose eager scoping degrades.
	d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
		return "123 · arn:aws:sts::123:assumed-role/Foo/sess", "arn:aws:sts::123:assumed-role/Foo/sess", "123", nil
	}
	d.resolveScopeAWS = func(context.Context, string, string, aws.Config) (awshardening.ScopeResult, aws.CredentialsProvider) {
		return awshardening.ScopeResult{
			Mode:   awshardening.CredScopeDisabled,
			Reason: "assume_role_unavailable",
		}, nil //nolint:exhaustruct // mode+reason.
	}
	var buf bytes.Buffer
	d.diagnostics = &buf

	out := d.registerAWS(context.Background(), true)

	if !out.statuses[0].Available {
		t.Fatalf("aws should stay available on a scope degrade")
	}
	if !strings.Contains(out.statuses[0].Posture, "enforced=client ·") {
		t.Errorf("degraded posture should read enforced=client, got %q", out.statuses[0].Posture)
	}
	if !strings.Contains(buf.String(), "cred_scope degraded") ||
		!strings.Contains(buf.String(), "assume_role_unavailable") {
		t.Errorf("expected degrade notice, got %q", buf.String())
	}
}

func TestRegisterAzure_Validation(t *testing.T) {
	t.Parallel()

	t.Run("validation failure skips with reason", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		d.validateAzureRole = func(context.Context, azcore.TokenCredential, string) (string, error) {
			return "", errors.New("role definition not found")
		}
		out := d.registerAzure(context.Background(), true)
		if len(out.providers) != 0 {
			t.Fatalf("expected no providers on ceiling-validation failure, got %d", len(out.providers))
		}
		if got := out.statuses[0].Reason; !strings.Contains(got, "role") {
			t.Errorf("reason = %q, want a role-definition-validation reason", got)
		}
		if out.statuses[0].Available {
			t.Errorf("connector should be unavailable")
		}
	})

	t.Run("validation success posture contains GUID", func(t *testing.T) {
		t.Parallel()
		d := stubDeps()
		const wantGUID = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
		d.azureRoleDefinition = "Reader"
		d.validateAzureRole = func(context.Context, azcore.TokenCredential, string) (string, error) {
			return wantGUID, nil
		}
		out := d.registerAzure(context.Background(), false)
		if len(out.providers) == 0 || !out.statuses[0].Available {
			t.Fatalf("expected providers+available, got %+v", out)
		}
		if got := out.statuses[0].Posture; !strings.Contains(got, "Reader ("+wantGUID+")") {
			t.Errorf("posture = %q, want it to contain %q", got, "Reader ("+wantGUID+")")
		}
	})
}

func TestRegistration_DetachedProbes(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		rootCtx, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		root := &TestBootstrapRoot{Context: rootCtx}
		gate := workgate.New(root, workgate.Config{DetachedSlots: 1})
		worker := make(chan context.Context, 1)
		release := make(chan struct{})
		defer close(release)
		identity := make(chan string, 1)
		go func() {
			identity <- boundedIdentity(t.Context(), gate, time.Minute, func(ctx context.Context) string {
				worker <- ctx
				<-release

				return "late identity"
			})
		}()
		probe := <-worker
		md := awaitMetadata(t.Context(), gate, func(context.Context) metadataOutcome {
			t.Error("metadata probe launched at capacity")

			return metadataOutcome{}
		})
		if md.ok || !strings.Contains(md.reason, workgate.ErrDetachedBusy.Error()) {
			t.Fatalf("metadata probe at capacity = %+v", md)
		}
		if root.Callbacks.Load() != 1 {
			t.Fatal("metadata refusal retained its root callback")
		}
		cancelRoot()
		if id := <-identity; id != "" || !errors.Is(probe.Err(), context.Canceled) {
			t.Fatalf("root cancellation returned %q with worker context %v", id, probe.Err())
		}
		if err := gate.Wait(root); !errors.Is(err, context.Canceled) {
			t.Fatalf("identity worker released its slot before returning: %v", err)
		}
	})
}

func TestRegisterKube_ProbeUsesDiscoveryContext(t *testing.T) {
	t.Parallel()

	type valueKey struct{}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), valueKey{}, "discovery"))
	defer cancel()
	d := stubDeps()
	d.probeKube = func(probe context.Context, _ *kubernetesProvider) error {
		cancel()
		if probe.Value(valueKey{}) != "discovery" || !errors.Is(probe.Err(), context.Canceled) {
			t.Error("probe did not inherit discovery context values and cancellation")
		}

		return probe.Err()
	}
	if out := d.registerKube(ctx, true); len(out.providers) != 0 {
		t.Fatal("kubeconfig probe registered a provider after cancellation")
	}
}

func TestRegistration_WorkGateOwners(t *testing.T) {
	t.Parallel()

	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate := workgate.New(root, workgate.Config{})
	var diagnostics bytes.Buffer
	deps := buildRegistrationDeps(HardeningConfig{
		Egress: NoProxy().WithWorkGate(gate), Diagnostics: &diagnostics,
	})
	awsProvider, eks := deps.buildAWS(aws.Config{}, nil)
	gcpProvider, gke := deps.buildGCP(&google.Credentials{})
	azureProvider, aks := deps.buildAzure(nil)
	kube := deps.buildKube(resolvedCluster{})

	for _, owner := range []*lazyInit{&awsProvider.lazyInit, &gcpProvider.lazyInit, &azureProvider.lazyInit} {
		if owner.root != root {
			t.Error("lazy initializer has the wrong root")
		}
	}
	checkCache := func(name string, cacheRoot context.Context, cacheGate *workgate.Gate, capacity int) {
		t.Helper()
		if cacheGate != gate || cacheRoot != root || capacity != 128 {
			t.Errorf("%s cache root %v, gate %p, capacity %d", name, cacheRoot, cacheGate, capacity)
		}
	}
	checkCache("eks resolution", eks.cluster.root, eks.cluster.gate, eks.cluster.capacity)
	checkCache("gke resolution", gke.cluster.root, gke.cluster.gate, gke.cluster.capacity)
	checkCache("aks credentials", aks.creds.root, aks.creds.gate, aks.creds.capacity)
	for name, policy := range map[string]*syncCache[*k8sauthz.ViewPolicy]{
		"eks": &eks.viewPolicy, "gke": &gke.viewPolicy, "aks": &aks.viewPolicy, "kubernetes": &kube.viewPolicy,
	} {
		checkCache(name+" ClusterRole", policy.root, policy.gate, policy.capacity)
	}
	if deps.diagnostics != &diagnostics {
		t.Error("registration did not retain the configured diagnostic writer")
	}
}

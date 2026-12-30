package auth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"cloud.google.com/go/compute/metadata"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/googleapi"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	awshardening "github.com/cynative/cynative/internal/auth/aws"
	azurehardening "github.com/cynative/cynative/internal/auth/azure"
	gcphardening "github.com/cynative/cynative/internal/auth/gcp"
	"github.com/cynative/cynative/internal/workgate"
)

const failureCanary = "private-account-111111111111"

func awsDenial(action string) error {
	return &smithy.GenericAPIError{
		Code: "AccessDenied", Message: failureCanary + " is not authorized to perform: " + action + " on resource: *",
	}
}

// TestClassifyFailure pins the alert for each kind of evidence. Every error also
// carries private text, which no alert can repeat.
func TestClassifyFailure(t *testing.T) {
	t.Parallel()
	refused := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	reply := func(status int) *http.Response { return &http.Response{StatusCode: status} }
	for _, tc := range []struct {
		name string
		step FailureStep
		err  error
		want string
	}{
		{"nothing known", StepPolicyCheck, errors.New("boom"), "Discovery failed."},
		{"interrupted", StepAuthentication, context.Canceled, "Discovery failed."},
		{"helper", StepAuthentication, ErrMCPCredentialHelper, "Executable credential helpers are not supported."},
		{"CA bundle", StepAuthentication, ErrMCPAWSCA, "Custom CA bundle could not be loaded."},
		{"kube feature", StepDiscovery, ErrUnsupportedFeature, "Configuration uses an unsupported feature."},
		{"no context", StepDiscovery, ErrNoCurrentContext, "Kubeconfig has no current context."},
		{"old glab", StepAuthentication, errGlabTooOld, "The glab credential helper is missing or not compatible."},
		{"bad role", StepRoleLookup, gcphardening.ErrInvalidRoleRef, "Configuration is invalid."},
		{"probe deadline", StepAuthentication, context.DeadlineExceeded, "Connection timed out."},
		{"network timeout", StepRoleLookup, timeoutError{}, "Connection timed out."},
		{"HTTP 429", StepRoleLookup, statusError{http.StatusTooManyRequests}, "Rate limit reached. Retry later."},
		{"AWS throttling", StepPolicyCheck, &smithy.GenericAPIError{Code: "Throttling"}, "Rate limit reached. Retry later."},
		{
			"confirmed expiration", StepAuthentication, &smithy.GenericAPIError{Code: "ExpiredToken"},
			"Authentication failed. Credentials expired.",
		},
		{
			"expired or revoked", StepAuthentication,
			&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: "Token has been expired or revoked."},
			"Authentication failed. Credentials expired or were revoked.",
		},
		{
			"rejected", StepAuthentication,
			statusError{http.StatusUnauthorized},
			"Authentication failed. Check the credentials.",
		},
		{
			"rejected token request", StepAuthentication, &oauth2.RetrieveError{Response: reply(http.StatusBadRequest)},
			"Authentication failed. Check the credentials.",
		},
		{
			"rejected secret", StepAuthentication, &azidentity.AuthenticationFailedError{RawResponse: reply(http.StatusBadRequest)},
			"Authentication failed. Check the credentials.",
		},
		{
			"unusable session", StepAuthentication, errGlabSessionUnusable,
			"Authentication failed. Check the credentials.",
		},
		{
			"named permission", StepPolicyCheck, awsDenial("iam:SimulateCustomPolicy"),
			"Policy check failed. Missing permission `iam:SimulateCustomPolicy`.",
		},
		{"unlisted permission", StepPolicyCheck, awsDenial(failureCanary), "Discovery failed."},
		{"bare 403 from AWS", StepPolicyCheck, statusError{http.StatusForbidden}, "Policy check failed (HTTP 403)."},
		{"bare 403 from Google", StepRoleLookup, &googleapi.Error{Code: 403}, "Role lookup failed (HTTP 403)."},
		{"private number from Google", StepRoleLookup, &googleapi.Error{Code: 111111111111}, "Discovery failed."},
		{"bare 403 from Azure", StepRoleLookup, &azcore.ResponseError{StatusCode: 403}, "Role lookup failed (HTTP 403)."},
		{
			"bare 403 from Kubernetes", StepRoleLookup, clusterRoleFetchStatusError("view", 403),
			"Role lookup failed (HTTP 403).",
		},
		{
			"cluster rejected the token", StepRoleLookup, clusterRoleFetchStatusError("view", 401),
			"Authentication failed. Check the credentials.",
		},
		{"bare 403 on sign-in", StepAuthentication, &githubStatusError{code: 403}, "Authentication failed (HTTP 403)."},
		{"metadata refusal", StepAuthentication, &metadata.Error{Code: 500}, "Authentication failed (HTTP 500)."},
		{"status without a step", StepDiscovery, statusError{http.StatusBadGateway}, "Discovery failed (HTTP 502)."},
		{"no service account", StepAuthentication, metadata.NotDefinedError("token"), "No usable credentials."},
		{
			"no Azure source", StepAuthentication, azidentity.NewCredentialUnavailableError("none"),
			"Discovery failed.", // A wrapped chain error is not proof, so it stays a failure.
		},
		{
			"unreadable file", StepAuthentication, &fs.PathError{Op: "open", Path: failureCanary, Err: fs.ErrPermission},
			"Credentials could not be read.",
		},
		{"refused connection", StepRoleLookup, refused, "Connection failed."},
		{"unknown host", StepRoleLookup, &net.DNSError{Err: "no such host", Name: failureCanary}, "Connection failed."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			failure := classifyFailure(tc.step, fmt.Errorf("%s: %w", failureCanary, tc.err))
			if got := (ConnectorStatus{Name: awsProviderName, Failure: failure}).Alert(); got != tc.want {
				t.Fatalf("alert = %q, want %q", got, tc.want)
			}
		})
	}
	if got := classifyFailure(StepAuthentication, azidentity.NewCredentialUnavailableError("none")); !got.absent() {
		t.Errorf("an empty Azure chain was reported as %+v", got)
	}
}

func TestConnectorStatus_Alert(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		githubProviderName:     "Authentication failed. Check the token.",
		gitlabProviderName:     "Authentication failed. Check the token.",
		kubernetesProviderName: "Authentication failed. Check the credentials.",
	} {
		status := ConnectorStatus{Name: name, Failure: ConnectorFailure{Cause: CauseRejected}}
		if got := status.Alert(); got != want {
			t.Errorf("%s alert = %q, want %q", name, got, want)
		}
	}
	if got := (ConnectorStatus{Reason: failureCanary}).Alert(); got != "Discovery failed." {
		t.Errorf("unclassified alert = %q", got)
	}
	if got := (ConnectorStatus{Failure: ConnectorFailure{Cause: CauseVersion}}).Alert(); got != "Server version is not supported." {
		t.Errorf("version alert = %q", got)
	}
}

// resultCase describes one discovery outcome. The zero alert means that the
// connector is available.
type resultCase struct {
	name     string
	register func(*registrationDeps, bool) connectorOutcome
	change   func(*registrationDeps)
	want     DiscoveryResult
	alert    string
}

func registerAWSCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.registerAWS(context.Background(), verbose)
}

func registerGCPCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.registerGCP(context.Background(), verbose)
}

func registerAzureCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.registerAzure(context.Background(), verbose)
}

func registerKubeCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.registerKube(context.Background(), verbose)
}

func registerGithubCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.githubOutcome(context.Background(), GithubHardeningConfig{}, verbose)
}

func registerGitlabCase(d *registrationDeps, verbose bool) connectorOutcome {
	return d.gitlabOutcome(context.Background(), GitLabHardeningConfig{}, verbose)
}

// checkResults registers each case with and without --verbose and requires the
// same result, count and reason from both.
func checkResults(t *testing.T, cases []resultCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var results []ConnectorStatus
			for _, verbose := range []bool{false, true} {
				d := stubDeps()
				tc.change(d)
				out := tc.register(d, verbose)
				if len(out.statuses) != 1 {
					t.Fatalf("got %d statuses, want 1", len(out.statuses))
				}
				results = append(results, out.statuses[0])
			}
			if results[0] != results[1] {
				t.Errorf("verbosity changed the result: %+v and %+v", results[0], results[1])
			}
			got := results[0]
			if got.Result != tc.want || (tc.alert != "" && got.Alert() != tc.alert) {
				t.Errorf("result = %d %q, want %d %q", got.Result, got.Alert(), tc.want, tc.alert)
			}
		})
	}
}

func TestDiscoveryResult_AWS(t *testing.T) {
	t.Parallel()
	absent := withFailure(errMCPAWSRefresh, ConnectorFailure{Step: StepAuthentication, Cause: CauseNoCredentials})
	retrieve := func(err error) func(*registrationDeps) {
		return func(d *registrationDeps) { d.retrieveAWS = func(context.Context, aws.Config) error { return err } }
	}
	checkResults(t, []resultCase{
		{name: "available", register: registerAWSCase, change: func(*registrationDeps) {}, want: ResultAvailable},
		{name: "nothing configured", register: registerAWSCase, change: retrieve(absent), want: ResultNotConfigured},
		{
			name: "selected profile without credentials", register: registerAWSCase, alert: "No usable credentials.",
			change: func(d *registrationDeps) {
				retrieve(absent)(d)
				d.lookupEnv = envFrom(map[string]string{"AWS_PROFILE": "fixture"})
			},
		},
		{
			name: "unexplained failure", register: registerAWSCase, change: retrieve(errors.New(failureCanary)),
			alert: "Discovery failed.",
		},
		{
			name: "metadata timeout", register: registerAWSCase, change: retrieve(context.DeadlineExceeded),
			alert: "Connection timed out.",
		},
		{
			name: "unloadable config", register: registerAWSCase, alert: "Configuration is invalid.",
			change: func(d *registrationDeps) {
				d.loadAWS = func(context.Context) (aws.Config, error) { return aws.Config{}, errMCPAWSConfig }
			},
		},
		{
			name: "helper", register: registerAWSCase, alert: "Executable credential helpers are not supported.",
			change: func(d *registrationDeps) {
				d.loadAWS = func(context.Context) (aws.Config, error) { return aws.Config{}, ErrMCPCredentialHelper }
			},
		},
		{
			name: "CA bundle", register: registerAWSCase, alert: "Custom CA bundle could not be loaded.",
			change: func(d *registrationDeps) {
				d.loadAWS = func(context.Context) (aws.Config, error) { return aws.Config{}, ErrMCPAWSCA }
			},
		},
		{
			name: "missing permission", register: registerAWSCase,
			alert: "Policy check failed. Missing permission `iam:SimulateCustomPolicy`.",
			change: func(d *registrationDeps) {
				d.validateAWSPolicy = func(context.Context, aws.Config, string) error {
					return fmt.Errorf("%w: %w", awshardening.ErrPolicyEvalFailed, awsDenial("iam:SimulateCustomPolicy"))
				}
			},
		},
		{
			// The credential worked a moment earlier, so it cannot be absent.
			name:     "credentials lost before the policy check",
			register: registerAWSCase,
			alert:    "No usable credentials.",
			change: func(d *registrationDeps) {
				d.validateAWSPolicy = func(context.Context, aws.Config, string) error { return absent }
			},
		},
	})
}

func TestDiscoveryResult_GCP(t *testing.T) {
	t.Parallel()
	noAccount := func(context.Context) error { return metadata.NotDefinedError("token") }
	checkResults(t, []resultCase{
		{name: "available", register: registerGCPCase, change: func(*registrationDeps) {}, want: ResultAvailable},
		{
			name: "instance without a service account", register: registerGCPCase, want: ResultNotConfigured,
			change: func(d *registrationDeps) { d.probeGCP = noAccount },
		},
		{
			name: "declared metadata server", register: registerGCPCase, alert: "Discovery failed.",
			change: func(d *registrationDeps) {
				d.probeGCP = noAccount
				d.lookupEnv = envFrom(map[string]string{"GCE_METADATA_HOST": "127.0.0.1"})
			},
		},
		{
			name: "explicit file", register: registerGCPCase, alert: "No usable credentials.",
			change: func(d *registrationDeps) {
				d.probeGCP = noAccount
				d.lookupEnv = envFrom(map[string]string{"GOOGLE_APPLICATION_CREDENTIALS": "/fixture.json"})
			},
		},
		{
			name: "helper", register: registerGCPCase, alert: "Executable credential helpers are not supported.",
			change: func(d *registrationDeps) {
				d.findGCP = func(context.Context) (*google.Credentials, error) { return nil, ErrMCPCredentialHelper }
			},
		},
		{
			name: "bare 403", register: registerGCPCase, alert: "Role lookup failed (HTTP 403).",
			change: func(d *registrationDeps) {
				d.validateGCPRole = func(context.Context, string) error { return &googleapi.Error{Code: 403} }
			},
		},
	})
}

func TestDiscoveryResult_Azure(t *testing.T) {
	t.Parallel()
	probe := func(probe func(context.Context) error) func(*registrationDeps) {
		return func(d *registrationDeps) {
			d.probeAzure = func(ctx context.Context, _ azcore.TokenCredential) error { return probe(ctx) }
		}
	}
	absent := probe(func(context.Context) error { return azidentity.NewCredentialUnavailableError(failureCanary) })
	checkResults(t, []resultCase{
		{name: "available", register: registerAzureCase, change: func(*registrationDeps) {}, want: ResultAvailable},
		{name: "nothing configured", register: registerAzureCase, change: absent, want: ResultNotConfigured},
		{
			name: "incomplete environment", register: registerAzureCase, alert: "No usable credentials.",
			change: func(d *registrationDeps) {
				absent(d)
				d.lookupEnv = envFrom(map[string]string{"AZURE_CLIENT_ID": "fixture"})
			},
		},
		{
			name: "declared managed identity", register: registerAzureCase, alert: "Discovery failed.",
			change: func(d *registrationDeps) {
				absent(d)
				d.lookupEnv = envFrom(map[string]string{"IDENTITY_ENDPOINT": "http://127.0.0.1/fixture"})
			},
		},
		{
			name: "failed sign-in", register: registerAzureCase, alert: "Authentication failed. Check the credentials.",
			change: probe(func(context.Context) error {
				return &azidentity.AuthenticationFailedError{
					RawResponse: &http.Response{StatusCode: http.StatusBadRequest},
				}
			}),
		},
		{
			name: "local tool failed", register: registerAzureCase, alert: "Discovery failed.",
			change: probe(func(context.Context) error { return &azidentity.AuthenticationFailedError{} }),
		},
		{
			name: "unknown role", register: registerAzureCase, alert: "Configuration is invalid.",
			change: func(d *registrationDeps) {
				d.validateAzureRole = func(context.Context, azcore.TokenCredential, string) (string, error) {
					return "", fmt.Errorf("role %q: %w", failureCanary, azurehardening.ErrRoleNotFound)
				}
			},
		},
		{
			name: "role lookup", register: registerAzureCase, alert: "Role lookup failed (HTTP 403).",
			change: func(d *registrationDeps) {
				d.validateAzureRole = func(context.Context, azcore.TokenCredential, string) (string, error) {
					return "", &azcore.ResponseError{StatusCode: http.StatusForbidden}
				}
			},
		},
	})
}

// The Azure chain returns only the text of a timeout, so the probe context has
// to supply the cause.
func TestChainFailure_Timeout(t *testing.T) {
	t.Parallel()
	expired, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	failed := &azidentity.AuthenticationFailedError{}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want FailureCause
	}{
		{"deadline passed", expired, failed, CauseTimeout},
		{"failed in time", t.Context(), failed, CauseUnknown},
		{"no source", expired, azidentity.NewCredentialUnavailableError("none"), CauseNoCredentials},
		{"success", expired, nil, CauseUnknown},
	} {
		err := chainFailure(tc.ctx, tc.err)
		if (err == nil) != (tc.err == nil) || classifyFailure(StepAuthentication, err).Cause != tc.want {
			t.Errorf("%s: cause = %+v, want %d", tc.name, classifyFailure(StepAuthentication, err), tc.want)
		}
	}
}

func TestDiscoveryResult_Kubernetes(t *testing.T) {
	t.Parallel()
	load := func(loadErr, postErr error) func(*registrationDeps) {
		return func(d *registrationDeps) {
			d.loadKube = func() (resolvedCluster, error, error) { return resolvedCluster{}, loadErr, postErr }
		}
	}
	checkResults(t, []resultCase{
		{name: "available", register: registerKubeCase, change: func(*registrationDeps) {}, want: ResultAvailable},
		{
			name: "no context", register: registerKubeCase, change: load(nil, ErrNoCurrentContext),
			want: ResultNotConfigured,
		},
		{
			name: "explicit kubeconfig without a context", register: registerKubeCase,
			alert: "Kubeconfig has no current context.",
			change: func(d *registrationDeps) {
				load(nil, ErrNoCurrentContext)(d)
				d.lookupEnv = envFrom(map[string]string{"KUBECONFIG": "/fixture"})
			},
		},
		{
			name: "unsupported login", register: registerKubeCase, change: load(nil, ErrUnsupportedFeature),
			alert: "Configuration uses an unsupported feature.",
		},
		{
			name: "malformed kubeconfig", register: registerKubeCase, change: load(errors.New(failureCanary), nil),
			alert: "Configuration is invalid.",
		},
		{
			name: "forbidden role", register: registerKubeCase, alert: "Role lookup failed (HTTP 403).",
			change: func(d *registrationDeps) {
				d.probeKube = func(context.Context, *kubernetesProvider) error {
					return clusterRoleFetchStatusError("view", http.StatusForbidden)
				}
			},
		},
	})
}

func TestDiscoveryResult_SourceControl(t *testing.T) {
	t.Parallel()
	absentCA := filepath.Join(t.TempDir(), "absent.pem")
	// gh's hosts file lists a login without a token, and its keyring returns this one.
	keyring := func(token string) func(*registrationDeps) {
		return func(d *registrationDeps) {
			d.tokenForHost = func(ctx context.Context) (string, bool, error) {
				return githubCredential(ctx, workgate.New(ctx, workgate.Config{}),
					func(string) (string, error) { return "", errGithubLogin },
					func(context.Context, string) (string, error) { return token, nil })
			}
		}
	}
	discover := func(cred glabCredential, err error) func(*registrationDeps) {
		return func(d *registrationDeps) {
			d.discoverGitLab = func(context.Context, string, string, *workgate.Gate) (glabCredential, error) {
				return cred, err
			}
		}
	}
	checkResults(t, []resultCase{
		{
			name:     "github available",
			register: registerGithubCase,
			change:   func(*registrationDeps) {},
			want:     ResultAvailable,
		},
		{
			name: "github without a token", register: registerGithubCase, want: ResultNotConfigured,
			change: func(d *registrationDeps) {
				d.tokenForHost = func(context.Context) (string, bool, error) { return "", false, nil }
			},
		},
		{
			name: "github unreadable login", register: registerGithubCase, change: keyring(""),
			alert: "Credentials could not be read.",
		},
		{
			name: "github login in the keyring", register: registerGithubCase, change: keyring("fixture"),
			want: ResultAvailable,
		},
		{
			name: "github lookup failed", register: registerGithubCase, alert: "Discovery failed.",
			change: func(d *registrationDeps) {
				d.tokenForHost = func(context.Context) (string, bool, error) { return "", false, errors.New(failureCanary) }
			},
		},
		{
			name:     "github rejected token",
			register: registerGithubCase,
			alert:    "Authentication failed. Check the token.",
			change: func(d *registrationDeps) {
				d.validateGithub = func(context.Context, string) (string, error) {
					return "", &githubStatusError{code: http.StatusUnauthorized}
				}
			},
		},
		{
			name:     "gitlab available",
			register: registerGitlabCase,
			change:   func(*registrationDeps) {},
			want:     ResultAvailable,
		},
		{
			name: "gitlab without a token", register: registerGitlabCase, change: discover(glabCredential{}, nil),
			want: ResultNotConfigured,
		},
		{
			name:     "gitlab dead session",
			register: registerGitlabCase,
			change: discover(
				glabCredential{},
				errGlabSessionUnusable,
			),
			alert: "Authentication failed. Check the token.",
		},
		{
			name: "gitlab bad CA", register: registerGitlabCase, alert: "Configuration is invalid.",
			change: func(d *registrationDeps) {
				d.buildGitLab = func(GitLabHardeningConfig, string, glabCredential) (*gitlabProvider, error) {
					_, err := readCACertBase64(absentCA)
					return nil, err
				}
			},
		},
		{
			name: "gitlab forbidden", register: registerGitlabCase, alert: "Authentication failed (HTTP 403).",
			change: func(d *registrationDeps) {
				d.validateGitLab = func(context.Context, *gitlabProvider) (string, error) {
					return "", &probeStatusError{err: errGitLabProbe, status: http.StatusForbidden}
				}
			},
		},
	})
}

// glab's own output never reaches the report, but the reason it stopped does.
func TestDecideGlab_Cause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		want FailureCause
	}{{context.DeadlineExceeded, CauseTimeout}, {errors.New(failureCanary), CauseUnknown}} {
		_, err := decideGlab("gitlab.com", "", "glab", true, true, nil, nil, tc.err, glabRedact)
		if got := classifyFailure(StepAuthentication, err); !errors.Is(err, errGlabExecFailed) || got.Cause != tc.want {
			t.Errorf("cause of %v = %+v, want %d", err, got, tc.want)
		}
	}
}

// GitHub refuses /user for some valid tokens. The fallback then decides, and the
// first refusal must not reach the report.
func TestDiscoveryResult_GitHubFallback(t *testing.T) {
	t.Parallel()
	srv, hits := githubDualServer(t, http.StatusUnauthorized, ``, http.StatusOK)
	d := stubDeps()
	d.validateGithub = func(ctx context.Context, token string) (string, error) {
		return githubValidate(ctx, srv.Client(), srv.URL+"/user", srv.URL+"/rate_limit", token)
	}
	out := d.githubOutcome(t.Context(), GithubHardeningConfig{}, false)
	got := out.statuses[0]
	if *hits != 1 || len(out.providers) != 1 || got.Result != ResultAvailable || got.Failure != (ConnectorFailure{}) {
		t.Fatalf("fallback sent %d requests and returned %+v", *hits, got)
	}
}

func TestDiscoveryResult_AWSUnscoped(t *testing.T) {
	t.Parallel()
	for arn, want := range map[string]bool{
		"arn:aws:sts::111111111111:assumed-role/fixture/session": true,
		"arn:aws:iam::111111111111:user/fixture":                 false,
	} {
		d := stubDeps()
		d.validateAWS = func(context.Context, aws.Config) (string, string, string, error) {
			return arn, arn, "111111111111", nil
		}
		if got := d.registerAWS(t.Context(), false).statuses[0]; got.Unscoped != want || got.Result != ResultAvailable {
			t.Errorf("status for %s = %+v, want unscoped %v", arn, got, want)
		}
	}
}

// The report sees every connector. The inventory still hides the quiet ones.
func TestDriveConcurrent_Report(t *testing.T) {
	t.Parallel()
	var shown, reported []string
	driveConcurrent([]func() connectorOutcome{
		func() connectorOutcome {
			return noTokenOutcome(githubProviderName, ConnectorFailure{Cause: CauseNoCredentials})
		},
		func() connectorOutcome { return stubDeps().registerAWS(context.Background(), false) },
	}, func(s ConnectorStatus) { shown = append(shown, s.Name) },
		func(s ConnectorStatus) { reported = append(reported, s.Name) })
	slices.Sort(reported)
	if strings.Join(shown, " ") != "aws" || strings.Join(reported, " ") != "aws github" {
		t.Fatalf("inventory = %v, report = %v", shown, reported)
	}
}

// The MCP credential wrapper drops the SDK error. The cause has to survive it
// without its text.
func TestMCPAWSRefresh_KeepsCause(t *testing.T) {
	t.Parallel()
	egress := NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{}))
	for _, tc := range []struct {
		err       error
		want      FailureCause
		transient bool
	}{
		{&smithy.GenericAPIError{Code: "ExpiredToken", Message: failureCanary}, CauseExpired, false},
		{timeoutError{}, CauseTimeout, true},
		{errors.New(failureCanary), CauseUnknown, false},
	} {
		inner := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{}, tc.err
		})
		_, err := egress.boundAWSCredentials(inner).Retrieve(t.Context())
		if err.Error() != errMCPAWSRefresh.Error() || errors.Is(err, tc.err) ||
			isTransientProbeErr(err) != tc.transient {
			t.Errorf("Retrieve returned %v", err)
		}
		if got := classifyFailure(StepAuthentication, err); got.Cause != tc.want {
			t.Errorf("cause = %+v, want %d", got, tc.want)
		}
	}
}

func TestMetadataAbsent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"another server", errMCPMetadataFlavor, true},
		{"redirect", errMCPMetadataRedirect, true},
		{"no project", &probeStatusError{err: errMCPMetadataProject, status: http.StatusNotFound}, true},
		{"server error", &probeStatusError{err: errMCPMetadataProject, status: http.StatusServiceUnavailable}, false},
		{"nothing listens", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, true},
		{"timeout", &net.OpError{Op: "dial", Err: timeoutError{}}, false},
		{"reply broke off", &net.OpError{Op: "read", Err: syscall.ECONNRESET}, false},
		{"unknown", errors.New("boom"), false},
	} {
		if got := metadataAbsent(tc.err); got != tc.want {
			t.Errorf("%s: metadataAbsent = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestFindMCPADC_Cause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		raw  string
		read error
		wire func(*http.Request) (*http.Response, error)
		want FailureCause
	}{
		{name: "unreadable", read: fs.ErrPermission, want: CauseUnreadable},
		{name: "malformed", raw: "not json", want: CauseUnreadable},
		{
			name: "no metadata server", read: fs.ErrNotExist, want: CauseNoCredentials,
			wire: func(*http.Request) (*http.Response, error) {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			},
		},
		{
			name: "metadata refusal", read: fs.ErrNotExist, want: CauseStatus,
			wire: func(req *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusForbidden, Header: http.Header{"Metadata-Flavor": {"Google"}},
					Body: http.NoBody, Request: req,
				}, nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			e := WithADCInputs(NoProxy().WithWorkGate(workgate.New(t.Context(), workgate.Config{})),
				func(string) (string, bool) { return "", false },
				func(string) ([]byte, error) { return []byte(tc.raw), tc.read }, home, roundTripFunc(tc.wire))
			_, err := WithADCGOOSForTest(e, "linux").findMCPADC(t.Context())
			if got := classifyFailure(StepAuthentication, err); got.Cause != tc.want {
				t.Fatalf("cause of %v = %+v, want %d", err, got, tc.want)
			}
		})
	}
}

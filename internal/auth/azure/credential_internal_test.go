package azure

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/cynative/cynative/internal/auth/credhelper"
	"github.com/cynative/cynative/internal/workgate"
)

// fakeCred is a minimal azcore.TokenCredential: it returns token, or err if set.
type fakeCred struct {
	token string
	err   error
}

func (f fakeCred) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if f.err != nil {
		return azcore.AccessToken{}, f.err
	}
	return azcore.AccessToken{Token: f.token}, nil
}

func TestUnavailableOnErrorPassesTokenThrough(t *testing.T) {
	t.Parallel()

	wrapped := unavailableOnError{inner: fakeCred{token: "tok"}, name: "ManagedIdentityCredential"}
	got, err := wrapped.GetToken(context.Background(), policy.TokenRequestOptions{})
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}
	if got.Token != "tok" {
		t.Errorf("Token = %q, want tok", got.Token)
	}
}

func TestUnavailableOnErrorLetsChainContinue(t *testing.T) {
	t.Parallel()

	// A failing inner credential, once wrapped, must report credentialUnavailable
	// so a ChainedTokenCredential falls through to the next (working) source
	// instead of aborting. This is the structural guarantee that a foreign IMDS
	// response (e.g. a GCP metadata server's 404) can never abort the chain.
	failing := unavailableOnError{
		inner: fakeCred{err: errors.New("imds 404")},
		name:  "ManagedIdentityCredential",
	}
	working := fakeCred{token: "operator-token"}

	chain, err := azidentity.NewChainedTokenCredential(
		[]azcore.TokenCredential{failing, working}, nil,
	)
	if err != nil {
		t.Fatalf("NewChainedTokenCredential: %v", err)
	}

	got, err := chain.GetToken(context.Background(), policy.TokenRequestOptions{})
	if err != nil {
		t.Fatalf("chain GetToken: %v", err)
	}
	if got.Token != "operator-token" {
		t.Errorf("Token = %q, want operator-token (chain must fall through past wrapped failure)", got.Token)
	}
}

// TestDeveloperCredentialHoldsTheGate pins opaque SDK work through return.
func TestDeveloperCredentialHoldsTheGate(t *testing.T) {
	t.Parallel()

	gate := workgate.New(t.Context(), workgate.Config{})
	started := make(chan struct{})
	finish := make(chan struct{})
	release := sync.OnceFunc(func() { close(finish) })
	defer release()

	cred := developerCredential{
		gate: gate,
		lock: make(chan struct{}, 1),
		inner: developerTokenFunc(func() azcore.AccessToken {
			close(started)
			<-finish

			return azcore.AccessToken{Token: "fixture"}
		}),
	}
	results := make(chan error, 1)
	go func() {
		_, err := cred.GetToken(t.Context(), policy.TokenRequestOptions{})
		results <- err
	}()
	<-started
	gate.Close(workgate.ErrAuditFailure)
	if _, err := cred.GetToken(t.Context(), policy.TokenRequestOptions{}); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("closed credential acquisition returned %v", err)
	}

	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if err := gate.Wait(wait); !errors.Is(err, context.Canceled) {
		t.Fatalf("active credential released early: %v", err)
	}
	release()
	if err := <-results; err != nil {
		t.Fatal(err)
	}
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type developerTokenFunc func() azcore.AccessToken

func (f developerTokenFunc) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return f(), nil
}

func TestDeveloperHelper_Commands(t *testing.T) {
	t.Parallel()

	const scope = "https://management.usgovcloudapi.net/.default"
	const resource = "https://management.usgovcloudapi.net"
	const fixture = `{"accessToken":"fixture","expires_on":1700000000}`
	signedOut := map[string]string{
		azureCLI:     "Please run 'az login' to setup account.",
		developerCLI: "not logged in, run `azd auth login` to login",
		powerShell:   "Cynative: Azure PowerShell account unavailable",
	}
	tests := []struct {
		name, helper, scope, output string
		args                        []string
	}{
		{"az", azureCLI, scope, fixture, []string{"account", "get-access-token", "-o", "json", "--resource", resource}},
		{
			"az old", azureCLI, scope, `{"accessToken":"fixture","expiresOn":"2023-11-14 22:13:20.000000"}`,
			[]string{"account", "get-access-token", "-o", "json", "--resource", resource},
		},
		{
			"azd", developerCLI, AKSScope, `{"token":"fixture","expiresOn":"2023-11-14T22:13:20Z"}`,
			[]string{"auth", "token", "-o", "json", "--no-prompt", "--scope", AKSScope},
		},
		{"pwsh", powerShell, scope, fixture, []string{
			"-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text",
			"-Command", strings.Replace(accessTokenCommand, "RESOURCE", resource, 1),
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cred := developerHelper{
				name:   tc.helper,
				lookup: func(name string) (string, error) { return "resolved-" + name, nil },
				now:    func() time.Time { return time.Unix(1, 0) },
				run: func(ctx context.Context, cmd credhelper.Command) ([]byte, error) {
					deadline, ok := ctx.Deadline()
					if cmd.Path != "resolved-"+tc.helper || !slices.Equal(cmd.Args, tc.args) ||
						cmd.UnavailableMessage != signedOut[tc.helper] || !ok || time.Until(deadline) > 10*time.Second {
						t.Fatal("unexpected command or timeout")
					}
					return []byte(tc.output), nil
				},
			}
			got, err := cred.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{tc.scope}})
			if err != nil || got.Token != "fixture" || got.ExpiresOn.Location() != time.UTC ||
				tc.name != "az old" && got.ExpiresOn.Unix() != 1700000000 {
				t.Fatalf("bad %s response: %v", tc.name, err)
			}
		})
	}
}

func TestDeveloperHelper_Errors(t *testing.T) {
	t.Parallel()

	const scope = "https://management.azure.com/.default"
	leak := errors.New("private helper text")
	for _, tc := range []struct {
		name              string
		opts              policy.TokenRequestOptions
		lookupErr, runErr error
		output            string
	}{
		{name: "untrusted scope", opts: policy.TokenRequestOptions{Scopes: []string{scope + "'canary"}}},
		{name: "tenant", opts: policy.TokenRequestOptions{Scopes: []string{scope}, TenantID: "other"}},
		{name: "missing", lookupErr: leak},
		{name: "failed", runErr: leak},
		{name: "cancelled", runErr: context.Canceled},
		{name: "timeout", runErr: context.DeadlineExceeded},
		{name: "overflow", runErr: credhelper.ErrLimit},
		{name: "malformed", output: "private helper text"},
		{name: "empty", output: `{"expires_on":2000}`},
		{name: "expired", output: `{"expires_on":1,"accessToken":"fixture"}`},
		{name: "unsafe value", output: `{"expires_on":2000,"accessToken":"fixture\nprivate"}`},
		{name: "invalid legacy", output: `{"expiresOn":"private","accessToken":"fixture"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cred := developerHelper{
				name: azureCLI,
				lookup: func(string) (string, error) {
					if tc.opts.Scopes != nil {
						t.Fatal("looked up on untrusted options")
					}
					return "az", tc.lookupErr
				},
				now: func() time.Time { return time.Unix(10, 0) },
				run: func(context.Context, credhelper.Command) ([]byte, error) {
					if tc.lookupErr != nil {
						t.Fatal("ran unavailable utility")
					}
					return []byte(tc.output), tc.runErr
				},
			}
			opts := tc.opts
			if opts.Scopes == nil {
				opts.Scopes = []string{scope}
			}
			got, err := cred.GetToken(t.Context(), opts)
			if got.Token != "" || err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unexpected token or raw provider diagnostic")
			}
		})
	}
}

func TestDeveloperCredential_CancelledWaiterAndExhaustedGate(t *testing.T) {
	t.Parallel()

	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
	release, err := gate.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	release()
	cred := developerCredential{gate: gate, lock: make(chan struct{}, 1)}
	cred.lock <- struct{}{}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = cred.GetToken(cancelled, policy.TokenRequestOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-cred.lock
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err = cred.GetToken(ctx, policy.TokenRequestOptions{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestDeveloperCredential_ChainFallback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		runErr   error
		wantNext bool
	}{
		{"signed out", credhelper.ErrUnavailable, true},
		{"cancelled", context.Canceled, false},
		{"timed out", context.DeadlineExceeded, false},
		{"capped", credhelper.ErrLimit, false},
		{"execution failure", credhelper.ErrFailed, false},
		{"malformed response", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate := workgate.New(t.Context(), workgate.Config{})
			var invoked []string
			var sources []azcore.TokenCredential
			for _, name := range []string{azureCLI, developerCLI, powerShell} {
				source := developerHelper{
					name:   name,
					lookup: func(string) (string, error) { return name, nil },
					run: func(context.Context, credhelper.Command) ([]byte, error) {
						invoked = append(invoked, name)
						return []byte("private response"), tc.runErr
					},
				}
				sources = append(sources, developerCredential{inner: source, gate: gate, lock: make(chan struct{}, 1)})
			}
			sources = append(sources, fakeCred{token: "later-source"})
			chain, err := azidentity.NewChainedTokenCredential(sources, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := chain.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{AKSScope}})
			if tc.wantNext {
				if err != nil || got.Token != "later-source" ||
					!slices.Equal(invoked, []string{azureCLI, developerCLI, powerShell}) {
					t.Fatalf("chain stopped at %v: %v", invoked, err)
				}
			} else if err == nil || strings.Contains(err.Error(), "private") || got.Token != "" ||
				!slices.Equal(invoked, []string{azureCLI}) {
				t.Fatalf("expected a fixed terminal failure at the first helper, invoked %v", invoked)
			}
		})
	}
}

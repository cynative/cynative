package azure

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"github.com/cynative/cynative/internal/auth/credhelper"
	"github.com/cynative/cynative/internal/workgate"
)

func TestDeveloperHelper_Commands(t *testing.T) {
	t.Parallel()

	const scope = "https://management.usgovcloudapi.net/.default"
	const resource = "https://management.usgovcloudapi.net"
	const fixture = `{"accessToken":"fixture","expires_on":1700000000}`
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
						!ok || time.Until(deadline) > 10*time.Second {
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

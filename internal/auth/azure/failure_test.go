package azure_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/cynative/cynative/internal/auth/azure"
)

const roleRead = "Microsoft.Authorization/roleDefinitions/read"

func azureReply(status int, body io.Reader) *http.Response {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://management.azure.com/", nil)

	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(body), Request: req}
}

func managerError(status int, code, message string) error {
	body := `{"error":{"code":"` + code + `","message":"` + message + `"}}`

	return runtime.NewResponseError(azureReply(status, strings.NewReader(body)))
}

func TestFailureEvidence_ResourceManager(t *testing.T) {
	t.Parallel()
	denial := "The client 'fixture' does not have authorization to perform action '" + roleRead + "' over scope '/'."
	for _, tc := range []struct {
		name       string
		err        error
		permission string
		expired    bool
	}{
		{name: "named denial", err: managerError(403, "AuthorizationFailed", denial), permission: roleRead},
		{name: "bare denial", err: managerError(403, "AuthorizationFailed", "Forbidden")},
		{name: "other code", err: managerError(403, "RequestDisallowedByPolicy", denial)},
		{name: "expired token", err: managerError(401, "ExpiredAuthenticationToken", "expired"), expired: true},
		{name: "unrelated", err: errors.New(denial)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := azure.MissingPermission(tc.err); got != tc.permission {
				t.Errorf("MissingPermission = %q, want %q", got, tc.permission)
			}
			if azure.CredentialsExpired(tc.err) != tc.expired || azure.CredentialsRejected(tc.err) ||
				azure.CredentialsAbsent(tc.err) {
				t.Errorf("wrong evidence for %v", tc.err)
			}
		})
	}
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestFailureEvidence_Entra(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name              string
		resp              *http.Response
		expired, rejected bool
	}{
		{
			name: "expired secret", expired: true, rejected: true,
			resp: azureReply(400, strings.NewReader(`{"error":"invalid_client","error_codes":[7000222]}`)),
		},
		{
			name: "wrong secret", rejected: true,
			resp: azureReply(400, strings.NewReader(`{"error":"invalid_client","error_codes":[7000215]}`)),
		},
		{name: "unreadable body", rejected: true, resp: azureReply(400, brokenBody{})},
		{name: "server error", resp: azureReply(503, strings.NewReader("busy"))},
		{name: "no response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := chainError(t, failingCredential{&azidentity.AuthenticationFailedError{RawResponse: tc.resp}})
			if azure.CredentialsExpired(err) != tc.expired || azure.CredentialsRejected(err) != tc.rejected ||
				azure.CredentialsAbsent(err) {
				t.Error("wrong evidence")
			}
		})
	}
}

type failingCredential struct{ err error }

func (c failingCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{}, c.err
}

// chainError returns the error of a real credential chain. The chain rebuilds
// its sources' errors, so the evidence has to survive that.
func chainError(t *testing.T, sources ...azcore.TokenCredential) error {
	t.Helper()
	chain, err := azidentity.NewChainedTokenCredential(sources, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = chain.GetToken(t.Context(), policy.TokenRequestOptions{Scopes: []string{"fixture"}}); err == nil {
		t.Fatal("the chain returned a token")
	}

	return err
}

func TestCredentialsAbsent_Chain(t *testing.T) {
	t.Parallel()
	unavailable := failingCredential{azidentity.NewCredentialUnavailableError("not signed in")}
	for _, tc := range []struct {
		name    string
		sources []azcore.TokenCredential
		want    bool
	}{
		{name: "nothing configured", sources: []azcore.TokenCredential{unavailable, unavailable}, want: true},
		{name: "one source failed", sources: []azcore.TokenCredential{unavailable, failingCredential{errors.New("mfa")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := chainError(t, tc.sources...)
			if azure.CredentialsAbsent(err) != tc.want || azure.CredentialsRejected(err) {
				t.Fatalf("wrong evidence for %v", err)
			}
		})
	}
}

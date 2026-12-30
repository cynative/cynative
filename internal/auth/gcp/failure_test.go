package gcp_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/cynative/cynative/internal/auth/gcp"
)

type wireFunc func(*http.Request) (*http.Response, error)

func (f wireFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// roleError returns the error of a real IAM roles client that received this reply.
func roleError(t *testing.T, status int, details string) error {
	t.Helper()
	body := fmt.Sprintf(`{"error":{"code":%d,"message":"fixture","details":[%s]}}`, status, details)
	client, err := gcp.NewIAMRolesClient(t.Context(), gcp.IAMClientConfig{
		HTTPClient: &http.Client{Transport: wireFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(body)), Request: req,
			}, nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.GetRole(t.Context(), "roles/viewer"); err == nil {
		t.Fatal("the fixture reply did not fail the call")
	}

	return err
}

func TestFailureEvidence_RolesClient(t *testing.T) {
	t.Parallel()
	info := func(reason, permission string) string {
		return fmt.Sprintf(`{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":%q,`+
			`"domain":"googleapis.com","metadata":{"permission":%q}}`, reason, permission)
	}
	for _, tc := range []struct {
		name, details string
		status        int
		permission    string
		expired       bool
	}{
		{
			name: "named denial", status: http.StatusForbidden, permission: "iam.roles.get",
			details: `{"@type":"type.googleapis.com/google.rpc.Help"},` + info("IAM_PERMISSION_DENIED", "iam.roles.get"),
		},
		{name: "bare denial", status: http.StatusForbidden},
		{name: "other reason", status: http.StatusForbidden, details: info("SERVICE_DISABLED", "iam.roles.get")},
		{
			name: "expired token", status: http.StatusUnauthorized, expired: true,
			details: info("ACCESS_TOKEN_EXPIRED", ""),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := roleError(t, tc.status, tc.details)
			if got := gcp.MissingPermission(err); got != tc.permission {
				t.Errorf("MissingPermission = %q, want %q", got, tc.permission)
			}
			if gcp.CredentialsExpired(err) != tc.expired || gcp.CredentialsRejected(err) {
				t.Errorf("wrong evidence for %v", err)
			}
		})
	}
}

func TestFailureEvidence_TokenEndpoint(t *testing.T) {
	t.Parallel()
	refused := &oauth2.RetrieveError{
		Response:  &http.Response{StatusCode: http.StatusBadRequest},
		ErrorCode: "invalid_grant", ErrorDescription: "Token has been expired or revoked.",
	}
	if err := fmt.Errorf("mint: %w", refused); !gcp.CredentialsExpiredOrRevoked(err) || gcp.CredentialsExpired(err) {
		t.Error("Google's ambiguous answer was not kept ambiguous")
	}
	other := *refused
	other.ErrorDescription = "Invalid JWT Signature."
	if gcp.CredentialsExpiredOrRevoked(&other) || !gcp.CredentialsRejected(&other) {
		t.Error("a bad signature was reported as an expiration")
	}
	plain := errors.New("invalid_grant: Token has been expired or revoked")
	if gcp.CredentialsExpiredOrRevoked(plain) || gcp.CredentialsRejected(plain) {
		t.Error("bare text counted as evidence")
	}
}

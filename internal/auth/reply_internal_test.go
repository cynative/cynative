package auth

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"

	"github.com/cynative/cynative/internal/audit"
)

// The MCP server replaces AWS SDK errors with fixed ones and keeps only the cause.
func TestRefusalGap_ClassifiedError(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		cause FailureCause
		want  audit.GapReason
	}{
		{CauseExpired, audit.GapExpired},
		{CauseRejected, audit.GapRejected},
		{CauseThrottled, audit.GapRateLimited},
		{CauseConnection, audit.GapNotSent},
	} {
		err := withFailure(errMCPAWSRefresh, ConnectorFailure{Step: StepAuthentication, Cause: tc.cause})
		if got := RefusalGap(err); got != tc.want {
			t.Errorf("RefusalGap(cause %d) = %d, want %d", tc.cause, got, tc.want)
		}
	}
}

// The glab helper can fail without asking GitLab, so GitLab did not reject anything.
func TestRefusalGap_LocalHelperFailure(t *testing.T) {
	t.Parallel()

	if got := RefusalGap(errGitLabHelperUnavailable); got != audit.GapNotSent {
		t.Errorf("RefusalGap = %d, want %d", got, audit.GapNotSent)
	}
}

// Concurrent requests for one cluster share a failed lookup. The race detector fails this test if RefusalGap reads
// the response through the Azure SDK, which rewrites the body.
func TestRefusalGap_SharedAzureError(t *testing.T) {
	t.Parallel()

	shared := &azcore.ResponseError{
		StatusCode: http.StatusForbidden, ErrorCode: "AuthorizationFailed",
		RawResponse: &http.Response{
			StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"denied"}}`)),
		},
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got := RefusalGap(shared); got != audit.GapNotSent {
				t.Errorf("RefusalGap = %d, want %d", got, audit.GapNotSent)
			}
		})
	}
	wg.Wait()
}

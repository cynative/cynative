package auth_test

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/smithy-go"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	awshardening "github.com/cynative/cynative/internal/auth/aws"
	azurehardening "github.com/cynative/cynative/internal/auth/azure"
	gcphardening "github.com/cynative/cynative/internal/auth/gcp"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
)

func TestDisplayName(t *testing.T) {
	t.Parallel()

	// A connector without a name here would leave no gap line.
	var names []string
	for _, connector := range auth.SupportedConnectors(auth.HardeningConfig{}) {
		name := auth.DisplayName(connector.Name)
		if name == "" {
			t.Errorf("connector %q has no display name", connector.Name)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	want := []string{"AKS", "AWS", "Azure", "EKS", "GCP", "GKE", "GitHub", "GitLab", "Kubernetes"}
	if !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}
	if got := auth.DisplayName("GitHub"); got != "GitHub" {
		t.Errorf("mixed case = %q", got)
	}
	// Requests reach a connector under any spelling that differs only by Unicode case folding.
	if got := auth.DisplayName("E\u212a\u017f"); got != "EKS" {
		t.Errorf("folded connector = %q, want EKS", got)
	}
	if got := auth.DisplayName("github\n[gap] forged"); got != "" {
		t.Errorf("unknown connector = %q, want none", got)
	}
}

func TestRefusalGap(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		err  error
		want audit.GapReason
	}{
		{awshardening.ErrPolicyDenied, audit.GapPolicy},
		{gcphardening.ErrPermissionDenied, audit.GapPolicy},
		{azurehardening.ErrActionDenied, audit.GapPolicy},
		{githubhardening.ErrExposureExceeded, audit.GapPolicy},
		{gitlabclass.ErrExposureExceeded, audit.GapPolicy},
		{k8sauthz.ErrForbidden, audit.GapPolicy},
		{githubhardening.ErrGraphQLUnsupported, audit.GapNotSent},
		{errors.New("access policy denied"), audit.GapNotSent},
		{auth.ErrModelSuppliedCredential, audit.GapNone},
		{azurehardening.ErrModelSuppliedCredential, audit.GapNone},
		// A provider can refuse the credentials or the policy lookup before the request goes out.
		{&smithy.GenericAPIError{Code: "ExpiredToken", Message: "AccessDenied"}, audit.GapExpired},
		{&smithy.GenericAPIError{Code: "InvalidClientTokenId", Message: "ExpiredToken"}, audit.GapRejected},
		{&smithy.GenericAPIError{Code: "Throttling"}, audit.GapRateLimited},
		{&smithy.GenericAPIError{Code: "AccessDenied", Message: "ExpiredToken"}, audit.GapNotSent},
		{&googleapi.Error{Code: http.StatusTooManyRequests}, audit.GapRateLimited},
		{&googleapi.Error{Code: http.StatusUnauthorized, Message: "expired"}, audit.GapRejected},
		{&googleapi.Error{Code: http.StatusForbidden}, audit.GapNotSent},
		{
			&azcore.ResponseError{StatusCode: http.StatusUnauthorized, ErrorCode: "ExpiredAuthenticationToken"},
			audit.GapExpired,
		},
		{
			&oauth2.RetrieveError{
				Response:  &http.Response{StatusCode: http.StatusBadRequest},
				ErrorCode: "invalid_grant", ErrorDescription: "Token has been expired or revoked.",
			},
			audit.GapRejected,
		},
		{
			&azidentity.AuthenticationFailedError{RawResponse: &http.Response{StatusCode: http.StatusBadRequest}},
			audit.GapRejected,
		},
		{
			&azidentity.AuthenticationFailedError{RawResponse: &http.Response{StatusCode: http.StatusUnauthorized}},
			audit.GapRejected,
		},
		// Without a response, the credential chain may have failed before it reached Entra.
		{&azidentity.AuthenticationFailedError{}, audit.GapNotSent},
	} {
		if got := auth.RefusalGap(fmt.Errorf("authorize: %w", tc.err)); got != tc.want {
			t.Errorf("RefusalGap(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

// replyCase is one error response. Its message always claims another cause, which must not change the result.
type replyCase struct {
	name, connector string
	status          int
	header          http.Header
	body            string
	want            audit.GapReason
	permission      string
	clipped         bool
}

func checkReplies(t *testing.T, cases []replyCase) {
	t.Helper()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, permission := auth.ReplyGap(tc.connector, tc.status, tc.header, tc.body, tc.clipped)
			if got != tc.want || permission != tc.permission {
				t.Errorf("ReplyGap = %d, %q, want %d, %q", got, permission, tc.want, tc.permission)
			}
		})
	}
}

func TestReplyGap_Status(t *testing.T) {
	t.Parallel()

	const misleading = `{"message":"Token expired. Missing permission contents=write. API rate limit exceeded."}`
	accepted := func(value string) http.Header { return http.Header{"X-Accepted-Github-Permissions": {value}} }

	checkReplies(t, []replyCase{
		{"success", "github", http.StatusOK, nil, misleading, audit.GapNone, "", false},
		{"redirect", "github", http.StatusFound, nil, misleading, audit.GapNone, "", false},
		{"bad request", "github", http.StatusBadRequest, nil, misleading, audit.GapNone, "", false},
		{"empty repository", "github", http.StatusConflict, nil, misleading, audit.GapNone, "", false},
		{"unauthorized", "github", http.StatusUnauthorized, nil, misleading, audit.GapRejected, "", false},
		{"forbidden", "gitlab", http.StatusForbidden, nil, misleading, audit.GapDenied, "", false},
		{"forbidden on GitHub", "github", http.StatusForbidden, nil, misleading, audit.GapDenied, "", false},
		{"not found", "kubernetes", http.StatusNotFound, nil, misleading, audit.GapNotFound, "", false},
		{"rate limit", "gitlab", http.StatusTooManyRequests, nil, misleading, audit.GapRateLimited, "", false},
		{
			"GitHub primary rate limit", "github", http.StatusForbidden,
			http.Header{"X-Ratelimit-Remaining": {"0"}, "X-Accepted-Github-Permissions": {"contents=read"}},
			misleading, audit.GapRateLimited, "", false,
		},
		{
			"GitHub secondary rate limit", "github", http.StatusForbidden,
			http.Header{"Retry-After": {"60"}},
			misleading, audit.GapRateLimited, "", false,
		},
		{"request timeout", "gitlab", http.StatusRequestTimeout, nil, misleading, audit.GapNoReply, "", false},
		{"server error", "gke", http.StatusBadGateway, nil, misleading, audit.GapNoReply, "", false},
		{
			"GitHub permission", "GitHub", http.StatusForbidden, accepted("contents=read"),
			misleading, audit.GapDenied, "contents=read", false,
		},
		{
			"GitHub alternatives", "github", http.StatusForbidden, accepted("issues=read; pull_requests=read"),
			misleading, audit.GapDenied, "issues=read, or pull_requests=read", false,
		},
		{
			"GitHub unknown permission", "github", http.StatusForbidden, accepted("contents=read; password=synthetic"),
			misleading, audit.GapDenied, "", false,
		},
		{
			"GitHub permission on a 404", "github", http.StatusNotFound, accepted("contents=read"),
			misleading, audit.GapNotFound, "", false,
		},
		{
			"another provider's header", "gitlab", http.StatusForbidden, accepted("contents=read"),
			misleading, audit.GapDenied, "", false,
		},
	})
}

func TestReplyGap_ProviderCodes(t *testing.T) {
	t.Parallel()

	const (
		bad       = http.StatusBadRequest
		forbidden = http.StatusForbidden
		info      = `{"error":{"message":"rateLimitExceeded","details":[{` +
			`"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"%s"}]}}`
	)
	amzn := func(value string) http.Header { return http.Header{"X-Amzn-Errortype": {value}} }

	checkReplies(t, []replyCase{
		{
			"JSON denial",
			"aws",
			bad,
			nil,
			`{"__type":"com.amazonaws.dynamodb#AccessDeniedException","message":"ExpiredToken"}`,
			audit.GapDenied,
			"",
			false,
		},
		{
			"header denial", "aws", bad, amzn("AccessDeniedException:http://internal.example.com/doc/"),
			`{"message":"ExpiredToken"}`, audit.GapDenied, "", false,
		},
		{"JSON code", "aws", bad, nil, `{"code":"ThrottlingException"}`, audit.GapRateLimited, "", false},
		{
			"query expiry", "aws", forbidden, nil,
			`<ErrorResponse><Error><Code>ExpiredToken</Code><Message>AccessDenied</Message></Error></ErrorResponse>`,
			audit.GapExpired, "", false,
		},
		{
			"EC2 denial", "aws", forbidden, nil,
			`<Response><Errors><Error><Code>UnauthorizedOperation</Code></Error></Errors></Response>`,
			audit.GapDenied, "", false,
		},
		{
			"S3 rejected key",
			"aws",
			forbidden,
			nil,
			`<Error><Code>InvalidAccessKeyId</Code><Message>ExpiredToken</Message></Error>`,
			audit.GapRejected,
			"",
			false,
		},
		{
			"S3 rejected token",
			"aws",
			bad,
			nil,
			`<Error><Code>InvalidToken</Code></Error>`,
			audit.GapRejected,
			"",
			false,
		},
		{
			"S3 throttling", "aws", http.StatusServiceUnavailable, nil, `<Error><Code>SlowDown</Code></Error>`,
			audit.GapRateLimited, "", false,
		},
		{
			"S3 without a policy", "aws", http.StatusNotFound, nil, `<Error><Code>NoSuchBucketPolicy</Code></Error>`,
			audit.GapNone, "", false,
		},
		{
			"S3 without replication", "aws", http.StatusNotFound, nil,
			`<Error><Code>ReplicationConfigurationNotFoundError</Code></Error>`, audit.GapNone, "", false,
		},
		{
			"S3 without ownership controls", "aws", http.StatusNotFound, nil,
			`<Error><Code>OwnershipControlsNotFoundError</Code></Error>`, audit.GapNone, "", false,
		},
		{
			"AWS 404 that can hide a resource", "aws", http.StatusNotFound, nil,
			`{"__type":"ResourceNotFoundException","message":"NoSuchBucketPolicy"}`, audit.GapNotFound, "", false,
		},
		{
			"another provider's absence code", "github", http.StatusNotFound, nil, `{"code":"NoSuchBucketPolicy"}`,
			audit.GapNotFound, "", false,
		},
		{
			"CloudFront 404", "aws", http.StatusNotFound, nil,
			`<ErrorResponse><Error><Code>NoSuchDistribution</Code></Error></ErrorResponse>`,
			audit.GapNotFound, "", false,
		},
		{
			"S3 rejected token after a new line",
			"aws",
			bad,
			nil,
			"\n<Error><Code>InvalidToken</Code></Error>",
			audit.GapRejected,
			"",
			false,
		},
		{"page cursor", "aws", bad, nil, `{"__type":"InvalidToken"}`, audit.GapNone, "", false},
		{
			"XML inside a JSON message", "aws", bad, nil,
			`{"message":"<Error><Code>ExpiredToken</Code></Error>"}`, audit.GapNone, "", false,
		},
		{
			"XML inside a clipped JSON message", "aws", bad, nil,
			`{"message":"<Error><Code>ExpiredToken</Code></Error> and`, audit.GapNoReply, "", true,
		},
		{
			"absence code inside a JSON message", "aws", http.StatusNotFound, nil,
			`{"message":"<Error><Code>NoSuchBucketPolicy</Code></Error>"}`, audit.GapNotFound, "", false,
		},
		{
			"code in the link of the header", "aws", http.StatusNotFound,
			amzn("AccessDeniedException:https://docs.example.com/errors#NoSuchEntity"), "", audit.GapDenied, "", false,
		},
		{
			"error inside another XML element", "aws", http.StatusNotFound, nil,
			`<Message>As in <Error><Code>NoSuchBucketPolicy</Code></Error></Message>`, audit.GapNotFound, "", false,
		},
		{
			"XML after a byte order mark", "aws", bad, nil, "\ufeff<Error><Code>ExpiredToken</Code></Error>",
			audit.GapExpired, "", false,
		},
		{"KMS throttling", "aws", bad, nil, `{"__type":"KmsThrottlingException"}`, audit.GapRateLimited, "", false},
		{"S3 timeout", "aws", bad, nil, `<Error><Code>RequestTimeout</Code></Error>`, audit.GapNoReply, "", false},
		{"clipped JSON", "aws", bad, nil, `{"__type":"AccessDen`, audit.GapNoReply, "", true},
		{"clipped JSON with a header", "aws", bad, amzn("ValidationException"), `{"mess`, audit.GapNone, "", true},
		{"clipped XML", "aws", bad, nil, `<Error><Code>AccessDenied</Code><Mess`, audit.GapDenied, "", true},
		{"clipped BigQuery reply", "gcp", bad, nil, `{"error":{"err`, audit.GapNoReply, "", true},
		{"clipped GitHub reply", "github", http.StatusConflict, nil, `{"mess`, audit.GapNone, "", true},
		{
			"KMS denial", "aws", bad, nil, `{"__type":"KMSAccessDeniedException"}`, audit.GapDenied, "", false,
		},
		{
			"API Gateway denial",
			"aws",
			http.StatusUnauthorized,
			amzn("UnauthorizedException"),
			"",
			audit.GapDenied,
			"",
			false,
		},
		{
			"Cognito denial", "aws", bad, nil, `{"__type":"NotAuthorizedException"}`, audit.GapDenied, "", false,
		},
		{
			"AWS clock or expiry", "aws", bad, nil, `{"__type":"RequestExpired"}`, audit.GapDenied, "", false,
		},
		{
			"AWS signature", "aws", bad, nil, `{"__type":"InvalidSignatureException"}`, audit.GapRejected, "", false,
		},
		{"AWS 404 without a code", "aws", http.StatusNotFound, nil, "", audit.GapNotFound, "", false},
		{"AWS message only", "aws", forbidden, nil, `{"message":"ExpiredToken"}`, audit.GapDenied, "", false},
		{"AWS validation", "aws", bad, nil, `{"__type":"ValidationException"}`, audit.GapNone, "", false},
		{
			"GCP expiry", "gcp", http.StatusUnauthorized, nil, fmt.Sprintf(info, "ACCESS_TOKEN_EXPIRED"),
			audit.GapExpired, "", false,
		},
		{
			"GCP rejection", "gcp", http.StatusUnauthorized, nil, fmt.Sprintf(info, "ACCESS_TOKEN_TYPE_UNSUPPORTED"),
			audit.GapRejected, "", false,
		},
		{
			"GCP rate limit as a 403",
			"gcp",
			forbidden,
			nil,
			`{"error":{"errors":[{"reason":"other"},{"reason":"userRateLimitExceeded"}]}}`,
			audit.GapRateLimited,
			"",
			false,
		},
		{
			"BigQuery rate limit as a 400", "gcp", bad, nil,
			`{"error":{"errors":[{"reason":"jobRateLimitExceeded"}]}}`, audit.GapRateLimited, "", false,
		},
		{
			"GCP message only",
			"gcp",
			forbidden,
			nil,
			`{"error":{"message":"rateLimitExceeded"}}`,
			audit.GapDenied,
			"",
			false,
		},
		{
			"Azure expiry", "azure", http.StatusUnauthorized, nil,
			`{"error":{"code":"ExpiredAuthenticationToken","message":"denied"}}`, audit.GapExpired, "", false,
		},
		{
			"Azure message only", "azure", http.StatusUnauthorized, nil,
			`{"error":{"code":"InvalidAuthenticationToken","message":"ExpiredAuthenticationToken"}}`,
			audit.GapRejected, "", false,
		},
		{
			"another provider's code",
			"github",
			bad,
			amzn("ExpiredToken"),
			`{"code":"ExpiredToken"}`,
			audit.GapNone,
			"",
			false,
		},
	})
}

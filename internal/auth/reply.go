package auth

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/aws/smithy-go"
	"google.golang.org/api/googleapi"

	"github.com/cynative/cynative/internal/audit"
	awshardening "github.com/cynative/cynative/internal/auth/aws"
	azurehardening "github.com/cynative/cynative/internal/auth/azure"
	gcphardening "github.com/cynative/cynative/internal/auth/gcp"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
	gitlabclass "github.com/cynative/cynative/internal/auth/gitlab"
	k8sauthz "github.com/cynative/cynative/internal/auth/k8s"
)

// ConnectorName returns the registered spelling of a connector's name, or "" for a name outside the closed set. It folds
// case as find does. Lower-casing alone would miss a long s, which find matches with an s.
func ConnectorName(name string) string {
	for _, known := range [...]string{
		githubProviderName, gitlabProviderName, awsProviderName, eksProviderName, gcpProviderName, gkeProviderName,
		azureProviderName, aksProviderName, kubernetesProviderName,
	} {
		if strings.EqualFold(known, name) {
			return known
		}
	}

	return ""
}

// DisplayName returns the connector's name for a person, or "" for a name outside the closed set, so a mistyped
// argument is never repeated.
func DisplayName(connector string) string {
	switch ConnectorName(connector) {
	case githubProviderName:
		return "GitHub"
	case gitlabProviderName:
		return "GitLab"
	case awsProviderName:
		return "AWS"
	case eksProviderName:
		return "EKS"
	case gcpProviderName:
		return "GCP"
	case gkeProviderName:
		return "GKE"
	case azureProviderName:
		return "Azure"
	case aksProviderName:
		return "AKS"
	case kubernetesProviderName:
		return "Kubernetes"
	default:
		return ""
	}
}

// RefusalGap classifies a request that was refused before sending. Only a decision by the configured access policy
// counts as one. A provider can also refuse the credentials or the policy lookup. A request that carried its own
// credential is a mistake in the arguments and leaves no gap.
//
// It reads the code and status of an Azure SDK error but never the body. The SDK rewrites the body on each read, and
// concurrent requests can share the error.
func RefusalGap(err error) audit.GapReason {
	known, _ := errors.AsType[classifiedError](err)
	manager, refused := errors.AsType[*azcore.ResponseError](err)
	switch cause := known.failure.Cause; {
	case isAny(ErrModelSuppliedCredential, azurehardening.ErrModelSuppliedCredential)(err):
		return audit.GapNone
	case isAny(awshardening.ErrPolicyDenied, gcphardening.ErrPermissionDenied, azurehardening.ErrActionDenied,
		githubhardening.ErrExposureExceeded, gitlabclass.ErrExposureExceeded, k8sauthz.ErrForbidden)(err):
		return audit.GapPolicy
	case cause == CauseExpired, awshardening.CredentialsExpired(err), gcphardening.CredentialsExpired(err),
		refused && azurehardening.CredentialsExpired(manager):
		return audit.GapExpired
	case cause == CauseRejected, awshardening.CredentialsRejected(err), gcphardening.CredentialsRejected(err),
		azurehardening.CredentialsRejected(err), probeStatus(err) == http.StatusUnauthorized:
		return audit.GapRejected
	case cause == CauseThrottled, isThrottled(err):
		return audit.GapRateLimited
	default:
		return audit.GapNotSent
	}
}

// ReplyGap classifies an error response by what it proves, and returns the permission that the provider says the
// endpoint requires. It reads fixed error codes and never the provider's message. Other client errors describe the
// request or the state of the resource and leave no gap. clipped says that part of the body is missing.
func ReplyGap(
	connector string, status int, header http.Header, body string, clipped bool,
) (audit.GapReason, string) {
	if status < http.StatusBadRequest {
		return audit.GapNone, ""
	}
	connector = ConnectorName(connector)
	if reason := codeGap(connector, header, body); reason != audit.GapNone {
		return reason, ""
	}
	if RateLimited(status, header) {
		return audit.GapRateLimited, ""
	}

	switch status {
	case http.StatusUnauthorized:
		return audit.GapRejected, ""
	case http.StatusForbidden:
		if connector != githubProviderName {
			return audit.GapDenied, ""
		}

		return audit.GapDenied, githubhardening.RequiredPermissions(header.Get("X-Accepted-Github-Permissions"))
	case http.StatusNotFound:
		if ConfirmsAbsence(connector, status, header, body) {
			return audit.GapNone, ""
		}

		return audit.GapNotFound, ""
	}
	if status >= http.StatusInternalServerError || status == http.StatusRequestTimeout ||
		clipped && missesCode(connector, header, body) {
		return audit.GapNoReply, ""
	}

	return audit.GapNone, ""
}

// ConfirmsAbsence reports whether a 404 says that the resource or its configuration does not exist. S3 and IAM answer
// a caller without access with a denial instead, so NoSuchBucketPolicy is a finding. Codes of other services are left
// out, because some also send them for a resource that the caller may not see.
func ConfirmsAbsence(connector string, status int, header http.Header, body string) bool {
	if status != http.StatusNotFound || ConnectorName(connector) != awsProviderName {
		return false
	}
	switch awsErrorCode(header, body) {
	case "NoSuchBucket", "NoSuchBucketPolicy", "NoSuchCORSConfiguration", "NoSuchEntity", "NoSuchKey",
		"NoSuchLifecycleConfiguration", "NoSuchPublicAccessBlockConfiguration", "NoSuchTagSet",
		"NoSuchWebsiteConfiguration", "ObjectLockConfigurationNotFoundError", "OwnershipControlsNotFoundError",
		"ReplicationConfigurationNotFoundError", "ServerSideEncryptionConfigurationNotFoundError":
		return true
	default:
		return false
	}
}

// missesCode reports whether a clipped body can hide the code that explains a client error.
func missesCode(connector string, header http.Header, body string) bool {
	return connector == gcpProviderName || connector == awsProviderName && awsErrorCode(header, body) == ""
}

// RateLimited reports whether a response is a rate limit. GitHub can send its own as a 403, recognized here by its
// headers.
func RateLimited(status int, header http.Header) bool {
	limited := header.Get("Retry-After") != "" || header.Get("X-Ratelimit-Remaining") == "0"

	return status == http.StatusTooManyRequests || status == http.StatusForbidden && limited
}

// codeGap reads the error code of the connectors that define one. Many AWS services answer 400 to a denial, a
// throttled call or a bad credential, so the status alone would hide it.
func codeGap(connector string, header http.Header, body string) audit.GapReason {
	switch connector {
	case awsProviderName:
		// Only S3, which answers in XML, uses InvalidToken for a credential. Elsewhere it can be a page cursor.
		if code := awsErrorCode(header, body); code != "InvalidToken" || isXML(body) {
			return awsGap(code)
		}
	case gcpProviderName:
		return gcpGap(body)
	case azureProviderName:
		var reply struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal([]byte(body), &reply) // Another shape has no code.
		if azurehardening.CredentialsExpired(&azcore.ResponseError{ErrorCode: reply.Error.Code}) {
			return audit.GapExpired
		}
	}

	return audit.GapNone
}

func awsGap(code string) audit.GapReason {
	err := &smithy.GenericAPIError{Code: code}
	switch {
	case awshardening.CredentialsExpired(err):
		return audit.GapExpired
	case awshardening.CredentialsRejected(err), code == "InvalidToken", code == "InvalidSignatureException":
		return audit.GapRejected
	// Services add their own prefix or suffix, as in KmsThrottlingException and KmsAccessDenied.
	case awshardening.Throttled(err), strings.Contains(code, "Throttl"):
		return audit.GapRateLimited
	case strings.Contains(code, "AccessDenied"):
		return audit.GapDenied
	}
	switch code {
	// Some services send UnauthorizedException with a 401 for a missing permission and others for a bad token.
	// RequestExpired covers a wrong clock as well as expired credentials. Neither confirms a cause.
	case "AuthorizationError", "AuthorizationErrorException", "NotAuthorized", "NotAuthorizedException",
		"RequestExpired", "UnauthorizedException", "UnauthorizedOperation":
		return audit.GapDenied
	case "RequestTimeout", "RequestTimeoutException":
		return audit.GapNoReply
	default:
		return audit.GapNone
	}
}

// awsErrorCode returns the code from the places that the AWS protocols put it. A code can carry a namespace before "#"
// and a documentation link after ":". The link can hold a "#" too, so it goes first.
func awsErrorCode(header http.Header, body string) string {
	var fields struct {
		Type string `json:"__type"`
		Code string `json:"code"`
	}
	var document struct {
		XMLName xml.Name `xml:""` // Any root.
		S3      string   `xml:"Code"`
		Query   string   `xml:"Error>Code"`
		EC2     string   `xml:"Errors>Error>Code"`
	}
	// A body in another format leaves its fields empty. The XML decoder skips any text before the first element, so on
	// its own it would take a code from markup inside a JSON message.
	if isXML(body) {
		_ = xml.Unmarshal([]byte(body), &document)
	} else {
		_ = json.Unmarshal([]byte(body), &fields)
	}
	// Another root is not an error reply, whatever it contains.
	inXML := map[string]string{
		"Error": document.S3, "ErrorResponse": document.Query, "Response": document.EC2,
	}[document.XMLName.Local]
	code, _, _ := strings.Cut(cmp.Or(header.Get("X-Amzn-Errortype"), fields.Type, fields.Code, inXML), ":")

	return code[strings.LastIndex(code, "#")+1:]
}

func isXML(body string) bool {
	return strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(body, "\ufeff")), "<")
}

func gcpGap(body string) audit.GapReason {
	var reply struct {
		Error struct {
			Details []any `json:"details"`
			Errors  []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(body), &reply) // Another shape has no reason.
	if gcphardening.CredentialsExpired(&googleapi.Error{Details: reply.Error.Details}) {
		return audit.GapExpired
	}
	for _, e := range reply.Error.Errors {
		// This covers rateLimitExceeded, userRateLimitExceeded and jobRateLimitExceeded.
		if strings.HasSuffix(strings.ToLower(e.Reason), "ratelimitexceeded") {
			return audit.GapRateLimited
		}
	}

	return audit.GapNone
}

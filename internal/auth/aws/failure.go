package aws

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/smithy-go"

	"github.com/cynative/cynative/internal/auth/cloudauth"
)

// MissingPermission returns the action that an AWS denial names, or "" if it
// names none. The text comes from the provider, so match it against known
// actions before showing it.
func MissingPermission(err error) string {
	api, ok := errors.AsType[smithy.APIError](err)
	if !ok || !strings.HasPrefix(api.ErrorCode(), "AccessDenied") {
		return ""
	}
	_, rest, _ := strings.Cut(api.ErrorMessage(), "is not authorized to perform: ")
	action, _, _ := strings.Cut(rest, " ")

	return action
}

// CredentialsExpired reports whether AWS or the SDK confirmed that a
// credential expired.
func CredentialsExpired(err error) bool {
	if _, ok := errors.AsType[*ssocreds.TokenExpiredError](err); ok {
		return true
	}

	return hasErrorCode(err, "ExpiredToken", "ExpiredTokenException")
}

// CredentialsRejected reports whether AWS refused a credential without saying
// that it expired. The SDK's invalid SSO token error covers both cases.
func CredentialsRejected(err error) bool {
	if _, ok := errors.AsType[*ssocreds.InvalidTokenError](err); ok {
		return true
	}

	return hasErrorCode(err, "InvalidClientTokenId", "InvalidAccessKeyId", "SignatureDoesNotMatch",
		"UnrecognizedClientException")
}

// Throttled reports whether an AWS service named a throttling error.
func Throttled(err error) bool {
	codes := retry.ThrottleErrorCode{Codes: retry.DefaultThrottleErrorCodes}

	return codes.IsErrorThrottle(err) == aws.TrueTernary
}

// CredentialsAbsent reports whether the instance metadata service has no role
// to offer. The SDK asks that service only after it finds no other source. A
// 404 means that the instance has no role. Otherwise the service has to be
// disabled or refuse the connection, because a reply that breaks off can come
// from an instance with a role.
func CredentialsAbsent(err error) bool {
	op, ok := errors.AsType[*smithy.OperationError](err)
	if !ok || op.Service() != imds.ServiceID {
		return false
	}
	if resp, answered := errors.AsType[interface {
		error
		HTTPStatusCode() int
	}](err); answered {
		return resp.HTTPStatusCode() == http.StatusNotFound
	}

	return cloudauth.NothingListens(err) || op.Error() == metadataDisabled().Error()
}

// metadataDisabled returns the SDK's error for a disabled metadata client. It
// has no type to match, and a disabled client sends no request.
func metadataDisabled() error {
	_, err := imds.New(imds.Options{ClientEnableState: imds.ClientDisabled}).
		GetMetadata(context.Background(), &imds.GetMetadataInput{})

	return err
}

func hasErrorCode(err error, codes ...string) bool {
	api, ok := errors.AsType[smithy.APIError](err)

	return ok && slices.Contains(codes, api.ErrorCode())
}

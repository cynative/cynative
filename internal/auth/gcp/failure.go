package gcp

import (
	"errors"
	"net/http"

	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
)

// MissingPermission returns the permission that a Google API denial names, or
// "" if it names none. The text comes from the provider, so match it against
// known permissions before showing it.
func MissingPermission(err error) string {
	reason, permission := errorInfo(err)
	if reason != "IAM_PERMISSION_DENIED" {
		return ""
	}

	return permission
}

// CredentialsExpired reports whether a Google API confirmed that the access
// token expired.
func CredentialsExpired(err error) bool {
	reason, _ := errorInfo(err)

	return reason == "ACCESS_TOKEN_EXPIRED"
}

// CredentialsExpiredOrRevoked reports Google's fixed answer for a refresh token
// that no longer works. Google does not say which of the two happened.
func CredentialsExpiredOrRevoked(err error) bool {
	refused, ok := errors.AsType[*oauth2.RetrieveError](err)

	return ok && refused.ErrorCode == "invalid_grant" &&
		refused.ErrorDescription == "Token has been expired or revoked."
}

// CredentialsRejected reports whether a token endpoint refused the credential.
func CredentialsRejected(err error) bool {
	refused, ok := errors.AsType[*oauth2.RetrieveError](err)

	return ok && refused.Response != nil && refused.Response.StatusCode == http.StatusBadRequest
}

// errorInfo returns the reason and permission in the error's ErrorInfo detail.
func errorInfo(err error) (string, string) {
	api, ok := errors.AsType[*googleapi.Error](err)
	if !ok {
		return "", ""
	}
	for _, detail := range api.Details {
		info, _ := detail.(map[string]any)
		if info["@type"] != "type.googleapis.com/google.rpc.ErrorInfo" {
			continue
		}
		reason, _ := info["reason"].(string)
		metadata, _ := info["metadata"].(map[string]any)
		permission, _ := metadata["permission"].(string)

		return reason, permission
	}

	return "", ""
}

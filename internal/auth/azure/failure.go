package azure

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// ErrRoleNotFound means that no role definition matches the configured name.
var ErrRoleNotFound = errors.New("azure: role definition not found")

// expiredClientSecret is the Microsoft Entra code AADSTS7000222.
const expiredClientSecret = 7000222

// errorBody holds the fields that the report reads from Resource Manager and
// Microsoft Entra error responses.
type errorBody struct {
	Codes  []int
	Action string
}

// MissingPermission returns the action that a Resource Manager denial names, or
// "" if it names none. The text comes from the provider, so match it against
// known actions before showing it.
func MissingPermission(err error) string {
	refused, ok := errors.AsType[*azcore.ResponseError](err)
	if !ok || refused.ErrorCode != "AuthorizationFailed" {
		return ""
	}

	return readErrorBody(refused.RawResponse).Action
}

// CredentialsExpired reports whether Azure confirmed that a client secret or
// access token expired.
func CredentialsExpired(err error) bool {
	if refused, ok := errors.AsType[*azcore.ResponseError](err); ok {
		return refused.ErrorCode == "ExpiredAuthenticationToken"
	}
	failed, ok := errors.AsType[*azidentity.AuthenticationFailedError](err)

	return ok && slices.Contains(readErrorBody(failed.RawResponse).Codes, expiredClientSecret)
}

// CredentialsRejected reports whether Microsoft Entra refused a credential. The
// chain also returns this type without a response, for anything from a network
// error to a local tool that crashed, so that proves nothing.
func CredentialsRejected(err error) bool {
	failed, ok := errors.AsType[*azidentity.AuthenticationFailedError](err)

	return ok && failed.RawResponse != nil && failed.RawResponse.StatusCode == http.StatusBadRequest
}

// CredentialsAbsent reports whether every source in the credential chain said
// that it has no credential to try. The SDK keeps the type of that error
// private but exports its constructor. The chain also counts a failed managed
// identity as absent (see unavailableOnError).
func CredentialsAbsent(err error) bool {
	return reflect.TypeOf(err) == reflect.TypeOf(azidentity.NewCredentialUnavailableError(""))
}

// readErrorBody reads a body that the SDK has already buffered. It returns the
// zero value for a missing or unexpected body.
func readErrorBody(resp *http.Response) errorBody {
	if resp == nil {
		return errorBody{}
	}
	raw, err := runtime.Payload(resp)
	if err != nil {
		return errorBody{}
	}
	var entra struct {
		Codes []int `json:"error_codes"`
	}
	var manager struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	// Entra sends "error" as a string, so each shape is read on its own. A body
	// in neither shape leaves both empty.
	_ = json.Unmarshal(raw, &entra)
	_ = json.Unmarshal(raw, &manager)
	_, rest, _ := strings.Cut(manager.Error.Message, "to perform action '")
	action, _, _ := strings.Cut(rest, "'")

	return errorBody{Codes: entra.Codes, Action: action}
}

package auth

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	awshardening "github.com/cynative/cynative/internal/auth/aws"
	azurehardening "github.com/cynative/cynative/internal/auth/azure"
	gcphardening "github.com/cynative/cynative/internal/auth/gcp"
)

// DiscoveryResult is the group a connector belongs to in the readiness report.
// It depends on what discovery found and never on what the inventory shows. The
// zero value is a failure, so a status without a result never looks healthy.
type DiscoveryResult int

const (
	ResultFailed DiscoveryResult = iota
	ResultAvailable
	ResultNotConfigured
)

// FailureStep is the startup check that failed.
type FailureStep int

const (
	StepDiscovery FailureStep = iota
	StepAuthentication
	StepPolicyCheck
	StepRoleLookup
)

// FailureCause is a closed set, so a report can never repeat provider text.
type FailureCause int

const (
	CauseUnknown FailureCause = iota
	// CauseNoCredentials and CauseNoContext mean that a source answered and had
	// nothing to offer. They count as a failure only for an explicit setting.
	CauseNoCredentials
	CauseNoContext
	CauseConfig
	CauseUnreadable
	CauseHelper
	CauseGlab
	CauseUnsupported
	CauseCABundle
	CauseVersion
	CauseRejected
	CauseExpired
	CauseExpiredOrRevoked
	CausePermission
	CauseStatus
	CauseThrottled
	CauseTimeout
	CauseConnection
)

// ConnectorFailure explains a failed connector without its error text.
type ConnectorFailure struct {
	Step  FailureStep
	Cause FailureCause
	// Status is the HTTP status for CauseStatus.
	Status int
	// Permission is the allowlisted name for CausePermission.
	Permission string
}

// absent reports whether discovery confirmed that there is nothing to use.
func (f ConnectorFailure) absent() bool {
	return f.Cause == CauseNoCredentials || f.Cause == CauseNoContext
}

func (s FailureStep) String() string {
	switch s {
	case StepAuthentication:
		return "Authentication"
	case StepPolicyCheck:
		return "Policy check"
	case StepRoleLookup:
		return "Role lookup"
	case StepDiscovery:
	}

	return "Discovery"
}

// Alert describes why a connector failed, using fixed text only.
func (s ConnectorStatus) Alert() string {
	failure := s.Failure
	switch failure.Cause {
	case CauseNoCredentials:
		return "No usable credentials."
	case CauseNoContext:
		return "Kubeconfig has no current context."
	case CauseConfig:
		return "Configuration is invalid."
	case CauseUnreadable:
		return "Credentials could not be read."
	case CauseHelper:
		return "Executable credential helpers are not supported."
	case CauseGlab:
		return "The glab credential helper is missing or not compatible."
	case CauseUnsupported:
		return "Configuration uses an unsupported feature."
	case CauseCABundle:
		return "Custom CA bundle could not be loaded."
	case CauseVersion:
		return "Server version is not supported."
	case CauseRejected:
		if s.Name == githubProviderName || s.Name == gitlabProviderName {
			return "Authentication failed. Check the token."
		}

		return "Authentication failed. Check the credentials."
	case CauseExpired:
		return "Authentication failed. Credentials expired."
	case CauseExpiredOrRevoked:
		return "Authentication failed. Credentials expired or were revoked."
	case CausePermission:
		return fmt.Sprintf("%s failed. Missing permission `%s`.", failure.Step, failure.Permission)
	case CauseStatus:
		return fmt.Sprintf("%s failed (HTTP %d).", failure.Step, failure.Status)
	case CauseThrottled:
		return "Rate limit reached. Retry later."
	case CauseTimeout:
		return "Connection timed out."
	case CauseConnection:
		return "Connection failed."
	case CauseUnknown:
	}

	return "Discovery failed."
}

// classifiedError keeps a failure next to an error whose cause was dropped or
// means something only at its source.
type classifiedError struct {
	error

	failure ConnectorFailure
}

func (e classifiedError) Unwrap() error { return e.error }

func withFailure(err error, failure ConnectorFailure) error {
	return classifiedError{error: err, failure: failure}
}

// probeStatusError carries the status of a refused probe. It has no
// HTTPStatusCode method, because isTransientProbeErr would then retry probes
// that run once.
type probeStatusError struct {
	err    error
	status int
}

func (e *probeStatusError) Error() string { return e.err.Error() }
func (e *probeStatusError) Unwrap() error { return e.err }

// classifyFailure picks the cause that err proves. It never guesses from a bare
// status, so a 403 without a named permission stays a 403.
func classifyFailure(step FailureStep, err error) ConnectorFailure {
	if known, ok := errors.AsType[classifiedError](err); ok {
		return known.failure
	}
	for _, rule := range [...]struct {
		matches func(error) bool
		cause   FailureCause
	}{
		{isAny(ErrMCPCredentialHelper), CauseHelper},
		{isAny(ErrMCPAWSCA), CauseCABundle},
		{isAny(ErrNoCurrentContext), CauseNoContext},
		{isAny(ErrUnsupportedFeature), CauseUnsupported},
		{isAny(errGlabMissingWithConfig, errGlabTooOld), CauseGlab},
		{
			isAny(errMCPAWSConfig, errGitLabInstanceMismatch, gcphardening.ErrInvalidRoleRef,
				gcphardening.ErrRoleDisabled, azurehardening.ErrRoleNotFound),
			CauseConfig,
		},
		{isTimeout, CauseTimeout},
		{isThrottled, CauseThrottled},
		{isExpired, CauseExpired},
		{gcphardening.CredentialsExpiredOrRevoked, CauseExpiredOrRevoked},
		{isAbsent, CauseNoCredentials},
	} {
		if rule.matches(err) {
			return ConnectorFailure{Step: step, Cause: rule.cause}
		}
	}
	if permission := missingPermission(err); permission != "" {
		return ConnectorFailure{Step: step, Cause: CausePermission, Permission: permission}
	}

	return classifyRefusal(step, err)
}

// classifyRefusal handles a provider that answered without a reason, or did not
// answer at all.
func classifyRefusal(step FailureStep, err error) ConnectorFailure {
	status := probeStatus(err)
	_, unreadable := errors.AsType[*fs.PathError](err)
	_, dial := errors.AsType[*net.OpError](err)
	_, lookup := errors.AsType[*net.DNSError](err)
	switch {
	case isRejected(err) || status == http.StatusUnauthorized:
		return ConnectorFailure{Step: step, Cause: CauseRejected}
	case status != 0:
		return ConnectorFailure{Step: step, Cause: CauseStatus, Status: status}
	case unreadable:
		return ConnectorFailure{Step: step, Cause: CauseUnreadable}
	case dial || lookup:
		return ConnectorFailure{Step: step, Cause: CauseConnection}
	default:
		return ConnectorFailure{Step: step}
	}
}

// configFailure classifies an error from reading local settings, where an
// unexplained error or an unreadable file, such as a CA bundle, still means that
// the settings are wrong.
func configFailure(err error) ConnectorFailure {
	failure := classifyFailure(StepDiscovery, err)
	if failure.Cause == CauseUnknown || failure.Cause == CauseUnreadable {
		failure.Cause = CauseConfig
	}

	return failure
}

// chainFailure restores a timeout that the Azure credential chain reduces to
// text. A chain without any credential is left alone: its last source waits for
// a metadata endpoint that most machines do not have.
func chainFailure(ctx context.Context, err error) error {
	if _, failed := errors.AsType[*azidentity.AuthenticationFailedError](err); failed &&
		errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return withFailure(err, ConnectorFailure{Step: StepAuthentication, Cause: CauseTimeout})
	}

	return err
}

func isAny(targets ...error) func(error) bool {
	return func(err error) bool {
		for _, target := range targets {
			if errors.Is(err, target) {
				return true
			}
		}

		return false
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	netErr, ok := errors.AsType[net.Error](err)

	return ok && netErr.Timeout()
}

func isThrottled(err error) bool {
	return probeStatus(err) == http.StatusTooManyRequests || awshardening.Throttled(err)
}

func isExpired(err error) bool {
	return awshardening.CredentialsExpired(err) || gcphardening.CredentialsExpired(err) ||
		azurehardening.CredentialsExpired(err)
}

func isRejected(err error) bool {
	return isAny(errGlabSessionUnusable, errGitLabHelperUnavailable)(err) ||
		awshardening.CredentialsRejected(err) || gcphardening.CredentialsRejected(err) ||
		azurehardening.CredentialsRejected(err)
}

func isAbsent(err error) bool {
	_, undefined := errors.AsType[metadata.NotDefinedError](err)

	return undefined || awshardening.CredentialsAbsent(err) || azurehardening.CredentialsAbsent(err)
}

// missingPermission returns the permission that a provider named, if it is one
// that the startup checks use.
func missingPermission(err error) string {
	for _, named := range [...]string{
		awshardening.MissingPermission(err), gcphardening.MissingPermission(err),
		azurehardening.MissingPermission(err),
	} {
		switch named {
		case "iam:GetPolicy", "iam:GetPolicyVersion", "iam:SimulateCustomPolicy", "sts:AssumeRole",
			"iam.roles.get", "Microsoft.Authorization/roleDefinitions/read":
			return named
		}
	}

	return ""
}

// probeStatus returns the HTTP status that a provider answered with, or 0.
func probeStatus(err error) int {
	if refused, ok := errors.AsType[*probeStatusError](err); ok {
		return refused.status
	}
	if refused, ok := errors.AsType[interface {
		error
		HTTPStatusCode() int
	}](err); ok {
		return refused.HTTPStatusCode()
	}
	// Google's client can take Code from the response body, so accept only a number
	// that is an HTTP status.
	if refused, ok := errors.AsType[*googleapi.Error](err); ok && http.StatusText(refused.Code) != "" {
		return refused.Code
	}
	if refused, ok := errors.AsType[*metadata.Error](err); ok {
		return refused.Code
	}
	if refused, ok := errors.AsType[*azcore.ResponseError](err); ok {
		return refused.StatusCode
	}

	return tokenStatus(err)
}

// tokenStatus returns the HTTP status of a refused token request, or 0.
func tokenStatus(err error) int {
	var resp *http.Response
	if refused, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		resp = refused.Response
	}
	if failed, ok := errors.AsType[*azidentity.AuthenticationFailedError](err); ok {
		resp = failed.RawResponse
	}
	if resp == nil {
		return 0
	}

	return resp.StatusCode
}

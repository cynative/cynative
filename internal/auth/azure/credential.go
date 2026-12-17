package azure

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/cynative/cynative/internal/auth/credhelper"
	"github.com/cynative/cynative/internal/workgate"
)

// unavailableOnError wraps an azcore.TokenCredential so that any GetToken error
// is reported as a credentialUnavailable error. A ChainedTokenCredential
// advances to its next source only when a source returns credentialUnavailable,
// so wrapping makes the inner credential's failures non-fatal: the chain falls
// through to the next source instead of aborting.
//
// This neutralizes the IMDS-IP-collision footgun. ManagedIdentityCredential
// probes http://169.254.169.254 (Azure IMDS); on a non-Azure host whose
// link-local metadata server occupies that IP (e.g. a GCP VM, which answers
// 404), the SDK returns a fatal AuthenticationFailedError that would otherwise
// abort the chain before a working operator credential (Azure CLI) is reached.
type unavailableOnError struct {
	inner azcore.TokenCredential
	name  string
}

// GetToken returns the inner credential's token on success; on any error it
// returns a credentialUnavailable error so credential chains continue to the
// next source.
func (u unavailableOnError) GetToken(
	ctx context.Context, opts policy.TokenRequestOptions,
) (azcore.AccessToken, error) {
	tok, err := u.inner.GetToken(ctx, opts)
	if err != nil {
		return azcore.AccessToken{}, azidentity.NewCredentialUnavailableError(u.name + ": " + err.Error())
	}
	return tok, nil
}

// developerCredential serializes access to a developer utility. A queued
// caller can cancel without paying for a process it never launched.
type developerCredential struct {
	inner azcore.TokenCredential
	gate  *workgate.Gate
	lock  chan struct{}
}

func (d developerCredential) GetToken(
	ctx context.Context, opts policy.TokenRequestOptions,
) (azcore.AccessToken, error) {
	if reason := d.gate.Reason(); reason != nil {
		return azcore.AccessToken{}, reason
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(d.gate.Root(), cancel)
	defer stop()
	select {
	case d.lock <- struct{}{}:
		defer func() { <-d.lock }()
	case <-ctx.Done():
		return azcore.AccessToken{}, ctx.Err()
	}
	release, err := d.gate.Begin(ctx)
	if err != nil {
		return azcore.AccessToken{}, err
	}
	defer release()

	return d.inner.GetToken(ctx, opts)
}

const (
	// AKSScope is the fixed Entra application audience used by all AKS clusters.
	AKSScope             = "6dae42f8-4368-4678-94ff-3960e28e3630/.default"
	azureCLI             = "az"
	developerCLI         = "azd"
	powerShell           = "pwsh"
	developerTimeout     = 10 * time.Second
	developerFormat      = "json"
	noPowerShellAccount  = "Cynative: Azure PowerShell account unavailable"
	unavailableDeveloper = "developer credential unavailable"
)

// The resource is one of the host constants checked below. No request text,
// arguments from scripts, or credential material is interpolated in the command.
const accessTokenCommand = `$ErrorActionPreference='Stop'
$WarningPreference='SilentlyContinue'
function Stop-Unavailable {
    [Console]::Error.WriteLine('` + noPowerShellAccount + `')
    exit 1
}
if (-not (Get-Module -ListAvailable Az.Accounts | Where-Object { $_.Version -ge [version]'2.2.0' })) {
    Stop-Unavailable
}
Import-Module Az.Accounts -MinimumVersion 2.2.0
if (-not (Get-AzContext).Account) { Stop-Unavailable }
$access = Get-AzAccessToken -ResourceUrl 'RESOURCE'
$value = $access.Token
if ($value -is [Security.SecureString]) {
    $value = [Net.NetworkCredential]::new('', $value).Password
}
@{ accessToken = $value; expires_on = $access.ExpiresOn.ToUnixTimeSeconds() } | ConvertTo-Json -Compress`

type developerHelper struct {
	name   string
	lookup func(string) (string, error)
	run    func(context.Context, credhelper.Command) ([]byte, error)
	now    func() time.Time
}

func (h developerHelper) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(opts.Scopes) != 1 || opts.Claims != "" || opts.TenantID != "" || !knownScope(opts.Scopes[0]) {
		return azcore.AccessToken{}, credhelper.ErrFailed
	}
	path, err := h.lookup(h.name)
	if err != nil {
		return azcore.AccessToken{}, azidentity.NewCredentialUnavailableError(unavailableDeveloper)
	}
	ctx, cancel := context.WithTimeout(ctx, developerTimeout)
	defer cancel()
	data, err := h.run(ctx, credhelper.Command{
		Path: path, Args: h.arguments(opts.Scopes[0]), UnavailableMessage: h.signedOutMessage(),
	})
	if errors.Is(err, credhelper.ErrUnavailable) {
		return azcore.AccessToken{}, azidentity.NewCredentialUnavailableError(unavailableDeveloper)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, credhelper.ErrLimit) {
			return azcore.AccessToken{}, err
		}
		return azcore.AccessToken{}, credhelper.ErrFailed
	}
	return h.decode(data)
}

// A generic login suggestion may also accompany an MFA challenge or a
// rejected token. Only the no-account diagnostics permit trying another source.
func (h developerHelper) signedOutMessage() string {
	switch h.name {
	case azureCLI:
		return "Please run 'az login' to setup account."
	case developerCLI:
		return "not logged in, run `azd auth login` to login"
	default:
		return noPowerShellAccount
	}
}

func knownScope(scope string) bool {
	if scope == AKSScope {
		return true
	}
	for _, cloud := range cloudTable {
		if cloud.Scope == scope {
			return true
		}
	}
	return false
}

func (h developerHelper) arguments(scope string) []string {
	resource := strings.TrimSuffix(scope, "/.default")
	switch h.name {
	case azureCLI:
		return []string{"account", "get-access-token", "-o", developerFormat, "--resource", resource}
	case developerCLI:
		return []string{"auth", "token", "-o", developerFormat, "--no-prompt", "--scope", scope}
	default:
		return []string{
			"-NoLogo", "-NoProfile", "-NonInteractive", "-OutputFormat", "Text", "-Command",
			strings.Replace(accessTokenCommand, "RESOURCE", resource, 1),
		}
	}
}

func (h developerHelper) decode(data []byte) (azcore.AccessToken, error) {
	var reply struct {
		Token       string `json:"token"`
		AccessToken string `json:"accessToken"`
		UnixSeconds int64  `json:"expires_on"`
		ExpiresOn   string `json:"expiresOn"`
	}
	if json.Unmarshal(data, &reply) != nil {
		return azcore.AccessToken{}, credhelper.ErrFailed
	}
	token := reply.AccessToken
	expiry := time.Unix(reply.UnixSeconds, 0)
	var err error
	switch {
	case h.name == developerCLI:
		token = reply.Token
		expiry, err = time.Parse(time.RFC3339, reply.ExpiresOn)
	case h.name == azureCLI && reply.UnixSeconds == 0:
		// Older Azure CLI versions return a local timestamp only.
		expiry, err = time.ParseInLocation("2006-01-02 15:04:05.999999", reply.ExpiresOn, time.Local)
	}
	if err != nil || !expiry.After(h.now()) || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return azcore.AccessToken{}, credhelper.ErrFailed
	}
	return azcore.AccessToken{Token: token, ExpiresOn: expiry.UTC()}, nil
}

package azure

import (
	"context"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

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

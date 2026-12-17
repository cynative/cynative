package azure

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"github.com/cynative/cynative/internal/workgate"
)

// fakeCred is a minimal azcore.TokenCredential: it returns token, or err if set.
type fakeCred struct {
	token string
	err   error
}

func (f fakeCred) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if f.err != nil {
		return azcore.AccessToken{}, f.err
	}
	return azcore.AccessToken{Token: f.token}, nil
}

func TestUnavailableOnErrorPassesTokenThrough(t *testing.T) {
	t.Parallel()

	wrapped := unavailableOnError{inner: fakeCred{token: "tok"}, name: "ManagedIdentityCredential"}
	got, err := wrapped.GetToken(context.Background(), policy.TokenRequestOptions{})
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}
	if got.Token != "tok" {
		t.Errorf("Token = %q, want tok", got.Token)
	}
}

func TestUnavailableOnErrorLetsChainContinue(t *testing.T) {
	t.Parallel()

	// A failing inner credential, once wrapped, must report credentialUnavailable
	// so a ChainedTokenCredential falls through to the next (working) source
	// instead of aborting. This is the structural guarantee that a foreign IMDS
	// response (e.g. a GCP metadata server's 404) can never abort the chain.
	failing := unavailableOnError{
		inner: fakeCred{err: errors.New("imds 404")},
		name:  "ManagedIdentityCredential",
	}
	working := fakeCred{token: "operator-token"}

	chain, err := azidentity.NewChainedTokenCredential(
		[]azcore.TokenCredential{failing, working}, nil,
	)
	if err != nil {
		t.Fatalf("NewChainedTokenCredential: %v", err)
	}

	got, err := chain.GetToken(context.Background(), policy.TokenRequestOptions{})
	if err != nil {
		t.Fatalf("chain GetToken: %v", err)
	}
	if got.Token != "operator-token" {
		t.Errorf("Token = %q, want operator-token (chain must fall through past wrapped failure)", got.Token)
	}
}

// TestDeveloperCredentialHoldsTheGate pins opaque SDK work through return.
func TestDeveloperCredentialHoldsTheGate(t *testing.T) {
	t.Parallel()

	gate := workgate.New(t.Context(), workgate.Config{})
	started := make(chan struct{})
	finish := make(chan struct{})
	release := sync.OnceFunc(func() { close(finish) })
	defer release()

	cred := developerCredential{
		gate: gate,
		lock: make(chan struct{}, 1),
		inner: developerTokenFunc(func() azcore.AccessToken {
			close(started)
			<-finish

			return azcore.AccessToken{Token: "fixture"}
		}),
	}
	results := make(chan error, 1)
	go func() {
		_, err := cred.GetToken(t.Context(), policy.TokenRequestOptions{})
		results <- err
	}()
	<-started
	gate.Close(workgate.ErrAuditFailure)
	if _, err := cred.GetToken(t.Context(), policy.TokenRequestOptions{}); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("closed credential acquisition returned %v", err)
	}

	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if err := gate.Wait(wait); !errors.Is(err, context.Canceled) {
		t.Fatalf("active credential released early: %v", err)
	}
	release()
	if err := <-results; err != nil {
		t.Fatal(err)
	}
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

type developerTokenFunc func() azcore.AccessToken

func (f developerTokenFunc) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return f(), nil
}

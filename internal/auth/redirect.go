package auth

import (
	"context"
	"sync/atomic"

	"github.com/cynative/cynative/internal/auth/authreq"
)

// RedirectDocumenter is an optional connector capability for recognizing
// signed downloads on a request the connector authorized.
type RedirectDocumenter interface {
	EligibleRedirect(ctx context.Context, req authreq.View, status int, location string) bool
}

type redirectCheckKey struct{}

type redirectCheck struct {
	github atomic.Pointer[githubRedirectProof]
}

// WithRedirectCheck enables retention of redirect proof for one HTTP request.
// Pass the returned context to both authorization and EligibleRedirect.
func WithRedirectCheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, redirectCheckKey{}, new(redirectCheck))
}

// EligibleRedirect reports whether the selected provider recognizes the
// response's Location as a signed download for the authorized request.
func EligibleRedirect(
	ctx context.Context, providerName string, providers []Provider, req authreq.View, status int, location string,
) bool {
	p, err := find(providers, providerName)
	if err != nil {
		return false
	}
	check, ok := p.(RedirectDocumenter)
	return ok && check.EligibleRedirect(ctx, req, status, location)
}

// IsSignedRedirectHost reports whether host is a hostname registered as a
// signed download destination, independent of any URL path or query.
func IsSignedRedirectHost(host string) bool {
	return githubRedirectDestination(host) != ""
}

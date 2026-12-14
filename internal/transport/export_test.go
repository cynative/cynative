package transport

import (
	"context"
	"net/http"
)

// DialGuardForTest exposes the pre-connect address check without opening a socket.
var DialGuardForTest = dialGuard //nolint:gochecknoglobals // Test export.

// WithRedirectCheckFunc replaces the per-request redirect proof initializer.
func WithRedirectCheckFunc(f func(context.Context) context.Context) Option {
	return func(c *Client) { c.redirectCheck = f }
}

// WithResponseTransport wraps the request's wire transport for tests.
func WithResponseTransport(wrap func(http.RoundTripper) http.RoundTripper) Option {
	return func(c *Client) { c.wrapResponseTransport = wrap }
}

// WithSystemCertPool returns an Option that replaces the system certificate pool
// function. Used in tests to inject a failing function and cover the fallback path.
func WithSystemCertPool(fn certPoolFunc) Option {
	return func(c *Client) { c.systemCertPool = fn }
}

// WithReadAll returns an Option that replaces the [io.ReadAll] function.
// Used in tests to inject a failing function and cover the error path.
func WithReadAll(fn readAllFunc) Option {
	return func(c *Client) { c.readAll = fn }
}

// WithRedactor returns an Option that replaces the response redactor. Used in
// tests to inject redact.New() explicitly or a fake that counts invocations.
func WithRedactor(r redactor) Option {
	return func(c *Client) { c.redactor = r }
}

// MintRunHandle exposes minting in a run's redirect table for tests.
func MintRunHandle(ctx context.Context, host, url, provider string) (string, bool) {
	return runTable(ctx).mint(host, url, provider)
}

// LookupRunHandle exposes lookup in a run's redirect table for tests.
func LookupRunHandle(ctx context.Context, handle, provider string) (string, bool) {
	return runTable(ctx).lookup(handle, provider)
}

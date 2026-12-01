package auth

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"

	ghAuth "github.com/cli/go-gh/v2/pkg/auth"

	"github.com/cynative/cynative/internal/workgate"
)

// resolveGithubToken bounds the wait for go-gh's contextless keyring lookup.
func resolveGithubToken(ctx context.Context, gate *workgate.Gate) (string, bool, error) {
	token, err := awaitStartupProbe(ctx, gate, func(context.Context) string {
		token, _ := ghAuth.TokenForHost("github.com")

		return token
	})
	if err != nil {
		return "", false, fmt.Errorf("github_hardening: token resolution: %w", err)
	}

	return token, token != "", nil
}

// guardedGithubClient builds the bootstrap transport for the github bearer-token
// probes: NO redirects (the bearer never follows a 3xx), routed by the egress
// policy, and on the direct path a dial guard via githubDialAllowed
// (public-global-unicast only, NOT isInternalIP, which permits CGNAT/benchmark
// ranges for private K8s), so a DNS-rebound api.github.com can never reach an
// internal/special-use address.
func guardedGithubClient(e *Egress) *http.Client {
	control := dialControl(func(_ context.Context, ip netip.Addr) (bool, error) {
		return githubDialAllowed(ip), nil
	})
	tr := &http.Transport{}
	configureTransport(tr, e.Route(mustURL(githubUserURL)), &net.Dialer{ControlContext: control})

	return &http.Client{
		Transport:     e.ChargeHTTP(tr),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// validateGithubToken is the production validation seam: the /user→/rate_limit
// fallback probe over the guarded client and the real GitHub URLs.
func validateGithubToken(ctx context.Context, token string, e *Egress) (string, error) {
	return githubValidate(ctx, guardedGithubClient(e), githubUserURL, githubRateLimitURL, token)
}

package auth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	ghAuth "github.com/cli/go-gh/v2/pkg/auth"
	ghConfig "github.com/cli/go-gh/v2/pkg/config"
	"go.yaml.in/yaml/v3"

	"github.com/cynative/cynative/internal/auth/cloudauth"
	"github.com/cynative/cynative/internal/auth/credhelper"

	"github.com/cynative/cynative/internal/workgate"
)

// Keep the research CLI on go-gh. MCP reads static credentials first, then
// charges and bounds the optional keyring lookup.
func resolveGithubToken(ctx context.Context, gate *workgate.Gate) (string, bool, error) {
	if gate == nil {
		return githubCredential(
			ctx,
			nil,
			ghAuth.TokenFromEnvOrConfig,
			func(_ context.Context, host string) (string, error) {
				token, _ := ghAuth.TokenForHost(host)
				return token, nil
			},
		)
	}
	return githubCredential(ctx, gate, staticGithubToken, githubKeyring)
}

func staticGithubToken(host string) (string, string) {
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if token := os.Getenv(name); token != "" {
			return token, name
		}
	}
	dir := ghConfig.ConfigDir()
	if !filepath.IsAbs(dir) {
		return "", ""
	}
	return githubHostToken(filepath.Join(dir, "hosts.yml"), host), "hosts.yml"
}

func githubHostToken(path, host string) string {
	const hostsLimit = 1 << 20
	f, err := regularCredentialFile(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	raw, err := cloudauth.ReadBounded(f, hostsLimit)
	if err != nil {
		return ""
	}
	var hosts map[string]struct {
		Token string `yaml:"oauth_token"`
	}
	if yaml.Unmarshal(raw, &hosts) != nil {
		return ""
	}
	return hosts[host].Token
}

func githubKeyring(ctx context.Context, host string) (string, error) {
	name := os.Getenv("GH_PATH")
	if name == "" {
		name = "gh"
	}
	const tokenAction = "token"
	path, err := credhelper.LookPath(name)
	if errors.Is(err, credhelper.ErrUnavailable) {
		return "", nil
	}
	out, err := credhelper.Run(
		ctx,
		credhelper.Command{Path: path, Args: []string{"auth", tokenAction, "--secure-storage", "--hostname", host}},
	)
	// gh exits non-zero for an absent keyring entry, a normal ambient skip.
	if errors.Is(err, credhelper.ErrFailed) {
		return "", nil
	}
	return strings.TrimSpace(string(out)), err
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

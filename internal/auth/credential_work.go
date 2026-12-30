package auth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/cynative/cynative/internal/auth/cloudauth"
	"github.com/cynative/cynative/internal/workgate"
)

// MCP uses the same read limit for ADC, gh hosts and AWS CA files.
func readCredentialFile(path string, open func(string) (io.ReadCloser, error)) ([]byte, error) {
	const maxBytes = 1 << 20
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	return cloudauth.ReadBounded(f, maxBytes)
}

// credentialLock serializes one helper family. A waiting caller can leave
// even while the holder is still inside a subprocess.
type credentialLock chan struct{}

func (l credentialLock) acquire(ctx context.Context) error {
	// Let callers inspect a cached credential even after root cancellation.
	select {
	case l <- struct{}{}:
		return nil
	default:
	}

	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l credentialLock) release() { <-l }

type githubCredentialResult struct {
	token string
	err   error
}

func githubCredential(
	ctx context.Context,
	gate *workgate.Gate,
	static func(string) (string, error),
	lookup func(context.Context, string) (string, error),
) (string, bool, error) {
	result, err := awaitStartupProbe(ctx, gate, func(ctx context.Context) githubCredentialResult {
		return runGitHubCredential(ctx, gate, static, lookup)
	})
	if probeErr := cmp.Or(err, result.err); probeErr != nil {
		return "", false, fmt.Errorf("github_hardening: token resolution: %w", probeErr)
	}

	return result.token, result.token != "", nil
}

func runGitHubCredential(
	ctx context.Context,
	gate *workgate.Gate,
	static func(string) (string, error),
	lookup func(context.Context, string) (string, error),
) githubCredentialResult {
	const host = "github.com"
	var staticErr error
	if gate != nil {
		var token string
		if token, staticErr = static(host); token != "" {
			return githubCredentialResult{token: token}
		}
	}

	release, err := gate.Begin(ctx)
	if err != nil {
		return githubCredentialResult{err: err}
	}
	defer release()

	token, err := lookup(ctx, host)
	if token == "" {
		err = cmp.Or(err, staticErr)
	}

	return githubCredentialResult{token: token, err: err}
}

// errGithubLogin means that gh has a login, or a file for one, without a token
// that can be read. The inventory treats it like an absent token.
var errGithubLogin = errors.New("github_hardening: gh login is not readable")

// githubHostsToken returns the token for host in a gh hosts file. gh removes the
// entry on logout, so a user without a token means that the keyring holds it.
func githubHostsToken(raw []byte, host string) (string, error) {
	var hosts map[string]struct {
		Token string `yaml:"oauth_token"`
		// A Node takes any value, so an odd user field cannot hide a token.
		User yaml.Node `yaml:"user"`
	}
	if yaml.Unmarshal(raw, &hosts) != nil || (hosts[host].Token == "" && hosts[host].User.Value != "") {
		return "", errGithubLogin
	}

	return hosts[host].Token, nil
}

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitHubHostToken(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, data, want string
		err              error
	}{
		{"active account", "other.host:\n  oauth_token: other\ngithub.com:\n  oauth_token: selected\n", "selected", nil},
		{"inactive account", "github.com:\n  users:\n    alice:\n      oauth_token: other\n", "", nil},
		{"settings without a login", "github.com:\n  git_protocol: ssh\n", "", nil},
		{"odd user field", "other.host:\n  user: {a: 1, a: 2}\ngithub.com:\n  oauth_token: selected\n", "selected", nil},
		{"login in the keyring", "github.com:\n  user: alice\n", "", errGithubLogin},
		{"invalid yaml", "[", "", errGithubLogin},
		{"oversize", "github.com:\n  oauth_token: selected\n#" + strings.Repeat("x", 1<<20), "", errGithubLogin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "hosts.yml")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if token, err := githubHostToken(path, "github.com"); token != tc.want || !errors.Is(err, tc.err) {
				t.Errorf("unexpected GitHub credential selection, err = %v", err)
			}
		})
	}
	dir := t.TempDir()
	for path, want := range map[string]error{dir: errGithubLogin, filepath.Join(dir, "absent"): nil} {
		if token, err := githubHostToken(path, "github.com"); token != "" || !errors.Is(err, want) {
			t.Errorf("GitHub credential from non-file: err = %v, want %v", err, want)
		}
	}
}

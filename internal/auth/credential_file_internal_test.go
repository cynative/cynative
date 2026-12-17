package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitHubHostToken(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, data, want string
	}{
		{"active account", "other.host:\n  oauth_token: other\ngithub.com:\n  oauth_token: selected\n", "selected"},
		{"inactive account", "github.com:\n  users:\n    alice:\n      oauth_token: other\n", ""},
		{"invalid yaml", "[", ""},
		{"oversize", "github.com:\n  oauth_token: selected\n#" + strings.Repeat("x", 1<<20), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "hosts.yml")
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			if githubHostToken(path, "github.com") != tc.want {
				t.Error("unexpected GitHub credential selection")
			}
		})
	}
	dir := t.TempDir()
	for _, path := range []string{dir, filepath.Join(dir, "absent")} {
		if githubHostToken(path, "github.com") != "" {
			t.Error("unexpected GitHub credential from non-file")
		}
	}
}

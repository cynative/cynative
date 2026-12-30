//go:build unix

package auth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMCP_RefusesBlockingCredentialFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, link, os.DevNull} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if f, err := defaultAWSConfigSources().openCA(name); !errors.Is(err, os.ErrInvalid) || f != nil {
				t.Error("accepted a non-regular CA path")
			}
			if _, err := readRegularCredentialFile(name); !errors.Is(err, os.ErrInvalid) {
				t.Error("accepted a non-regular ADC path")
			}
			if token, err := githubHostToken(name, "github.com"); token != "" || !errors.Is(err, errGithubLogin) {
				t.Error("accepted a non-regular GitHub path")
			}
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("blocked on a non-regular credential file")
		}
	}
}

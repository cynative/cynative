package credhelper_test

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/auth/credhelper"
)

const childTest = "-test.run=^TestCredentialChild$"

func TestCredentialChild(t *testing.T) {
	t.Parallel()
	args := flag.Args()
	if len(args) != 2 {
		return
	}
	mode, marker := args[0], args[1]
	switch mode {
	case "ok":
		fmt.Fprint(os.Stdout, "fixture")
		fmt.Fprint(os.Stderr, "hidden")
		os.Exit(0)
	case "error":
		fmt.Fprint(os.Stderr, "private error text")
		os.Exit(1)
	case "signed-out", "other-exit":
		fmt.Fprint(os.Stdout, "private output")
		fmt.Fprint(os.Stderr, "private diagnostic: no active account")
		if mode == "other-exit" {
			os.Exit(2)
		}
		os.Exit(1)
	case "stdout", "stderr":
		dst := os.Stdout
		if mode == "stderr" {
			dst = os.Stderr
		}
		for {
			if _, err := fmt.Fprint(dst, strings.Repeat("fixture", 2048)); err != nil {
				os.Exit(1)
			}
		}
	case "spawn":
		cmd := exec.Command(os.Args[0], childTest, "--", "descendant", marker)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			os.Exit(1)
		}
	case "descendant":
		if err := os.WriteFile(marker, []byte("ready"), 0o600); err != nil {
			os.Exit(1)
		}
		time.Sleep(2 * time.Second)
		_ = os.WriteFile(marker+".survived", []byte("unexpected"), 0o600)
	}
}

func childCommand(t *testing.T, mode, marker string) credhelper.Command {
	t.Helper()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return credhelper.Command{
		Path: path,
		Args: []string{childTest, "--", mode, marker},
		Env:  []string{"GORACE=atexit_sleep_ms=0"},
	}
}

func TestBoundedProcess(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		mode, want string
		err        error
	}{
		{"ok", "fixture", nil},
		{"error", "", credhelper.ErrFailed},
		{"stdout", "", credhelper.ErrLimit},
		{"stderr", "", credhelper.ErrLimit},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			out, err := credhelper.Run(ctx, childCommand(t, tc.mode, "marker"))
			if !errors.Is(err, tc.err) || string(out) != tc.want {
				t.Fatalf("got %d bytes, error=%v", len(out), err)
			}
		})
	}
}

func TestCancellationKillsDescendant(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	marker := filepath.Join(t.TempDir(), "marker")
	command := childCommand(t, "spawn", marker)
	done := make(chan error, 1)
	go func() {
		_, err := credhelper.Run(ctx, command)
		done <- err
	}()
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("helper stopped before descendant started: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stop: %v", err)
	}
	// Check after the child's scheduled write, independent of pipe lifetime.
	time.Sleep(2100 * time.Millisecond)
	if _, err := os.Stat(marker + ".survived"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("descendant survived: %v", err)
	}
}

func TestSignedOutHelper(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		mode string
		err  error
	}{
		{"signed-out", credhelper.ErrUnavailable},
		{"other-exit", credhelper.ErrFailed},
		{"error", credhelper.ErrFailed},
		{"stderr", credhelper.ErrLimit},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			cmd := childCommand(t, tc.mode, "unused")
			cmd.UnavailableMessage = "no active account"
			out, err := credhelper.Run(t.Context(), cmd)
			if !errors.Is(err, tc.err) || err.Error() != tc.err.Error() || out != nil {
				t.Fatalf("expected %v and no output, got %v and %d bytes", tc.err, err, len(out))
			}
		})
	}
}

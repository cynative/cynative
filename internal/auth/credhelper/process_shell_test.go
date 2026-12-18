package credhelper_test

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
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
		pid := []byte(strconv.Itoa(os.Getpid()))
		if err := os.WriteFile(marker+".pid", pid, 0o600); err != nil {
			os.Exit(1)
		}
		if err := os.Rename(marker+".pid", marker); err != nil {
			os.Exit(1)
		}
		// Outlive both test deadlines unless the process tree is stopped.
		time.Sleep(time.Minute)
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
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("helper stopped before descendant started: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(string(data))
	if err != nil || pid <= 0 {
		t.Fatal("invalid descendant PID")
	}
	// On Windows this acquires the process handle before cancellation.
	descendant, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = descendant.Release() }()
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stop: %v", err)
	}
	requireDescendantExit(t, descendant)
}

func requireDescendantExit(t *testing.T, p *os.Process) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if runtime.GOOS == "windows" {
		wait := make(chan error, 1)
		go func() { _, err := p.Wait(); wait <- err }()
		select {
		case err := <-wait:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("descendant handle did not signal exit")
		}
		return
	}
	// Unix only lets the parent wait. A stopped process still answers signal
	// zero. An orphaned Linux zombie has exited but may await reaping by PID 1.
	for ctx.Err() == nil {
		err := p.Signal(syscall.Signal(0))
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "linux" && isZombie(p.Pid) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("descendant still running after helper cancellation")
}

func isZombie(pid int) bool {
	data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return false
	}
	// The executable name inside parentheses can itself contain parentheses.
	stat := string(data)
	end := strings.LastIndexByte(stat, ')')
	return end >= 0 && strings.HasPrefix(stat[end+1:], " Z ")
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

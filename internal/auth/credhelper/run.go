// Package credhelper runs trusted, operator-installed credential utilities for
// MCP. Callers hold their work gate charge across Run, including process reaping.
package credhelper

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	timeout     = 30 * time.Second
	drainDelay  = 250 * time.Millisecond
	stdoutLimit = 64 << 10
	stderrLimit = 8 << 10
)

// Fixed diagnostics never contain command arguments or helper output.
var (
	ErrFailed      = errors.New("credential helper failed")
	ErrLimit       = errors.New("credential helper exceeded its output limit")
	ErrUnavailable = errors.New("credential helper unavailable")
	errExitFailure = errors.New("credential helper exited with status 1")
)

// Command names a trusted executable, its argument vector, and any curated
// environment. A nil environment inherits the operator's credential settings.
type Command struct {
	Path string
	Args []string
	Env  []string
	// UnavailableMessage is a fixed signed-out diagnostic from the helper.
	// Only a normal exit with status 1 can signal this condition. Neither
	// output stream is returned on failure.
	UnavailableMessage string
}

type executor func(context.Context, Command, io.Writer, io.Writer) error

// Run returns complete stdout only on success. Crossing either stream's
// budget cancels the entire process group, even for a writer that never exits.
func Run(ctx context.Context, cmd Command) ([]byte, error) {
	return run(ctx, cmd, execute)
}

func run(ctx context.Context, cmd Command, exec executor) ([]byte, error) {
	if !filepath.IsAbs(cmd.Path) {
		return nil, ErrUnavailable
	}
	deadline, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	child, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	out := &capture{remaining: stdoutLimit, keep: true, cancel: cancel}
	errOut := &capture{remaining: stderrLimit, keep: cmd.UnavailableMessage != "", cancel: cancel}

	err := exec(child, cmd, out, errOut)
	switch {
	case deadline.Err() != nil:
		return nil, deadline.Err()
	case errors.Is(context.Cause(child), ErrLimit):
		return nil, ErrLimit
	case errors.Is(err, errExitFailure) && cmd.UnavailableMessage != "" &&
		bytes.Contains(errOut.data, []byte(cmd.UnavailableMessage)):
		return nil, ErrUnavailable
	case err != nil:
		return nil, ErrFailed
	}
	return out.data, nil
}

type capture struct {
	remaining int
	keep      bool
	data      []byte
	cancel    context.CancelCauseFunc
}

func (w *capture) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		w.cancel(ErrLimit)
		return 0, ErrLimit
	}
	w.remaining -= len(p)
	if w.keep {
		w.data = append(w.data, p...)
	}
	return len(p), nil
}

// Only the Azure CLI launcher needs cmd.exe on Windows. The host already
// pins the resource to a supported Azure audience. Enforce the command
// shape and reject expansion and shell syntax before quoting it for /s /c.
var resourceArg = regexp.MustCompile(`^[A-Za-z0-9:./-]+$`)

func azureBatchLine(path string, args []string) (string, error) {
	prefix := []string{"account", "get-access-token", "-o", "json", "--resource"}
	if !strings.EqualFold(filepath.Base(path), "az.cmd") || strings.ContainsAny(path, "\x00\r\n\"%!^&|<>") ||
		len(args) != len(prefix)+1 || !slices.Equal(args[:len(prefix)], prefix) ||
		!resourceArg.MatchString(args[len(prefix)]) {
		return "", ErrUnavailable
	}
	return `cmd.exe /d /v:off /s /c ""` + path + `" ` + strings.Join(args, " ") + `"`, nil
}

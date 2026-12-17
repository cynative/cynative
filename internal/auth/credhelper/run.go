// Package credhelper runs trusted, operator-installed credential utilities for
// MCP. Callers hold their work gate charge across Run, including process reaping.
package credhelper

import (
	"context"
	"errors"
	"io"
	"path/filepath"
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
)

// Command names a trusted executable, its argument vector, and any curated
// environment. A nil environment inherits the operator's credential settings.
type Command struct {
	Path string
	Args []string
	Env  []string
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
	errOut := &capture{remaining: stderrLimit, cancel: cancel}

	err := exec(child, cmd, out, errOut)
	switch {
	case deadline.Err() != nil:
		return nil, deadline.Err()
	case errors.Is(context.Cause(child), ErrLimit):
		return nil, ErrLimit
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

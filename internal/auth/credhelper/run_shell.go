package credhelper

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// LookPath rejects executables resolved through the working directory.
func LookPath(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(path) {
		return "", ErrUnavailable
	}
	return path, nil
}

func execute(ctx context.Context, c Command, out, stderr io.Writer) error {
	//nolint:gosec // Absolute operator executable and fixed provider arguments. Windows validates the az.cmd shim.
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = c.Env
	cmd.Dir = os.TempDir()
	cmd.WaitDelay = drainDelay
	cmd.Stdout, cmd.Stderr = out, stderr
	tree, err := prepareTree(cmd)
	if err != nil {
		return ErrFailed
	}
	defer tree.close()
	if err = cmd.Start(); err != nil {
		return ErrFailed
	}
	if err = tree.started(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return ErrFailed
	}
	return waitResult(cmd.Wait())
}

func waitResult(err error) error {
	if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 {
		return errExitFailure
	}
	if err != nil {
		return ErrFailed
	}
	return nil
}

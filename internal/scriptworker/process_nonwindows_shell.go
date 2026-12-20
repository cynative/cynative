//go:build !windows

package scriptworker

import (
	"context"
	"os/exec"
)

const commandArgs = 2 // executable and command

// Unix workers install their own limits before reading the first frame.
func startWorker(_ context.Context, cmd *exec.Cmd) error { return cmd.Start() }

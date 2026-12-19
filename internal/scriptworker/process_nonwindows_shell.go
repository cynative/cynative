//go:build !windows

package scriptworker

import (
	"context"
	"io"
	"os"
)

// Unix workers install their own limits before reading the first frame.
func workerInput() (io.Reader, error) { return os.Stdin, limitMemory() }

func supervise(context.Context, *os.Process) error { return nil }

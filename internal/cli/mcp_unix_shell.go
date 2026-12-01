//go:build unix

package cli

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

func duplicateMCPStderr() (*os.File, error) {
	fd, err := unix.FcntlInt(uintptr(syscall.Stderr), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("duplicate peer stderr: %w", err)
	}
	return os.NewFile(uintptr(fd), "mcp peer stderr"), nil
}

func divertMCPStderr(null *os.File) error {
	return unix.Dup2(int(null.Fd()), syscall.Stderr)
}

func mcpSignals(stop func()) func() {
	signal.Ignore(syscall.SIGPIPE)
	return watchMCPSignals(stop, os.Interrupt, syscall.SIGTERM)
}

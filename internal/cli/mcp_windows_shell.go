//go:build windows

package cli

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func duplicateMCPStderr() (*os.File, error) {
	process := windows.CurrentProcess()
	var peer windows.Handle
	err := windows.DuplicateHandle(
		process, windows.Handle(os.Stderr.Fd()), process, &peer, 0, false, windows.DUPLICATE_SAME_ACCESS,
	)
	if err != nil {
		return nil, fmt.Errorf("duplicate peer stderr: %w", err)
	}
	return os.NewFile(uintptr(peer), "mcp peer stderr"), nil
}

func divertMCPStderr(null *os.File) error {
	return windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(null.Fd()))
}

func mcpSignals(stop func()) func() {
	return watchMCPSignals(stop, os.Interrupt, syscall.SIGTERM)
}

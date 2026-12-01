//go:build windows

package cli //nolint:testpackage // Shares the private subprocess fixture.

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

func fillMCPPipe(t *testing.T, w *os.File) {
	t.Helper()
	var capacity uint32
	if err := windows.GetNamedPipeInfo(windows.Handle(w.Fd()), nil, &capacity, nil, nil); err != nil {
		t.Fatal(err)
	}
	if capacity == 0 {
		t.Fatal("anonymous pipe has no write quota")
	}
	if _, err := w.WriteString(strings.Repeat("x", int(capacity))); err != nil {
		t.Fatal(err)
	}
}

func testMCPProcessSignals(t *testing.T, binary string) {
	t.Helper()
	t.Run("console break", func(t *testing.T) {
		t.Parallel()
		if _, err := windows.GetConsoleCP(); err != nil {
			t.Skipf("CTRL_BREAK_EVENT requires an attached Windows console: %v", err)
		}
		cmd := mcpBinaryCommand(t, binary)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
		p := launchMCPChild(t, cmd, "")
		writeMCPFrame(t, p.in, mcpInitialize)
		assertMCPFrame(t, p.stdout, "cynative")
		if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid)); err != nil {
			t.Fatal(err)
		}
		p.expectExit(t, 0)
		assertMCPNoOutput(t, p.stdout)
	})
}

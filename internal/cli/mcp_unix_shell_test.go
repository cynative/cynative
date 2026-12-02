//go:build unix

package cli //nolint:testpackage // Shares the private subprocess fixture.

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func fillMCPPipe(t *testing.T, w *os.File) {
	t.Helper()
	fd := int(w.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.SetNonblock(fd, false); err != nil {
			t.Fatal(err)
		}
	}()
	pad := []byte(strings.Repeat("x", 4096))
	for {
		if _, err := unix.Write(fd, pad); errors.Is(err, unix.EAGAIN) {
			if len(pad) == 1 {
				return
			}
			pad = pad[:1]
		} else if err != nil && !errors.Is(err, unix.EINTR) {
			t.Fatal(err)
		}
	}
}

func testMCPProcessSignals(t *testing.T, binary string) {
	t.Helper()
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			t.Parallel()
			cmd := mcpBinaryCommand(t, binary)
			p := launchMCPChild(t, cmd, "")
			writeMCPFrame(t, p.in, mcpInitialize)
			assertMCPFrame(t, p.stdout, "cynative")
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			p.expectExit(t, 0)
			assertMCPNoOutput(t, p.stdout)
		})
	}
}

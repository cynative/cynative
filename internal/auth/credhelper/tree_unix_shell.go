//go:build unix

package credhelper

import (
	"errors"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

type processTree struct{ cmd *exec.Cmd }

func prepareTree(cmd *exec.Cmd) (processTree, error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	tree := processTree{cmd: cmd}
	cmd.Cancel = tree.kill
	return tree, nil
}

func (processTree) started(*exec.Cmd) error { return nil }

func (tree processTree) kill() error {
	err := unix.Kill(-tree.cmd.Process.Pid, unix.SIGKILL)
	if errors.Is(err, unix.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// A utility may exit with a child still holding a pipe. WaitDelay bounds the
// pipe drain, and the group is cleaned up even after the leader has exited.
func (tree processTree) close() {
	if tree.cmd.Process != nil {
		_ = tree.kill()
	}
}

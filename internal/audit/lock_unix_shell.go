//go:build !windows

package audit

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Closing this descriptor releases its lock, including after process death.
func exclusiveLock(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return errLockBusy
	}
	return err
}

func openArchive(path string, stage bool) (*os.File, error) {
	if stage {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, fileMode)
	}
	return os.Open(path)
}

// An unlinked open file no longer appears in the directory on Unix.
func archiveRemovedOrPending(string) bool { return false }

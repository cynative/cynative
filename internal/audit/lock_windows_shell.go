//go:build windows

package audit

import (
	"os"

	"golang.org/x/sys/windows"
)

// The synchronous file handle holds the byte-range lock until Close.
func exclusiveLock(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}

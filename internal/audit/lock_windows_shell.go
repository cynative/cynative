//go:build windows

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// The synchronous file handle holds the byte-range lock until Close.
func exclusiveLock(f *os.File) error {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLockBusy
	}
	return err
}

// A peer may legitimately retire this generation as we compress it.
func openArchive(path string, stage bool) (*os.File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(extendedArchivePath(abs))
	if err != nil {
		return nil, err
	}
	const sharing = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	access, creation := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	if stage {
		access, creation = windows.GENERIC_READ|windows.GENERIC_WRITE, windows.CREATE_NEW
	}
	h, err := windows.CreateFile(
		name,
		access,
		sharing,
		nil,
		creation,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// Match the short path threshold in Go's os.OpenFile. Resolve relative
// paths and separators with filepath.Abs before adding a verbatim prefix.
func extendedArchivePath(abs string) string {
	const shortPathLimit = 248
	if len(abs) < shortPathLimit || strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\\.\`) ||
		strings.HasPrefix(abs, `\??\`) {
		return abs
	}
	if host, ok := strings.CutPrefix(abs, `\\`); ok {
		return `\\?\UNC\` + host
	}
	return `\\?\` + abs
}

//go:build windows

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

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

// Match the short path threshold in Go's [os.OpenFile]. Resolve relative
// paths and separators with [filepath.Abs] before adding a verbatim prefix.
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

// Win32 reports both access denials and a delete pending on the last
// handle as ERROR_ACCESS_DENIED. Query the native status relative to
// the open directory. A peer may close its final handle at any point,
// so the name can already be gone when the query reaches the filesystem.
func archiveRemovedOrPending(path string) bool {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	name, err := windows.NewNTUnicodeString(filepath.Base(path))
	if err != nil {
		return false
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(dir.Fd()), ObjectName: name}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT
	var h windows.Handle
	err = windows.NtCreateFile(&h, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, &attrs,
		&windows.IO_STATUS_BLOCK{}, nil, 0, share, windows.FILE_OPEN, flags, 0, 0)
	if err == nil {
		_ = windows.CloseHandle(h)
	}
	return errors.Is(err, windows.STATUS_DELETE_PENDING) ||
		errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(err, windows.STATUS_NO_SUCH_FILE)
}

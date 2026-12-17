//go:build windows

package audit

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// Request the legacy disposition explicitly even on a runner where
// DeleteFile uses POSIX semantics. The second rotation must revisit a
// generation whose three names remain visible until the compressor exits.
func TestSharedFileWriter_WindowsPendingDelete(t *testing.T) {
	t.Parallel()
	var pending int
	testPeerDuringCompression(t, true, func(path string) error {
		if err := markDeleteOnClose(path); err != nil {
			return err
		}
		if f, err := os.Open(path); err == nil {
			_ = f.Close()
			t.Fatal("removed name can still be opened")
		} else if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			pending++
		}
		return nil
	})
	if pending != 3 {
		t.Fatalf("saw %d pending files, want all three open files", pending)
	}
}

func markDeleteOnClose(path string) error {
	name, err := windows.UTF16PtrFromString(extendedArchivePath(path))
	if err != nil {
		return err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(
		name,
		windows.DELETE,
		share,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return err
	}
	remove := byte(1)
	err = windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &remove, 1)
	return errors.Join(err, windows.CloseHandle(h))
}

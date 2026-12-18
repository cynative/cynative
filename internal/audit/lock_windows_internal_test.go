//go:build windows

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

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

// A failed compressor releases its handles without reacquiring the lock.
// Force that close between a second prune's access denial and native query.
func TestSharedFileWriter_WindowsLastClose(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := FileConfig{Path: filepath.Join(dir, "audit.log")}
	w := openTestWriter(t, cfg)
	path := filepath.Join(dir, "audit-2026-06-22T12-00-00.000.log")
	b := compressingBackup(path)
	if err := os.WriteFile(path, []byte("record\n"), fileMode); err != nil {
		t.Fatal(err)
	}
	reserved, err := cfg.reserveBackup(path)
	if err != nil {
		t.Fatal(err)
	}
	closeFiles := sync.OnceValue(reserved.close)
	t.Cleanup(func() { _ = closeFiles() })
	prune := func() error { return w.withLock(func() error { return w.prune(b) }) }
	retire := w.files.retire
	w.files.retire = func(string) error { return windows.ERROR_ACCESS_DENIED }
	if err = prune(); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("accepted denial for an existing job: %v", err)
	}
	w.files.retire = retire
	w.files.remove = markDeleteOnClose
	if err = prune(); err != nil {
		t.Fatal(err)
	}
	alias := &fileWriter{cfg: FileConfig{Path: filepath.Join(dir, "audit.LOG")}, files: w.files}
	now := time.Date(2026, 6, 22, 12, 0, 0, 0, time.UTC)
	rotated, err := alias.maintain(now, 0, true)
	if err != nil || rotated != filepath.Join(dir, "audit-2026-06-22T12-00-00.001.LOG") {
		t.Fatalf("mixed-case rotation while deletion is pending: %q, %v", rotated, err)
	}
	w.files.retire = func(name string) error {
		openErr := retire(name)
		if !errors.Is(openErr, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("expected pending name: %v", openErr)
		}
		if closeErr := closeFiles(); closeErr != nil {
			t.Fatal(closeErr)
		}
		return openErr
	}
	w.files.remove = os.Remove
	if err = prune(); err != nil {
		t.Fatal(err)
	}
	for _, name := range b.files {
		if _, err = os.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pending name remained after last close: %v", err)
		}
	}
}

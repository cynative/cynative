//go:build darwin || linux

package scriptworker

import (
	"errors"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// os/exec maps the three standard streams. A launcher can also supply
// inheritable descriptors above them. Close those before running any code.
// Descriptors created by the new Go runtime are already close-on-exec.
func isolateUnix(directory string) error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	files, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err = closeInherited(file.Name()); err != nil {
			return err
		}
	}
	return nil
}

func closeInherited(name string) error {
	fd, err := strconv.Atoi(name)
	if err != nil {
		return err
	}
	if fd <= unix.Stderr {
		return nil
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	// ReadDir's own descriptor has already been closed.
	if errors.Is(err, unix.EBADF) {
		return nil
	}
	if err != nil {
		return err
	}
	if flags&unix.FD_CLOEXEC != 0 {
		return nil
	}
	return unix.Close(fd)
}

// Bound further mappings without relaxing a tighter inherited limit. The
// resident high-water mark also covers pages in previously reserved arenas.
func limitUnixMemory(mapped uint64, residentLimit int64) error {
	var inherited unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_AS, &inherited); err != nil {
		return err
	}
	limit := min(inherited.Cur, mapped+memoryLimit)
	if err := unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: limit, Max: limit}); err != nil {
		return err
	}
	go watchResidentMemory(residentLimit)
	return nil
}

// Exit the disposable worker on an excessive resident high-water mark,
// including memory a garbage collection has since returned to the OS.
func watchResidentMemory(limit int64) {
	const interval = 5 * time.Millisecond
	for {
		peak, err := residentPeak()
		if err != nil || peak > limit {
			os.Exit(1)
		}
		time.Sleep(interval)
	}
}

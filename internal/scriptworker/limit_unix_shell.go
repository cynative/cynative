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

// Exit the disposable worker on an excessive resident high-water mark,
// including memory a garbage collection has since returned to the OS.
func watchResidentMemory(limit int64) {
	const interval = 5 * time.Millisecond
	for {
		var usage unix.Rusage
		if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil || usage.Maxrss > limit {
			os.Exit(1)
		}
		time.Sleep(interval)
	}
}

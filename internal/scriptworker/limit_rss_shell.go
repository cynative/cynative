//go:build darwin || linux

package scriptworker

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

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

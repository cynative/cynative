//go:build darwin

package scriptworker

import (
	"golang.org/x/sys/unix"
)

// Darwin treats RLIMIT_RSS as advisory. In addition to the kernel setting
// watch the process high water mark (bytes on Darwin) independently of Sobek.
func limitMemory() error {
	if err := isolateUnix("/dev/fd"); err != nil {
		return err
	}
	var inherited unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_RSS, &inherited); err != nil {
		return err
	}
	limit := min(inherited.Cur, memoryLimit)
	if err := unix.Setrlimit(unix.RLIMIT_RSS, &unix.Rlimit{Cur: limit, Max: inherited.Max}); err != nil {
		return err
	}
	go watchResidentMemory(int64(limit)) //nolint:gosec // limit is clamped to memoryLimit above.
	return nil
}

func residentPeak() (int64, error) {
	var usage unix.Rusage
	err := unix.Getrusage(unix.RUSAGE_SELF, &usage)
	return usage.Maxrss, err
}

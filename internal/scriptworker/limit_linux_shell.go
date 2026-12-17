//go:build linux

package scriptworker

import (
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Go reserves a large, architecture-dependent virtual arena before main.
// Bound further address-space growth and preserve any tighter inherited limit.
func limitMemory() error {
	if err := isolateUnix("/proc/self/fd"); err != nil {
		return err
	}
	stat, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return err
	}
	pages, _, _ := strings.Cut(string(stat), " ")
	count, err := strconv.ParseUint(pages, 10, 64)
	if err != nil {
		return err
	}
	var inherited unix.Rlimit
	if err = unix.Getrlimit(unix.RLIMIT_AS, &inherited); err != nil {
		return err
	}
	pageSize := uint64(os.Getpagesize()) //nolint:gosec // The kernel page size is positive.
	limit := min(inherited.Cur, count*pageSize+memoryLimit)
	// The virtual ceiling does not account for previously reserved arenas.
	// Linux reports the resident high-water mark in KiB.
	const kibibyte = 1 << 10
	go watchResidentMemory(memoryLimit / kibibyte)
	return unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: limit, Max: limit})
}

// Linux getrusage can retain the parent's pre-exec RSS peak. VmHWM
// belongs to the current address space and starts over on exec.
func residentPeak() (int64, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	_, rest, _ := strings.Cut(string(status), "\nVmHWM:")
	line, _, _ := strings.Cut(rest, "\n")
	fields := strings.Fields(line)
	const valueAndUnit = 2
	if len(fields) != valueAndUnit || fields[1] != "kB" {
		return 0, errProtocol
	}
	return strconv.ParseInt(fields[0], 10, 64)
}

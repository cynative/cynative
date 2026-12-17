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

//go:build darwin

package scriptworker

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Darwin aliases RLIMIT_RSS to RLIMIT_AS. The kernel rejects a limit below
// the current VM map, which already includes dyld and Go's reserved arenas.
func limitMemory() error {
	if err := isolateUnix("/dev/fd"); err != nil {
		return err
	}
	// XNU sys/proc_info.h: PROC_PIDTASKINFO returns six uint64s followed
	// by twelve int32s. Only the first field, pti_virtual_size, is needed.
	const (
		procInfoCallPIDInfo = 2
		procPIDTaskInfo     = 4
	)
	var info struct {
		virtualSize uint64
		_           [5]uint64
		_           [12]int32
	}
	//nolint:staticcheck // x/sys has no libSystem proc_pidinfo wrapper for our CGO-free builds.
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(os.Getpid()),
		procPIDTaskInfo, 0, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if errno != 0 || n != unsafe.Sizeof(info) || info.virtualSize == 0 {
		return errProtocol
	}
	return limitUnixMemory(info.virtualSize, memoryLimit)
}

func residentPeak() (int64, error) {
	var usage unix.Rusage
	err := unix.Getrusage(unix.RUSAGE_SELF, &usage)
	return usage.Maxrss, err
}

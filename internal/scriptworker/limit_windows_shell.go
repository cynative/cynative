//go:build windows

package scriptworker

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The one-shot worker owns both handles until process exit.
func limitMemory() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	if err = joinJob(job, port); err != nil {
		_ = windows.CloseHandle(port)
		_ = windows.CloseHandle(job)
		return err
	}
	go watchJob(port)
	return nil
}

func joinJob(job, port windows.Handle) error {
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	limits.ProcessMemoryLimit = memoryLimit
	limits.JobMemoryLimit = memoryLimit
	_, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err != nil {
		return err
	}
	// JOBOBJECT_ASSOCIATE_COMPLETION_PORT must be installed before joining.
	binding := struct {
		key  uintptr
		port windows.Handle
	}{port: port}
	_, err = windows.SetInformationJobObject(job, windows.JobObjectAssociateCompletionPortInformation,
		uintptr(unsafe.Pointer(&binding)), uint32(unsafe.Sizeof(binding)))
	if err != nil {
		return err
	}
	return windows.AssignProcessToJobObject(job, windows.CurrentProcess())
}

// Windows can reject a commit without increasing the peak. Exit on the
// refusal instead of waiting for allocator retries. The kernel enforces
// both caps independently of these best-effort job notifications.
func watchJob(port windows.Handle) {
	// winnt.h: JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT and JOB_OBJECT_MSG_JOB_MEMORY_LIMIT.
	const (
		processMemoryLimit = 9
		jobMemoryLimit     = 10
	)
	for {
		var msg uint32
		// Job packets carry an integer process ID in the OVERLAPPED slot.
		var key, pid uintptr
		err := windows.GetQueuedCompletionStatus(port, &msg, &key,
			(**windows.Overlapped)(unsafe.Pointer(&pid)), windows.INFINITE)
		if err != nil || msg == processMemoryLimit || msg == jobMemoryLimit {
			os.Exit(1)
		}
	}
}

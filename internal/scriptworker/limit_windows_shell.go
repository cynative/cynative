//go:build windows

package scriptworker

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const jobLimits = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY |
	windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

// The parent writes the first frame only after assigning the job. Verify
// the immediate job before accepting any program, even on direct invocation.
func workerInput() (io.Reader, error) {
	in := bufio.NewReader(os.Stdin)
	if _, err := in.Peek(1); err != nil {
		return nil, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(0, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); err != nil {
		return nil, err
	}
	if limits.BasicLimitInformation.LimitFlags&jobLimits != jobLimits ||
		limits.ProcessMemoryLimit != memoryLimit || limits.JobMemoryLimit != memoryLimit {
		return nil, errProtocol
	}
	return in, nil
}

// The parent owns the only job handle. Closing it kills even a worker
// whose runtime cannot schedule a goroutine during a failed allocation.
func supervise(ctx context.Context, worker *os.Process) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	if err = joinJob(worker, job, port); err != nil {
		_ = windows.CloseHandle(port)
		_ = windows.CloseHandle(job)
		return err
	}
	go watchJob(ctx, job, port)
	return nil
}

func joinJob(worker *os.Process, job, port windows.Handle) error {
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = jobLimits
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
	var assignErr error
	if err = worker.WithHandle(func(h uintptr) {
		assignErr = windows.AssignProcessToJobObject(job, windows.Handle(h))
	}); err != nil {
		return err
	}
	return assignErr
}

// Windows can reject a commit without increasing the peak. Exit on the
// refusal instead of waiting for allocator retries. The kernel enforces
// both caps independently of these best-effort job notifications.
func watchJob(ctx context.Context, job, port windows.Handle) {
	defer func() { _ = windows.CloseHandle(port) }()
	defer func() { _ = windows.CloseHandle(job) }()
	// winnt.h: JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT and JOB_OBJECT_MSG_JOB_MEMORY_LIMIT.
	const (
		processMemoryLimit = 9
		jobMemoryLimit     = 10
		cancelPollMS       = 50
	)
	for ctx.Err() == nil {
		var msg uint32
		// Job packets carry an integer process ID in the OVERLAPPED slot.
		var key, pid uintptr
		err := windows.GetQueuedCompletionStatus(port, &msg, &key,
			(**windows.Overlapped)(unsafe.Pointer(&pid)), cancelPollMS)
		if errors.Is(err, windows.WAIT_TIMEOUT) {
			continue
		}
		if err != nil || msg == processMemoryLimit || msg == jobMemoryLimit {
			return
		}
	}
}

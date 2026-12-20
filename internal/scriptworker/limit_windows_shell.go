//go:build windows

package scriptworker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	commandArgs = 3 // executable, command, inherited job handle
	jobLimits   = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY |
		windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
)

// Join the parent's job before reading any script. Drop the child's handle
// so closing the parent's handle can terminate a stalled worker.
func limitMemory() error {
	if !IsCommand(os.Args) {
		return errProtocol
	}
	value, err := strconv.ParseUint(os.Args[2], 10, strconv.IntSize)
	if err != nil || value == 0 {
		return errProtocol
	}
	job := windows.Handle(value)
	defer func() { _ = windows.CloseHandle(job) }()
	if err = verifyJob(job); err != nil {
		return err
	}
	return windows.AssignProcessToJobObject(job, windows.CurrentProcess())
}

func verifyJob(job windows.Handle) error {
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); err != nil {
		return err
	}
	if limits.BasicLimitInformation.LimitFlags&jobLimits != jobLimits ||
		limits.ProcessMemoryLimit != memoryLimit || limits.JobMemoryLimit != memoryLimit {
		return errProtocol
	}
	return nil
}

// The parent monitors the job independently of the child's Go runtime.
func startWorker(ctx context.Context, cmd *exec.Cmd) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	if err = configureJob(job, port); err == nil {
		err = startWithJob(cmd, job)
	}
	if err != nil {
		_ = windows.CloseHandle(port)
		_ = windows.CloseHandle(job)
		return err
	}
	go watchJob(ctx, job, port)
	return nil
}

func configureJob(job, port windows.Handle) error {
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
	return err
}

func startWithJob(cmd *exec.Cmd, job windows.Handle) error {
	// Give the child only JOB_OBJECT_ASSIGN_PROCESS and JOB_OBJECT_QUERY.
	// The handle in the parent remains non-inheritable.
	const access = 0x0001 | 0x0004
	var child windows.Handle
	self := windows.CurrentProcess()
	if err := windows.DuplicateHandle(self, job, self, &child, access, true, 0); err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(child) }()
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(child)}}
	cmd.Args = append(cmd.Args, strconv.FormatUint(uint64(child), 10))
	return cmd.Start()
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

//go:build windows

package scriptworker

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Each worker has a private job. Cap both the process and the entire job
// so the same commit budget applies inside a launcher's existing job.
func limitMemory() error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY | windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	limits.ProcessMemoryLimit = memoryLimit
	limits.JobMemoryLimit = memoryLimit
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)))
	if err == nil {
		err = windows.AssignProcessToJobObject(job, windows.CurrentProcess())
	}
	if err != nil {
		_ = windows.CloseHandle(job)
		return err
	}
	// Retain the job handle for the entire one-shot worker. Windows closes
	// it on process exit. Check peak commit independently of allocation errors.
	go watchMemory(func() bool {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		queryErr := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil)
		return queryErr == nil && info.PeakProcessMemoryUsed <= memoryLimit
	})
	return nil
}

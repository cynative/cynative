//go:build !linux && !darwin && !windows

package scriptworker

// Refuse scripts on platforms without a worker memory policy.
func limitMemory() error { return errProtocol }

package scriptworker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"
)

const (
	heapTarget  = 192 << 20
	memoryLimit = 384 << 20
	workerCPUs  = 2
)

// Main enters the isolated child before any connector discovery or CLI setup.
// Its pipes are private. No stderr, environment or current project is forwarded.
func Main(redact func(string, bool) string) error {
	runtime.GOMAXPROCS(workerCPUs)
	debug.SetMemoryLimit(heapTarget)
	if err := limitMemory(); err != nil {
		return errProtocol
	}
	return Serve(os.Stdin, os.Stdout, redact)
}

// Check the high-water mark so a collection between samples cannot hide
// a large allocation. A failed measurement also stops the disposable worker.
func watchMemory(withinLimit func() bool) {
	const interval = 5 * time.Millisecond
	for withinLimit() {
		time.Sleep(interval)
	}
	os.Exit(1)
}

func launch(ctx context.Context) (*process, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, errProtocol
	}
	cmd := exec.CommandContext(ctx, exe, Command)
	cmd.Dir = filepath.VolumeName(exe) + string(os.PathSeparator)
	cmd.Env = []string{}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, errProtocol
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		_ = in.Close()
		return nil, errProtocol
	}
	if err = cmd.Start(); err != nil {
		return nil, errProtocol
	}
	return &process{in: in, out: out, wait: cmd.Wait}, nil
}

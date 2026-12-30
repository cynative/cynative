package scriptworker

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/sandbox"
)

func writeProgram(t *testing.T, path string, modified time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(filepath.Base(path)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
}

func replaceProgram(t *testing.T, path string, modified time.Time) {
	t.Helper()
	next := path + ".next"
	writeProgram(t, next, modified)
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
}

func TestRunner_ProgramFile(t *testing.T) {
	t.Parallel()
	built := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	later := built.Add(time.Hour)
	for _, test := range []struct {
		name   string
		change func(t *testing.T, r *Runner, path string)
		want   string
	}{
		{"unchanged", func(*testing.T, *Runner, string) {}, workerFailure},
		{"replaced", func(t *testing.T, _ *Runner, path string) { replaceProgram(t, path, later) }, programChanged},
		{"replaced with the same time", func(t *testing.T, _ *Runner, path string) {
			if runtime.GOOS == "windows" {
				t.Skip("Windows compares only the modification times here")
			}
			replaceProgram(t, path, built)
		}, programChanged},
		{"rewritten in place", func(t *testing.T, _ *Runner, path string) { writeProgram(t, path, later) }, programChanged},
		{"removed", func(t *testing.T, _ *Runner, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}, programChanged},
		{"unreadable now", func(_ *testing.T, r *Runner, _ string) {
			r.program = func() (fs.FileInfo, error) { return nil, fs.ErrPermission }
		}, workerFailure},
		{"unreadable at startup", func(t *testing.T, r *Runner, path string) {
			r.started = nil
			replaceProgram(t, path, later)
		}, workerFailure},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "cynative")
			writeProgram(t, path, built)
			r := New(nil, 1, unchanged)
			r.launch = func(context.Context) (*process, error) { return nil, io.ErrClosedPipe }
			r.program = func() (fs.FileInfo, error) { return os.Stat(path) }
			started, err := r.program()
			if err != nil {
				t.Fatal(err)
			}
			r.started = started
			test.change(t, r, path)
			got, err := r.Run(t.Context(), "1", time.Second)
			if got != test.want || !errors.Is(err, sandbox.ErrScript) {
				t.Fatalf("got %q, %v, want %q", got, err, test.want)
			}
		})
	}
}

// A compatible update keeps working, and a script's own error is reported as is.
func TestRunner_ProgramFileAfterReply(t *testing.T) {
	t.Parallel()
	r := New(nil, 1, unchanged)
	if r.started == nil {
		t.Fatal("New did not record the running program")
	}
	r.launch = pipeWorker
	r.program = func() (fs.FileInfo, error) { return nil, fs.ErrNotExist }
	if got, err := r.Run(t.Context(), `console.log("ready")`, time.Second); err != nil || got != "ready\n" {
		t.Fatalf("got %q, %v", got, err)
	}
	got, err := r.Run(t.Context(), `throw new Error("private")`, time.Second)
	if !errors.Is(err, sandbox.ErrScript) || got == programChanged || got == workerFailure {
		t.Fatalf("got %q, %v", got, err)
	}
}

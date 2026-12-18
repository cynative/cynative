package credhelper

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestRun_EnforcesOwnDeadline(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "helper")
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		out, err := run(t.Context(), Command{Path: path}, func(ctx context.Context, _ Command, _, _ io.Writer) error {
			<-ctx.Done()
			return ctx.Err()
		})
		if out != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 30*time.Second {
			t.Fatalf("elapsed=%v err=%v", time.Since(start), err)
		}
	})
}

func TestRun_Limits(t *testing.T) {
	t.Parallel()
	if _, err := Run(t.Context(), Command{Path: "relative"}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("relative path: %v", err)
	}
	for _, tc := range []struct {
		name           string
		stdout, stderr int
		want           error
	}{
		{"at caps", 65536, 8192, nil}, {"stdout", 65537, 1, ErrLimit}, {"stderr", 1, 8193, ErrLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := run(t.Context(), Command{Path: filepath.Join(t.TempDir(), "helper")},
				func(_ context.Context, _ Command, out, diag io.Writer) error {
					_, _ = out.Write(make([]byte, tc.stdout))
					_, _ = diag.Write(make([]byte, tc.stderr))
					return nil
				})
			if !errors.Is(err, tc.want) || err != nil && out != nil || err == nil && len(out) != tc.stdout {
				t.Fatalf("length=%d err=%v", len(out), err)
			}
		})
	}
}

func TestAzureBatchLine(t *testing.T) {
	t.Parallel()
	path := filepath.Join("Program Files (x86)", "CLI", "AZ.CMD")
	args := []string{"account", "get-access-token", "-o", "json", "--resource", "https://management.azure.com"}
	want := `cmd.exe /d /v:off /s /c ""` + path + `" account get-access-token -o json --resource https://management.azure.com"`
	if got, err := azureBatchLine(path, args); err != nil || got != want {
		t.Fatalf("batch command = %q, %v", got, err)
	}
	for _, tc := range []struct {
		path string
		args []string
	}{
		{"other.cmd", args},
		{filepath.Join("%other%", "az.cmd"), args},
		{path, nil},
		{path, []string{"other", "get-access-token", "-o", "json", "--resource", "fixed"}},
		{path, []string{"account", "get-access-token", "-o", "json", "--resource", "unsupported & argument"}},
	} {
		if line, err := azureBatchLine(tc.path, tc.args); !errors.Is(err, ErrUnavailable) || line != "" {
			t.Fatal("accepted nonliteral Azure launcher")
		}
	}
}

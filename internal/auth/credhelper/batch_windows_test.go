//go:build windows

package credhelper_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth/credhelper"
)

func TestWindowsAzureLauncher(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "Program Files (x86)", "CLI")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "az.cmd")
	if err := os.WriteFile(path, []byte("@echo off\r\necho %*\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"account", "get-access-token", "-o", "json", "--resource", "https://management.azure.com"}
	got, err := credhelper.Run(t.Context(), credhelper.Command{Path: path, Args: args})
	if err != nil || strings.TrimSpace(string(got)) != strings.Join(args, " ") {
		t.Fatalf("Azure launcher did not receive the fixed arguments: %q, %v", got, err)
	}
}

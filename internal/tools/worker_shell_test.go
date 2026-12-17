package tools_test

import (
	"os"
	"testing"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/scriptworker"
)

// TestMain routes re-exec of the test binary to the same private protocol.
// The built binary tests exercise the OS limits without the race runtime's
// address space reservations.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == scriptworker.Command {
		if err := scriptworker.Serve(
			os.Stdin,
			os.Stdout,
			redact.NewMCP(auth.IsSignedRedirectHost).RedactUnit,
		); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

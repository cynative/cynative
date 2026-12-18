package cli

import (
	"os"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/scriptworker"
)

// Execute routes a private worker directly to its pipes, before configuration,
// connector discovery, credential loading or registration of ordinary tools.
func Execute() error {
	if len(os.Args) == 2 && os.Args[1] == scriptworker.Command {
		return scriptworker.Main(redact.NewMCP(auth.IsSignedRedirectHost).RedactUnit)
	}
	return executeCommand(os.Args[1:], newProcessDeps(), (*deps).wireCLI)
}

package credhelper

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Only the Azure CLI launcher needs cmd.exe on Windows. The host already
// pins the resource to a supported Azure audience. Enforce the command
// shape and reject expansion and shell syntax before quoting it for /s /c.
var resourceArg = regexp.MustCompile(`^[A-Za-z0-9:./-]+$`)

func azureBatchLine(path string, args []string) (string, error) {
	prefix := []string{"account", "get-access-token", "-o", "json", "--resource"}
	if !strings.EqualFold(filepath.Base(path), "az.cmd") || strings.ContainsAny(path, "\x00\r\n\"%!^&|<>") ||
		len(args) != len(prefix)+1 || !slices.Equal(args[:len(prefix)], prefix) ||
		!resourceArg.MatchString(args[len(prefix)]) {
		return "", ErrUnavailable
	}
	return `cmd.exe /d /v:off /s /c ""` + path + `" ` + strings.Join(args, " ") + `"`, nil
}

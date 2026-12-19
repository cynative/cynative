package mcpserver

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/schema"
)

var (
	errWorkerProbe      = errors.New("cynative mcp: worker failed")
	errConnectorMissing = errors.New("cynative mcp: required connector unavailable")
)

// CheckReadiness runs one fixed, local script through normal admission and
// auditing. Check actual providers because managed clusters can share their
// parent cloud's discovery status.
func (s *Server) CheckReadiness(d *Diagnostics, auditEnabled bool, providers []auth.Provider, expected []string) error {
	auditState := "disabled"
	if auditEnabled {
		auditState = "open"
	}
	d.enqueue(fmt.Sprintf("cynative mcp: readiness audit=%s connectors=%d\n", auditState, len(providers)), false)
	i := slices.IndexFunc(s.cfg.Tools, func(t schema.InvokableTool) bool { return t.Info().Name == codeExecution })
	if i < 0 {
		return errWorkerProbe
	}
	const probe = `{"code":"console.log(6 * 7)","timeout_seconds":10}`
	result, err := s.call(s.cfg.Root, s.cfg.Tools[i], codeExecution, probe)
	if err != nil {
		return err
	}
	if result.IsError {
		return errWorkerProbe
	}
	d.enqueue("cynative mcp: worker ok\n", false)
	for _, name := range expected {
		if !slices.ContainsFunc(providers, func(p auth.Provider) bool { return strings.EqualFold(p.Name(), name) }) {
			return errConnectorMissing
		}
	}
	return nil
}

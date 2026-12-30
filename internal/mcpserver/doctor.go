package mcpserver

import (
	"errors"
	"slices"
	"strings"

	"github.com/cynative/cynative/internal/auth"
)

var (
	errWorkerProbe      = errors.New("cynative mcp: worker failed")
	errConnectorMissing = errors.New("cynative mcp: required connector unavailable")
)

// CheckReadiness runs one fixed, local script through normal admission and
// auditing. Check actual providers because managed clusters can share their
// parent cloud's discovery status.
func (s *Server) CheckReadiness(report *DoctorReport, providers []auth.Provider, expected []string) error {
	if findTool(s.cfg.Tools, codeExecution) == nil {
		report.workerChecked(checkFailed)
		return errWorkerProbe
	}
	const probe = `{"code":"console.log(6 * 7)","timeout_seconds":10}`
	result, err := s.call(s.cfg.Root, codeExecution, probe)
	if err != nil {
		return err
	}
	if result.IsError {
		report.workerChecked(checkFailed)
		return errWorkerProbe
	}
	report.workerChecked(checkPassed)
	for _, name := range expected {
		if !slices.ContainsFunc(providers, func(p auth.Provider) bool { return strings.EqualFold(p.Name(), name) }) {
			report.requiredMissing(name)
			return errConnectorMissing
		}
	}
	return nil
}

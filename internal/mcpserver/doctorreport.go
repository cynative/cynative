package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
)

// Marks in front of report lines.
const (
	passMark = "✓"
	failMark = "✗"
	noneMark = "-"
	warnMark = "!"
)

type checkState int

const (
	checkPending checkState = iota
	checkPassed
	checkFailed
)

// DoctorReport collects the results of a readiness check. The supervisor
// prints it once, after it settles the exit code, so the last lines always agree
// with that code. Every line is fixed text apart from counts, HTTP statuses and
// allowlisted permission names.
type DoctorReport struct {
	mu         sync.Mutex
	statuses   map[string]auth.ConnectorStatus
	connectors []auth.Connector // Nil until discovery ends.
	audit      checkState
	auditOff   bool
	worker     checkState
	missing    string
}

// NewDoctorReport prepares an empty report.
func NewDoctorReport() *DoctorReport {
	return &DoctorReport{statuses: make(map[string]auth.ConnectorStatus)}
}

// Connector records one connector's discovery result.
func (r *DoctorReport) Connector(status auth.ConnectorStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statuses[status.Name] = status
}

// AuditReady records that the audit log is open, or that the operator turned
// auditing off.
func (r *DoctorReport) AuditReady(enabled bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.audit, r.auditOff = checkPassed, !enabled
}

// Discovered ends discovery. Managed clusters share their parent cloud's check,
// so the report leaves them out. A stopped discovery stays unfinished, because
// its last probes failed only for that reason.
func (r *DoctorReport) Discovered(ctx context.Context, supported []auth.Connector) {
	if ctx.Err() != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.connectors = slices.DeleteFunc(slices.Clone(supported), func(c auth.Connector) bool { return c.Parent != "" })
}

func (r *DoctorReport) workerChecked(state checkState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.worker = state
}

func (r *DoctorReport) requiredMissing(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.missing = displayName(name)
}

// render returns the whole report. The arguments are the supervisor's final
// outcome.
func (r *DoctorReport) render(expired, incomplete bool, reason error) string {
	r.mu.Lock()
	defer r.mu.Unlock()

	var available, absent, failed, warnings []reportLine
	for _, connector := range r.connectors {
		status := r.statuses[connector.Name] // A missing status renders as a failure.
		name := displayName(connector.Name)
		switch status.Result {
		case auth.ResultAvailable:
			available = append(available, reportLine{passMark, name, ""})
			if text := accessWarning(status); text != "" {
				warnings = append(warnings, reportLine{warnMark, name, text})
			}
		case auth.ResultNotConfigured:
			absent = append(absent, reportLine{noneMark, name, ""})
		case auth.ResultFailed:
			failed = append(failed, reportLine{failMark, name, status.Alert()})
		}
	}

	var out strings.Builder
	out.WriteString("MCP Doctor\n\n")
	writeSection(&out, fmt.Sprintf("Available (%d)", len(available)), available)
	writeSection(&out, fmt.Sprintf("Not configured (%d)", len(absent)), absent)
	writeSection(&out, fmt.Sprintf("Failed (%d)", len(failed)), failed)
	writeSection(&out, fmt.Sprintf("Access warnings (%d)", len(warnings)), warnings)
	writeSection(&out, "System checks", r.systemChecks(incomplete, reason))
	if r.connectors != nil {
		fmt.Fprintf(&out, "%d available, %d not configured, %d failed\n", len(available), len(absent), len(failed))
	}
	out.WriteString(r.verdict(expired, reason, len(failed)) + "\n")
	if r.connectors != nil {
		out.WriteString("Available means startup checks passed. Resource access is checked during each request.\n")
	}

	return out.String()
}

func (r *DoctorReport) systemChecks(incomplete bool, reason error) []reportLine {
	var lines []reportLine
	switch {
	case sameText(reason, ErrConfig):
		lines = append(lines, reportLine{failMark, "Configuration failed to load", ""})
	case sameText(reason, ErrEgress):
		lines = append(lines, reportLine{failMark, "Proxy settings failed to load", ""})
	}

	auditLine := reportLine{noneMark, "Audit log not checked", ""}
	switch {
	case incomplete:
		auditLine = reportLine{failMark, "Audit log incomplete", ""}
	case errors.Is(reason, audit.ErrLog):
		auditLine = reportLine{failMark, "Audit log failed", ""}
	case r.audit == checkPassed && r.auditOff:
		auditLine = reportLine{noneMark, "Audit log disabled", ""}
	case r.audit == checkPassed:
		auditLine = reportLine{passMark, "Audit log open", ""}
	}
	lines = append(lines, auditLine)
	if r.connectors == nil {
		lines = append(lines, reportLine{noneMark, "Connector checks not finished", ""})
	}

	workerLine := reportLine{noneMark, "JavaScript worker check not finished", ""}
	switch r.worker {
	case checkPassed:
		workerLine = reportLine{passMark, "JavaScript worker passed", ""}
	case checkFailed:
		workerLine = reportLine{failMark, "JavaScript worker failed", ""}
	case checkPending:
	}

	return append(lines, workerLine)
}

func (r *DoctorReport) verdict(expired bool, reason error, failed int) string {
	switch {
	case reason == nil && expired:
		return "Doctor failed because shutdown took too long"
	case reason == nil && failed > 0:
		return "Doctor passed with optional connector failures"
	case reason == nil:
		return "Doctor passed"
	case sameText(reason, errConnectorMissing) && r.missing == "":
		return "Doctor failed because the required connector is not one that Cynative supports"
	case sameText(reason, errConnectorMissing):
		return "Doctor failed because the required connector " + r.missing + " is not available"
	case sameText(reason, errLifecycleFailure):
		return "Doctor failed because the checks did not finish"
	default:
		return "Doctor failed because a system check failed"
	}
}

// sameText matches a stop reason, which the supervisor rebuilds from its text.
func sameText(reason, target error) bool { return reason != nil && reason.Error() == target.Error() }

func accessWarning(status auth.ConnectorStatus) string {
	switch {
	case status.Unscoped:
		return "Requests carry the full base credentials, because AWS could not limit the role session."
	case status.Warn:
		return "The configured permissions allow more than the read-only default."
	default:
		return ""
	}
}

type reportLine struct{ mark, name, text string }

const (
	nameGap = 4
	// The marks are not ASCII, so pad names by hand instead of using tabs.
	lineIndent = "  "
)

func writeSection(out *strings.Builder, title string, lines []reportLine) {
	if len(lines) == 0 {
		return
	}
	width := 0
	for _, line := range lines {
		width = max(width, len(line.name))
	}
	out.WriteString(title + "\n")
	for _, line := range lines {
		out.WriteString(lineIndent + line.mark + " " + line.name)
		if line.text != "" {
			out.WriteString(strings.Repeat(" ", width-len(line.name)+nameGap) + line.text)
		}
		out.WriteByte('\n')
	}
	out.WriteByte('\n')
}

// displayName returns "" for a name outside the closed set, so a mistyped
// argument is never repeated.
func displayName(name string) string {
	switch connectorCode(name) {
	case "github":
		return "GitHub"
	case "gitlab":
		return "GitLab"
	case "aws":
		return "AWS"
	case "eks":
		return "EKS"
	case "gcp":
		return "GCP"
	case "gke":
		return "GKE"
	case "azure":
		return "Azure"
	case "aks":
		return "AKS"
	case "kubernetes":
		return "Kubernetes"
	default:
		return ""
	}
}

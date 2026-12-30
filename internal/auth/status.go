package auth

// ConnectorStatus is the per-connector registration outcome surfaced in the
// startup inventory. Available marks a registered connector; Warn marks an
// available-but-loud posture (e.g. github writes broadened). For an unavailable
// connector, Reason holds the cause and Posture/Identity are empty.
type ConnectorStatus struct {
	Name      string
	Available bool
	Warn      bool
	Posture   string
	Identity  string
	Reason    string
	// Managed is a managed sub-connector folded onto this line (e.g. "eks");
	// empty when none. Display-only; does not enter the system-prompt provider list.
	Managed string
	// Actionable is set on unavailable connectors that failed for a reason that
	// should fail health checks (structural error or explicit config). Ambient
	// "no credentials" skips that are only shown under --verbose are false so
	// doctor readiness does not change with verbosity.
	Actionable bool
	// Result groups the connector for the readiness report. Unlike Code, it
	// ignores whether the inventory shows the connector.
	Result DiscoveryResult
	// Failure explains a failed Result.
	Failure ConnectorFailure
	// Unscoped is set when AWS could not limit the credentials of an assumed
	// role, so requests carry the full base credentials.
	Unscoped bool
}

// Connector states that an MCP client or operator can see.
const (
	StateAvailable   = "available"
	StateWarning     = "warning"
	StateUnavailable = "unavailable"
	StateSkipped     = "skipped"
)

// Code returns the state and a fixed reason. Reason can hold private data, so
// the MCP server shows these codes in its place. The zero status is a skipped
// connector.
func (s ConnectorStatus) Code() (string, string) {
	switch {
	case s.Available && s.Warn:
		return StateWarning, "broadened"
	case s.Available:
		return StateAvailable, "ok"
	case s.Actionable && s.Reason == ErrMCPCredentialHelper.Error():
		return StateUnavailable, "executable_credentials_disabled"
	case s.Actionable && s.Reason == ErrMCPAWSCA.Error():
		return StateUnavailable, "aws_ca_unavailable"
	case s.Actionable:
		return StateUnavailable, "error"
	default:
		return StateSkipped, "refused"
	}
}

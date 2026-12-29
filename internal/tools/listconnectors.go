package tools

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/schema"
)

const listConnectorsDescription = "Show the state of every connector, as found at startup. Each active one comes with " +
	"its access ceiling, usage notes and, if known, the account or cluster it connects to. Call it if a connector is " +
	"unavailable, or when you need an account, the Kubernetes cluster address or a self-managed GitLab host. " +
	"Otherwise call http_request directly, without checking here first. Only connectors in state available or " +
	"warning accept calls. For reason error or no_usable_credentials, the user can run `cynative doctor --verbose` " +
	"for details. A fix takes effect after this server restarts. "

type connectorEntry struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Reason   string `json:"reason"`
	Identity string `json:"identity,omitempty"`
	Access   string `json:"access,omitempty"`
	Usage    string `json:"usage,omitempty"`
}

// listConnectorsTool reports what discovery found. It sends no request.
type listConnectorsTool struct {
	toolContract

	supported []auth.Connector
	providers []auth.Provider
	statuses  []auth.ConnectorStatus
}

// NewListConnectorsTool builds the MCP list_connectors tool from the results of
// discovery. A supported connector with neither a provider nor a status counts
// as skipped.
func NewListConnectorsTool(
	supported []auth.Connector, providers []auth.Provider, statuses []auth.ConnectorStatus,
) schema.InvokableTool {
	return &listConnectorsTool{
		toolContract: SurfaceMCP.contract(
			"list_connectors", listConnectorsDescription+mcpUntrustedRule, schema.ReflectParams[struct{}](),
		),
		supported: supported, providers: providers, statuses: statuses,
	}
}

// UngatedIO marks the tool as one that needs no approval, so its calls are
// audited as ungated.
func (t *listConnectorsTool) UngatedIO() {}

// Run lists the connectors in the order they are supported.
func (t *listConnectorsTool) Run(ctx context.Context, argumentsInJSON string) (string, error) {
	if err := t.validate(ctx, argumentsInJSON); err != nil {
		return "Error: " + err.Error(), nil //nolint:nilerr // report the fixed rejection as a tool result.
	}
	entries := make([]connectorEntry, len(t.supported))
	for i, c := range t.supported {
		entries[i] = t.entry(c)
	}
	out, _ := json.Marshal(entries) // Marshaling strings cannot fail.

	return string(out), nil
}

func (t *listConnectorsTool) entry(c auth.Connector) connectorEntry {
	checked := c.Name
	if c.Parent != "" {
		checked = c.Parent
	}
	var status auth.ConnectorStatus
	if i := slices.IndexFunc(t.statuses, func(s auth.ConnectorStatus) bool { return s.Name == checked }); i >= 0 {
		status = t.statuses[i]
	}
	i := slices.IndexFunc(t.providers, func(p auth.Provider) bool { return p.Name() == c.Name })
	status.Available = i >= 0

	entry := connectorEntry{Name: c.Name}
	entry.State, entry.Reason = status.Code()
	switch {
	case status.Available:
		entry.Identity, entry.Access, entry.Usage = status.Identity, c.Posture, t.providers[i].Description()
		if c.Parent == "" && status.Posture != "" {
			entry.Access = status.Posture
		}
	case entry.State == auth.StateSkipped:
		entry.Reason = "no_usable_credentials"
	}

	return entry
}

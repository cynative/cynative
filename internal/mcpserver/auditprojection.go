package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/transport"
)

const (
	projectionVersion = "mcp/1"
	maxAuditPathBytes = 512
	maxAuditHostBytes = 253
	unrecognized      = "unrecognized"
	other             = "other"
	httpRequest       = "http_request"
	codeExecution     = "code_execution"
	apiReference      = "api_reference"
	listConnectors    = "list_connectors"
)

type projectedArguments struct {
	Projection string `json:"projection"`
	Malformed  bool   `json:"malformed,omitempty"`
}

type projectedConnector struct {
	projectedArguments

	Connector  string   `json:"connector"`
	AuthBlocks []string `json:"auth_blocks,omitempty"`
}

type projectedRequest struct {
	projectedConnector

	Method        string   `json:"method"`
	Scheme        string   `json:"scheme"`
	Host          string   `json:"host"`
	Port          *int     `json:"port,omitempty"`
	Path          string   `json:"path"`
	PathTruncated bool     `json:"path_truncated,omitempty"`
	HeaderCount   int      `json:"header_count"`
	HeaderNames   []string `json:"header_names,omitempty"`
	BodyPresent   bool     `json:"body_present"`
}

type projectionInput struct {
	transport.RawAuthBlocks

	Connector string            `json:"connector"`
	Provider  string            `json:"auth_provider"`
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Body      string            `json:"body"`
	Headers   []json.RawMessage `json:"headers"`
}

type projectedResult struct {
	Reason              audit.Reason `json:"reason"`
	Operations          []string     `json:"operations,omitempty"`
	OperationsTruncated bool         `json:"operations_truncated,omitempty"`
	Status              int          `json:"status,omitempty"`
	ResponseBytes       *int         `json:"response_bytes,omitempty"`
	Truncated           *bool        `json:"truncated,omitempty"`
	Progress            *int         `json:"progress,omitempty"`
	ScriptIncomplete    *bool        `json:"script_incomplete,omitempty"`
	ScriptCallLimit     bool         `json:"script_call_limit,omitempty"`
}

// ProjectAudit builds a projection for the MCP audit sink. Only the URL
// fields carry free-form caller text. Gate matches are bounded identifiers.
func ProjectAudit(redactPath func(string) string) func(audit.Record) audit.Record {
	return func(rec audit.Record) audit.Record {
		rec.Tool = auditTool(rec.Tool)
		rec.Arguments = projectArguments(rec.Tool, rec.Arguments, redactPath)
		if rec.Route != audit.RouteDirect && rec.Route != audit.RouteProxy {
			rec.Route = ""
		}
		rec.Result = ""
		if rec.Phase == audit.PhaseResult {
			rec.Outcome = auditOutcome(rec.Outcome)
			rec.Result = string(encodeProjection(resultProjection(rec)))
		}
		return rec
	}
}

func projectArguments(tool string, raw json.RawMessage, redactPath func(string) string) json.RawMessage {
	base := projectedArguments{Projection: projectionVersion}
	var in *projectionInput
	if json.Unmarshal(raw, &in) != nil || in == nil {
		base.Malformed = true
		return encodeProjection(base)
	}

	connector := projectedConnector{projectedArguments: base, Connector: connectorCode(in.Connector)}
	switch tool {
	case httpRequest, audit.ToolLookupRead:
		u, err := url.Parse(in.URL)
		if err != nil {
			base.Malformed = true
			return encodeProjection(base)
		}
		connector.Connector = connectorCode(in.Provider)
		connector.AuthBlocks = in.Keys()
		return encodeProjection(projectRequest(tool, connector, in, u, redactPath))
	case apiReference:
		connector.AuthBlocks = in.Keys()
		return encodeProjection(connector)
	case audit.ToolLookupBootstrap:
		return encodeProjection(connector)
	default:
		return encodeProjection(base)
	}
}

func encodeProjection(v any) json.RawMessage {
	// Projected structs contain only strings, numbers, booleans and string slices.
	b, _ := json.Marshal(v)
	return b
}

func projectRequest(
	tool string, connector projectedConnector, in *projectionInput, u *url.URL, redactPath func(string) string,
) projectedRequest {
	path := redactPath(u.EscapedPath())
	r := projectedRequest{
		projectedConnector: connector,
		Method:             methodCode(in.Method),
		Scheme:             schemeCode(u.Scheme),
		Host:               hostCode(u.Hostname()),
		Path:               path,
		HeaderCount:        len(in.Headers),
		BodyPresent:        in.Body != "",
	}
	if port, err := strconv.Atoi(u.Port()); err == nil {
		r.Port = &port
	}
	if len(path) > maxAuditPathBytes {
		end := maxAuditPathBytes
		for !utf8.RuneStart(path[end]) {
			end--
		}
		r.Path, r.PathTruncated = path[:end], true
	}
	if tool == audit.ToolLookupRead && len(in.Headers) == 1 {
		var header struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(in.Headers[0], &header) == nil && header.Key == "Accept" {
			r.HeaderNames = []string{"Accept"}
		}
	}

	return r
}

func resultProjection(rec audit.Record) projectedResult {
	f := rec.Facts
	out := projectedResult{Reason: f.ReasonCode(rec.Outcome, nil)}
	if rec.Tool == httpRequest || rec.Tool == audit.ToolLookupRead {
		out.Operations, out.OperationsTruncated = f.Operations()
		if f.Status != 0 {
			out.Status, out.ResponseBytes, out.Truncated = f.Status, &f.ResponseBytes, &f.Truncated
		}
	}
	if rec.Tool == codeExecution {
		out.Progress, out.ScriptIncomplete = &f.Progress, &f.ScriptIncomplete
		out.ScriptCallLimit = f.ScriptCallLimit
	}
	return out
}

func connectorCode(name string) string {
	name = strings.ToLower(name)
	switch name {
	case "aws", "github", "gitlab", "gcp", "azure", "kubernetes", "eks", "gke", "aks":
		return name
	default:
		return unrecognized
	}
}

func methodCode(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions:
		return method
	default:
		return other
	}
}

func schemeCode(scheme string) string {
	switch scheme {
	case "http", "https":
		return scheme
	default:
		return other
	}
}

func hostCode(host string) string {
	if len(host) > maxAuditHostBytes {
		return unrecognized
	}
	if strings.Contains(host, ":") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return unrecognized
		}
	} else if host == "" || strings.ContainsFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '.'
	}) {
		return unrecognized
	}
	return strings.ToLower(host)
}

func auditTool(tool string) string {
	switch tool {
	case httpRequest, codeExecution, apiReference, listConnectors, audit.ToolLookupRead, audit.ToolLookupBootstrap:
		return tool
	default:
		return unrecognized
	}
}

func auditOutcome(outcome string) string {
	switch outcome {
	case audit.OutcomeOK, audit.OutcomeError, audit.OutcomeCancelled, audit.OutcomeDenied:
		return outcome
	default:
		return audit.OutcomeError
	}
}

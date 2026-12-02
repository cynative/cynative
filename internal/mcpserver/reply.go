package mcpserver

import (
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/toolcall"
)

// Fixed MCP overload and stop messages.
const (
	BusyText       = "cynative mcp: busy, retry shortly"
	ShutdownText   = "cynative mcp: shutting down"
	AuditErrorText = "cynative mcp: audit failed"
	WireRateText   = "cynative mcp: request rate exceeded"
)

// Fixed MCP JSON-RPC error codes.
const (
	CodeWireRate     = -32001
	CodeShutdown     = -32002
	CodeAuditFailure = -32003
)

// codeConnClosing is the SDK's own code for a reply it refused because this
// process had already closed the session.
const codeConnClosing = -32004

// ClosedBySelf reports whether a session Wait error is the SDK's bare
// "connection is closing" error. The SDK returns it unwrapped only when our own
// Close raced an in-flight reply; read and write failures arrive wrapped and
// are not matched, so they still fail the session.
func ClosedBySelf(err error) bool {
	wire, ok := err.(*jsonrpc.Error) //nolint:errorlint // only the unwrapped error marks our own close.
	return ok && wire.Code == codeConnClosing
}

// Default MCP request rate per second and burst.
const (
	DefaultRequestRate  = 16
	DefaultRequestBurst = 32
)

func busyResult(redact func(string) string) *mcp.CallToolResult {
	return textResult(redact(BusyText), true)
}

func toolResult(text string, outcome toolcall.Outcome) *mcp.CallToolResult {
	// Invoke already redacted the tool text and appended the reply-only URL list.
	failed := outcome.Outcome == audit.OutcomeError || outcome.Outcome == audit.OutcomeDenied
	return textResult(text, outcome.ScriptIncomplete || (failed && outcome.Progress == 0))
}

func textResult(text string, failed bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: failed}
}

func (s *Server) rpcError(code int64) *jsonrpc.Error {
	return &jsonrpc.Error{Code: code, Message: s.cfg.Redact(fixedRPCMessage(code))}
}

func fixedRPCMessage(code int64) string {
	switch code {
	case jsonrpc.CodeParseError:
		return "parse error"
	case jsonrpc.CodeInvalidRequest:
		return "invalid request"
	case jsonrpc.CodeMethodNotFound:
		return "method not found"
	case jsonrpc.CodeInvalidParams:
		return "invalid params"
	case mcp.CodeUnsupportedProtocolVersion:
		return "unsupported protocol version"
	case CodeWireRate:
		return WireRateText
	case CodeShutdown:
		return ShutdownText
	case CodeAuditFailure:
		return AuditErrorText
	default:
		return "internal error"
	}
}

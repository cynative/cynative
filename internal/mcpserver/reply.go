package mcpserver

import (
	"fmt"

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

type scriptSummary struct {
	Status   string `json:"status"`
	Progress int    `json:"progress"`
	Failures int    `json:"failures"`
}

func toolResult(name, callID, text string, outcome toolcall.Outcome) *mcp.CallToolResult {
	// Invoke already redacted the tool text and appended the reply-only URL list.
	failed := outcome.Outcome == audit.OutcomeError || outcome.Outcome == audit.OutcomeDenied
	isError := outcome.ScriptIncomplete || (failed && outcome.Progress == 0)
	meta := mcp.Meta{"io.github.cynative/callId": callID}
	if name == codeExecution {
		// Some clients replace the text with structuredContent. Keep the summary
		// in metadata and flag partial output for clients that show only text.
		status := "complete"
		switch {
		case outcome.ScriptIncomplete:
			status = "incomplete"
		case isError:
			status = "failed"
		case failed:
			status = "partial"
			text = fmt.Sprintf("Cynative: partial script result (progress=%d, failures=%d).\n\n%s",
				outcome.Progress, outcome.Failures, text)
		}
		meta["io.github.cynative/script"] = scriptSummary{
			Status:   status,
			Progress: outcome.Progress,
			Failures: outcome.Failures,
		}
	}
	result := textResult(text, isError)
	result.Meta = meta
	return result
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

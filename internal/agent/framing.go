package agent

import "github.com/cynative/cynative/internal/toolcall"

// untrustedTag is the delimiter that fences external tool output as untrusted
// data in the transcript.
const untrustedTag = "tool_output"

// escapeFence neutralizes closing delimiters in the transcript.
func escapeFence(s, tag string) string {
	return toolcall.EscapeFence(s, tag)
}

// wrapUntrusted fences external tool output and names the producing tool.
func wrapUntrusted(toolName, content string) string {
	return toolcall.WrapUntrusted(toolName, content)
}

// WrapPipedInput fences operator-piped stdin as untrusted data, escaping the
// closing delimiter so the content cannot break out of its boundary. It is the
// task-assembly counterpart to wrapUntrusted's tool-output fencing.
func WrapPipedInput(content string) string {
	return toolcall.WrapPipedInput(content)
}

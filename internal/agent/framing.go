package agent

import (
	"fmt"

	"github.com/cynative/cynative/internal/toolcall"
)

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

// pipedInputTag fences operator-piped stdin that the cli folds into the task as
// untrusted context alongside the positional instruction.
const pipedInputTag = "piped_input"

// WrapPipedInput fences operator-piped stdin as untrusted data, escaping the
// closing delimiter so the content cannot break out of its boundary. It is the
// task-assembly counterpart to wrapUntrusted's tool-output fencing.
func WrapPipedInput(content string) string {
	return fmt.Sprintf(
		"<%s>\n%s\n</%s>",
		pipedInputTag,
		escapeFence(content, pipedInputTag),
		pipedInputTag,
	)
}

package toolcall

import (
	"fmt"
	"regexp"
)

const untrustedTag = "tool_output"

// WrapUntrusted fences tool output as untrusted data and names the producing tool.
func WrapUntrusted(toolName, content string) string {
	return fmt.Sprintf(
		"<%s tool=%q>\n%s\n</%s>",
		untrustedTag,
		toolName,
		EscapeFence(content, untrustedTag),
		untrustedTag,
	)
}

// EscapeFence neutralizes closing delimiters for tag, including whitespace and case variants.
func EscapeFence(s, tag string) string {
	re := regexp.MustCompile(`(?i)</\s*` + regexp.QuoteMeta(tag) + `\s*>`)

	return re.ReplaceAllString(s, "<\\/"+tag+">")
}

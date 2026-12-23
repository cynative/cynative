package toolcall

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cynative/cynative/internal/sandbox"
)

const (
	untrustedTag  = "tool_output"
	pipedInputTag = "piped_input"
)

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

// WrapPipedInput fences operator-piped data separately from the task.
func WrapPipedInput(content string) string {
	return "<" + pipedInputTag + ">\n" + EscapeFence(content, pipedInputTag) + "\n</" + pipedInputTag + ">"
}

var toolFence = regexp.MustCompile(`(?s)^<` + untrustedTag + ` tool="(\w+)">\n(.*)\n</` + untrustedTag + `>$`)

// RedactMessage filters the payload of a host fence in its own format.
// The tags and task prefix stay outside the document parser.
// Escape the closing delimiter again after rewriting the payload.
func RedactMessage(text string, redact func(string) string) string {
	if m := toolFence.FindStringSubmatch(text); m != nil {
		return WrapUntrusted(redact(m[1]), redact(m[2]))
	}
	before, rest, found := strings.Cut(text, "<"+pipedInputTag+">\n")
	if found && (before == "" || strings.HasSuffix(before, "\n\n")) {
		if body, after, ok := strings.Cut(rest, "\n</"+pipedInputTag+">"); ok {
			return redact(before) + WrapPipedInput(redact(body)) + redact(after)
		}
	}
	return redact(text)
}

// callLimitNote is the host text placed before the fence when a script went
// over its tool call limit. The script cannot set, replace or suppress it.
func callLimitNote() string {
	return fmt.Sprintf("[error] script reached its limit of %d tool calls. "+
		"Later calls were refused, so results may be incomplete. "+
		"Continue with the unfinished items in another script.\n", sandbox.MaxInnerCalls)
}

// RedactToolReply is RedactMessage for a tool reply. It keeps the call limit
// note out of the document parser when a host fence follows it.
func RedactToolReply(text string, redact func(string) string) string {
	note := callLimitNote()
	if fence, ok := strings.CutPrefix(text, note); ok && toolFence.MatchString(fence) {
		return note + RedactMessage(fence, redact)
	}

	return RedactMessage(text, redact)
}

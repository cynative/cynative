package toolcall

import (
	"strings"

	"github.com/cynative/cynative/internal/audit"
)

// hintPrefix marks a line the host wrote. A script can print the same words, but
// only inside the fence.
const hintPrefix = "[hint] "

// scriptHint is the fixed guidance for one condition the host observed.
type scriptHint struct {
	when audit.Hints
	text string
}

func (h scriptHint) line() string { return hintPrefix + h.text + "\n" }

// scriptHints lists the guidance in reply order. An operation that may have
// completed comes first, because a retry could repeat it. Each line states what
// the host saw during the run and leaves the cause of the failure open.
func scriptHints() []scriptHint {
	return []scriptHint{
		{audit.HintWithheld, "A tool result was withheld during parsing or redaction. Do not parse it. " +
			"The operation may have completed. Verify the outcome before retrying."},
		{audit.HintCut, "A response was truncated. Check response.truncated before parsing. " +
			"For a read, request a smaller page or adjust max_response_body_size within the allowed limit."},
		{audit.HintArguments, "A tool refused its arguments. Check them against the published schema."},
		{audit.HintSyntax, "The script did not compile. Check the JavaScript syntax."},
		{audit.HintConversion, "A value could not be converted or was too large. Pass smaller, plain JSON values."},
		{audit.HintPending, "Too many tool calls were pending. Reduce concurrency and await outstanding requests."},
		{
			audit.HintHelper,
			"xml.parse or jmespath.search rejected its input. Check the input format or the expression.",
		},
		{audit.HintOutput, "Console output was clipped. Print fewer fields."},
		{audit.HintUnsettled, "The script ended while waiting. Check that every awaited promise can settle."},
		{audit.HintUnknown, "api_reference is not available inside a script. Call it separately."},
	}
}

// scriptNotes renders the host notes placed before the fence of a script reply.
func scriptNotes(facts audit.ResultFacts) string {
	var notes strings.Builder
	if facts.ScriptCallLimit {
		notes.WriteString(callLimitNote)
	}
	for _, hint := range scriptHints() {
		if facts.ScriptHints&hint.when != 0 {
			notes.WriteString(hint.line())
		}
	}

	return notes.String()
}

// cutNotes splits the leading host notes from the rest of a reply. It accepts
// only exact notes in reply order, each at most once.
func cutNotes(text string) (string, string) {
	rest := strings.TrimPrefix(text, callLimitNote)
	for _, hint := range scriptHints() {
		rest = strings.TrimPrefix(rest, hint.line())
	}
	rest = rest[len(gapNotes.FindString(rest)):]

	return text[:len(text)-len(rest)], rest
}

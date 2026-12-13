package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/cynative/cynative/internal/tools"
)

// The approval view prints only printable ASCII and the line breaks between
// lines. Every other character is shown as an escape, so terminal control
// sequences and invisible characters cannot change what the approver reads.
const (
	codeExecutionTool = "code_execution"

	printableFirst = 0x20
	printableLast  = 0x7e
	maxBMP         = 0xffff
	lineSeparator  = '\u2028'
	paraSeparator  = '\u2029'

	blockLine       = "│ "
	markedBlockLine = "│*"
	notShown        = blockLine + "arguments could not be shown\n"
	maskingNote     = "Masking changed this script. Code near a masked value may be missing.\n"
	escapeFootnote  = "* this line holds a character shown as an escape\n"
)

// approvalPrompt builds the text an interactive approval shows before its
// question. original is the arguments the tool will run with and sanitized is
// the same arguments after the MCP redactor; only sanitized text is shown.
func approvalPrompt(name, original, sanitized string) string {
	var b strings.Builder

	b.WriteString("🔧 Tool Call: " + name + "\n\n")
	switch name {
	case codeExecutionTool:
		b.WriteString(codeView(original, sanitized))
	default:
		b.WriteString(jsonBlock(sanitized))
	}
	b.WriteString("\n")

	return b.String()
}

// codeView shows the script the tool would run after masking, with a note when
// masking changed it and a footnote when a line holds an escape.
func codeView(original, sanitized string) string {
	run, runErr := tools.DecodeCodeScript(original)
	shown, shownErr := tools.DecodeCodeScript(sanitized)
	if runErr != nil || shownErr != nil {
		return notShown
	}
	block, marked := scriptBlock(shown)
	if shown != run {
		block += maskingNote
	}
	if marked {
		block += escapeFootnote
	}

	return block
}

// jsonBlock indents JSON text and escapes it; text that is not JSON is escaped
// as it is.
func jsonBlock(text string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(text), "", "  "); err == nil {
		text = strings.TrimRight(buf.String(), " \t\r\n")
	}

	return prefixLines(escapeJSONText(text))
}

// prefixLines starts every line of text with the block prefix.
func prefixLines(text string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(text, "\n") {
		b.WriteString(blockLine + line + "\n")
	}

	return b.String()
}

// escapeJSONText replaces every rune outside printable ASCII, except a line
// feed, with a lowercase \uxxxx escape; a rune above U+FFFF becomes a UTF-16
// surrogate pair. Invalid UTF-8 shows as \ufffd.
func escapeJSONText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || isPrintableASCII(r):
			b.WriteRune(r)
		case r > maxBMP:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, `\u%04x\u%04x`, hi, lo)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}

	return b.String()
}

// scriptBlock prints a script one line per block line. A line feed ends a
// line. CR, U+2028 and U+2029 also end a line in JavaScript, so each prints as
// its escape and then ends the line; a CR directly before a line feed leaves
// the line feed to end it. Every other rune outside printable ASCII prints as
// \uxxxx, or \U plus eight hex digits above U+FFFF. A line holding an escape
// starts with the marked prefix, and marked reports whether any line did.
func scriptBlock(script string) (string, bool) {
	var out, line strings.Builder
	lineMarked, marked := false, false
	flush := func() {
		prefix := blockLine
		if lineMarked {
			prefix = markedBlockLine
		}
		out.WriteString(prefix + line.String() + "\n")
		line.Reset()
		marked = marked || lineMarked
		lineMarked = false
	}
	for i, r := range script {
		switch {
		case r == '\n':
			flush()
		case isPrintableASCII(r):
			line.WriteRune(r)
		case r == '\r' || r == lineSeparator || r == paraSeparator:
			fmt.Fprintf(&line, `\u%04x`, r)
			lineMarked = true
			if r != '\r' || i+1 >= len(script) || script[i+1] != '\n' {
				flush()
			}
		case r > maxBMP:
			fmt.Fprintf(&line, `\U%08x`, r)
			lineMarked = true
		default:
			fmt.Fprintf(&line, `\u%04x`, r)
			lineMarked = true
		}
	}
	flush()

	return out.String(), marked
}

func isPrintableASCII(r rune) bool {
	return r >= printableFirst && r <= printableLast
}

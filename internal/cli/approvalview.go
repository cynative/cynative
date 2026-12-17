package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/transport"
)

// The approval view prints only printable ASCII and the line breaks between
// lines. Every other character is shown as an escape, so terminal control
// sequences and invisible characters cannot change what the approver reads.
const (
	codeExecutionTool = "code_execution"
	httpRequestTool   = "http_request"

	// signedURLMarker is the marker left after a signed path.
	signedURLMarker = " [redacted Location data]"
	keysWithheld    = "[query keys withheld]"
	portBits        = 16
	handleParts     = 4
	handleLabel     = " (redirect handle, host not verified until the request runs)"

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
	case httpRequestTool:
		b.WriteString(requestBlockView(original, sanitized))
	default:
		b.WriteString(jsonBlock(sanitized))
	}
	b.WriteString("\n")

	return b.String()
}

// wrapPrompter hands p a view of each call instead of its raw arguments: the
// one-line event when the run is unattended or the call holds a session grant,
// otherwise the full approval view. sanitize is the MCP redactor.
func wrapPrompter(p tools.Prompter, sanitize func(string) string, unattended bool) tools.Prompter {
	return func(name, args, style string, granted bool) tools.Decision {
		shown := sanitize(args)
		if unattended || granted {
			return p(name, approvalEvent(name, args, shown), style, granted)
		}

		return p(name, approvalPrompt(name, args, shown), style, granted)
	}
}

// approvalEvent is the one line an unattended call prints. For http_request it
// names the method and host when both are safe to print as they are.
func approvalEvent(name, original, sanitized string) string {
	if name == httpRequestTool {
		if preview, ok := requestView(original, sanitized); ok && allowedMethod(preview.Method) &&
			safeHost(preview.Host) {
			event := "🔧 " + name + " " + preview.Method + " " + preview.Host
			if preview.handle {
				event += handleLabel
			}
			return event + "\n"
		}
	}

	return "🔧 " + name + "\n"
}

// requestPreview is what an http_request approval shows: no body, no query
// values and no header values.
type requestPreview struct {
	Method      string   `json:"method"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	QueryKeys   any      `json:"query_keys"`
	HeaderNames []string `json:"header_names"`
	handle      bool
}

// requestView derives the preview from the sanitized arguments and checks
// the original URL for a redaction marker, a malformed query or a changed handle.
func requestView(original, sanitized string) (requestPreview, bool) {
	var run, shown transport.RequestArgs
	if json.Unmarshal([]byte(original), &run) != nil || json.Unmarshal([]byte(sanitized), &shown) != nil ||
		run.Method != shown.Method || strings.Contains(run.URL, signedURLMarker) {
		return requestPreview{}, false
	}
	if strings.HasPrefix(run.URL, transport.HandlePrefix) {
		return handleView(run, shown)
	}
	runURL, err := url.Parse(run.URL)
	if err != nil {
		return requestPreview{}, false
	}
	cutURL, _, cut := strings.Cut(shown.URL, signedURLMarker)
	u, err := url.Parse(cutURL)
	if err != nil || u.Scheme != "https" || runURL.Scheme != u.Scheme || runURL.Host != u.Host ||
		u.Hostname() == "" || !validPort(u.Port()) {
		return requestPreview{}, false
	}
	preview := newRequestPreview(shown)
	preview.Host = strings.TrimSuffix(u.Host, ":")
	preview.Path = u.EscapedPath()
	preview.QueryKeys = queryKeys(u.RawQuery)
	if preview.Path == "" {
		preview.Path = "/"
	}
	if _, qErr := url.ParseQuery(runURL.RawQuery); cut || qErr != nil {
		preview.QueryKeys = keysWithheld
	}

	return preview, true
}

func handleView(run, shown transport.RequestArgs) (requestPreview, bool) {
	if shown.URL != run.URL {
		return requestPreview{}, false
	}
	parts := strings.SplitN(shown.URL, ":", handleParts+1)
	if len(parts) != handleParts || parts[1] == "" {
		return requestPreview{}, false
	}
	if _, err := strconv.ParseUint(parts[2], 10, strconv.IntSize); err != nil {
		return requestPreview{}, false
	}
	host := parts[3]
	// A handle carries a DNS hostname, without a port or IPv6 brackets.
	if host == "" || strings.IndexFunc(host, func(r rune) bool { return !isHostNameRune(r) }) >= 0 {
		return requestPreview{}, false
	}
	preview := newRequestPreview(shown)
	preview.Host = host
	preview.Path = "[redirect handle]"
	preview.QueryKeys = keysWithheld
	preview.handle = true

	return preview, true
}

func newRequestPreview(shown transport.RequestArgs) requestPreview {
	preview := requestPreview{Method: shown.Method, HeaderNames: []string{}}
	if preview.Method == "" {
		preview.Method = "GET"
	}
	for _, h := range shown.Headers {
		preview.HeaderNames = append(preview.HeaderNames, h.Key)
	}

	return preview
}

// requestBlockView prints the preview as an indented, escaped JSON object.
func requestBlockView(original, sanitized string) string {
	preview, ok := requestView(original, sanitized)
	if !ok {
		return notShown
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(preview) // strings and string slices always encode.

	block := jsonBlock(buf.String())
	if preview.handle {
		block += blockLine + "host not verified until the request runs: redirect handle\n"
	}
	return block
}

// queryKeys splits a raw query on & and takes the text before the first =,
// without decoding. Empty segments are skipped, as [url.ParseQuery] skips them.
func queryKeys(rawQuery string) any {
	keys := []string{}
	for part := range strings.SplitSeq(rawQuery, "&") {
		if part == "" {
			continue
		}
		key, _, _ := strings.Cut(part, "=")
		// An encoded equals sign can hide a value inside the apparent key.
		if strings.Contains(strings.ToLower(key), "%3d") {
			return keysWithheld
		}
		keys = append(keys, key)
	}

	return keys
}

// validPort accepts no port or a decimal port that fits in 16 bits. [url.Parse]
// already rejects a port with anything but digits.
func validPort(port string) bool {
	_, err := strconv.ParseUint(port, 10, portBits)

	return port == "" || err == nil
}

// allowedMethod reports whether method is one of the seven the http_request
// schema allows.
func allowedMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

// safeHost reports whether a preview host may print in the unattended line:
// letters, digits, dots and hyphens with an optional port, or a bracketed IPv6
// address without a zone and an optional port. [url.Parse] has already checked
// the brackets and that the port is digits.
func safeHost(host string) bool {
	if inner, ok := strings.CutPrefix(host, "["); ok {
		addr, err := netip.ParseAddr(inner[:strings.IndexByte(inner, ']')])

		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	name, _, _ := strings.Cut(host, ":")
	for _, r := range name {
		if !isHostNameRune(r) {
			return false
		}
	}

	return true
}

func isHostNameRune(r rune) bool {
	return r == '.' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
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

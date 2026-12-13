package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

// NewMCP builds a Redactor that scrubs query and fragment data on the registered
// signed download hosts. isSignedHost receives a normalized DNS hostname.
func NewMCP(isSignedHost func(string) bool) *Redactor {
	signedJSON := rule{fn: func(s string) string { return redactSignedJSONURLs(s, isSignedHost) }}

	return newSigned(isSignedHost, signedJSON)
}

// NewSignedText returns the NewMCP redactor without its JSON-string step. It
// masks signed URLs in free text by scanning only, so text after a URL
// survives: a URL ends at the first whitespace, control character, '"', '<'
// or '>'.
func NewSignedText(isSignedHost func(string) bool) *Redactor {
	return newSigned(isSignedHost)
}

// NewAuditText returns the audit-record redactor for tool results. It runs the
// default redactor and then NewSignedText. The default pass can hide a signed
// URL from the signed scan, for example by breaking the JSON escape the host
// sits behind. So the output is kept only when it equals the default redactor
// applied after the signed cuts alone, which shows every cut found in the
// original text is in place. Otherwise the whole result is withheld.
func NewAuditText(isSignedHost func(string) bool) func(string) string {
	legacy := New()
	text := NewSignedText(isSignedHost)
	cuts := &Redactor{
		rules:  []rule{{fn: func(s string) string { return redactSignedLocation(s, isSignedHost) }}},
		marks:  text.marks,
		rounds: maxRounds,
	}

	return func(s string) string {
		out := text.Redact(legacy.Redact(s))
		if out != legacy.Redact(cuts.Redact(s)) {
			return placeholder("audit-result")
		}

		return out
	}
}

// newSigned builds the signed-URL redactor, running first before the signed
// scan, the object pass and the content rules.
func newSigned(isSignedHost func(string) bool, first ...rule) *Redactor {
	r := New()
	r.mcp = true
	r.marks = regexp.MustCompile(`(?:\[(?:REDACTED:[a-z0-9-]+|redacted Location data)\]|redacted-userinfo@)+`)
	signed := rule{fn: func(s string) string { return redactSignedLocation(s, isSignedHost) }}
	// The object pass also runs before the content rules, which can rewrite a
	// JSON escape so that the object no longer parses.
	objects := rule{fn: credentialMatchers().objects}
	r.rules = ruleSet(append(first, signed, objects)...)
	for i, ru := range r.rules {
		if ru.re != nil && !strings.Contains(ru.repl, "$") {
			r.rules[i] = rule{keywords: ru.keywords, fn: wholeEscapes(ru.re, ru.repl)}
		}
	}

	return r
}

// wholeEscapes replaces each match of re with repl. A match that starts inside
// a JSON \uXXXX escape is replaced from the escape's backslash, so the text
// stays valid JSON and the escaped character goes with the match.
func wholeEscapes(re *regexp.Regexp, repl string) func(string) string {
	return func(s string) string {
		var b strings.Builder
		kept := 0
		for _, m := range re.FindAllStringIndex(s, -1) {
			b.WriteString(s[kept:max(kept, escapeStart(s, m[0]))])
			b.WriteString(repl)
			kept = m[1]
		}
		b.WriteString(s[kept:])

		return b.String()
	}
}

// escapeStart returns the backslash offset of a \uXXXX escape whose hex digits
// contain at, or at itself.
func escapeStart(s string, at int) int {
	const hexDigits = 4
	for p := at - 1; p >= 0 && p >= at-hexDigits; p-- {
		if s[p] == 'u' {
			if run := p - len(strings.TrimRight(s[:p], `\`)); run&1 == 1 {
				return p - 1
			}

			return at
		}
		if _, ok := hexNibble(s[p]); !ok {
			return at
		}
	}

	return at
}

const signedLocationMarker = " [redacted Location data]"

// redactSignedJSONURLs cuts the query and fragment from signed URLs in the whole
// input or in individual JSON strings. A value that reads as one signed URL
// loses everything after its first query or fragment delimiter, including any
// trailing text. Elsewhere the text scan stops at a space, which Go's URL parser
// accepts in a path or query.
func redactSignedJSONURLs(s string, isSignedHost func(string) bool) string {
	if cut, root := signedURLCut(s, isSignedHost); cut >= 0 {
		return s[:cut] + root + signedLocationMarker
	}

	var spans []span

	jsonStarts(s, `{["`, func(start int) (int, bool) {
		dec := json.NewDecoder(strings.NewReader(s[start:]))
		dec.UseNumber()
		for {
			before := start + int(dec.InputOffset())
			tok, err := dec.Token()
			if err != nil {
				next := skipToken(s, before)

				return next, next < 0
			}
			if _, ok := tok.(string); !ok {
				continue
			}
			q := before + strings.IndexByte(s[before:], '"') + 1
			end := start + int(dec.InputOffset()) - 1
			d, raw := decodeJSONString(s[q:end])
			if cut, root := signedURLCut(d, isSignedHost); cut >= 0 {
				spans = append(spans, span{q + raw[cut], end, escapeJSON(root + signedLocationMarker)})
			}
		}
	})

	return applySpans(s, spans)
}

// signedURLCut returns the cut for a whole value that reads as one URL on a
// signed host, with or without a scheme. It reads the value the way WHATWG
// does: surrounding spaces and control bytes trimmed, tab, CR and LF removed,
// and percent escapes decoded, so a query after a space or an encoded '?' is
// still cut. Prose and JSON fail the authority check and stay with the text scan.
func signedURLCut(u string, isSignedHost func(string) bool) (int, string) {
	lead := len(u) - len(strings.TrimLeftFunc(u, controlOrSpace))
	if !urlHead(u[lead:]) {
		return -1, ""
	}
	view, starts := normalizeEscapes(strings.TrimRightFunc(u[lead:], controlOrSpace), "\t\r\n")
	for _, at := range []int{0, schemeEnd(view)} {
		if cut, root := signedAuthorityCut(view[at:], isSignedHost); cut >= 0 {
			return lead + starts[at+cut], root
		}
	}

	return -1, ""
}

func controlOrSpace(r rune) bool { return r <= ' ' }

// urlHead is a cheap necessary condition for signedAuthorityCut on the raw
// bytes: after an optional scheme and slashes, only authority bytes, tab, CR
// or LF come before the first '/', '?', '#', backslash or '%', and a '?', '#'
// or '%' follows.
func urlHead(s string) bool {
	s = strings.TrimLeft(s[schemeEnd(s):], "/\\\t\r\n")
	end := strings.IndexAny(s, "/?#\\%")

	return end >= 0 && strings.ContainsAny(s[end:], "?#%") &&
		authorityText(strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(s[:end]))
}

// authorityText reports whether s holds only bytes Go's URL parser accepts in
// an authority.
func authorityText(s string) bool {
	return allBytes(s, func(c byte) bool { return hostRunByte(c) || strings.IndexByte(authorityPunct, c) >= 0 })
}

// allBytes reports whether every byte of s satisfies ok.
func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}

const authorityPunct = "~!$&'()*+,;=:@%"

// schemeEnd returns the offset after a leading "scheme:", or 0 without one.
func schemeEnd(s string) int {
	return len(urlScheme.FindString(s))
}

var urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// signedAuthorityCut reads s as slashes, an authority and the rest. It returns
// the first '?' or '#' after a signed host, and "/" when no path precedes it.
func signedAuthorityCut(s string, isSignedHost func(string) bool) (int, string) {
	at := len(s) - len(strings.TrimLeft(s, `/\`))
	end := strings.IndexAny(s[at:], `/?#\`)
	if end < 0 {
		return -1, ""
	}
	end += at
	authority := s[at:end]
	host := authority[strings.LastIndexByte(authority, '@')+1:]
	if colon := strings.LastIndexByte(host, ':'); colon >= 0 && strings.Trim(host[colon+1:], "0123456789") == "" {
		host = host[:colon]
	}
	if !authorityText(authority) || !allBytes(host, hostRunByte) ||
		!isSignedHost(strings.TrimSuffix(strings.ToLower(host), ".")) {
		return -1, ""
	}
	cut := strings.IndexAny(s[end:], "?#")
	if cut < 0 {
		return -1, ""
	}
	if cut == 0 {
		return end, "/"
	}

	return end + cut, ""
}

func redactSignedLocation(s string, isSignedHost func(string) bool) string {
	if !strings.ContainsAny(s, "%?#") {
		return s
	}

	var out strings.Builder
	start, kept := 0, 0
	for end := range len(s) + 1 {
		if end < len(s) && !signedLocationStop(s[end]) {
			continue
		}
		if cut, root := signedLocationCut(s[start:end], isSignedHost); cut >= 0 {
			out.WriteString(s[kept : start+cut])
			out.WriteString(root + signedLocationMarker)
			kept = end
			if end < len(s) && s[end] == '"' {
				// An odd run ends with the backslash that escapes the quote.
				part := s[start:end]
				backslashes := len(part) - len(strings.TrimRight(part, `\`))
				kept -= backslashes & 1
			}
		}
		start = end + 1
	}
	if kept == 0 {
		return s
	}
	out.WriteString(s[kept:])

	return out.String()
}

// signedLocationStop bounds a URL in the original bytes, before percent
// decoding. Each boundary starts a fresh host search.
func signedLocationStop(c byte) bool {
	return c <= ' ' || c == '"' || c == '<' || c == '>' || c == '\x7f'
}

// signedLocationCut returns the source offset of the first decoded query or
// fragment delimiter after a signed host, or -1 when there is no match, and "/"
// when the URL has no path, so the marker does not land in the authority.
func signedLocationCut(s string, isSignedHost func(string) bool) (int, string) {
	normalized := s
	var starts []int
	if strings.Contains(s, "%") {
		normalized, starts = normalizePercentEscapes(s)
	} else if !strings.ContainsAny(s, "?#") {
		// Without escapes or a literal delimiter, there is nothing to cut.
		return -1, ""
	}

	hostEnd := signedHostEnd(normalized, isSignedHost)
	if hostEnd < 0 {
		return -1, ""
	}
	suffix := strings.IndexAny(normalized[hostEnd:], "?#")
	if suffix < 0 {
		return -1, ""
	}
	cut := hostEnd + suffix
	root := ""
	if port := strings.TrimLeft(strings.TrimPrefix(normalized[hostEnd:cut], ":"), "0123456789"); port == "" {
		root = "/"
	}
	if starts != nil {
		return starts[cut], root
	}

	return cut, root
}

// normalizePercentEscapes reduces each %HH at the top of the stack as soon as it
// forms. Every source byte is pushed once and each reduction removes two stack
// entries, even when decoded bytes assemble another escape. The source spans
// partition s in order, so each start and the next (or len(s)) define one span.
func normalizePercentEscapes(s string) (string, []int) {
	return normalizeEscapes(s, "")
}

// normalizeEscapes is normalizePercentEscapes after removing the bytes in drop.
func normalizeEscapes(s, drop string) (string, []int) {
	const (
		escapeWidth   = 3
		bitsPerNibble = 4
	)
	data := make([]byte, 0, len(s))
	starts := make([]int, 0, len(s))
	for i := range len(s) {
		if strings.IndexByte(drop, s[i]) >= 0 {
			continue
		}
		data = append(data, s[i])
		starts = append(starts, i)
		for len(data) >= escapeWidth {
			at := len(data) - escapeWidth
			if data[at] != '%' {
				break
			}
			high, highOK := hexNibble(data[at+1])
			low, lowOK := hexNibble(data[at+2])
			if !highOK || !lowOK {
				break
			}
			data[at] = high<<bitsPerNibble | low
			data = data[:at+1]
			starts = starts[:at+1]
		}
	}

	return string(data), starts
}

func hexNibble(c byte) (byte, bool) {
	const firstHexLetterValue = 10
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + firstHexLetterValue, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + firstHexLetterValue, true
	default:
		return 0, false
	}
}

// signedHostEnd returns the end of the first matching run. A delimiter after
// any later matching run also follows this one.
func signedHostEnd(s string, isSignedHost func(string) bool) int {
	for at := 0; at < len(s); {
		if !hostRunByte(s[at]) {
			at++
			continue
		}
		start := at
		for at < len(s) && hostRunByte(s[at]) {
			at++
		}
		if isSignedHost(strings.TrimSuffix(strings.ToLower(s[start:at]), ".")) {
			return at
		}
	}

	return -1
}

func hostRunByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		'0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

package redact

import (
	"encoding/hex"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// NewMCP builds a Redactor that scrubs query and fragment data on the registered
// signed download hosts. isSignedHost receives a normalized DNS hostname.
func NewMCP(isSignedHost func(string) bool) *Redactor {
	return &Redactor{signed: isSignedHost, wholeURL: true}
}

// NewSignedText filters signed links while preserving labels in prose.
func NewSignedText(isSignedHost func(string) bool) *Redactor {
	return &Redactor{signed: isSignedHost}
}

// NewAuditText applies the same policy as the CLI response and model filters.
func NewAuditText(isSignedHost func(string) bool) func(string) string {
	return NewSignedText(isSignedHost).Redact
}

const (
	locationLabel        = "[redacted Location data]"
	signedLocationMarker = " " + locationLabel
)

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
	view, starts := normalizeEscapes(strings.TrimRightFunc(u[lead:], controlOrSpace), "\t\r\n", false)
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
		authorityText(urlGaps.Replace(s[:end]))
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

var (
	urlScheme    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	wrappedQuery = regexp.MustCompile(`%(?:25)*3[fF]`)
	// Malformed and nested snippets can carry a literal JSON escape even
	// after the enclosing string has been decoded. Cut before its backslashes.
	queryStart  = regexp.MustCompile(`[?#]|\\+u00(?:3[fF]|23)`)
	markerQuery = regexp.MustCompile(regexp.QuoteMeta(locationLabel) +
		`(?:` + queryStart.String() + `|%3[fF]|%23)[^\x00-\x20"<>\x7f]*`)
)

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
		!signedName(host, isSignedHost) {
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
	if strings.Contains(s, locationLabel) {
		s = markerQuery.ReplaceAllString(s, locationLabel)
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
		normalized, starts = normalizeEscapes(s, "", false)
	} else if !strings.ContainsAny(s, "?#\\") {
		// Without escapes or a literal delimiter, there is nothing to cut.
		return -1, ""
	}

	hostEnd, cut := signedBounds(normalized, isSignedHost)
	// Older links can wrap even the host or delimiter multiple times.
	// Prefer the outer URL's own boundary whenever it is recognizable.
	if cut < 0 && strings.Contains(normalized, "%") && (hostEnd < 0 || wrappedQuery.MatchString(normalized[hostEnd:])) {
		normalized, starts = normalizeEscapes(s, "", true)
		hostEnd, cut = signedBounds(normalized, isSignedHost)
	}
	if cut < 0 {
		return -1, ""
	}
	root := ""
	if port := strings.TrimLeft(strings.TrimPrefix(normalized[hostEnd:cut], ":"), "0123456789"); port == "" {
		root = "/"
	}
	if starts != nil {
		return starts[cut], root
	}

	return cut, root
}

func signedBounds(s string, isSignedHost func(string) bool) (int, int) {
	end := signedHostEnd(s, isSignedHost)
	if end >= 0 {
		if suffix := queryStart.FindStringIndex(s[end:]); suffix != nil {
			return end, end + suffix[0]
		}
	}
	return end, -1
}

// Only the signed-host fallback may assemble further escapes. For credentials
// a second layer is component data, so %252F must never end an authority.
// Each reduction removes two entries from the source-offset stack.
func normalizeEscapes(s, drop string, nested bool) (string, []int) {
	const escapeWidth = 3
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
			if data[at] != '%' || !nested && i-starts[at]+1 != escapeWidth {
				break
			}
			// Decode the two trailing hex digits over the percent sign.
			if _, err := hex.Decode(data[at:at+1], data[at+1:]); err != nil {
				break
			}
			data = data[:at+1]
			starts = starts[:at+1]
		}
	}

	return string(data), starts
}

// signedHostEnd returns the end of the first matching run. A delimiter after
// any later matching run also follows this one.
func signedHostEnd(s string, isSignedHost func(string) bool) int {
	authority := strings.Index(s, "//")
	query := strings.IndexAny(s, "?#")
	for at := 0; at < len(s); {
		if !hostRunByte(s[at]) {
			at++
			continue
		}
		start := at
		for at < len(s) && hostRunByte(s[at]) {
			at++
		}
		// After an authority, one or more slashes introduce path segments.
		// Keep scanning nested schemes, assignments and query values.
		prefix := strings.TrimRight(s[:start], "/")
		if authority >= 0 && len(prefix) > authority && len(prefix) < start &&
			(query < 0 || start < query) && hostRunByte(prefix[len(prefix)-1]) {
			continue
		}
		if signedName(s[start:at], isSignedHost) {
			return at
		}
	}

	return -1
}

func hostRunByte(c byte) bool {
	return c >= utf8.RuneSelf || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		'0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

// signedName also checks the ASCII hostname a browser can derive from Unicode.
func signedName(name string, match func(string) bool) bool {
	if allBytes(name, func(c byte) bool { return c < utf8.RuneSelf }) {
		return match(strings.TrimSuffix(strings.ToLower(name), "."))
	}
	ascii, _ := idna.Lookup.ToASCII(name)
	if match(strings.TrimSuffix(ascii, ".")) {
		return true
	}
	// A compatibility symbol such as ℀ or ½ can map to several characters
	// including a separator. Never join part of it to the following hostname.
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSymbol(r) || unicode.Is(unicode.No, r)
	}) {
		if part != name && signedName(part, match) {
			return true
		}
	}
	return false
}

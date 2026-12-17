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

const (
	locationLabel        = "[redacted Location data]"
	signedLocationMarker = " " + locationLabel
)

// A whole URL can contain spaces or line breaks. Match only its authority,
// with or without a scheme, so a host mentioned in prose stays in the text scan.
// Both passes use the original spelling up to the query or fragment.
func (r *Redactor) wholeSignedURL(text string) (string, bool) {
	trim := strings.TrimLeftFunc(text, func(r rune) bool { return r <= ' ' })
	view, starts := normalizeEscapes(trim, "\t\r\n", false)
	cut := strings.IndexAny(view, "?#")
	if cut < 0 {
		return text, false
	}
	prefix := view[:cut]
	// A bare host with a port can itself look like a "scheme:" prefix.
	for _, at := range []int{0, len(urlScheme.FindString(prefix))} {
		m := urlAuthority.FindStringSubmatch(prefix[at:])
		if m == nil || !r.signedName(m[1]) {
			continue
		}
		root := ""
		if m[2] == "" {
			root = "/"
		}
		return text[:len(text)-len(trim)+sourceOffset(starts, cut)] + root + signedLocationMarker, true
	}
	return text, false
}

var (
	urlScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	// Capture the host and the first path separator. Userinfo may contain
	// punctuation, including earlier @ signs. The port may be empty or numeric.
	urlAuthority = regexp.MustCompile(`^[/\\]*(?:[\w.~!$&'()*+,;=:@%\x80-\x{10FFFF}-]*@)?` +
		`([\w.\x80-\x{10FFFF}-]+)(?::[0-9]*)?([/\\]|$)`)
	wrappedQuery = regexp.MustCompile(`%(?:25)*3[fF]`)
	// Malformed and nested snippets can carry a literal JSON escape even
	// after the enclosing string has been decoded. Cut before its backslashes.
	queryStart  = regexp.MustCompile(`[?#]|\\+u00(?:3[fF]|23)`)
	markerQuery = regexp.MustCompile(regexp.QuoteMeta(locationLabel) +
		`(?:` + queryStart.String() + `|%3[fF]|%23)[^\x00-\x20"<>\x7f]*`)
)

func (r *Redactor) redactSignedLocation(s string) string {
	if strings.Contains(s, locationLabel) {
		s = markerQuery.ReplaceAllString(s, locationLabel)
	}

	out := edits{source: s}
	start := 0
	for end := range len(s) + 1 {
		if end < len(s) && !signedLocationStop(s[end]) {
			continue
		}
		if cut, root := r.signedLocationCut(s[start:end]); cut >= 0 {
			stop := end
			if end < len(s) && s[end] == '"' {
				// An odd run ends with the backslash that escapes the quote.
				part := s[start:end]
				backslashes := len(part) - len(strings.TrimRight(part, `\`))
				stop -= backslashes & 1
			}
			out.replace(start+cut, stop, root+signedLocationMarker)
		}
		start = end + 1
	}
	return out.result()
}

// signedLocationStop bounds a URL in the original bytes, before percent
// decoding. Each boundary starts a fresh host search.
func signedLocationStop(c byte) bool {
	return c <= ' ' || c == '"' || c == '<' || c == '>' || c == '\x7f'
}

// signedLocationCut returns the source offset of the first decoded query or
// fragment delimiter after a signed host, or -1 when there is no match, and "/"
// when the URL has no path, so the marker does not land in the authority.
func (r *Redactor) signedLocationCut(s string) (int, string) {
	if !strings.ContainsAny(s, "?#%\\") {
		return -1, ""
	}
	normalized, starts := normalizeEscapes(s, "", false)
	hostEnd, cut := r.signedBounds(s, normalized, starts)
	// Older links can wrap even the host or delimiter multiple times.
	// Prefer the outer URL's own boundary whenever it is recognizable.
	if cut < 0 && strings.Contains(normalized, "%") && (hostEnd < 0 || wrappedQuery.MatchString(normalized[hostEnd:])) {
		normalized, starts = normalizeEscapes(s, "", true)
		hostEnd, cut = r.signedBounds(s, normalized, starts)
	}
	if cut < 0 {
		return -1, ""
	}
	root := ""
	if port := strings.TrimLeft(strings.TrimPrefix(normalized[hostEnd:cut], ":"), "0123456789"); port == "" {
		root = "/"
	}
	return sourceOffset(starts, cut), root
}

// Unchanged input needs no offset table.
func sourceOffset(starts []int, i int) int {
	if starts == nil {
		return i
	}
	return starts[i]
}

// Only the signed-host fallback may assemble further escapes. For credentials
// a second layer is component data, so %252F must never end an authority.
// Each reduction removes two entries from the source-offset stack.
func normalizeEscapes(s, drop string, nested bool) (string, []int) {
	const escapeWidth = 3
	if !strings.Contains(s, "%") && !strings.ContainsAny(s, drop) {
		return s, nil
	}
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

// A path escape cannot create a word boundary before //. Still recognize
// nested schemes and assignments even when their colon or equals sign is encoded.
func signedURLPrefix(raw, before string, starts []int, inPath bool) string {
	if inPath && !strings.HasSuffix(before, ":") && !strings.HasSuffix(before, "=") {
		return raw[:sourceOffset(starts, len(before))]
	}
	return before
}

// A bare hostname can appear in prose or a query. Inside a URL path,
// only a new authority can introduce another signed host.
func (r *Redactor) signedBounds(raw, s string, starts []int) (int, int) {
	var inURL, inPath, encodedURL bool
	for at := 0; at < len(s); {
		switch s[at] {
		case '/', '\\':
			end := len(s) - len(strings.TrimLeft(s[at:], "/\\"))
			inPath = inURL
			if startsURL(signedURLPrefix(raw, s[:at], starts, inPath), s[at:end]) {
				inURL, inPath = true, false
				// A wrapper can escape just the colon or either slash.
				first := sourceOffset(starts, max(0, at-1))
				last := sourceOffset(starts, end-1)
				encodedURL = strings.Contains(raw[first:last+1], "%")
			}
			at = end
			continue
		case '?', '#':
			// An escaped delimiter is path data unless the URL itself was encoded.
			if encodedURL || raw[sourceOffset(starts, at)] != '%' {
				inURL, inPath = false, false
			}
		}
		if inPath || !hostRunByte(s[at]) {
			at++
			continue
		}
		start := at
		for at < len(s) && hostRunByte(s[at]) {
			at++
		}
		if !r.signedName(s[start:at]) {
			continue
		}
		if suffix := queryStart.FindStringIndex(s[at:]); suffix != nil {
			return at, at + suffix[0]
		}
		return at, -1
	}
	return -1, -1
}

func hostRunByte(c byte) bool {
	return c >= utf8.RuneSelf || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		'0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

// signedName also checks the ASCII hostname a browser can derive from Unicode.
func (r *Redactor) signedName(name string) bool {
	if !strings.ContainsFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return r.signed(strings.TrimSuffix(strings.ToLower(name), "."))
	}
	ascii, _ := idna.Lookup.ToASCII(name)
	if r.signed(strings.TrimSuffix(ascii, ".")) {
		return true
	}
	// A compatibility symbol such as ℀ or ½ can map to several characters
	// including a separator. Never join part of it to the following hostname.
	for _, part := range strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSymbol(r) || unicode.Is(unicode.No, r)
	}) {
		if part != name && r.signedName(part) {
			return true
		}
	}
	return false
}

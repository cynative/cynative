package redact

import (
	"net/url"
	"regexp"
	"strings"
)

const (
	urlSeparators = "\\s<>\"\\\\`"
	percentEscape = `%(?:25)*`
)

// NewMCP builds a Redactor that scrubs query and fragment data on the registered
// signed download hosts. isSignedHost receives a normalized DNS hostname.
func NewMCP(isSignedHost func(string) bool) *Redactor {
	r := New()
	r.mcp = true
	r.marks = regexp.MustCompile(`(?:\[(?:REDACTED:[a-z0-9-]+|redacted Location data)\])+`)
	urls := signedURLRule{
		starts: regexp.MustCompile(
			`(?:[A-Za-z][A-Za-z0-9+.-]*:)?//[^/?#` + urlSeparators + `]+|` +
				`[A-Za-z][A-Za-z0-9+.-]*` + percentEscape + `3[aA](?:` + percentEscape + `2[fF]){2}`,
		),
		encodedAuthorityEnd: regexp.MustCompile(
			`[/?#` + urlSeparators + `]|` + percentEscape + `(?:2[fF]|3[fF]|23)`,
		),
		encodedSuffix: regexp.MustCompile(`[?#]|` + percentEscape + `(?:3[fF]|23)`),
		nestedEscape:  regexp.MustCompile(`%(?:25)+([0-9A-Fa-f]{2})`),
		isSignedHost:  isSignedHost,
	}
	r.rules = append([]rule{{fn: urls.apply}}, r.rules...)
	return r
}

type signedURLRule struct {
	starts              *regexp.Regexp
	encodedAuthorityEnd *regexp.Regexp
	encodedSuffix       *regexp.Regexp
	nestedEscape        *regexp.Regexp
	isSignedHost        func(string) bool
}

func (r signedURLRule) apply(s string) string {
	if !strings.Contains(s, "//") && !strings.ContainsRune(s, '%') {
		return s
	}
	var clean strings.Builder
	scanned := 0
	scannedLiteral := 0
	written := 0
	for _, match := range r.starts.FindAllStringIndex(s, -1) {
		start, end := match[0], match[1]
		prefix := s[start:end]
		literal := strings.Contains(prefix, "//")
		if start < scanned || (literal && start < scannedLiteral) {
			continue
		}
		suffix, length := r.urlSuffix(prefix, s[end:], literal)
		if literal && suffix < 0 {
			// Keep looking for encoded URLs in a literal path. Other literal
			// matches in this token cannot have a query or fragment either.
			scannedLiteral = end + length
			continue
		}
		scanned = end + length
		if suffix < 0 {
			continue
		}
		clean.WriteString(s[written : end+suffix])
		clean.WriteString(" [redacted Location data]")
		written = scanned
	}
	if written == 0 {
		return s
	}
	clean.WriteString(s[written:])
	return clean.String()
}

// urlSuffix returns the suffix offset and token length within rest. For a
// literal URL, start includes the authority. For an encoded URL, rest begins
// at the authority so the original bytes can be preserved up to the suffix.
func (r signedURLRule) urlSuffix(start, rest string, literal bool) (int, int) {
	if literal {
		if !r.matches(start) {
			return -1, 0
		}
		tail := urlTail(rest)
		return strings.IndexAny(tail, "?#"), len(tail)
	}

	end := r.encodedAuthorityEnd.FindStringIndex(rest)
	if end == nil || !r.matchesEncodedAuthority(rest[:end[0]]) {
		return -1, 0
	}
	tail := urlTail(rest[end[0]:])
	length := end[0] + len(tail)
	if suffix := r.encodedSuffix.FindStringIndex(tail); suffix != nil {
		return end[0] + suffix[0], length
	}
	return -1, length
}

func (r signedURLRule) matchesEncodedAuthority(authority string) bool {
	// Collapse all escaped percent layers at once. Only the authority needs
	// decoding. Suffix offsets stay in the original text.
	decoded, err := url.PathUnescape(r.nestedEscape.ReplaceAllString(authority, `%${1}`))
	return err == nil && r.matches("//"+decoded)
}

func (r signedURLRule) matches(authority string) bool {
	u, err := url.Parse(authority)
	return err == nil && r.isSignedHost(strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
}

func urlTail(s string) string {
	if end := strings.IndexAny(s, " \t\r\n\f\v<>\"\\`"); end >= 0 {
		return s[:end]
	}
	return s
}

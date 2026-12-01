package redact

import (
	"net/url"
	"regexp"
	"strings"
)

// NewMCP builds a Redactor that scrubs query and fragment data on the registered
// signed download hosts. isSignedHost receives a normalized DNS hostname.
func NewMCP(isSignedHost func(string) bool) *Redactor {
	r := New()
	r.mcp = true
	r.marks = regexp.MustCompile(`(?:\[(?:REDACTED:[a-z0-9-]+|redacted Location data)\])+`)
	urls := signedURLRule{
		authority:    regexp.MustCompile("(?:[A-Za-z][A-Za-z0-9+.-]*:)?//[^/?#\\s<>\"\\\\`]+"),
		isSignedHost: isSignedHost,
	}
	r.rules = append([]rule{{fn: urls.apply}}, r.rules...)
	return r
}

type signedURLRule struct {
	authority    *regexp.Regexp
	isSignedHost func(string) bool
}

func (r signedURLRule) apply(s string) string {
	if !strings.Contains(s, "//") {
		return s
	}
	var clean strings.Builder
	scanned := 0
	written := 0
	for _, match := range r.authority.FindAllStringIndex(s, -1) {
		start, end := match[0], match[1]
		if start < scanned || !r.matches(s[start:end]) {
			continue
		}
		tail := urlTail(s[end:])
		scanned = end + len(tail)
		suffix := strings.IndexAny(tail, "?#")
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

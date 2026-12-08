package redact

import (
	"slices"
	"strings"
)

// userinfoMarker replaces a URL's userinfo and its @. With no bracket, it still parses as userinfo.
const userinfoMarker = "redacted-userinfo@"

// userinfo masks the userinfo of each URL in s: through the last @ of the authority that follows a
// run of slashes holding "//" or following a special scheme's colon. It then reads s percent-decoded
// and masks the userinfo of each URL whose slashes were themselves escaped, so a URL wrapped in
// escapes is masked too, while an escape inside a literal URL stays data of the part it is in.
func userinfo(s string) string {
	s = maskSpans(s, userinfoSpans(s), func(k int) int { return k })
	if !strings.Contains(s, "%") {
		return s
	}
	normalized, starts := normalizePercentEscapes(s)
	source := func(k int) int {
		if k < len(starts) {
			return starts[k]
		}

		return len(s)
	}
	var wrapped [][3]int
	for _, span := range userinfoSpans(normalized) {
		if source(span[1])-source(span[0]) > span[1]-span[0] {
			wrapped = append(wrapped, span)
		}
	}

	return maskSpans(s, wrapped, source)
}

// userinfoSpans returns, per URL in s, the start of its slash run, the start of its authority and
// the end of its userinfo, the byte after the last @.
func userinfoSpans(s string) [][3]int {
	var spans [][3]int
	for i := 0; i < len(s); {
		if s[i] != '/' && s[i] != '\\' {
			i++

			continue
		}
		j := i
		for j < len(s) && (s[j] == '/' || s[j] == '\\') {
			j++
		}
		end := j
		for end < len(s) && !authorityStop(s[end]) {
			end++
		}
		if at := strings.LastIndexByte(s[j:end], '@'); at >= 0 && urlStart(s, i, j) {
			spans = append(spans, [3]int{i, j, j + at + 1})
		}
		i = end
	}

	return spans
}

// maskSpans replaces each span's userinfo in s with the marker, reading span offsets through source.
func maskSpans(s string, spans [][3]int, source func(int) int) string {
	if len(spans) == 0 {
		return s
	}
	var out strings.Builder
	kept := 0
	for _, span := range spans {
		out.WriteString(s[kept:source(span[1])])
		out.WriteString(userinfoMarker)
		kept = source(span[2])
	}
	out.WriteString(s[kept:])

	return out.String()
}

// urlStart reports whether the run of slashes s[i:j] starts a URL authority.
func urlStart(s string, i, j int) bool {
	if strings.Contains(s[i:j], "//") {
		return true
	}
	scheme, ok := strings.CutSuffix(s[:i], ":")
	if !ok {
		return false
	}
	k := len(scheme)
	for k > 0 && schemeByte(scheme[k-1]) {
		k--
	}
	return slices.Contains([]string{"http", "https", "ws", "wss", "ftp", "file"}, strings.ToLower(scheme[k:]))
}

// authorityStop reports whether c ends an authority. A URL parser drops tab, CR and LF.
func authorityStop(c byte) bool {
	return strings.IndexByte("/?#\\ \"<>`", c) >= 0
}

func schemeByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'
}

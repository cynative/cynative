package redact

import (
	"slices"
	"strings"
)

// userinfoMarker replaces a URL's userinfo and its @. With no bracket, it still parses as userinfo.
const userinfoMarker = "redacted-userinfo@"

// userinfo masks the userinfo of each URL in s: through the last @ of the authority that follows a
// run of slashes holding "//" or following a special scheme's colon.
func userinfo(s string) string {
	if strings.Contains(s, "@") {
		s = maskUserinfo(s, s, nil)
	}
	if strings.Contains(s, "%") {
		view, starts := normalizeEscapes(s, "")
		s = maskUserinfo(s, view, append(starts, len(s)))
	}
	return s
}

func maskUserinfo(raw, s string, starts []int) string {
	var out strings.Builder

	kept := 0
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
		at := strings.LastIndexByte(s[j:end], '@')
		if at >= 0 && urlStart(s, i, j) && userinfoMatch(raw, s, starts, i, j, at) {
			start, stop := j, j+at+1
			if starts != nil {
				start, stop = starts[start], starts[stop]
			}
			out.WriteString(raw[kept:start])
			out.WriteString(userinfoMarker)
			kept = stop
		}
		i = end
	}
	if kept == 0 {
		return raw
	}
	out.WriteString(raw[kept:])

	return out.String()
}

// A lone encoded @ in a path or email address does not imply userinfo.
func userinfoMatch(raw, view string, starts []int, i, j, at int) bool {
	if starts == nil || strings.Contains(view[j:j+at], ":") {
		return true
	}
	// Decoding a path or cursor can manufacture a second "//".
	return (i == 0 || strings.ContainsAny(view[i-1:i], ":( \t\n\r\"'<")) &&
		strings.Contains(raw[starts[i]:starts[j]], "%")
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

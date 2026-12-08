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
		if at := strings.LastIndexByte(s[j:end], '@'); at >= 0 && urlStart(s, i, j) {
			out.WriteString(s[kept:j])
			out.WriteString(userinfoMarker)
			kept = j + at + 1
		}
		i = end
	}
	if kept == 0 {
		return s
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

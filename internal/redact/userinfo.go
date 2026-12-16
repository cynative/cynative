package redact

import (
	"regexp"
	"strings"
)

// userinfoMarker replaces a URL's userinfo and its @. With no bracket, it still parses as userinfo.
const userinfoMarker = "redacted-userinfo@"

var (
	// A semicolon can also be data in a path or cursor. Only split between assignments.
	assignmentList = regexp.MustCompile(`(?:^|\s)(?:[a-zA-Z_]\w*=[^\s;"'\\]*;)+[a-zA-Z_]\w*=`)
	specialScheme  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9+.-])(?:https?|wss?|ftp|file):$`)
	schemeSuffix   = regexp.MustCompile(`(?:^|[^a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*:$`)
	// A wrapper that left percent signs intact is indistinguishable from
	// a port followed by a path containing an address. Withhold either.
	deepAuthority      = regexp.MustCompile(`(?i)%(?:25)+3a(?:%(?:25)*2f|/){2}[^\s?#@]*(?:%(?:25)*40|@)`)
	ambiguousAuthority = regexp.MustCompile(
		`(?i)%3a(?:%2f|/){2}[^/\s?#@]+%3a[^/\s?#@]*(?:%2f|%3f|%23|%20|%5c|%22)[^/\s?#@]*(?:%40|@)`,
	)
)

// userinfo masks the userinfo of each URL in s: through the last @ of the authority that follows a
// run of slashes holding "//" or following a special scheme's colon.
func userinfo(s string) string {
	if strings.Contains(s, "%") && (ambiguousAuthority.MatchString(s) || deepAuthority.MatchString(s)) {
		return unparsed
	}
	if strings.Contains(s, "@") {
		s = maskUserinfo(s, s, nil)
	}
	if strings.Contains(s, "%40") || strings.Contains(s, "@") && strings.Contains(s, "%") {
		// Keep source offsets intact and split before decoding %3B.
		input := s
		if strings.Contains(s, ";") {
			input = assignmentList.ReplaceAllStringFunc(s, func(v string) string {
				return strings.ReplaceAll(v, ";", " ")
			})
		}
		view, starts := normalizeEscapes(input, "", false)
		s = maskUserinfo(s, view, append(starts, len(s)))
	}
	return s
}

func maskUserinfo(raw, s string, starts []int) string {
	out := edits{source: raw}
	for i := 0; i < len(s); {
		if s[i] != '/' && s[i] != '\\' {
			i++

			continue
		}
		j := len(s) - len(strings.TrimLeft(s[i:], "/\\"))
		end := j
		// A URL parser drops tab, CR and LF, so they do not end an authority.
		for end < len(s) && strings.IndexByte("/?#\\ \"<>`", s[end]) < 0 {
			end++
		}
		at := strings.LastIndexByte(s[j:end], '@')
		if at >= 0 && userinfoMatch(raw, s, starts, i, j, at) {
			out.replace(sourceOffset(starts, j), sourceOffset(starts, j+at+1), userinfoMarker)
		}
		i = end
	}
	return out.result()
}

const urlBoundary = "( \t\n\r\"'<"

// A scheme can introduce a nested URL. A scheme-relative reference needs
// a word boundary or an assignment before its slashes.
func startsURL(before, slashes string) bool {
	pair := strings.Contains(slashes, "//")
	if strings.HasSuffix(before, ":") {
		scheme := before[strings.LastIndexAny(before, "/\\?#")+1:]
		return pair && schemeSuffix.MatchString(scheme) || specialScheme.MatchString(scheme)
	}
	return pair && (before == "" || strings.IndexByte(urlBoundary+"[=\x60", before[len(before)-1]) >= 0)
}

// Bound the scheme search at the preceding slash. Decoding a cursor can
// manufacture both ":" and "//", so a nested URL needs a scheme name.
func userinfoMatch(raw, view string, starts []int, i, j, at int) bool {
	if starts == nil {
		return startsURL(view[:i], view[i:j])
	}
	prev := strings.LastIndexAny(view[:i], "/\\?#")
	prefix := view[prev+1 : i]
	if !strings.Contains(view[i:j], "//") && !specialScheme.MatchString(prefix) {
		return false
	}
	password := strings.Contains(view[j:j+at], ":")
	if !password && !strings.Contains(raw[starts[i]:starts[j]], "%") {
		return false
	}
	if schemeSuffix.MatchString(prefix) {
		return true
	}
	if !password && i > 0 && strings.IndexByte(urlBoundary, view[i-1]) < 0 {
		return false
	}
	// A delimiter decoded from a cursor cannot start a new word. Only
	// literal separators occupy a single byte in the original text.
	for k := prev + 1; k < i; k++ {
		if starts[k+1] == starts[k]+1 && strings.IndexByte(urlBoundary, view[k]) >= 0 {
			return true
		}
	}
	return prev < 0
}

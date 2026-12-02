// Package redact replaces secret-shaped content in HTTP responses with
// type-labeled [REDACTED:<type>] placeholders before they reach the model.
// It is a pure stdlib leaf: it imports only the standard library, so nothing it
// depends on can create an import cycle.
package redact

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Redactor replaces secret-shaped content with [REDACTED:<type>] placeholders.
// Build one with New; it holds compiled regexes and is safe for concurrent use
// (Redact/RedactHeader/RedactTrailer/RedactPreservingLocation only read them).
type Redactor struct {
	rules      []rule
	headerDeny map[string]struct{}
	locDump    *regexp.Regexp
	locJSON    *regexp.Regexp
	// marks is a run of placeholders, which the encoded pass aligns on.
	marks *regexp.Regexp
	// rounds bounds how many rounds Redact runs, counting the one that changes
	// nothing.
	rounds int
	mcp    bool
}

// New builds a Redactor with the production rule set and header denylist.
func New() *Redactor {
	return &Redactor{
		rules:      append(contentRules(), credentialRules()...),
		headerDeny: denylistedHeaders(),
		// Location header in the two serialized forms cynative produces: an
		// httputil.DumpResponse line ("Location: <url>") and a JSON-marshaled
		// http.Header field ("Location":["<url>"]). The value is captured so it can
		// be preserved across redaction (see RedactPreservingLocation). It must look
		// like a redirect target — absolute (https?://), scheme-relative (//host) or
		// root-relative (/path) — and is bounded to a single non-whitespace token, so
		// a bare secret on a coincidental "Location:" line (or trailing junk after the
		// URL) is still redacted rather than preserved.
		locDump: regexp.MustCompile(`(?im)^(location:[ \t]*)((?:https?://|//|/)\S*)`),
		locJSON: regexp.MustCompile(`(?i)("location"\s*:\s*\[\s*")((?:https?://|//|/)[^"]*)(")`),
		marks:   regexp.MustCompile(`(?:\[REDACTED:[a-z0-9-]+\])+`),
		rounds:  maxRounds,
	}
}

// maxNesting bounds how many levels of JSON-encoded strings Redact reads into.
const maxNesting = 4

// maxRounds bounds the rounds Redact runs before it gives up on content.
const maxRounds = 8

// Redact replaces every secret-shaped substring in s with its type placeholder.
// A rule can rewrite text another rule reads, so one round over the output can
// find what an earlier round missed (#436). Redact runs rounds until one changes
// nothing and returns that output, which a second Redact therefore leaves as it
// is. If no round within the bound changes nothing, the whole content becomes
// one placeholder.
func (r *Redactor) Redact(s string) string {
	for range r.rounds {
		t := r.redact(s, maxNesting)
		if t == s {
			return s
		}
		s = t
	}

	return placeholder("unstable")
}

// redact runs the rules over s and the decoded content of its JSON strings,
// depth levels deep.
func (r *Redactor) redact(s string, depth int) string {
	// In MCP mode a URL can mix literal query bytes with JSON escapes. Scrub
	// the decoded URL first so a raw pass cannot leave the rest of its query.
	if r.mcp && depth > 0 {
		return r.apply(r.encoded(s, depth-1))
	}
	s = r.apply(s)
	if depth > 0 {
		s = r.encoded(s, depth-1)
	}

	return s
}

// apply runs every rule over s.
func (r *Redactor) apply(s string) string {
	for _, ru := range r.rules {
		if !gated(s, ru.keywords) {
			continue
		}
		s = ru.apply(s)
	}

	return s
}

// apply runs one rule over s.
func (ru rule) apply(s string) string {
	if ru.fn != nil {
		return ru.fn(s)
	}

	return ru.re.ReplaceAllString(s, ru.repl)
}

// RedactPreservingLocation redacts s like Redact but leaves redirect Location
// URLs intact, mirroring RedactHeader's Location exemption so signed GitHub/S3
// download redirects survive backstop redaction and stay followable.
// It is for tool-result content at the sandbox and
// model-egress boundaries; on content with no Location it equals Redact. Content
// that already holds the sentinel delimiter could steer a restored URL to another
// place, so it is redacted like any other content, Location included.
// In MCP mode this method applies full Redact.
func (r *Redactor) RedactPreservingLocation(s string) string {
	if r.mcp || strings.ContainsRune(s, sentinelDelim) {
		return r.Redact(s)
	}

	var saved []string

	stash := func(prefix, value, suffix string) string {
		saved = append(saved, value)

		return prefix + locationSentinel(len(saved)-1) + suffix
	}

	s = r.locDump.ReplaceAllStringFunc(s, func(m string) string {
		g := r.locDump.FindStringSubmatch(m)

		return stash(g[1], g[2], "")
	})
	s = r.locJSON.ReplaceAllStringFunc(s, func(m string) string {
		g := r.locJSON.FindStringSubmatch(m)

		return stash(g[1], g[2], g[3])
	})

	s = r.Redact(s)

	for i, url := range saved {
		s = strings.Replace(s, locationSentinel(i), url, 1)
	}

	return s
}

// sentinelDelim delimits a location sentinel: U+E000, a private-use character
// that is valid inside a JSON string, so the structural JSON pass can still read
// a body whose Location was stashed.
const sentinelDelim = '\ue000'

// locationSentinel is a placeholder carrying no rule keyword or secret-shaped
// content, so a stashed Location URL passes through Redact untouched and is
// restored verbatim.
func locationSentinel(i int) string {
	return string(sentinelDelim) + "cynative-loc-" + strconv.Itoa(i) + string(sentinelDelim)
}

// RedactHeader rewrites h in place. Denylisted values become [REDACTED:header].
// The CLI preserves Location for redirect-following. MCP redacts it like other
// header values, using Redact.
func (r *Redactor) RedactHeader(h http.Header) {
	r.redactFields(h, !r.mcp)
}

// RedactTrailer rewrites trailer fields in place like RedactHeader but WITHOUT
// the Location exemption: a Location trailer cannot be used for redirect-following,
// so a signed URL or token in it must be redacted, not preserved.
func (r *Redactor) RedactTrailer(h http.Header) {
	r.redactFields(h, false)
}

// redactFields is the shared field-redaction loop; exemptLocation controls the
// header-only Location carve-out.
func (r *Redactor) redactFields(h http.Header, exemptLocation bool) {
	for name, vals := range h {
		canon := http.CanonicalHeaderKey(name)
		if exemptLocation && canon == "Location" {
			continue
		}
		// Normalize '_' to '-' for the denylist lookup: a Rack-style backend folds an
		// underscore credential header (e.g. Private_Token) onto the hyphenated name,
		// matching the request-side rejection — so its response form must blank too.
		// Re-canonicalize after the swap so the '-' separators title-case to the
		// canonical denylist keys (Private_token -> Private-token -> Private-Token).
		if _, deny := r.headerDeny[http.CanonicalHeaderKey(strings.ReplaceAll(canon, "_", "-"))]; deny {
			for i := range vals {
				vals[i] = "[REDACTED:header]"
			}

			continue
		}
		for i := range vals {
			vals[i] = r.Redact(vals[i])
		}
	}
}

// gated reports whether any pre-gate keyword is present (or there are none).
func gated(s string, keywords []string) bool {
	if len(keywords) == 0 {
		return true
	}
	for _, k := range keywords {
		if strings.Contains(s, k) {
			return true
		}
	}

	return false
}

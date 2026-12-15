// Package redact replaces secret-shaped content in HTTP responses with
// type-labeled [REDACTED:<type>] placeholders before they reach the model.
// It is a pure stdlib leaf: it imports only the standard library, so nothing it
// depends on can create an import cycle.
package redact

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Redactor replaces secret-shaped content with [REDACTED:<type>] placeholders.
// Build one with New. Its compiled regexes are safe for concurrent use.
type Redactor struct {
	rules []rule
	// marks is a run of placeholders, which the encoded pass aligns on.
	marks *regexp.Regexp
	// rounds bounds how many rounds Redact runs, counting the one that changes
	// nothing.
	rounds int
	mcp    bool
}

// New builds a Redactor with the production rule set.
func New() *Redactor {
	return &Redactor{
		rules:  ruleSet(),
		marks:  regexp.MustCompile(`(?:\[REDACTED:[a-z0-9-]+\]|redacted-userinfo@)+`),
		rounds: maxRounds,
	}
}

// ruleSet returns the production rules in order, with extra after the userinfo rule.
func ruleSet(extra ...rule) []rule {
	return slices.Concat([]rule{{keywords: []string{"@"}, fn: userinfo}}, extra, contentRules(), credentialRules())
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

// RedactHeader rewrites headers or trailers in place. Denylisted values become
// [REDACTED:header]. All other values pass through Redact.
func (r *Redactor) RedactHeader(h http.Header) {
	r.redactFields(h)
}

func (r *Redactor) redactFields(h http.Header) {
	for name, vals := range h {
		canon := http.CanonicalHeaderKey(name)
		// Normalize '_' to '-' for the denylist lookup: a Rack-style backend folds an
		// underscore credential header (e.g. Private_Token) onto the hyphenated name,
		// matching the request-side rejection. Mask the response form as well.
		if _, deny := IsCredentialHeader(canon); deny {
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

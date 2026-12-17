// Package redact masks credentials before untrusted consumers see them.
// Parsers own the structure. Text rules see decoded string leaves and prose.
package redact

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Redactor is immutable and safe to share across calls.
type Redactor struct {
	signed   func(string) bool
	wholeURL bool
}

// New builds the default redactor.
func New() *Redactor { return &Redactor{} }

const (
	jsonFormat   = "json"
	yamlFormat   = "yaml"
	xmlFormat    = "xml"
	maxNesting   = 4 // Encoded documents within strings.
	maxDepth     = 128
	maxNodes     = 1 << 18
	maxYAMLBytes = 1 << 20
)

// scan owns the work limits for one input, including its embedded documents.
// A failed limit withholds the input. Never return a partially walked tree.
type scan struct {
	*Redactor

	remaining, nodes   int
	failed, structured bool
}

func (s *scan) visit(depth int) bool {
	s.nodes++
	if depth > maxDepth || s.nodes > maxNodes {
		s.failed = true
	}
	return !s.failed
}

// Redact accepts a complete document, a string containing documents, or prose.
func (r *Redactor) Redact(text string) string {
	return r.RedactUnit(text, false)
}

// RedactUnit sanitizes one input before callers add labels, fences or a
// truncation notice that could change which parser sees it.
func (r *Redactor) RedactUnit(text string, cut bool) string {
	return r.RedactBody(text, "", cut).Text
}

// Body distinguishes a complete document from text that can be clipped.
type Body struct {
	Text       string
	Structured bool
	Withheld   bool
}

// RedactBody applies the declared parser when available. A cut structured unit
// can be missing the name that would make an earlier value sensitive.
func (r *Redactor) RedactBody(text, contentType string, cut bool) Body {
	if text == "" {
		return Body{}
	}
	kind := format(contentType)
	out := r.sanitize(text, kind, cut)
	// A rewrite in ambiguous prose can create a different parse. Require
	// one stable rendering. Never iterate over successively edited text.
	if !out.Withheld && out.Text != text && r.sanitize(out.Text, kind, false).Text != out.Text {
		return Body{Text: unparsed, Structured: true, Withheld: true}
	}
	return out
}

func (r *Redactor) sanitize(text, kind string, cut bool) Body {
	const workFactor = 2
	s := &scan{Redactor: r, remaining: workFactor * len(text), structured: kind != ""}
	out := s.unit(text, kind, maxNesting, cut)
	if s.failed || out == unparsed || out == placeholder("incomplete-json") || hasToken(out) {
		return Body{Text: unparsed, Structured: true, Withheld: true}
	}
	return Body{Text: out, Structured: s.structured}
}

func format(contentType string) string {
	media, _, _ := strings.Cut(contentType, ";")
	media = strings.ToLower(strings.TrimSpace(media))
	switch media {
	case "application/vnd.github.raw+json":
		return ""
	case "application/json", "application/x-ndjson", "application/ndjson":
		return jsonFormat
	case "application/xml", "text/xml":
		return xmlFormat
	case "application/x-yaml", "application/yaml", "text/yaml":
		return yamlFormat
	}
	for _, kind := range []string{jsonFormat, xmlFormat, yamlFormat} {
		if strings.HasSuffix(media, "+"+kind) {
			return kind
		}
	}
	return ""
}

func (s *scan) unit(text, kind string, depth int, cut bool) string {
	trim := strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	jsonStart := trim != "" && strings.ContainsAny(trim[:1], `[{"`)
	if cut && (kind != "" || jsonStart || strings.HasPrefix(trim, "<")) {
		return unparsed
	}
	switch kind {
	case jsonFormat:
		return s.jsonDocument(text, depth)
	case xmlFormat:
		return s.xml(text, depth, true)
	case yamlFormat:
		return s.yaml(text, depth, true, cut)
	}
	if trim == "" || s.failed {
		return text
	}
	if jsonStart && json.Valid([]byte(text)) {
		s.structured = s.structured || depth == maxNesting
		return s.jsonDocument(text, depth)
	}
	if trim[0] == '<' {
		return s.xml(text, depth, false)
	}
	if strings.HasPrefix(trim, "HTTP/") {
		// Apply the same document policy to a body after the formatter
		// adds the status line and headers. Keep the wire separators.
		const boundary = "\r\n\r\n"
		if h, b, ok := strings.Cut(text, boundary); ok && depth > 0 {
			return s.text(h, depth) + boundary + s.unit(b, "", depth-1, cut)
		}
	} else if yamlCandidate(text) {
		return s.yaml(text, depth, false, cut)
	}
	return s.fallback(text, depth, false)
}

// leaf recurses only into possible documents. Ordinary strings and cursors
// pay for the token rules alone, even at the nesting limit.
func (s *scan) leaf(v string, depth int) string {
	// A standalone option can contain punctuation that would split a shell word.
	name, _, joined := strings.Cut(v, "=")
	if joined && credentialFlag(name, joined) && !strings.ContainsAny(v, "\r\n") {
		return name + "=" + fieldMask
	}
	if knownMask(v) || !strings.ContainsAny(v, `[{<"`) && !strings.Contains(v, "```") && !yamlCandidate(v) {
		return s.flat(v)
	}
	if depth == 0 {
		return unparsed
	}
	return s.unit(v, "", depth-1, false)
}

// RedactHeader rewrites headers or trailers in place, masking every value
// of a credential header, including duplicate and underscore spellings.
func (r *Redactor) RedactHeader(h http.Header) {
	for name, vals := range h {
		_, deny := IsCredentialHeader(name)
		for i, v := range vals {
			if deny {
				vals[i] = headerMask
			} else {
				vals[i] = r.Redact(v)
			}
		}
	}
}

// edits replaces disjoint spans in order and preserves every byte between them.
type edits struct {
	source string
	kept   int
	buf    strings.Builder
}

func (e *edits) replace(start, end int, replacement string) {
	e.buf.WriteString(e.source[e.kept:start])
	e.buf.WriteString(replacement)
	e.kept = end
}

func (e *edits) result() string {
	if e.kept == 0 {
		return e.source
	}
	e.buf.WriteString(e.source[e.kept:])
	return e.buf.String()
}

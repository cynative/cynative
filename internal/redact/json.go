package redact

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"unicode"
)

// Keep the ordered members of a single JSON value. Maps lose duplicates,
// and decoding through float64 changes large IDs. Only changed string tokens
// are written back. Numbers, whitespace and untouched escapes stay in place.
type value struct {
	key, text            string
	start, end, keyStart int
	kind                 json.Delim
	children             []*value
}

func (s *scan) read(dec *json.Decoder, depth int) (*value, error) {
	if !s.visit(depth) {
		return nil, errLimit
	}
	start := int(dec.InputOffset())
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	v := &value{start: start, end: int(dec.InputOffset())}
	switch t := tok.(type) {
	case string:
		v.kind, v.text = '"', t
	case json.Delim:
		v.kind = t
		for dec.More() {
			var key string
			keyStart := int(dec.InputOffset())
			if t == '{' {
				name, e := dec.Token()
				if e != nil {
					return nil, e
				}
				// Decoder.Token requires a string at a member name.
				key, _ = name.(string)
			}
			child, e := s.read(dec, depth+1)
			if e != nil {
				return nil, e
			}
			child.key = key
			child.keyStart = keyStart
			v.children = append(v.children, child)
		}
		_, err = dec.Token()
		v.end = int(dec.InputOffset())
	}
	return v, err
}

var errLimit = errors.New("redaction limit reached")

// jsonDocument also accepts newline-delimited JSON. A declared JSON stream
// must parse through EOF. Garbage after a valid prefix invalidates the unit.
func (s *scan) jsonDocument(text string, depth int) string {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	out := edits{source: text}
	for {
		v, err := s.read(dec, 0)
		if err != nil {
			return unparsed
		}
		s.walk(&out, v, depth, "")
		if strings.TrimLeft(text[v.end:], " \t\r\n") == "" {
			break
		}
	}
	return out.result()
}

// edits replaces disjoint complete tokens in source order.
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

func encodeString(v string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	// A string written to an in-memory buffer always encodes.
	_ = enc.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

func (e *edits) stringToken(v *value, clean string) {
	if v.text != clean {
		start := v.start + strings.IndexByte(e.source[v.start:v.end], '"')
		e.replace(start, v.end, encodeString(clean))
	}
}

// The original spelling can have a match beginning inside a Unicode
// escape. Withhold an ambiguous string rather than cutting a token in half.
func (s *scan) jsonString(raw, v string, depth int) string {
	// Escaped whitespace can split a single signed URL into multiple prose
	// fragments. Resolve the whole decoded URL before placing any markers.
	if s.signed != nil && (strings.Contains(raw, `\u0020`) || strings.ContainsAny(v, "\t\r\n")) {
		if cut, root := signedURLCut(v, s.signed); cut >= 0 {
			return s.leaf(v[:cut]+root+signedLocationMarker, depth)
		}
	}
	clean := s.leaf(v, depth)
	if strings.Contains(raw, `\`) && clean == v && s.tokens(raw) != raw {
		return unparsed
	}
	return clean
}

func (s *scan) walk(out *edits, v *value, depth int, mask string) {
	switch v.kind {
	case '"':
		if strings.EqualFold(v.key, "url") && malformedHTTP(v.text) ||
			strings.EqualFold(v.key, "code") && hasScriptCredentials(v.text) {
			mask = unparsed
		} else if mask != headerMask && mask != fieldMask {
			mask = s.jsonString(out.source[v.start:v.end], v.text, depth)
		}
		out.stringToken(v, mask)
	case '{':
		s.object(out, v.children, depth, mask)
	case '[':
		s.array(out, v.children, depth, mask)
	}
}

// A rejected request can reach the audit log before the transport parses
// its URL. A broken authority may be a password cut short before the @.
func malformedHTTP(raw string) bool {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(raw), ":")
	if !strings.EqualFold(scheme, "https") && !strings.EqualFold(scheme, "http") {
		return false
	}
	authority, _, _ := strings.Cut(strings.TrimLeft(rest, "/"), "/")
	if !strings.ContainsAny(authority, ":@") {
		return false
	}
	u, err := url.Parse(raw)
	return err != nil || u.Hostname() == ""
}

const (
	headerMap      = "headers"
	headerEntry    = "entry"
	ambiguous      = "duplicate headers"
	duplicateEntry = "duplicate entry"
)

// Inspect names before changing any value. A later or duplicate name can
// make every value in the same object sensitive, in either member order.
type objectPolicy struct {
	context string
	named   bool
	headers int
	key     string
	counts  map[string]int
}

func (s *scan) object(out *edits, fields []*value, depth int, context string) {
	p := objectPolicy{context: context}
	if context == headerEntry || context == headerMap {
		p.counts = make(map[string]int, len(fields))
	}
	for _, f := range fields {
		p.named = p.named || pairName(f.key, f.text)
		if strings.EqualFold(f.key, headerMap) {
			p.headers++
		}
		if p.counts != nil {
			p.counts[foldKey(f.key)]++
			if strings.EqualFold(f.key, "key") || strings.EqualFold(f.key, "name") {
				p.key = f.text
			}
		}
	}
	for _, f := range fields {
		out.stringToken(&value{start: f.keyStart, end: f.start, text: f.key}, s.inline(f.key))
		s.walk(out, f, depth, p.mask(f.key))
	}
}

func (p objectPolicy) mask(key string) string {
	isValue := strings.EqualFold(key, "value")
	switch {
	case strings.EqualFold(key, headerMap):
		if p.headers != 1 {
			return ambiguous
		}
		return headerMap
	case p.context == ambiguous, p.context == duplicateEntry && isValue,
		p.context == headerMap && (p.counts[foldKey(key)] != 1 || credential(key)):
		return headerMask
	case p.context == headerEntry && isValue:
		if p.key == "" || credential(p.key) || p.counts["KEY"]+p.counts["NAME"] != 1 || p.counts["VALUE"] != 1 {
			return headerMask
		}
	case credential(key), isValue && (p.named || p.context == fieldMask):
		return fieldMask
	}
	return ""
}

func (s *scan) array(out *edits, items []*value, depth int, mask string) {
	var shell, command, take, header bool
	for _, v := range items {
		if v.kind != '"' {
			ctx := mask
			switch mask {
			case headerMap:
				ctx = headerEntry
			case ambiguous:
				ctx = duplicateEntry
			}
			s.walk(out, v, depth, ctx)
			shell, command, take, header = false, false, false, false
			continue
		}
		w := v.text
		name, _, joined := strings.Cut(w, "=")
		sensitive := credentialFlag(name, joined)
		switch {
		case mask == headerMask, mask == ambiguous, header && credentialArgument(w):
			out.stringToken(v, headerMask)
		case mask == fieldMask, take:
			if !knownMask(w) {
				out.stringToken(v, fieldMask)
			}
		case sensitive && joined:
			out.stringToken(v, name+"="+fieldMask)
		case command && strings.Contains(w, "--"):
			out.stringToken(v, s.command(w, depth))
		default:
			s.walk(out, v, depth, "")
		}
		header = w == "-H" || w == "--header"
		take = sensitive && !joined
		shell = shell || shellName.MatchString(w)
		command = command || shell && commandOption.MatchString(w)
	}
}

// foldKey maps s to one spelling per [strings.EqualFold] class: each rune becomes the least rune of
// its [unicode.SimpleFold] orbit, and each invalid byte becomes U+FFFD, as EqualFold decodes it.
func foldKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}

	return b.String()
}

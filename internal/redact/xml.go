package redact

import (
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
)

type xmlScan struct {
	*scan

	out                  strings.Builder
	stack                []xml.Name
	roots, hidden, depth int
	changed              bool
}

// RawToken preserves namespace prefixes. Match the stack explicitly and
// suppress everything inside sensitive elements, including nested CDATA.
func (s *scan) xml(text string, depth int, declared bool) string {
	d := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	x := xmlScan{scan: s, depth: depth}
	for {
		tok, err := d.RawToken()
		if errors.Is(err, io.EOF) && len(x.stack) == 0 && x.roots == 1 {
			s.structured = s.structured || depth == maxNesting
			if x.changed {
				return x.out.String()
			}
			return text
		}
		if err != nil || !s.visit(len(x.stack)) || !x.consume(tok) {
			if declared {
				return unparsed
			}
			return s.fallback(text, depth, xmlCredential.MatchString(text))
		}
	}
}

func (x *xmlScan) consume(tok xml.Token) bool {
	switch t := tok.(type) {
	case xml.StartElement:
		if len(x.stack) == 0 {
			x.roots++
		}
		x.stack = append(x.stack, t.Name)
		if x.hidden == 0 {
			x.start(t)
		}
	case xml.EndElement:
		n := len(x.stack)
		if n == 0 || x.stack[n-1] != t.Name {
			return false
		}
		if n == x.hidden {
			x.hidden = 0
		}
		if x.hidden == 0 {
			x.out.WriteString("</" + xmlName(t.Name) + ">")
		}
		x.stack = x.stack[:n-1]
	case xml.CharData:
		if len(x.stack) == 0 && strings.TrimSpace(string(t)) != "" {
			return false
		}
		if x.hidden == 0 {
			clean := x.leaf(string(t), x.depth)
			x.changed = x.changed || clean != string(t)
			escapeXML(&x.out, clean)
		}
	case xml.ProcInst:
		// An ordinary XML declaration alone does not require a rewrite.
		x.changed = x.changed || t.Target != "xml" || x.flat(string(t.Inst)) != string(t.Inst)
	default:
		// Do not publish comments or directives from a rewritten document.
		x.changed = true
	}
	return true
}

func (x *xmlScan) start(t xml.StartElement) {
	x.out.WriteString("<" + xmlName(t.Name))
	for _, a := range t.Attr {
		clean := fieldMask
		// Changing a namespace URI changes the identity of every name using it.
		namespace := a.Name.Space == "xmlns" || a.Name == (xml.Name{Local: "xmlns"})
		if namespace || !credential(a.Name.Local) {
			clean = x.leaf(a.Value, x.depth)
		}
		if namespace && clean != a.Value {
			x.failed = true
		}
		x.changed = x.changed || clean != a.Value
		x.out.WriteString(" " + xmlName(a.Name) + `="`)
		escapeXML(&x.out, clean)
		x.out.WriteByte('"')
	}
	x.out.WriteByte('>')
	if credential(t.Name.Local) {
		x.hidden = len(x.stack)
		x.out.WriteString(fieldMask)
		x.changed = true
	}
}

func xmlName(n xml.Name) string {
	if n.Space != "" {
		return n.Space + ":" + n.Local
	}
	return n.Local
}

func escapeXML(out *strings.Builder, text string) {
	// A strings.Builder write cannot fail.
	_ = xml.EscapeText(out, []byte(text))
}

var xmlCredential = regexp.MustCompile(`(?i)(?:<|\s)(?:[\w.-]+:)?(?:` + keyEnd + `)(?:[\s=>/]|$)`)

package redact

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// NewMCP builds a Redactor that scrubs query and fragment data on the registered
// signed download hosts. isSignedHost receives a normalized DNS hostname.
func NewMCP(isSignedHost func(string) bool) *Redactor {
	r := New()
	r.mcp = true
	r.marks = regexp.MustCompile(`(?:\[(?:REDACTED:[a-z0-9-]+|redacted Location data)\]|redacted-userinfo@)+`)
	signedJSON := rule{fn: func(s string) string { return redactSignedJSONURLs(s, isSignedHost) }}
	signed := rule{fn: func(s string) string { return redactSignedLocation(s, isSignedHost) }}
	r.rules = ruleSet(signedJSON, signed)

	return r
}

const signedLocationMarker = " [redacted Location data]"

// redactSignedJSONURLs cuts the query and fragment from signed URLs in the whole
// input or in individual JSON strings. The text scan stops at a space, which
// [url.Parse] accepts in a path or query.
func redactSignedJSONURLs(s string, isSignedHost func(string) bool) string {
	if cut, root := signedURLCut(s, isSignedHost); cut >= 0 {
		return s[:cut] + root + signedLocationMarker
	}

	var spans []span

	jsonStarts(s, `{["`, func(start int) (int, bool) {
		dec := json.NewDecoder(strings.NewReader(s[start:]))
		dec.UseNumber()
		for {
			before := start + int(dec.InputOffset())
			tok, err := dec.Token()
			if err != nil {
				next := skipToken(s, before)

				return next, next < 0
			}
			if _, ok := tok.(string); !ok {
				continue
			}
			q := before + strings.IndexByte(s[before:], '"') + 1
			end := start + int(dec.InputOffset()) - 1
			d, raw := decodeJSONString(s[q:end])
			if cut, root := signedURLCut(d, isSignedHost); cut >= 0 {
				spans = append(spans, span{q + raw[cut], end, escapeJSON(root + signedLocationMarker)})
			}
		}
	})

	return applySpans(s, spans)
}

// signedURLCut is signedLocationCut for a whole string that [url.Parse] reads.
func signedURLCut(u string, isSignedHost func(string) bool) (int, string) {
	cut := strings.IndexAny(u, "?#")
	if cut < 0 {
		return -1, ""
	}
	parsed, err := url.Parse(u)
	if err != nil || !isSignedHost(strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")) {
		return -1, ""
	}
	if parsed.Path == "" {
		return cut, "/"
	}

	return cut, ""
}

func redactSignedLocation(s string, isSignedHost func(string) bool) string {
	if !strings.ContainsAny(s, "%?#") {
		return s
	}

	var out strings.Builder
	start, kept := 0, 0
	for end := range len(s) + 1 {
		if end < len(s) && !signedLocationStop(s[end]) {
			continue
		}
		if cut, root := signedLocationCut(s[start:end], isSignedHost); cut >= 0 {
			out.WriteString(s[kept : start+cut])
			out.WriteString(root + signedLocationMarker)
			kept = end
			if end < len(s) && s[end] == '"' {
				// An odd run ends with the backslash that escapes the quote.
				part := s[start:end]
				backslashes := len(part) - len(strings.TrimRight(part, `\`))
				kept -= backslashes & 1
			}
		}
		start = end + 1
	}
	if kept == 0 {
		return s
	}
	out.WriteString(s[kept:])

	return out.String()
}

// signedLocationStop bounds a URL in the original bytes, before percent
// decoding. Each boundary starts a fresh host search.
func signedLocationStop(c byte) bool {
	return c <= ' ' || c == '"' || c == '<' || c == '>' || c == '\x7f'
}

// signedLocationCut returns the source offset of the first decoded query or
// fragment delimiter after a signed host, or -1 when there is no match, and "/"
// when the URL has no path, so the marker does not land in the authority.
func signedLocationCut(s string, isSignedHost func(string) bool) (int, string) {
	normalized := s
	var starts []int
	if strings.Contains(s, "%") {
		normalized, starts = normalizePercentEscapes(s)
	} else if !strings.ContainsAny(s, "?#") {
		// Without escapes or a literal delimiter, there is nothing to cut.
		return -1, ""
	}

	hostEnd := signedHostEnd(normalized, isSignedHost)
	if hostEnd < 0 {
		return -1, ""
	}
	suffix := strings.IndexAny(normalized[hostEnd:], "?#")
	if suffix < 0 {
		return -1, ""
	}
	cut := hostEnd + suffix
	root := ""
	if port := strings.TrimLeft(strings.TrimPrefix(normalized[hostEnd:cut], ":"), "0123456789"); port == "" {
		root = "/"
	}
	if starts != nil {
		return starts[cut], root
	}

	return cut, root
}

// normalizePercentEscapes reduces each %HH at the top of the stack as soon as it
// forms. Every source byte is pushed once and each reduction removes two stack
// entries, even when decoded bytes assemble another escape. The source spans
// partition s in order, so each start and the next (or len(s)) define one span.
func normalizePercentEscapes(s string) (string, []int) {
	const (
		escapeWidth   = 3
		bitsPerNibble = 4
	)
	data := make([]byte, 0, len(s))
	starts := make([]int, 0, len(s))
	for i := range len(s) {
		data = append(data, s[i])
		starts = append(starts, i)
		for len(data) >= escapeWidth {
			at := len(data) - escapeWidth
			if data[at] != '%' {
				break
			}
			high, highOK := hexNibble(data[at+1])
			low, lowOK := hexNibble(data[at+2])
			if !highOK || !lowOK {
				break
			}
			data[at] = high<<bitsPerNibble | low
			data = data[:at+1]
			starts = starts[:at+1]
		}
	}

	return string(data), starts
}

func hexNibble(c byte) (byte, bool) {
	const firstHexLetterValue = 10
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + firstHexLetterValue, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + firstHexLetterValue, true
	default:
		return 0, false
	}
}

// signedHostEnd returns the end of the first matching run. A delimiter after
// any later matching run also follows this one.
func signedHostEnd(s string, isSignedHost func(string) bool) int {
	for at := 0; at < len(s); {
		if !hostRunByte(s[at]) {
			at++
			continue
		}
		start := at
		for at < len(s) && hostRunByte(s[at]) {
			at++
		}
		if isSignedHost(strings.TrimSuffix(strings.ToLower(s[start:at]), ".")) {
			return at
		}
	}

	return -1
}

func hostRunByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
		'0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

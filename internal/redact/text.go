package redact

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// A Markdown guide can contain several valid examples while being neither
// valid YAML nor XML itself. Process each fenced block as a separate input.
var (
	// The leftmost match decides whether a fence begins an example or
	// belongs to a multiline credential. Only a fence sets group one.
	codeBlock = regexp.MustCompile("(?ms:^```[a-zA-Z0-9_+.-]*[ \\t]*\\r?\\n(.*?)^```[ \\t]*\\r?$)|" +
		pemPattern + "|" + xmlField.String() + "|" + quotedPair.String())
	blockLabel = regexp.MustCompile(`(?m)^[ \t-]*["']?([\w.-]+)["']?[ \t]*[:=]\s*\z`)
)

// Limit the check to a flat header map or list. A quoted brace or bracket
// cannot close the literal. For ambiguous syntax retain the whole-script check.
const scriptString = `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`

var scriptHeaders = regexp.MustCompile(`(?i)\bheaders["']?\s*:\s*(\{(?:` + scriptString +
	`|[^{}'"/\x60])*\}|\[(?:` + scriptString + `|[^\[\]'"/\x60])*\]|[\[{])`)

func hasScriptCredentials(code string) bool {
	for _, match := range scriptHeaders.FindAllStringSubmatch(code, -1) {
		if len(match[1]) == 1 {
			return mentionsCredentialHeader(code)
		}
		if mentionsCredentialHeader(match[1]) {
			return true
		}
	}
	return false
}

func mentionsCredentialHeader(text string) bool {
	folded := strings.ToLower(strings.ReplaceAll(text, "_", "-"))
	for _, h := range credentialHeaderNames {
		if strings.Contains(folded, strings.ToLower(h)) {
			return true
		}
	}
	return false
}

func (s *scan) fallback(text string, depth int, risky bool) string {
	var blocks [][]int
	if depth > 0 && strings.Contains(text, "```") {
		blocks = codeBlock.FindAllStringSubmatchIndex(text, -1)
	}
	var out strings.Builder
	kept := 0
	for _, block := range blocks {
		prefix, span := text[kept:block[0]], text[block[0]:block[1]]
		if block[2] < 0 && !strings.Contains(span, "\n```") {
			continue
		}
		out.WriteString(s.unit(prefix, "", depth-1, false))
		if block[2] < 0 {
			out.WriteString(s.inline(span))
		} else {
			body := text[block[2]:block[3]]
			if label := blockLabel.FindStringSubmatch(prefix); label != nil &&
				(yamlCredential(label[1]) || strings.EqualFold(label[1], "value")) {
				body = fieldMask + "\n"
			}
			out.WriteString(text[block[0]:block[2]])
			out.WriteString(s.unit(body, "", depth-1, false))
			out.WriteString(text[block[3]:block[1]])
		}
		kept = block[1]
	}
	if kept > 0 {
		out.WriteString(s.unit(text[kept:], "", depth-1, false))
		return out.String()
	}
	if risky {
		return unparsed
	}
	return s.text(text, depth)
}

// text protects a complete embedded value as a unit. A token rule in
// surrounding prose cannot consume the closing quote of a JSON member.
func (s *scan) text(text string, depth int) string {
	candidates := `[{`
	if strings.Contains(text, `\`) {
		candidates += `"`
	}
	if strings.ContainsAny(text, candidates) {
		// A credential can itself be a serialized document.
		text = maskLines(text)
	}
	var out strings.Builder
	kept := 0
	for pos := 0; pos < len(text); {
		next := strings.IndexAny(text[pos:], candidates)
		if next < 0 {
			break
		}
		start := pos + next
		prefix := text[pos:start]
		pos = start + 1
		rest := text[start:]
		// An escaped quote belongs to the surrounding text. Starting a
		// new JSON string there would swallow the fields after a marker.
		if rest[0] == '"' && start > 0 && text[start-1] == '\\' || !possibleJSON(rest) {
			continue
		}
		n, red := s.fragment(prefix, rest, depth)
		if s.failed {
			return unparsed
		}
		if n == 0 {
			continue
		}
		pos = start + n
		// Keep a single-quoted shell argument together with its delimiters.
		if red == fieldMask && strings.HasSuffix(prefix, "'") && strings.HasPrefix(text[pos:], "'") {
			start--
			pos++
		}
		// Brackets can also be part of a password, URL or environment
		// assignment. An unchanged fragment must not split that value.
		if red == rest[:n] && !strings.Contains(red, `"`) {
			continue
		}
		out.WriteString(s.flat(text[kept:start]))
		out.WriteString(red)
		kept = pos
	}
	if kept == 0 {
		return s.flat(text)
	}
	out.WriteString(s.flat(text[kept:]))
	return out.String()
}

func possibleJSON(text string) bool {
	rest := strings.TrimLeft(text[1:], " \t\r\n")
	switch text[0] {
	case '"':
		// A stray quote before an object must not consume its first key.
		if strings.HasPrefix(rest, "{") && strings.HasPrefix(strings.TrimSpace(rest[1:]), `"`) {
			return false
		}
		return strings.HasPrefix(rest, `\`) || strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[")
	case '{':
		return strings.HasPrefix(rest, `"`)
	}
	return rest != "" && strings.ContainsAny(rest[:1], `[{"-0123456789ntf`)
}

// Charge failed attempts too, so repeated openers never lead to quadratic
// rescanning. An incomplete value can have its credential name beyond the cut.
func (s *scan) fragment(prefix, text string, depth int) (int, string) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	v, err := s.read(dec, 0)
	cost := max(int(dec.InputOffset()), 1)
	if syntax, ok := errors.AsType[*json.SyntaxError](err); ok {
		cost = max(cost, int(syntax.Offset))
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		cost = len(text)
		if dec.InputOffset() > 1 || text[0] == '"' {
			return len(text), placeholder("incomplete-json")
		}
	}
	if err != nil {
		broken := brokenJSON.MatchString(text)
		if broken {
			// Looking for a sensitive key in a malformed example below
			// also examines the suffix. Charge it before that scan.
			cost = len(text)
		}
		s.remaining -= cost
		if s.remaining < 0 {
			s.failed = true
		}
		// A fragment in prose may be an example or an API request
		// template with unquoted placeholders. Withhold ambiguous
		// credentials and let ordinary text keep its punctuation.
		if strings.HasPrefix(text, `"{`) ||
			broken && (sensitiveJSON.MatchString(text) || xmlCredential.MatchString(text)) {
			return len(text), unparsed
		}
		return 0, ""
	}
	// An embedded object can itself be the password. Inspect only
	// the span since the last candidate so these checks are linear.
	m := fragmentOwner.FindStringSubmatch(prefix)
	if m != nil && (m[1] == "" || credentialFlag(m[1], m[2] == "=")) {
		return v.end, fieldMask
	}
	out := edits{source: text[:v.end]}
	s.walk(&out, v, depth, "")
	return v.end, out.result()
}

const (
	envKey    = `[ \t;](?:[\w.][\w.-]*)?(?:` + suffix + `|token)=`
	quotedKey = `\\?["'](?:` + keyEnd + `)\\?["']`
)

var (
	fragmentOwner = regexp.MustCompile(
		`(?i)(?:<(?:` + keyEnd + `)>[ \t]*|` + envKey + `'?|(?:^|\s)(` + flagArg + `)([ \t]+|=)'?)$`,
	)
	sensitiveJSON = regexp.MustCompile(`(?i)\\u|--|"(?:headers|value|` + keyEnd + `)"\s*:`)
	// Require a JSON separator. A shell test such as [ "$tag" = latest ]
	// also starts with a bracket followed by a quoted word.
	brokenJSON = regexp.MustCompile(`^[\[{]\s*"(?:[^"\\]|\\.)*"\s*[:,]`)
	// A plain assignment occupies the line. In a command, keep the words
	// after the value and mask only the assigned shell word.
	lineField = regexp.MustCompile(
		`(?im)^([ \t]*(?:export[ \t]+|-[ \t]+)?[\w.-]*(?:` + suffix + `|token)[ \t]*[:=][ \t]*)([^\r\n]+)`,
	)

	assignment = regexp.MustCompile(`(?i)` + envKey + shellWord)
	queryPair  = regexp.MustCompile(`[?&][^?&=#"\f ]+=[^&"\f ]+`)
	//nolint:gochecknoglobals // Immutable URL whitespace substitutions.
	urlGaps    = strings.NewReplacer("\t", "", "\r", "", "\n", "")
	headerLine = regexp.MustCompile(`(?im)^([ \t]*([a-z0-9_-]+)[ \t]*:[ \t]*)([^\r\n]+)`)
	signature  = regexp.MustCompile(
		`(?i)((?:X-Amz-Signature|X-Goog-Signature|Signature|sig)=)[^&"'\s]+`,
	)
	sessionToken = regexp.MustCompile(`(?i)(X-Amz-Security-Token=)[^&"'\s]+`)
	// The first capture is the key. Exactly one of the remaining captures
	// is its opening delimiter. In once-escaped text an inner quote has
	// three backslashes, a literal backslash has four and the closer has one.
	quotedPair = regexp.MustCompile(
		`(?is)(` + quotedKey + `\s*:\s*)` +
			`(?:(")(?:[^"\\]|\\.)*|(')(?:[^'\\]|\\.)*` +
			`|(\\")(?:[^"\\]|\\{4}|\\{3}"|\\[^"])*|(\\')(?:[^'\\]|\\{4}|\\{3}'|\\[^'])*)`,
	)
	// A trailing backtick closes a Markdown example such as `Bearer <token>`.
	// Closed XML elements are masked regardless of the first character.
	xmlField = regexp.MustCompile(`(?i)(<(?:` + keyEnd + `)>)(?:[^<]*(</[\w:.-]+>)|[^<\s\x60][^<]*\z)`)
)

func (r *Redactor) tokens(text string) string {
	if strings.ContainsAny(text, "@%") {
		text = userinfo(text)
	}
	if r.signed != nil && strings.ContainsAny(text, "?#%\\") {
		if r.wholeURL || strings.ContainsAny(strings.TrimSpace(text), "\t\r\n") && !strings.Contains(text, " ") {
			text, _ = r.wholeSignedURL(text)
		}
		text = r.redactSignedLocation(text)
	}
	// ReplaceAll copies even on a miss. Confirm common one- and two-letter
	// prefixes first, but avoid matching long values such as PEM twice.
	const minPrefix = 3
	for _, rule := range tokens {
		if strings.Contains(text, rule.prefix) && (len(rule.prefix) >= minPrefix || rule.re.MatchString(text)) {
			text = rule.re.ReplaceAllLiteralString(text, rule.repl)
		}
	}
	return text
}

func (r *Redactor) flat(text string) string {
	return flatFlags(r.inline(text))
}

func (r *Redactor) inline(text string) string {
	if text == "" {
		return ""
	}
	text = r.tokens(text)
	if strings.Contains(text, "=") {
		text = queryPair.ReplaceAllStringFunc(text, maskQuery)
		text = signature.ReplaceAllString(text, "${1}"+placeholder("signed-url-signature"))
		text = sessionToken.ReplaceAllString(text, "${1}"+placeholder("aws-session-token"))
		text = assignment.ReplaceAllStringFunc(text, func(pair string) string {
			key, word, _ := strings.Cut(pair, "=")
			if shellReference(word) {
				return pair
			}
			return key + "=" + fieldMask
		})
	}
	if strings.Contains(text, "<") {
		text = xmlField.ReplaceAllString(text, "${1}"+fieldMask+"${2}")
	}
	if strings.Contains(text, ":") {
		if strings.ContainsAny(text, `"'`) {
			text = quotedPair.ReplaceAllString(text, "$1$2$3$4$5"+fieldMask)
		}
		text = authHeader.ReplaceAllStringFunc(text, maskCurlHeader)
	}
	return maskLines(text)
}

func maskLines(text string) string {
	if strings.Contains(text, ":") {
		text = headerLine.ReplaceAllStringFunc(text, func(line string) string {
			match := headerLine.FindStringSubmatch(line)
			if _, ok := IsCredentialHeader(match[2]); ok {
				return match[1] + headerMask
			}
			return line
		})
	}
	if strings.ContainsAny(text, "=:") {
		text = lineField.ReplaceAllStringFunc(text, maskFieldLine)
	}
	return text
}

func maskFieldLine(line string) string {
	m := lineField.FindStringSubmatch(line)
	prefix, value := m[1], m[2]
	// KEY==value assigns a value starting with '='. Only the spaced
	// comparison KEY == value is unambiguous here.
	comparison := strings.HasSuffix(prefix, " =") && strings.HasPrefix(value, "= ")
	if knownMask(value) || value == placeholder("aws-session-token") || comparison ||
		strings.HasPrefix(strings.TrimSpace(prefix), "--") {
		return line
	}
	if strings.HasSuffix(prefix, "=") {
		word := flatWord.FindString(value)
		tail := value[len(word):]
		// Only an explicit export makes a semicolon a shell separator.
		separate := strings.HasPrefix(tail, ";") && strings.EqualFold(strings.Fields(prefix)[0], "export")
		rest := strings.TrimSpace(tail)
		if shellReference(word) && (separate || rest == "" || strings.HasPrefix(rest, "#")) {
			return line
		}
		if separate {
			return prefix + fieldMask + tail
		}
	}
	return prefix + fieldMask
}

// Decode the name alone. Preserve the URL's original path, separators,
// unknown parameters and cursor encodings.
func maskQuery(pair string) string {
	body := strings.TrimRight(pair, "\t\r\n")
	tail := pair[len(body):]
	if strings.ContainsAny(body, "\t\r\n") {
		body = urlGaps.Replace(body)
		if signature.MatchString(body) || sessionToken.MatchString(body) {
			return body + tail
		}
	}
	key, _, _ := strings.Cut(body, "=")
	name, _ := url.QueryUnescape(key[1:])
	if IsCredentialParam(name) {
		return key + "=" + fieldMask + tail
	}
	return pair
}

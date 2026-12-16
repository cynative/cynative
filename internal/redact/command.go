package redact

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// GitHub evaluates an expression before shell quoting. Its single-quoted
// strings can contain a literal }}. An unfinished expression owns the line.
const (
	workflowExpr = `\$\{\{(?:(?:[^'}\r\n]|'[^'\r\n]*')*\}\}|[^\r\n]*)`
	shellWord    = `(?:` + workflowExpr + `|[^$ \t\r\n;|&'"\\]+|\$|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+`
	headerOption = `-H[ \t]*|--header(?:[ \t]+|=)|["'](?:-H|--header)["'][ \t]+`
	joinedHeader = `(-H|--header=)`
)

var (
	// Shell fragments attached to a quoted value are part of the same
	// argument. Also cover unquoted examples with spaces after the colon.
	authHeader = regexp.MustCompile(`(?i)(^|\s)(?:(` + headerOption + `)` +
		`((?:[\w-]+[ \t]*:[ \t]*(?:(?:Bearer|Basic|Token|Bot)[ \t]+)?)?` + shellWord + `)|` +
		`(?:'` + joinedHeader + `[^']*'|"` + joinedHeader + `(?:[^"\\]|\\.)*")(?:` + shellWord + `)?)`)
	authScheme    = regexp.MustCompile(`(?i)^(?:Bearer|Basic|Token|Bot)\b`)
	shellName     = regexp.MustCompile(`^(?:.*/)?(?:sh|bash|ash|zsh|ksh|dash)$`)
	commandOption = regexp.MustCompile(`^-[a-zA-Z]*c[a-zA-Z]*$`)
	commandFlag   = regexp.MustCompile(`(?i)` + flagArg + `(?:\s|=|$)`)
	flatFlag      = regexp.MustCompile(`(?i)(` + flagArg + `)(?:[ \t]+|(?:\\?")?=|"\s*,\s*")`)
	flatWord      = regexp.MustCompile(`^` + shellWord)
	quotedArg     = regexp.MustCompile(`^(?:[^"\\\r\n]|\\.)*`)
	variable      = regexp.MustCompile(`^\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\})$`)
)

func maskCurlHeader(word string) string {
	m := authHeader.FindStringSubmatch(word)
	prefix, flag, value := m[1], m[2], m[3]
	if flag == "" {
		// The opening quote encloses both option and value. Keep only
		// the switch from the single- or double-quoted alternative.
		flag = m[4] + m[5]
		value = word[len(prefix)+1+len(flag):]
	}
	if credentialArgument(value) {
		return prefix + flag + headerMask
	}
	return word
}

func credentialArgument(word string) bool {
	name, value, ok := strings.Cut(word, ":")
	return ok && credentialHeaderValue(name, value)
}

func credentialHeaderValue(name, value string) bool {
	_, header := IsCredentialHeader(unquoteFlag.ReplaceAllString(name, ""))
	return header || authScheme.MatchString(strings.TrimSpace(unquoteFlag.ReplaceAllString(value, "")))
}

// A bare --no-* switch consumes no value. An explicitly attached
// credential still needs masking. Keep pagination options usable.
func credentialFlag(name string, joined bool) bool {
	return flag.MatchString(name) && (joined || !strings.HasPrefix(name, "--no-")) &&
		!cursor.MatchString(strings.TrimPrefix(name, "--"))
}

// A shell variable in single quotes is literal. Only a complete reference
// may survive, so an attached prefix, suffix or fallback is always masked.
func shellReference(word string) bool {
	if !strings.Contains(word, "$") {
		return false
	}
	single := word[0] == '\''
	if (single || word[0] == '"') && word[len(word)-1] == word[0] {
		word = word[1 : len(word)-1]
	}
	return secretReference.MatchString(word) || !single && variable.MatchString(word)
}

func flagValue(text string, start int) string {
	rest := text[start:]
	switch text[start-1] {
	case '"': // The opening quote in a "--flag","value" pair.
		return quotedArg.FindString(rest)
	case ' ', '\t':
		if strings.HasPrefix(rest, "#") {
			return ""
		}
	}
	word := flatWord.FindString(rest)
	if word == "" && rest != "" && strings.ContainsAny(rest[:1], `'"\`) {
		word, _, _ = strings.Cut(rest, "\n")
	}
	return word
}

// Match flags independently. A flag can itself be the preceding flag's
// value, so consuming a pair must not hide the next value.
func flatFlags(text string) string {
	if !strings.Contains(text, "--") {
		return text
	}
	out := edits{source: text}
	for _, m := range flatFlag.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > 0 && !strings.ContainsAny(text[m[0]-1:m[0]], " \r\n\t\"'") ||
			!credentialFlag(text[m[2]:m[3]], text[m[1]-1] == '=') || m[1] < out.kept {
			continue
		}
		if v := flagValue(text, m[1]); v != "" && !shellReference(v) {
			out.replace(m[1], m[1]+len(v), fieldMask)
		}
	}
	return out.result()
}

// Parse shell commands without evaluating them. The parser owns quoting,
// line continuations and word boundaries. Array assignments, expansions and
// nested invocations can hide arguments outside a simple command.
func (s *scan) command(text string, depth int) string {
	if !commandFlag.MatchString(unquoteFlag.ReplaceAllString(text, "")) {
		return s.leaf(text, depth)
	}
	const opaque = "[REDACTED:opaque-shell-command]"
	if strings.ContainsAny(text, "$`<>()\r\n") {
		return opaque
	}
	tree, err := syntax.NewParser().Parse(strings.NewReader(text), "")
	if err != nil {
		return opaque
	}
	out := edits{source: text}
	nested := false
	syntax.Walk(tree, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		take := false
		for _, w := range call.Args {
			start, end := int(w.Pos().Offset()), int(w.End().Offset())
			raw := text[start:end]
			name, _, joined := strings.Cut(raw, "=")
			name = unquoteFlag.ReplaceAllString(name, "")
			nested = nested || shellName.MatchString(name)
			sensitive := credentialFlag(name, joined)
			if take {
				out.replace(start, end, fieldMask)
			} else if sensitive && joined {
				out.replace(start, end, name+"="+fieldMask)
			}
			take = sensitive && !joined
		}
		return false
	})
	if nested {
		return opaque
	}
	return s.inline(out.result())
}

var unquoteFlag = regexp.MustCompile(`['"\\\n]`)

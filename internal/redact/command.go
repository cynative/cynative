package redact

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var (
	shellName     = regexp.MustCompile(`^(?:.*/)?(?:sh|bash|ash|zsh|ksh|dash)$`)
	commandOption = regexp.MustCompile(`^-[a-zA-Z]*c[a-zA-Z]*$`)
	commandFlag   = regexp.MustCompile(`(?i)` + flagArg + `(?:\s|=|$)`)
	flatFlag      = regexp.MustCompile(`(?i)(` + flagArg + `)(?:[ \t]+|(?:\\?")?=|"\s*,\s*")`)
	flatWord      = regexp.MustCompile(`^` + shellWord)
)

// A bare --no-* switch consumes no value. An explicitly attached
// credential still needs masking. Keep pagination options usable.
func credentialFlag(name string, joined bool) bool {
	return flag.MatchString(name) && (joined || !strings.HasPrefix(name, "--no-")) &&
		!cursor.MatchString(strings.TrimPrefix(name, "--"))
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
		start := m[1]
		v := flatWord.FindString(text[start:])
		if v == "" && start < len(text) && strings.ContainsAny(text[start:start+1], `'"\`) {
			v, _, _ = strings.Cut(text[start:], "\n")
		}
		if v != "" {
			out.replace(start, start+len(v), fieldMask)
		}
	}
	return out.result()
}

// Parse shell commands without evaluating them. The parser owns quoting,
// line continuations and word boundaries. Expansions and nested invocations
// can produce a different argv at runtime. Withhold those opaque commands.
func (s *scan) command(text string, depth int) string {
	if !commandFlag.MatchString(unquoteFlag.ReplaceAllString(text, "")) {
		return s.leaf(text, depth)
	}
	const opaque = "[REDACTED:opaque-shell-command]"
	if strings.ContainsAny(text, "$`<>\r\n") {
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

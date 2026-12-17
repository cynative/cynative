package redact

import (
	"errors"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	// A log line like detail "password": "..." is also valid YAML with
	// a single key that contains the log prefix.
	prefixedField = regexp.MustCompile(`(?i)` + quotedKey + `$`)
	riskyYAML     = regexp.MustCompile(
		`(?m)(?:^[ \t-]*[?&!]|[|{'"&]|:\s*$|\bvalue\s*:|^\s*[^:\n]*:\s*\[[^\n]+\]\s*\n[ \t]+[^:\n]+$)`,
	)
	headerBlock = regexp.MustCompile(`^(?:[a-zA-Z0-9_-]+:[ \t]+[^\r\n]*\r\n)+(?:\r\n)?$`)
	// YAML can split a curl argument into a mapping key and its value.
	curlField   = regexp.MustCompile(`(?i)(?:^|\s)["']?(?:` + headerOption + `)([^\s:]+)$`)
	mapping     = regexp.MustCompile(`:[ \t\r\n]`)
	foldedPair  = regexp.MustCompile(`(?i)\b(?:name|key):\s*["']?(?:` + keyEnd + `)["']?\s+value:`)
	suspectYAML = regexp.MustCompile(
		`(?im)(?:^[ \t-]*(?:[?&!][^:\n]*\s+)?["']?|[,{]\s*(?:[?&!][^:\n]*\s+)?)(?:` + keyEnd + `|value)["']?\s*:`,
	)
)

func yamlCandidate(text string) bool {
	if strings.Contains(text, "--") {
		trim := strings.TrimSpace(text)
		if strings.HasPrefix(trim, "- ") || strings.HasPrefix(trim, "[") {
			return true
		}
	}
	// Preserve the exact separators and JSON payloads of HTTP header dumps.
	return mapping.MatchString(text) && (!headerBlock.MatchString(text) || suspectYAML.MatchString(text))
}

// A header colon can make a curl command look like a single plain YAML
// pair. Let the decoder rule out quoted keys and collections first.
func curlLine(text string, root *yaml.Node) bool {
	const pair = 2
	if root.Kind != yaml.MappingNode || root.Style != 0 || len(root.Content) != pair ||
		root.Content[0].Style != 0 || root.Content[1].Kind != yaml.ScalarNode || strings.Contains(text, "\n") {
		return false
	}
	arg := authHeader.FindStringIndex(strings.TrimSpace(text))
	return arg != nil && arg[0] < len(root.Content[0].Value)
}

type yamlScan struct {
	*scan

	changed, collection, blocked bool
}

func (s *scan) yaml(text string, depth int, declared, cut bool) string {
	if len(text) > maxYAMLBytes {
		return unparsed
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var docs []*yaml.Node
	y := yamlScan{scan: s}
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return s.yamlFallback(text, depth, declared, cut)
		}
		if !declared && curlLine(text, doc.Content[0]) {
			return s.text(text, depth)
		}
		docs = append(docs, &doc)
		y.walk(&doc, 0, depth, false, "")
		if y.blocked || cut && y.collection {
			return unparsed
		}
	}
	if !y.collection {
		return s.text(text, depth)
	}
	s.structured = s.structured || depth == maxNesting
	if !y.changed {
		return text
	}
	return encodeYAML(text, docs)
}

func (s *scan) yamlFallback(text string, depth int, declared, cut bool) string {
	suspect := suspectYAML.MatchString(text)
	if declared || cut && suspect {
		return unparsed
	}
	return s.fallback(text, depth, foldedPair.MatchString(text) || suspect && riskyYAML.MatchString(text))
}

func encodeYAML(text string, docs []*yaml.Node) string {
	var out strings.Builder
	enc := yaml.NewEncoder(&out)
	const indent = 2
	enc.SetIndent(indent)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			return unparsed
		}
	}
	result := out.String()
	if !strings.HasSuffix(text, "\n") {
		result = strings.TrimSuffix(result, "\n")
	}
	if strings.Contains(text, "\r\n") {
		result = strings.ReplaceAll(result, "\n", "\r\n")
	}
	return result
}

// Never expand aliases. Masking the reference alone would still publish the
// target in its original position, so withhold units using aliases or merges.
func (y *yamlScan) walk(n *yaml.Node, level, depth int, mask bool, key string) {
	if !y.visit(level) || n.Tag == "!!merge" {
		y.blocked = true
		return
	}
	comments := n.HeadComment + n.LineComment + n.FootComment
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	y.changed = y.changed || y.flat(comments) != comments
	switch n.Kind {
	case yaml.AliasNode:
		y.blocked = true
	case yaml.ScalarNode:
		clean := fieldMask
		if !mask || n.Tag == "!!null" && n.Value == "" || knownMask(n.Value) {
			clean = y.leaf(n.Value, depth)
		}
		if clean != n.Value {
			n.Style = 0
			n.SetString(clean)
			y.changed = true
		}
	case yaml.MappingNode:
		y.collection = true
		y.fields(n.Content, level+1, depth, mask, key)
	case yaml.DocumentNode, yaml.SequenceNode:
		y.collection = y.collection || n.Kind == yaml.SequenceNode
		take := false
		for _, child := range n.Content {
			word := child.Value
			y.walk(child, level+1, depth, mask || take, "")
			take = credentialFlag(word, false)
		}
	}
}

// yaml.Decoder emits each mapping key and its value together, including
// a null scalar when the value is empty. Only decoded mappings reach here.
func (y *yamlScan) fields(fields []*yaml.Node, level, depth int, parentMask bool, parent string) {
	named := parentMask
	for i := 0; i < len(fields); i += 2 {
		named = named || pairName(fields[i].Value, fields[i+1].Value)
	}
	seen := make(map[string]string)
	for i := 0; i < len(fields); i += 2 {
		key, v := fields[i], fields[i+1]
		original := key.Value
		mask := yamlCredential(original) || named && strings.EqualFold(original, "value")
		if header := curlField.FindStringSubmatch(original); header != nil {
			mask = mask || credentialHeaderValue(header[1], v.Value)
		}
		mask = mask && !workflowMetadata(parent, original, v.Value)
		y.walk(key, level, depth, false, "")
		if prev, ok := seen[key.Value]; ok && prev != original {
			y.blocked = true
		}
		seen[key.Value] = original
		y.walk(v, level, depth, mask, original)
	}
}

// Plain YAML configurations also use arbitrary prefixes such as service-token.
// Keep API pagination fields usable in manifests and in raw YAML responses.
func yamlCredential(key string) bool {
	return credential(key) || prefixedField.MatchString(key) ||
		strings.HasSuffix(strings.ToLower(key), "token") && !cursor.MatchString(key)
}

// The GitHub workflow agent needs the permission level and the names of
// referenced secrets. Keep only fixed levels and whole symbolic references.
// Literal defaults and mixed expressions still take the credential rule.
func workflowMetadata(parent, key, value string) bool {
	switch parent {
	case "permissions":
		return key == "id-token" && (value == "write" || value == "read" || value == "none")
	case "env", "with", "secrets":
		return secretReference.MatchString(value)
	}
	return false
}

var secretReference = regexp.MustCompile(
	`^\$\{\{[ \t]*(?:secrets\.[a-zA-Z_]\w*|github\.token|steps\.[\w-]+\.outputs\.[\w-]+)[ \t]*\}\}$`,
)

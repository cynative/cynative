package redact

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestFoldKey_MatchesEqualFold pins that two names share a foldKey exactly when [strings.EqualFold]
// matches them, so the header count reads each name the way EqualFold did.
func TestFoldKey_MatchesEqualFold(t *testing.T) {
	t.Parallel()

	names := []string{
		"Authorization", "AUTHORIZATION", "authorization", "X-Api-Key", "x-api-key",
		"k", "K", "K", "s", "S", "ſ", "σ", "ς", "Σ",
		"\xff", "\xfe", "�", "", "headers", "Headers",
	}
	for _, a := range names {
		for _, b := range names {
			if got, want := foldKey(a) == foldKey(b), strings.EqualFold(a, b); got != want {
				t.Errorf("foldKey(%q) == foldKey(%q) is %v, EqualFold is %v", a, b, got, want)
			}
		}
	}
}

// If a second document cannot be written, the first one must not escape
// as a successful partial result.
func TestEncodeYAML_Failure(t *testing.T) {
	t.Parallel()
	docs := []*yaml.Node{
		{Kind: yaml.ScalarNode, Value: "first"},
		{Kind: yaml.MappingNode | yaml.ScalarNode},
	}
	if got := encodeYAML("", docs); got != unparsed {
		t.Errorf("encodeYAML = %q, want %q", got, unparsed)
	}
}

func TestScan_NodeLimit(t *testing.T) {
	t.Parallel()
	s := scan{nodes: maxNodes}
	if s.visit(0) || !s.failed {
		t.Error("walk continued past the node budget")
	}
}

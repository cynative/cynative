package redact

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestGated covers the keyword pre-gate, including the keyword-less branch.
func TestGated(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		in       string
		keywords []string
		want     bool
	}{
		{"no keywords always runs", "anything", nil, true},
		{"empty keyword slice always runs", "anything", []string{}, true},
		{"keyword present", "has ghp_ here", []string{"ghp_"}, true},
		{"keyword absent", "nothing matches", []string{"ghp_", "xox"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := gated(tc.in, tc.keywords); got != tc.want {
				t.Errorf("gated(%q, %v) = %v, want %v", tc.in, tc.keywords, got, tc.want)
			}
		})
	}
}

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
	if got := foldCounts([]string{"Accept", "ACCEPT", "x-a"}); got[foldKey("accept")] != 2 || got[foldKey("X-A")] != 1 {
		t.Errorf("foldCounts = %v", got)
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

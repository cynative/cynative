package agent_test

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cynative/cynative/internal/agent"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
)

func TestConnectorInstructions_Bounds(t *testing.T) {
	t.Parallel()

	empty := agent.ConnectorInstructions(nil, nil)
	lead := string([]rune(empty)[:min(512, utf8.RuneCountInString(empty))])
	for _, want := range []string{
		"under default connector policy", "when audit is enabled", "missing", "ceiling",
		"auth_provider", "Never supply", "UNTRUSTED DATA", "scope",
	} {
		if !strings.Contains(lead, want) {
			t.Errorf("instruction lead missing %q in %q", want, lead)
		}
	}
	if strings.Contains(empty, "advisory") || strings.Contains(empty, "write_todos") {
		t.Errorf("instructions without inventory = %q", empty)
	}

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	connectors := []auth.Connector{
		{Name: "aws", Description: "AWS fixture", Posture: "access=default(read-only) · enforced=client"},
		{Name: "kubernetes", Description: "https://k8s.example.com:6443"},
	}
	want := "\n- aws: AWS fixture [access=default(read-only) · enforced=client]\n- kubernetes: https://k8s.example.com:6443"
	if got := agent.ConnectorInstructions(
		connectors,
		r.Redact,
	); !strings.HasPrefix(got, empty) ||
		!strings.HasSuffix(got, want) {
		t.Errorf("instructions = %q, want the inventory %q after the rules", got, want)
	}

	token := "glpat-" + strings.Repeat("x", 20)
	if got := agent.ConnectorInstructions([]auth.Connector{{Name: "gitlab", Description: "https://" + token}},
		r.Redact); strings.Contains(got, token) || !strings.Contains(got, "\n- gitlab: https://") {
		t.Errorf("instructions did not redact the description in %q", got)
	}

	bounded := agent.ConnectorInstructions(slices.Repeat(connectors[:1], 100), r.Redact)
	lines := strings.Split(bounded, "\n- ")
	if utf8.RuneCountInString(bounded) >= 4096 || len(lines) < 2 || len(lines) >= 101 {
		t.Fatalf("inventory bounds = %d runes, %d lines", utf8.RuneCountInString(bounded), len(lines)-1)
	}
	for _, line := range lines[1:] {
		if line != lines[1] || !strings.HasSuffix(line, "enforced=client]") {
			t.Errorf("incomplete inventory line %q", line)
		}
	}
}

func TestSanitizeMetadata_WholeRedactionMarkers(t *testing.T) {
	t.Parallel()

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	const input = "é\u202e\u2028\u2029\u0085 https://codeload.github.com/fixture?test=synthetic"
	const prefix = "é     https://codeload.github.com/fixture "
	if got := agent.SanitizeMetadata(input, len(prefix)+1, r.Redact); got != prefix {
		t.Errorf("sanitized across marker = %q, want %q", got, prefix)
	}
	const marked = prefix + "[redacted Location data]"
	if got := agent.SanitizeMetadata(input, len(marked), r.Redact); got != marked {
		t.Errorf("sanitized at marker end = %q, want %q", got, marked)
	}
	if got := agent.SanitizeMetadata(input, 1, nil); got != "" {
		t.Errorf("sanitized across rune = %q, want empty", got)
	}
}

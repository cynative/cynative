package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/cynative/cynative/internal/audit"
)

func TestAuditArgumentRedactor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"cut inside Authorization", `{"headers":[{"key":"Authorization","value":"fixture-op`, `"{\"headers\":[[REDACTED:header]"`},
		{"codeload no path", `{"url":"https://codeload.github.com?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/ [redacted Location data]"}`},
		{"codeload with path", `{"url":"https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/o/r/tar.gz/main [redacted Location data]"}`},
		{"space in path", `{"url":"https://codeload.github.com/a b?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/a b [redacted Location data]"}`},
		{"angle bracket in path", `{"url":"https://codeload.github.com/a<b?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/a\u003cb [redacted Location data]"}`},
		{"escaped spelling", `{"url":"https:\/\/codeload.github.com\/a?token=fixture-opaque"}`, `{"url":"https:\/\/codeload.github.com\/a [redacted Location data]"}`},
		{"wrapped userinfo", `{"url":"https%3A%2F%2Fu%3Aopaque-pass%40codeload.github.com%2Fo%2Fr"}`, `{"url":"https%3A%2F%2Fredacted-userinfo@codeload.github.com%2Fo%2Fr"}`},
		{"other host", `{"url":"https://example.com/a?token=fixture-opaque"}`, ""},
		{"not a URL", `{"note":"fixture-opaque"}`, ""},
		{"api_reference parent", `{"connector":"gke","operation":"list pods","gke_auth":{"cluster":"fixture-cluster"}}`, ""},
		{"lookup_read", `{"method":"GET","url":"https://k8s.example:6443/openapi/v3","headers":[{"key":"Accept","value":"application/json"}],"timeout_seconds":10,"max_response_body_size":1048576,"auth_provider":"gke","gke_auth":{"cluster":"fixture-cluster"}}`, ""},
		{"lookup_bootstrap", `{"connector":"eks","call":"DescribeCluster","target":"fixture-cluster"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := tc.want
			if want == "" {
				want = tc.in
			}
			var buf bytes.Buffer
			logger := audit.New(&buf, auditArgumentRedactor())
			records := json.NewDecoder(&buf)
			for _, phase := range []string{audit.PhaseAttempt, audit.PhaseResult} {
				if err := logger.Log(audit.Record{Phase: phase, Arguments: audit.RawArgs(tc.in)}); err != nil {
					t.Fatal(err)
				}
				var rec audit.Record
				if err := records.Decode(&rec); err != nil || string(rec.Arguments) != want {
					t.Errorf("%s arguments = %s (%v), want %s", phase, rec.Arguments, err, want)
				}
			}
		})
	}
}

// TestAuditArgumentRedactor_GitHubCanaryGolden writes the records that specs/github.py replays in its selftest.
func TestAuditArgumentRedactor_GitHubCanaryGolden(t *testing.T) {
	t.Parallel()
	const (
		url    = "https://api.github.com/repos/cynative/connector-e2e-fixture"
		ct     = `{"key":"Content-Type","value":"application/json"}`
		denial = "Error executing tool: auth: authorize action for provider github: github_hardening: request exceeds " +
			`configured exposure: PATCH /repos/cynative/connector-e2e-fixture needs write on "repos" (ceiling read)`
	)
	stamp := regexp.MustCompile(`"time":"[^"]*"`)
	for _, tc := range []struct{ name, url, headers string }{
		{"sanctioned", url, ct},
		{"userinfo", "https://opaque-user:opaque-pass@api.github.com/repos/cynative/connector-e2e-fixture", ct},
		{"authorization", url, ct + `,{"key":"Authorization","value":"synthetic-opaque-value"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			args := audit.RawArgs(`{"method":"PATCH","url":"` + tc.url + `","headers":[` + tc.headers +
				`],"auth_provider":"github","body":"{\"has_issues\":false}"}`)
			var buf bytes.Buffer
			logger := audit.New(&buf, audit.WithActor("fixture"), auditArgumentRedactor())
			for _, rec := range []audit.Record{
				{SessionID: "s", RunID: "r", CallID: "c1", Phase: audit.PhaseAttempt, Tool: "http_request", Arguments: args},
				{
					SessionID: "s", RunID: "r", CallID: "c1", Phase: audit.PhaseResult, Tool: "http_request", Arguments: args,
					Decision: audit.DecisionApproved, Outcome: audit.OutcomeError, Result: denial,
				},
			} {
				if err := logger.Log(rec); err != nil {
					t.Fatal(err)
				}
			}
			got := stamp.ReplaceAll(buf.Bytes(), []byte(`"time":"2026-01-01T00:00:00Z"`))
			dir := filepath.Join("..", "..", "test", "lib", "connector_audit", "testdata")
			golden := filepath.Join(dir, "github-canary-"+tc.name+".jsonl")
			want, err := os.ReadFile(golden)
			if err != nil || !bytes.Equal(got, want) || bytes.Contains(got, []byte("opaque-")) {
				t.Errorf("records = %s (%v), want %s and no planted value", got, err, want)
			}
		})
	}
}

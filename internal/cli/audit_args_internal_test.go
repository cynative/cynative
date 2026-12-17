package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
)

func TestAuditRedactors_Arguments(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"cut inside Authorization", `{"headers":[{"key":"Authorization","value":"fixture-op`, `"[REDACTED:incomplete-json]"`},
		{"codeload no path", `{"url":"https://codeload.github.com?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/ [redacted Location data]"}`},
		{"codeload with path", `{"url":"https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/o/r/tar.gz/main [redacted Location data]"}`},
		{"space in path", `{"url":"https://codeload.github.com/a b?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/a b [redacted Location data]"}`},
		{"angle bracket in path", `{"url":"https://codeload.github.com/a<b?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/a\u003cb [redacted Location data]"}`},
		{"escaped spelling", `{"url":"https:\/\/codeload.github.com\/a?token=fixture-opaque"}`, `{"url":"https://codeload.github.com/a [redacted Location data]"}`},
		{"wrapped authority", `{"url":"https%3A%2F%2Fu%3Apa%252Fss%40h.test%2Fx"}`, `{"url":"https%3A%2F%2Fredacted-userinfo@h.test%2Fx"}`},
		{"opaque authority", `{"url":"https:u:fixture@h.test/x"}`, `{"url":"[REDACTED:unparsed]"}`},
		{"space in password", `{"url":"https://u:fi xture@h.test/x"}`, `{"url":"[REDACTED:unparsed]"}`},
		{"quote in password", `{"url":"https://u:fi\"xture@h.test/x"}`, `{"url":"[REDACTED:unparsed]"}`},
		{"partial authority", `{"url":"https://u:fixture"}`, `{"url":"[REDACTED:unparsed]"}`},
		{"script header", `{"code":"f({headers:{Authorization:'fixture'}})"}`, `{"code":"[REDACTED:unparsed]"}`},
		{"script public header", `{"code":"f({headers:{Accept:'text/plain'}})"}`, ""},
		{"script list and public label", `{"code":"f({headers:[{key:'Accept',value:'text/plain'}]});log('cookie')"}`, ""},
		{"script quoted closer", `{"code":"f({headers:{A:'}',Cookie:'fixture'}})"}`, `{"code":"[REDACTED:unparsed]"}`},
		{"script header comment", `{"code":"f({headers:{/* } */Cookie:'fixture'}})"}`, `{"code":"[REDACTED:unparsed]"}`},
		{"script multiple headers", `{"code":"f({headers:{}});g({headers:{Cookie:'fixture'}})"}`, `{"code":"[REDACTED:unparsed]"}`},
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
			logger := audit.New(&buf, auditRedactors()...)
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

// TestAuditRedactors_GitHubCanaryGolden writes the records that specs/github.py replays in its selftest.
func TestAuditRedactors_GitHubCanaryGolden(t *testing.T) {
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
			logger := audit.New(&buf, append([]audit.Option{audit.WithActor("fixture")}, auditRedactors()...)...)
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

// resultTool is an http_request stand-in that returns a fixed result, marking
// the call failed when failed is set.
type resultTool struct {
	out    string
	failed bool
}

func (resultTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: "http_request"} }

func (r resultTool) Run(ctx context.Context, _ string) (string, error) {
	if r.failed {
		audit.MarkFailed(ctx)
	}

	return r.out, nil
}

// TestAuditSink_SignedRedirectResults drives one call through the production
// audit sink and checks the result record it writes.
func TestAuditSink_SignedRedirectResults(t *testing.T) {
	t.Parallel()
	const (
		hidden = " [redacted Location data]"
		signed = "https://codeload.github.com/o/r/tar.gz/main?token=fixture-opaque"
	)
	backslash := string(rune(92))
	escapedKey := `"` + backslash + `u0070assword"`
	escapedURL := "https://" + backslash + "u0063odeload.github.com/o/r?token=fixture-opaque"
	for _, tc := range []struct {
		name, out, want, outcome, keep string
		failed                         bool
	}{
		{
			name:    "redirect",
			out:     "HTTP/1.1 302 Found\r\nLocation: " + signed + "\r\n\r\n",
			want:    "HTTP/1.1 302 Found\r\nLocation: https://codeload.github.com/o/r/tar.gz/main" + hidden + "\r\n\r\n",
			outcome: audit.OutcomeOK, keep: signed,
		},
		{
			name: "failed with labels",
			out: "https://codeload.github.com/o/r?token=fixture-one archive label\r\n" +
				"https://release-assets.githubusercontent.com/x?token=fixture-two second label\r\n",
			want: "https://codeload.github.com/o/r" + hidden + " archive label\r\n" +
				"https://release-assets.githubusercontent.com/x" + hidden + " second label\r\n",
			outcome: audit.OutcomeError, failed: true,
		},
		{
			name:    "label in JSON",
			out:     `{"message":"https://codeload.github.com/o/r?token=fixture-opaque archive label","status":302}`,
			want:    `{"message":"https://codeload.github.com/o/r` + hidden + ` archive label","status":302}`,
			outcome: audit.OutcomeOK,
		},
		{
			name:    "escaped key",
			out:     `x ` + signed + `,{` + escapedKey + `:"fixture-secret"}`,
			want:    "x https://codeload.github.com/o/r/tar.gz/main" + hidden + `{` + escapedKey + `:"[REDACTED:credential-field]"}`,
			outcome: audit.OutcomeOK,
		},
		{
			name:    "headers across lines",
			out:     "{\"headers\":{\"Content-Type\":[\"application/json\",\n\"text/plain\"]}}",
			outcome: audit.OutcomeOK,
		},
		{
			name:    "decoded URL beside a Unicode escape",
			out:     `{"message":"` + backslash + `u002eyJfoo.eyJbar ` + escapedURL + `"}`,
			want:    `{"message":".yJfoo.eyJbar https://codeload.github.com/o/r` + hidden + `"}`,
			outcome: audit.OutcomeOK, keep: escapedURL,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			want := tc.want
			if want == "" {
				want = tc.out
			}
			result, reply := sinkResult(t, resultTool{out: tc.out, failed: tc.failed})
			if result.Phase != audit.PhaseResult || result.Result != want || result.Outcome != tc.outcome {
				t.Errorf("result record = %s %q %s\nwant          %s %q %s",
					result.Phase, result.Result, result.Outcome, audit.PhaseResult, want, tc.outcome)
			}
			if !strings.Contains(reply, tc.keep) {
				t.Errorf("reply = %q, want it to keep %s", reply, tc.keep)
			}
		})
	}
}

// Exercise each boundary with the original input. The response filter must
// not be able to hide a missing redactor on the audit or model path.
func TestResearch_SignedURLsAndWorkflowReferences(t *testing.T) {
	t.Parallel()

	const command = `"run":"app --password='${{ secrets.DB_PASSWORD }}' keep"`
	const raw = `{"one":"https://codeload\uff0egithub.com/o?one=codeload.github.com/o\u005d\u0020?zzq=fixture",` +
		`"two":"https://codeload.github.com/o\u0020https://codeload．github.com/o?zzq=a\nsecretTAIL",` +
		`"literal":"app --password=${{ x }}fixture keep",` + command + `}`
	const safe = `{"one":"https://codeload．github.com/o [redacted Location data]",` +
		`"two":"https://codeload.github.com/o https://codeload．github.com/o [redacted Location data]",` +
		`"literal":"app --password=[REDACTED:credential-field] keep",` + command + `}`
	const header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
	record, _ := sinkResult(t, resultTool{out: header + raw})
	if record.Result != header+safe {
		t.Errorf("audit result = %q, want %q", record.Result, header+safe)
	}
	var delivered string
	d := testDeps()
	d.newChatModel = func(context.Context, config.Config, func(schema.Usage)) (chatModel, error) {
		return transcriptModel(func(msgs []*schema.Message) *schema.Message {
			delivered = msgs[len(msgs)-1].Text()
			return assistantMsg("done")
		}), nil
	}
	if err := d.runResearch(t.Context(), taskReq(raw), validCfg(), researchFlags{}); err != nil {
		t.Fatal(err)
	}
	if delivered != safe {
		t.Errorf("model input = %q, want %q", delivered, safe)
	}
}

// sinkResult runs tool once through the production audit sink and returns the
// result record it wrote and the reply the model would see.
func sinkResult(t *testing.T, tool resultTool) (audit.Record, string) {
	t.Helper()
	_, result, reply := sinkRecords(t, tool, "{}")

	return result, reply
}

// sinkRecords runs tool once with args through the production audit sink and
// returns the attempt and result records it wrote and the reply.
func sinkRecords(t *testing.T, tool resultTool, args string) (audit.Record, audit.Record, string) {
	t.Helper()
	cfg := validCfg()
	cfg.Audit.Enabled = true
	cfg.Audit.Path = filepath.Join(t.TempDir(), "audit.jsonl")
	sink, closeSink, err := newAuditSinkShell(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, _, err := toolcall.Invoke(context.Background(), toolcall.Invocation{
		Sink: sink, Scope: audit.Scope{SessionID: "s", RunID: "r", CallID: "c1"},
		Tool: tool, Name: "http_request", Args: args,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = closeSink(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.Audit.Path)
	if err != nil {
		t.Fatal(err)
	}
	records := json.NewDecoder(bytes.NewReader(data))
	var attempt, result audit.Record
	if err = records.Decode(&attempt); err != nil {
		t.Fatal(err)
	}
	if err = records.Decode(&result); err != nil {
		t.Fatal(err)
	}

	return attempt, result, reply
}

// TestAuditSink_SignedApprovalURLs records both #539 URLs through the
// production audit sink; neither record keeps the token.
func TestAuditSink_SignedApprovalURLs(t *testing.T) {
	t.Parallel()
	const (
		token = "fixture-0123456789abcdef0123456789abcdef01"
		want  = `{"method":"GET","url":"https://codeload.github.com/o/r [redacted Location data]","auth_provider":"github"}`
	)
	for _, query := range []string{"?token=" + token + "&" + token + "=1", "?token=" + token + "&" + token + "=%zz"} {
		t.Run(query, func(t *testing.T) {
			t.Parallel()
			args := `{"method":"GET","url":"https://codeload.github.com/o/r` + query + `","auth_provider":"github"}`
			attempt, result, _ := sinkRecords(t, resultTool{out: "ok"}, args)
			for _, rec := range []audit.Record{attempt, result} {
				if string(rec.Arguments) != want || strings.Contains(string(rec.Arguments), token) {
					t.Errorf("%s arguments = %s, want %s", rec.Phase, rec.Arguments, want)
				}
			}
		})
	}
}

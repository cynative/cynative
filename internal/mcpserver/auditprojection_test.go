package mcpserver_test

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/redact"
)

const auditMarker = "opaqueAuditFixture16b"

func TestMCP_AuditProjection(t *testing.T) {
	t.Parallel()
	const code = `{"projection":"mcp/1"}`
	const malformed = `{"projection":"mcp/1","malformed":true}`
	const request = `{"projection":"mcp/1","connector":"github","method":"GET","scheme":"https",` +
		`"host":"release-assets.githubusercontent.com","path":"/download","header_count":0,"body_present":false}`
	for _, tc := range []struct {
		name, tool, input, expected string
	}{
		{"signed URL", "http_request", `{"method":"GET","url":"https://RELEASE-ASSETS.GITHUBUSERCONTENT.COM/download?` +
			`opaque=` + auditMarker + `#` + auditMarker + `","auth_provider":"GitHub"}`, request},
		{"line wrapped script URL", "code_execution", `{"code":"https://release-assets.githubusercontent.com/download\n?opaque=` +
			auditMarker + `"}`, code},
		{"split script URL", "code_execution", `{"code":"const u = 'https://release-assets.githubusercontent.com' + '/download?opaque=` +
			auditMarker + `';"}`, code},
		{"bare question mark in script", "code_execution", `{"code":"?opaque=` + auditMarker + `"}`, code},
		{"tab LF CR in URL", "http_request", `{"url":"https://release-assets.githubuser\tcontent.com/\n?opaque=\r` +
			auditMarker + `"}`, malformed},
		{
			"fullwidth host", "http_request", `{"url":"https://release-assets．githubusercontent．com/a?opaque=` +
				auditMarker + `","method":"TRACE","auth_provider":"` + auditMarker + `"}`,
			`{"projection":"mcp/1","connector":"unrecognized","method":"other","scheme":"https","host":"unrecognized",` +
				`"path":"/a","header_count":0,"body_present":false}`,
		},
		{
			"userinfo header name and body key", "http_request",
			`{"method":"POST","url":"http://user:` + auditMarker +
				`@[2001:DB8::1]:8443/items","auth_provider":"aks","aks_auth":{"resource":"` + auditMarker +
				`"},"headers":[{"key":"` + auditMarker + `","value":"` + auditMarker +
				`"}],"body":"{\"` + auditMarker + `\":true}"}`,
			`{"projection":"mcp/1","connector":"aks","auth_blocks":["aks_auth"],"method":"POST","scheme":"http",` +
				`"host":"2001:db8::1","port":8443,"path":"/items","header_count":1,"body_present":true}`,
		},
		{
			"zoned IP", "http_request", `{"url":"ftp://[fe80::1%25lo0]/a"}`,
			`{"projection":"mcp/1","connector":"unrecognized","method":"other","scheme":"other","host":"unrecognized",` +
				`"path":"/a","header_count":0,"body_present":false}`,
		},
		{
			"empty host", "http_request", `{"url":"/a"}`,
			`{"projection":"mcp/1","connector":"unrecognized","method":"other","scheme":"other","host":"unrecognized",` +
				`"path":"/a","header_count":0,"body_present":false}`,
		},
		{
			"redacted path", "http_request", `{"url":"https://example.com/ghp_abcdefghijklmnopqrstuvwxyz0123456789"}`,
			`{"projection":"mcp/1","connector":"unrecognized","method":"other","scheme":"https","host":"example.com",` +
				`"path":"/[REDACTED:github-token]","header_count":0,"body_present":false}`,
		},
		{
			"operation service model and block contents", "api_reference",
			`{"connector":"gke","operation":"` + auditMarker + `","model":"` + auditMarker + `","service":"` +
				auditMarker + `","gke_auth":{"cluster":"` + auditMarker + `"},"aws_auth":null,"` + auditMarker + `":{}}`,
			`{"projection":"mcp/1","connector":"gke","auth_blocks":["aws_auth","gke_auth"]}`,
		},
		{
			"unrecognized connector", "api_reference", `{"connector":"` + auditMarker + `"}`,
			`{"projection":"mcp/1","connector":"unrecognized"}`,
		},
		{
			"lookup read", "lookup_read", `{"method":"GET","url":"https://K8S.example:6443/version",` +
				`"auth_provider":"kubernetes","headers":[{"key":"Accept","value":"application/json"}],"kubernetes_auth":{}}`,
			`{"projection":"mcp/1","connector":"kubernetes","auth_blocks":["kubernetes_auth"],"method":"GET",` +
				`"scheme":"https","host":"k8s.example","port":6443,"path":"/version","header_count":1,` +
				`"header_names":["Accept"],"body_present":false}`,
		},
		{
			"unexpected lookup header", "lookup_read", `{"method":"GET","url":"https://k8s.example/version",` +
				`"auth_provider":"kubernetes","headers":[{"key":"` + auditMarker + `","value":"` + auditMarker + `"}]}`,
			`{"projection":"mcp/1","connector":"kubernetes","method":"GET","scheme":"https","host":"k8s.example",` +
				`"path":"/version","header_count":1,"body_present":false}`,
		},
		{
			"lookup bootstrap", "lookup_bootstrap", `{"connector":"eks","call":"DescribeCluster","target":"` + auditMarker + `"}`,
			`{"projection":"mcp/1","connector":"eks"}`,
		},
		{"list connectors", "list_connectors", `{"connector":"` + auditMarker + `"}`, code},
		{"unparseable arguments", "http_request", "{" + auditMarker, malformed},
		{"null arguments", "code_execution", "null", malformed},
		{"unknown tool", auditMarker, `{"operation":"` + auditMarker + `"}`, code},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := mcpserver.ProjectAudit(redact.NewMCP(auth.IsSignedRedirectHost).Redact)
			rec, line := logProjection(t, project, audit.Record{
				Tool: tc.tool, Phase: audit.PhaseAttempt, Arguments: audit.RawArgs(tc.input),
				Result: auditMarker, Route: auditMarker,
			})
			if string(rec.Arguments) != tc.expected || strings.Contains(line, auditMarker) {
				t.Fatalf("got %s, want %s and no marker", line, tc.expected)
			}
		})
	}
}

func TestMCP_AuditProjectionRetainedPath(t *testing.T) {
	t.Parallel()
	const sig = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const path = "/download/" + sig
	const host = "results-receiver.actions.githubusercontent.com"
	project := mcpserver.ProjectAudit(redact.NewMCP(auth.IsSignedRedirectHost).Redact)
	rec, line := logProjection(t, project, audit.Record{
		Tool: "http_request", Phase: audit.PhaseAttempt,
		Arguments: audit.RawArgs(`{"method":"GET","auth_provider":"github","url":"https://` + host +
			path + "?signature=" + sig + `"}`),
	})
	const want = `{"projection":"mcp/1","connector":"github","method":"GET","scheme":"https","host":"` +
		host + `","path":"` + path + `","header_count":0,"body_present":false}`
	if string(rec.Arguments) != want || strings.Count(line, sig) != 1 || strings.Contains(line, "signature=") {
		t.Fatalf("retained path and dropped query = %s", line)
	}
}

func TestMCP_AuditProjectionPathBound(t *testing.T) {
	t.Parallel()
	prefix := "/" + strings.Repeat("x", 510)
	project := mcpserver.ProjectAudit(func(string) string { return prefix + "界" })
	rec, _ := logProjection(t, project, audit.Record{
		Tool: "http_request", Phase: audit.PhaseAttempt,
		Arguments: audit.RawArgs(`{"url":"https://example.test/a"}`),
	})
	want := `{"projection":"mcp/1","connector":"unrecognized","method":"other","scheme":"https","host":"example.test",` +
		`"path":` + strconv.Quote(
		prefix,
	) + `,"path_truncated":true,"header_count":0,"body_present":false}`
	if string(rec.Arguments) != want {
		t.Fatalf("path boundary = %s, want %s", rec.Arguments, want)
	}
}

func TestMCP_AuditProjectionResult(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, tool, outcome, want string
		facts                     audit.ResultFacts
	}{
		{
			"ok", "http_request", "ok", `{"reason":"ok","status":204,"response_bytes":0,"truncated":false}`,
			audit.ResultFacts{Status: 204},
		},
		{"gate denied", "http_request", "denied", `{"reason":"gate_denied"}`, audit.ResultFacts{}},
		{"refused", "http_request", "error", `{"reason":"refused"}`, audit.ResultFacts{Reason: audit.ReasonRefused}},
		{
			"HTTP error", "lookup_read", "error", `{"reason":"http_error","status":404,"response_bytes":81,"truncated":true}`,
			audit.ResultFacts{Status: 404, ResponseBytes: 81, Truncated: true},
		},
		{
			"transport error", "http_request", "error", `{"reason":"transport_error"}`,
			audit.ResultFacts{Reason: audit.ReasonTransportError},
		},
		{
			"deadline", "http_request", "error", `{"reason":"timeout"}`,
			audit.ResultFacts{Reason: audit.ReasonTimeout},
		},
		{
			"cancelled", "http_request", "cancelled", `{"reason":"cancelled"}`,
			audit.ResultFacts{Reason: audit.ReasonRefused},
		},
		{
			"script error", "code_execution", "error", `{"reason":"script_error","progress":0,"script_incomplete":true}`,
			audit.ResultFacts{Reason: audit.ReasonScriptError, ScriptIncomplete: true},
		},
		{
			"script incomplete", "code_execution", "error", `{"reason":"script_incomplete","progress":3,"script_incomplete":true}`,
			audit.ResultFacts{Progress: 3, ScriptIncomplete: true},
		},
		{
			"script call limit", "code_execution", "error",
			`{"reason":"script_error","progress":0,"script_incomplete":true,"script_call_limit":true}`,
			audit.ResultFacts{Reason: audit.ReasonScriptError, ScriptIncomplete: true, ScriptCallLimit: true},
		},
		{
			"script call limit then deadline", "code_execution", "error",
			`{"reason":"timeout","progress":0,"script_incomplete":true,"script_call_limit":true}`,
			audit.ResultFacts{Reason: audit.ReasonTimeout, ScriptIncomplete: true, ScriptCallLimit: true},
		},
		{
			"script call limit then cancelled", "code_execution", "cancelled",
			`{"reason":"cancelled","progress":0,"script_incomplete":true,"script_call_limit":true}`,
			audit.ResultFacts{Reason: audit.ReasonScriptError, ScriptIncomplete: true, ScriptCallLimit: true},
		},
		{
			"call limit on another tool", "http_request", "error", `{"reason":"timeout"}`,
			audit.ResultFacts{Reason: audit.ReasonTimeout, ScriptCallLimit: true},
		},
		{
			"audit error", "lookup_bootstrap", "error", `{"reason":"audit_error"}`,
			audit.ResultFacts{Reason: audit.ReasonAuditError},
		},
		{"unmapped", "api_reference", auditMarker, `{"reason":"error"}`, audit.ResultFacts{Reason: auditMarker}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			project := mcpserver.ProjectAudit(redact.NewMCP(auth.IsSignedRedirectHost).Redact)
			rec, line := logProjection(t, project, audit.Record{
				Tool: tc.tool, Phase: audit.PhaseResult, Arguments: audit.RawArgs("{}"),
				Outcome: tc.outcome, Result: auditMarker, Route: audit.RouteDirect, Facts: tc.facts,
			})
			if rec.Result != tc.want || rec.Route != audit.RouteDirect || strings.Contains(line, auditMarker) {
				t.Fatalf("got %s, want result %s and no marker", line, tc.want)
			}
		})
	}
}

func TestMCP_AuditOperationProjection(t *testing.T) {
	t.Parallel()
	scrub := redact.NewMCP(auth.IsSignedRedirectHost).Redact
	project := mcpserver.ProjectAudit(scrub)
	for _, tc := range []struct {
		tool, outcome string
		names         []string
		want          string
	}{
		{
			"http_request", "denied",
			[]string{"s3:ListBuckets", "s3:GetObject", "s3:ListBuckets"},
			`{"reason":"gate_denied","operations":["s3:GetObject","s3:ListBuckets"]}`,
		},
		{
			"lookup_read", "ok",
			[]string{"get:/openapi*"},
			`{"reason":"ok","operations":["get:/openapi*"],"status":200,"response_bytes":42,"truncated":false}`,
		},
		{
			"http_request", "error",
			[]string{"GET:/repos/{owner}/{repo}", "?" + auditMarker},
			`{"reason":"error","operations":["GET:/repos/{owner}/{repo}"],"operations_truncated":true}`,
		},
		{
			"http_request", "denied",
			[]string{"get:example.io/ghp_" + strings.Repeat("Q", 36)},
			`{"reason":"gate_denied","operations_truncated":true}`,
		},
		{"api_reference", "ok", []string{auditMarker}, `{"reason":"ok"}`},
	} {
		t.Run(tc.tool+"/"+tc.outcome, func(t *testing.T) {
			t.Parallel()
			ctx, result := audit.WithResult(audit.WithScope(t.Context(), audit.Scope{Origin: "mcp"}))
			record := audit.OperationRecorder(ctx, scrub)
			for _, name := range tc.names {
				record(name)
			}
			if tc.tool == "lookup_read" {
				audit.MarkHTTP(ctx, 200, 42, false)
			}
			rec := audit.Record{
				Tool: tc.tool, Phase: audit.PhaseAttempt, Facts: result.Facts(),
				Arguments: audit.RawArgs(`{"operation":"` + auditMarker + `"}`),
			}
			attempt, line := logProjection(t, project, rec)
			if attempt.Result != "" || strings.Contains(line, "operation") || strings.Contains(line, auditMarker) {
				t.Fatalf("attempt contains operation data: %s", line)
			}
			rec.Phase, rec.Outcome = audit.PhaseResult, tc.outcome
			got, line := logProjection(t, project, rec)
			if got.Result != tc.want || strings.Contains(line, auditMarker) ||
				!bytes.Equal(attempt.Arguments, got.Arguments) {
				t.Fatalf("got %s, want result %s and identical arguments", line, tc.want)
			}
		})
	}
}

func logProjection(t *testing.T, project func(audit.Record) audit.Record, rec audit.Record) (audit.Record, string) {
	t.Helper()
	var lines bytes.Buffer
	r := redact.NewMCP(auth.IsSignedRedirectHost)
	logger := audit.New(&lines, audit.WithProjection(project), audit.WithTextRedactor(r.Redact))
	if err := logger.Log(rec); err != nil {
		t.Fatal(err)
	}
	var decoded audit.Record
	if err := json.Unmarshal(lines.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded, lines.String()
}

func TestMCP_AuditHostLength(t *testing.T) {
	t.Parallel()

	project := mcpserver.ProjectAudit(func(s string) string { return s })
	limit := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61)
	for host, want := range map[string]string{strings.ToUpper(limit): limit, limit + "c": "unrecognized"} {
		rec := project(audit.Record{
			Tool: "http_request", Phase: audit.PhaseAttempt,
			Arguments: audit.RawArgs(`{"url":"https://` + host + `/"}`),
		})
		if !strings.Contains(string(rec.Arguments), `"host":"`+want+`"`) {
			t.Fatalf("host length %d projected as %s", len(host), rec.Arguments)
		}
	}
}

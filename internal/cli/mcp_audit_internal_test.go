package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/config"
)

const projectionMarker = "fixture-16b-opaque-signing-value"

func TestMCP_ProjectedAuditAndDiagnostics(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	p.d.loadConfig = func(string) (config.Config, error) {
		cfg := validCfg()
		cfg.Audit.Enabled, cfg.Audit.Path = true, path
		return cfg, nil
	}
	bootstrap := make(chan func(error), 1)
	waiting := make(chan struct{})
	p.d.mcpPorts.openAudit = func(cfg config.Config, prov *audit.AgentProvenance, opts auditSinkOptions) (
		audit.Sink, func() error, error,
	) {
		opts.options = append(opts.options, audit.WithDrainNotice(func(d time.Duration) {
			p.d.mcp.diag.AuditDrain(d)
			close(waiting)
		}))
		return openAuditSinkShell(cfg, prov, opts)
	}
	p.d.getProvidersContext = func(
		_ context.Context, cfg auth.HardeningConfig, _ bool, status func(auth.ConnectorStatus),
	) []auth.Provider {
		fmt.Fprintln(cfg.Diagnostics, projectionMarker)
		status(auth.ConnectorStatus{Name: "github", Reason: projectionMarker, Actionable: true})
		return []auth.Provider{&mcpProjectionTarget{bootstrap: bootstrap}}
	}

	done := p.execute(t, "mcp", "--verbose")
	writeMCPFrame(t, p.in, mcpInitialize)
	assertMCPFrame(t, p.read, "cynative")
	writeMCPFrame(t, p.in, mcpInitialized)
	calls := []struct{ tool, args string }{
		{"http_request", `{"method":"GET","url":"https://user:` + projectionMarker +
			`@k8s.example/v1?opaque=` + projectionMarker + `","auth_provider":"kubernetes","body":"` + projectionMarker + `"}`},
		{"code_execution", fmt.Sprintf(`{"code":%q}`, `try { await http_request({method:"GET",
url:"https://k8s.example/v1?opaque=" + "`+projectionMarker+`",auth_provider:"kubernetes"}); } catch (_) {}
console.log("`+projectionMarker+`");`)},
		{"api_reference", `{"connector":"kubernetes","model":"core/v1","operation":"` + projectionMarker +
			`","kubernetes_auth":{}}`},
	}
	for i, call := range calls {
		writeMCPFrame(t, p.in, fmt.Sprintf(
			`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`,
			i+3, call.tool, call.args,
		))
		assertMCPFrame(t, p.read, "content")
	}
	endBootstrap := awaitMCP(t, bootstrap)
	_ = p.in.Close()
	awaitMCP(t, waiting)
	endBootstrap(fmt.Errorf("%s", projectionMarker))
	if err := awaitMCP(t, done); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), projectionMarker) || strings.Contains(p.diag.String(), projectionMarker) {
		t.Fatal("MCP audit or stderr contains the planted signing value")
	}
	diag := p.diag.String()
	for _, want := range []string{
		"cynative mcp: connector connector=github state=unavailable reason=error",
		"cynative mcp: call tool=http_request outcome=error reason=refused",
		"cynative mcp: call tool=lookup_bootstrap outcome=error reason=error",
		"cynative mcp: audit_wait duration_ms=",
	} {
		if !strings.Contains(diag, want) {
			t.Errorf("missing diagnostic %q in %q", want, diag)
		}
	}
	assertProjectedRecords(t, data)
}

func assertProjectedRecords(t *testing.T, data []byte) {
	t.Helper()
	seen := make(map[string]int)
	var last audit.Record
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		seen[rec.Tool]++
		last = rec
		if !strings.Contains(string(rec.Arguments), `"projection":"mcp/1"`) {
			t.Fatalf("unprojected arguments for %s", rec.Tool)
		}
	}
	if last.Tool != audit.ToolLookupBootstrap || last.Phase != audit.PhaseResult ||
		last.Result != `{"reason":"error"}` {
		t.Fatalf("last record is not the projected late bootstrap result: %+v", last)
	}
	want := map[string]int{
		"http_request":     4,
		"code_execution":   2,
		"api_reference":    2,
		"lookup_read":      2,
		"lookup_bootstrap": 2,
	}
	for tool, count := range want {
		if seen[tool] != count {
			t.Errorf("%s has %d records, want %d", tool, seen[tool], count)
		}
	}
}

type mcpProjectionTarget struct {
	authtest.FailingProvider

	bootstrap chan<- func(error)
}

func (mcpProjectionTarget) Name() string { return "kubernetes" }

func (p mcpProjectionTarget) PrepareLookup(apiref.Query, json.RawMessage) (auth.TargetLookup, error) {
	return mcpProjectionLookup{bootstrap: p.bootstrap}, nil
}

type mcpProjectionLookup struct{ bootstrap chan<- func(error) }

func (mcpProjectionLookup) Block() json.RawMessage { return json.RawMessage(`{}`) }

func (l mcpProjectionLookup) Resolve(ctx context.Context) (auth.Target, error) {
	observer, _ := auth.BootstrapObserverFrom(ctx)
	end, err := observer.Begin("kubernetes", "clusterrole", projectionMarker)
	if err != nil {
		return auth.Target{}, err //nolint:wrapcheck // The fixture forwards the audit failure.
	}
	l.bootstrap <- end
	return auth.Target{Endpoint: "https://k8s.example", Identity: "fixture"}, nil
}

func (mcpProjectionLookup) Admit(_ auth.Target, r auth.MetadataRead) bool {
	return r.Path == "/version"
}

func (mcpProjectionLookup) Answer(ctx context.Context, _ auth.Target, rd auth.MetadataReader) apiref.Result {
	_, _ = rd.Read(ctx, auth.MetadataRead{Path: "/version"})
	return apiref.Result{Outcome: apiref.OutcomeUnavailable, Reason: projectionMarker}
}

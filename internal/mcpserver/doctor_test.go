package mcpserver_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/mcpserver"
)

func TestMCP_CheckReadiness(t *testing.T) {
	t.Parallel()
	worker := func(failure error) fixtureTool {
		return fixtureTool{name: codeToolName, run: func(context.Context, string) (string, error) {
			return "42", failure
		}}
	}
	ok := configFor(t, fixtureTool{name: httpToolName}, worker(nil))
	broken := configFor(t, worker(errors.New("private worker error")))
	failedAudit := ok
	failedAudit.Sink = auditFunc(func(audit.Record) error { return audit.ErrLog })
	managed := []auth.Provider{&authtest.LoopbackProvider{ProviderName: "gke"}}
	for _, tc := range []struct {
		name      string
		cfg       mcpserver.ServerConfig
		providers []auth.Provider
		required  []string
		wantErr   string
	}{
		{name: "empty inventory", cfg: ok},
		{name: "managed provider", cfg: ok, providers: managed, required: []string{"gke"}},
		{name: "missing", cfg: ok, required: []string{"private-name"}, wantErr: "required connector unavailable"},
		{name: "no tool", cfg: configFor(t), wantErr: "worker failed"},
		{name: "worker start", cfg: broken, wantErr: "worker failed"},
		{name: "audit failure", cfg: failedAudit, wantErr: "audit failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var diag bytes.Buffer
			d := mcpserver.NewDiagnostics(&diag)
			server := mcpserver.New(tc.cfg)
			err := server.CheckReadiness(d, tc.cfg.Sink != nil, tc.providers, tc.required)
			if (err == nil) != (tc.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("CheckReadiness = %v, want %q", err, tc.wantErr)
			}
			if flushErr := d.Flush(t.Context()); flushErr != nil {
				t.Fatal(flushErr)
			}
			if strings.Contains(diag.String(), "private") || (tc.name == "empty inventory" &&
				!strings.Contains(diag.String(), "audit=disabled connectors=0")) {
				t.Fatal("unexpected readiness diagnostics")
			}
		})
	}
}

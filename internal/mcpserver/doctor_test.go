package mcpserver_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/mcpserver"
)

func probeWorker(failure error) fixtureTool {
	return fixtureTool{name: codeToolName, run: func(context.Context, string) (string, error) {
		return "42", failure
	}}
}

// exampleStatuses has one connector available, three without configuration and
// two failed. The raw reasons are private and must never be printed.
func exampleStatuses() []auth.ConnectorStatus {
	absent := func(name string) auth.ConnectorStatus {
		return auth.ConnectorStatus{Name: name, Reason: "private reason", Result: auth.ResultNotConfigured}
	}
	return []auth.ConnectorStatus{
		absent("kubernetes"),
		{Name: "gcp", Reason: "private reason", Failure: auth.ConnectorFailure{
			Step: auth.StepAuthentication, Cause: auth.CauseExpired,
		}},
		absent("gitlab"),
		{Name: "github", Identity: "private identity", Result: auth.ResultAvailable, Available: true},
		absent("azure"),
		{Name: "aws", Reason: "private reason", Failure: auth.ConnectorFailure{
			Step: auth.StepPolicyCheck, Cause: auth.CausePermission, Permission: "iam:SimulateCustomPolicy",
		}},
	}
}

const (
	exampleGroups = `MCP Doctor

Available (1)
  ✓ GitHub

Not configured (3)
  - GitLab
  - Azure
  - Kubernetes

Failed (2)
  ✗ AWS    Policy check failed. Missing permission ` + "`iam:SimulateCustomPolicy`" + `.
  ✗ GCP    Authentication failed. Credentials expired.

`
	exampleChecks = `System checks
  ✓ Audit log open
  ✓ JavaScript worker passed

`
	exampleCounts = "1 available, 3 not configured, 2 failed\n"
	reportLimits  = "Available means startup checks passed. Resource access is checked during each request.\n"
)

// runDoctor settles one readiness check through the real supervisor and returns
// the report with the exit code.
func runDoctor(
	t *testing.T, cfg mcpserver.ServerConfig, statuses []auth.ConnectorStatus, required ...string,
) (string, int) {
	t.Helper()
	report := mcpserver.NewDoctorReport()
	f := newLifecycle(t, func(sc *mcpserver.SupervisorConfig) { sc.Report = report })
	report.AuditReady(true)
	var providers []auth.Provider
	for _, status := range statuses {
		report.Connector(status)
		if status.Available {
			providers = append(providers, &authtest.LoopbackProvider{ProviderName: status.Name})
		}
	}
	cfg.OnStop = f.sup.Stop
	report.Discovered(t.Context(), auth.SupportedConnectors(auth.HardeningConfig{}))
	f.sup.Stop(mcpserver.New(cfg).CheckReadiness(report, providers, required))
	code := <-f.exit
	return f.diag.String(), code
}

func TestDoctorReport_Verdict(t *testing.T) {
	t.Parallel()
	failedChecks := strings.Replace(exampleChecks, "✓ JavaScript worker passed", "✗ JavaScript worker failed", 1)
	failedAudit := strings.NewReplacer("✓ Audit log open", "✗ Audit log failed",
		"✓ JavaScript worker passed", "- JavaScript worker check not finished").Replace(exampleChecks)
	for _, tc := range []struct {
		name     string
		setup    func(*mcpserver.ServerConfig)
		required []string
		checks   string
		verdict  string
		code     int
	}{
		{
			name: "optional failures", checks: exampleChecks,
			verdict: "Doctor passed with optional connector failures",
		},
		{
			name: "required connector available", required: []string{"GitHub"}, checks: exampleChecks,
			verdict: "Doctor passed with optional connector failures",
		},
		{
			name: "required connector failed", required: []string{"aws"}, checks: exampleChecks, code: 1,
			verdict: "Doctor failed because the required connector AWS is not available",
		},
		{
			name: "required connector not configured", required: []string{"azure"}, checks: exampleChecks, code: 1,
			verdict: "Doctor failed because the required connector Azure is not available",
		},
		{
			name: "required cluster", required: []string{"eks"}, checks: exampleChecks, code: 1,
			verdict: "Doctor failed because the required connector EKS is not available",
		},
		{
			name: "unknown required name", required: []string{"private-name"}, checks: exampleChecks, code: 1,
			verdict: "Doctor failed because the required connector is not one that Cynative supports",
		},
		{
			name: "worker failed", checks: failedChecks, code: 1,
			setup: func(cfg *mcpserver.ServerConfig) {
				cfg.Tools[1] = probeWorker(errors.New("private worker error"))
			},
			verdict: "Doctor failed because a system check failed",
		},
		{
			name: "no worker tool", checks: failedChecks, code: 1,
			setup:   func(cfg *mcpserver.ServerConfig) { cfg.Tools = cfg.Tools[:1] },
			verdict: "Doctor failed because a system check failed",
		},
		{
			name: "audit write failed", checks: failedAudit, code: 1,
			setup: func(cfg *mcpserver.ServerConfig) {
				cfg.Sink = auditFunc(func(audit.Record) error { return audit.ErrLog })
			},
			verdict: "Doctor failed because a system check failed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cfg := configFor(t, fixtureTool{name: httpToolName}, probeWorker(nil))
				if tc.setup != nil {
					tc.setup(&cfg)
				}
				got, code := runDoctor(t, cfg, exampleStatuses(), tc.required...)
				want := exampleGroups + tc.checks + exampleCounts + tc.verdict + "\n" + reportLimits
				if got != want || code != tc.code {
					t.Errorf("exit %d, want %d, with report:\n%s\nwant:\n%s", code, tc.code, got, want)
				}
			})
		})
	}
}

// Every supported connector, managed clusters included, needs a display name.
func TestDoctorReport_RequiredName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cfg := configFor(t, probeWorker(nil))
		for _, connector := range auth.SupportedConnectors(auth.HardeningConfig{}) {
			got, code := runDoctor(t, cfg, nil, connector.Name)
			want := "required connector " + connector.Name + " is not available"
			if code != 1 || !strings.Contains(strings.ToLower(got), want) {
				t.Errorf("exit %d without %q in:\n%s", code, want, got)
			}
		}
	})
}

// A clean run has no failures to mention, and a connector that never reported a
// status is not dropped or called available.
func TestDoctorReport_Groups(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		statuses := exampleStatuses()
		for i := range statuses {
			statuses[i] = auth.ConnectorStatus{Name: statuses[i].Name, Available: true, Result: auth.ResultAvailable}
		}
		cfg := configFor(t, probeWorker(nil))
		got, code := runDoctor(t, cfg, statuses)
		if code != 0 || !strings.Contains(got, "\n6 available, 0 not configured, 0 failed\nDoctor passed\n") ||
			strings.Contains(got, "Failed (") || strings.Contains(got, "Not configured (") {
			t.Errorf("clean run exited %d with:\n%s", code, got)
		}
		got, _ = runDoctor(t, cfg, statuses[1:])
		if !strings.Contains(got, "Failed (1)\n  ✗ Kubernetes    Discovery failed.\n") {
			t.Errorf("missing status rendered as:\n%s", got)
		}
	})
}

func TestDoctorReport_AccessWarnings(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		got, code := runDoctor(t, configFor(t, probeWorker(nil)), []auth.ConnectorStatus{
			{Name: "aws", Available: true, Warn: true, Unscoped: true, Result: auth.ResultAvailable},
			{Name: "github", Available: true, Warn: true, Result: auth.ResultAvailable},
			{Name: "gcp", Warn: true},
		})
		const want = `Access warnings (2)
  ! GitHub    The configured permissions allow more than the read-only default.
  ! AWS       Requests carry the full base credentials, because AWS could not limit the role session.

System checks
`
		if code != 0 || !strings.Contains(got, want) {
			t.Errorf("exit %d with:\n%s", code, got)
		}
	})
}

// A check that stops before discovery still says how far it got.
func TestDoctorReport_Incomplete(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		reason error
		before func(*mcpserver.DoctorReport)
		want   string
	}{
		{
			name: "config", reason: mcpserver.ErrConfig,
			want: "  ✗ Configuration failed to load\n  - Audit log not checked\n  - Connector checks not finished\n" +
				"  - JavaScript worker check not finished\n\nDoctor failed because a system check failed\n",
		},
		{
			name: "proxy", reason: mcpserver.ErrEgress,
			want: "  ✗ Proxy settings failed to load\n  - Audit log not checked\n  - Connector checks not finished\n" +
				"  - JavaScript worker check not finished\n\nDoctor failed because a system check failed\n",
		},
		{
			name: "audit open", reason: audit.ErrLog,
			want: "  ✗ Audit log failed\n  - Connector checks not finished\n  - JavaScript worker check not finished\n\n" +
				"Doctor failed because a system check failed\n",
		},
		{
			name: "interrupted with audit disabled", reason: errors.New("private interruption"),
			before: func(r *mcpserver.DoctorReport) {
				stopped, stop := context.WithCancel(context.Background())
				stop()
				r.AuditReady(false)
				r.Connector(auth.ConnectorStatus{Name: "aws"}) // Failed only because discovery stopped.
				r.Discovered(stopped, auth.SupportedConnectors(auth.HardeningConfig{}))
			},
			want: "  - Audit log disabled\n  - Connector checks not finished\n  - JavaScript worker check not finished\n\n" +
				"Doctor failed because the checks did not finish\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				report := mcpserver.NewDoctorReport()
				if tc.before != nil {
					tc.before(report)
				}
				f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Report = report })
				f.sup.Stop(tc.reason)
				code, want := <-f.exit, "MCP Doctor\n\nSystem checks\n"+tc.want
				if got := f.diag.String(); code != 1 || got != want {
					t.Errorf("exit %d with:\n%s\nwant:\n%s", code, got, want)
				}
			})
		})
	}
}

// Shutdown can still fail after every check passed. The report must not claim a
// pass then.
func TestDoctorReport_Shutdown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		closer func() error
		want   []string
	}{
		{
			name: "audit close failed", closer: func() error { return errors.New("private close error") },
			want: []string{"✗ Audit log failed", "Doctor failed because a system check failed"},
		},
		{
			name: "audit close too slow",
			closer: func() error {
				time.Sleep(2 * mcpserver.ShutdownTimeout)
				return nil
			},
			want: []string{"✗ Audit log incomplete", "Doctor failed because shutdown took too long"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				report := mcpserver.NewDoctorReport()
				f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Report = report })
				f.openLogger(t, tc.closer)
				report.AuditReady(true)
				for _, status := range exampleStatuses() {
					report.Connector(auth.ConnectorStatus{Name: status.Name, Result: auth.ResultAvailable})
				}
				server := mcpserver.New(configFor(t, probeWorker(nil)))
				report.Discovered(t.Context(), auth.SupportedConnectors(auth.HardeningConfig{}))
				f.sup.Stop(server.CheckReadiness(report, nil, nil))
				code := <-f.exit
				for _, want := range tc.want {
					if !strings.Contains(f.diag.String(), want) || strings.Contains(f.diag.String(), "Doctor passed") {
						t.Errorf("missing %q in:\n%s", want, f.diag.String())
					}
				}
				if code != 1 {
					t.Errorf("exit = %d, want 1", code)
				}
				time.Sleep(2 * mcpserver.ShutdownTimeout) // Let the slow closer return.
			})
		})
	}
}

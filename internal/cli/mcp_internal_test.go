package cli

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/auth/authtest"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/scriptworker"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/workgate"
)

// TestMain routes re-exec of the test binary to the same private protocol.
// The built binary tests exercise the OS limits without the race runtime's
// address space reservations.
func TestMain(m *testing.M) {
	if scriptworker.IsCommand(os.Args) {
		if err := scriptworker.Serve(
			os.Stdin,
			os.Stdout,
			redact.NewMCP(auth.IsSignedRedirectHost).RedactUnit,
		); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const (
	mcpFixtureToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	mcpInitialize   = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`
	mcpInitialized  = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	mcpList         = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	mcpUnlistedCall = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_request",` +
		`"arguments":{"method":"GET","url":"https://api.example.com/","auth_provider":"kubernetes"}}}`
	mcpConnectorsCall = `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_connectors"}}`
	mcpTestTimeout    = 10 * time.Second
)

type firstRead struct {
	io.Reader

	once    sync.Once
	started chan struct{}
}

func (r *firstRead) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.Reader.Read(p)
}

type mcpTestPorts struct {
	d       *deps
	in, out *io.PipeWriter
	input   *firstRead
	read    *bufio.Reader
	diag    *bytes.Buffer
	signals chan func()
	exits   chan int
	closed  chan struct{}
}

func newMCPTestPorts(t *testing.T) *mcpTestPorts {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outR.Close()
	})
	d := newProcessDeps()
	d.newEgress = func() (*auth.Egress, error) { return auth.NoProxy(), nil }
	d.getProvidersContext = func(context.Context, auth.HardeningConfig, bool, func(auth.ConnectorStatus)) []auth.Provider {
		return nil
	}
	d.loadConfig = func(string) (config.Config, error) { return config.Config{}, nil }
	p := &mcpTestPorts{
		d: d, in: inW, out: outW, read: bufio.NewReader(outR), diag: new(bytes.Buffer),
		input: &firstRead{Reader: inR, started: make(chan struct{})}, closed: make(chan struct{}),
		signals: make(chan func(), 1), exits: make(chan int, 1),
	}
	d.mcpPorts.openStreams = func() (mcpStreams, error) {
		return mcpStreams{
			In: p.input, Out: p.out, PeerDiag: p.diag,
			RouteDiagnostics: func() error { return nil },
			Close: func() error {
				close(p.closed)
				return errors.Join(inR.Close(), outW.Close())
			},
		}, nil
	}
	d.mcpPorts.signals = func(stop func()) func() { p.signals <- stop; return func() {} }
	d.mcpPorts.exit = func(code int) { p.exits <- code }
	return p
}

func (p *mcpTestPorts) execute(t *testing.T, args ...string) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- executeCommand(args, p.d, func(*deps) { t.Error("research CLI was wired for MCP") })
	}()
	return done
}

func awaitMCP[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(mcpTestTimeout):
		t.Fatal("MCP fixture timed out")
		var zero T
		return zero
	}
}

func TestMCP_CommandWiring(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	d := p.d
	var gotRedactor *redact.Redactor
	var gotGate *workgate.Gate
	listed, report := make(chan struct{}), make(chan struct{})
	d.adcAnchored = func() bool {
		t.Error("MCP checked the model's default credentials")
		return false
	}
	d.loadConfig = func(path string) (config.Config, error) {
		if path != "local.yaml" {
			t.Errorf("config path = %q", path)
		}
		awaitMCP(t, p.input.started)
		cfg := validCfg()
		cfg.LLM = config.Config{}.LLM
		cfg.Audit.Enabled = true
		return cfg, nil
	}
	d.getProvidersContext = func(
		ctx context.Context, hc auth.HardeningConfig, verbose bool, status func(auth.ConnectorStatus),
	) []auth.Provider {
		awaitMCP(t, listed)
		if gate := hc.Egress.WorkGate(); gate == nil || gate != gotGate || gate.Root() != ctx || !verbose ||
			hc.Diagnostics == nil {
			t.Error("discovery did not receive MCP context, work gate, diagnostics and verbose flag")
		}
		fmt.Fprintln(hc.Diagnostics, "diagnostic token", mcpFixtureToken)
		status(auth.ConnectorStatus{Name: "github", Available: true, Identity: "@octocat", Posture: "read-only"})
		return []auth.Provider{&authtest.LoopbackProvider{ProviderName: "github"}}
	}
	d.mcpPorts.openAudit = func(
		_ config.Config, prov *audit.AgentProvenance, opts auditSinkOptions,
	) (audit.Sink, func() error, error) {
		if prov != nil || opts.actor != "mcp" || opts.auditFailed == nil || opts.auditFailed() ||
			len(opts.options) != 4 ||
			opts.diagnostics != d.errOut {
			t.Errorf("MCP sink options = %#v, provenance = %v", opts, prov)
		}
		sink := audit.New(io.Discard, opts.options...)
		return sink, func() error { close(report); return nil }, nil
	}
	d.newHTTPRequestTool = func(
		providers []auth.Provider, egress *auth.Egress, surface tools.Surface, r *redact.Redactor,
	) schema.InvokableTool {
		// The factory builds the definitions before discovery and the tools after it.
		gotGate = cmp.Or(gotGate, egress.WorkGate())
		if gotGate == nil || egress.WorkGate() != gotGate || surface != tools.SurfaceMCP {
			t.Error("HTTP tool did not receive MCP surface and work gate")
		}
		gotRedactor = r
		return tools.NewHTTPRequestToolFor(providers, egress, surface, r)
	}
	d.newCodeExecutionTool = func(
		inner []schema.InvokableTool, verbose io.Writer, concurrency int, sink audit.Sink,
		surface tools.Surface, r *redact.Redactor,
	) (schema.InvokableTool, error) {
		if r != gotRedactor || verbose != nil || sink == nil || surface != tools.SurfaceMCP {
			t.Error("script factory did not receive shared MCP collaborators")
		}
		return tools.NewCodeExecutionToolFor(inner, verbose, concurrency, sink, surface, r)
	}

	done := p.execute(t, "--config", "local.yaml", "mcp", "--verbose")
	writeMCPFrame(t, p.in, mcpInitialize)
	assertMCPFrame(t, p.read, "GitHub or GitLab. If a call fails, ask before another route",
		"- github [access=default(read-only)")
	writeMCPFrame(t, p.in, mcpInitialized)
	writeMCPFrame(t, p.in, mcpList)
	assertMCPFrame(t, p.read, "http_request", "code_execution", "api_reference", "list_connectors")
	writeMCPFrame(t, p.in, mcpUnlistedCall)
	close(listed)
	assertMCPFrame(t, p.read, "unavailable auth_provider: kubernetes (available: github)")
	writeMCPFrame(t, p.in, mcpConnectorsCall)
	assertMCPFrame(t, p.read, `\"name\":\"github\",\"state\":\"available\",\"reason\":\"ok\",\"identity\":\"@octocat\"`,
		`\"name\":\"aws\",\"state\":\"skipped\",\"reason\":\"no_usable_credentials\"`)
	_ = p.in.Close()
	if err := awaitMCP(t, done); err != nil || awaitMCP(t, p.exits) != 0 {
		t.Fatalf("clean EOF: %v", err)
	}
	awaitMCP(t, report)
	awaitMCP(t, p.closed)
	requireMCPReadyDiagnostics(t, p.diag.String())
}

// requireMCPReadyDiagnostics accepts the ready and call events in any order.
func requireMCPReadyDiagnostics(t *testing.T, got string) {
	t.Helper()
	want := regexp.MustCompile(`^cynative mcp: connector_warning
cynative mcp: connector connector=github state=available reason=ok
(cynative mcp: (ready duration_ms=\d+|call tool=(http_request|list_connectors) .*)\n){3}$`)
	if !want.MatchString(got) || !strings.Contains(got, "cynative mcp: ready ") ||
		!strings.Contains(got, " tool=http_request ") || !strings.Contains(got, " tool=list_connectors outcome=ok ") {
		t.Fatalf("diagnostics = %q", got)
	}
}

// discoverFixture sends one status of each kind to the report. As in real
// discovery, verbose affects only the inventory callback.
func discoverFixture(
	ctx context.Context, hc auth.HardeningConfig, verbose bool, status func(auth.ConnectorStatus),
) []auth.Provider {
	if hc.Egress.WorkGate().Root() != ctx {
		return nil // The report then lists no available connector.
	}
	fmt.Fprintln(hc.Diagnostics, "warning with", mcpFixtureToken)
	for _, s := range []auth.ConnectorStatus{
		{Name: "github", Result: auth.ResultNotConfigured},
		{Name: "gitlab", Result: auth.ResultNotConfigured},
		{Name: "aws", Reason: mcpFixtureToken, Actionable: true, Failure: auth.ConnectorFailure{
			Step: auth.StepAuthentication, Cause: auth.CauseHelper,
		}},
		{Name: "gcp", Result: auth.ResultNotConfigured},
		{Name: "azure", Result: auth.ResultNotConfigured},
		{Name: "kubernetes", Available: true, Identity: mcpFixtureToken, Result: auth.ResultAvailable},
	} {
		hc.Report(s)
		if verbose || s.Available || s.Actionable {
			status(s)
		}
	}
	return []auth.Provider{&authtest.LoopbackProvider{ProviderName: "kubernetes"}}
}

const doctorFixtureReport = `MCP Doctor

Available (1)
  ✓ Kubernetes

Not configured (4)
  - GitHub
  - GitLab
  - GCP
  - Azure

Failed (1)
  ✗ AWS    Executable credential helpers are not supported.

System checks
  ✓ Audit log open
  ✓ JavaScript worker passed

1 available, 4 not configured, 1 failed
%s
Available means startup checks passed. Resource access is checked during each request.
`

func TestDoctor_MCP(t *testing.T) {
	t.Parallel()
	const passed = "Doctor passed with optional connector failures"
	for _, tc := range []struct {
		name    string
		args    []string
		verdict string
		code    int
	}{
		{name: "optional failure", verdict: passed},
		{name: "verbose flag", args: []string{"--verbose"}, verdict: passed},
		{name: "required and available", args: []string{"kubernetes"}, verdict: passed},
		{
			name: "required and failed", args: []string{"aws"}, code: 1,
			verdict: "Doctor failed because the required connector AWS is not available",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, code := runDoctorFixture(t, tc.args...)
			if want := fmt.Sprintf(doctorFixtureReport, tc.verdict); got != want || code != tc.code {
				t.Errorf("exit %d, want %d, with report:\n%s\nwant:\n%s", code, tc.code, got, want)
			}
		})
	}
}

// runDoctorFixture returns the report and the exit code. It also checks that the
// command leaves stdin and stdout alone and audits its worker check.
func runDoctorFixture(t *testing.T, args ...string) (string, int) {
	t.Helper()
	p := newMCPTestPorts(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	p.d.adcAnchored = func() bool {
		t.Error("MCP checked the model's default credentials")
		return false
	}
	p.d.loadConfig = func(string) (config.Config, error) {
		cfg := cfgWith("vertex", "gemini-2.5-pro") // needs ADC, which MCP must not check.
		cfg.LLM.Keys = []schemas.Key{{VertexKeyConfig: &schemas.VertexKeyConfig{}}}
		cfg.Audit.Enabled, cfg.Audit.Path = true, path
		return cfg, nil
	}
	p.d.getProvidersContext = discoverFixture
	stdout := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(p.read)
		stdout <- string(data)
	}()
	_ = p.in.Close() // A setup check has no protocol peer.
	err := awaitMCP(t, p.execute(t, append([]string{"doctor", "--mcp"}, args...)...))
	code := awaitMCP(t, p.exits)
	if (err != nil) != (code != 0) {
		t.Errorf("exit %d does not match error %v", code, err)
	}
	select {
	case <-p.input.started:
		t.Error("doctor read stdin")
	default:
	}
	if got := awaitMCP(t, stdout); got != "" {
		t.Errorf("doctor wrote %q to stdout", got)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Count(data, []byte{'\n'}) != 2 || bytes.Contains(data, []byte("console.log")) {
		t.Errorf("expected a projected attempt and result, read error = %v", err)
	}
	return p.diag.String(), code
}

// Setup can fail before discovery. The report still explains the exit code and
// never repeats the underlying error.
func TestDoctor_MCPSetupFailure(t *testing.T) {
	t.Parallel()
	private := errors.New(mcpFixtureToken)
	for _, tc := range []struct {
		name  string
		setup func(*deps)
		want  string
	}{
		{
			name: "config", want: "✗ Configuration failed to load",
			setup: func(d *deps) { d.loadConfig = func(string) (config.Config, error) { return config.Config{}, private } },
		},
		{
			name: "proxy", want: "✗ Proxy settings failed to load",
			setup: func(d *deps) { d.newEgress = func() (*auth.Egress, error) { return nil, private } },
		},
		{
			name: "audit", want: "✗ Audit log failed",
			setup: func(d *deps) {
				d.loadConfig = func(string) (config.Config, error) {
					var cfg config.Config
					cfg.Audit.Enabled = true
					return cfg, nil
				}
				d.mcpPorts.openAudit = func(
					config.Config, *audit.AgentProvenance, auditSinkOptions,
				) (audit.Sink, func() error, error) {
					return nil, nil, private
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newMCPTestPorts(t)
			tc.setup(p.d)
			if err := awaitMCP(t, p.execute(t, "doctor", "--mcp")); err == nil || awaitMCP(t, p.exits) != 1 {
				t.Fatalf("failed setup reported readiness: %v", err)
			}
			got := p.diag.String()
			if !strings.Contains(got, tc.want) ||
				!strings.Contains(got, "\nDoctor failed because a system check failed\n") ||
				strings.Contains(got, mcpFixtureToken) {
				t.Errorf("report:\n%s", got)
			}
		})
	}
}

func TestDoctor_MCPInterrupted(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	p.d.loadConfig = func(string) (config.Config, error) {
		stopMCPTestProcess(t, p)
		return config.Config{}, nil
	}
	if err := awaitMCP(t, p.execute(t, "doctor", "--mcp")); err == nil || awaitMCP(t, p.exits) != 1 {
		t.Fatal("interrupted check reported readiness")
	}
	if got := p.diag.String(); !strings.Contains(got, "\nDoctor failed because the checks did not finish\n") {
		t.Errorf("report:\n%s", got)
	}
}

func TestMCP_StartupFailures(t *testing.T) {
	t.Parallel()
	boom := errors.New("fixture startup error")
	for _, tc := range []struct {
		name   string
		change func(*mcpTestPorts)
		ok     bool
		diag   string
	}{
		{name: "open streams", change: func(p *mcpTestPorts) {
			p.d.mcpPorts.openStreams = func() (mcpStreams, error) { return mcpStreams{}, boom }
		}},
		{name: "route streams", change: func(p *mcpTestPorts) {
			open := p.d.mcpPorts.openStreams
			p.d.mcpPorts.openStreams = func() (mcpStreams, error) {
				streams, err := open()
				streams.RouteDiagnostics = func() error { return boom }
				return streams, err
			}
		}},
		{name: "config", diag: "cynative mcp: config failed\n", change: func(p *mcpTestPorts) {
			p.d.loadConfig = func(string) (config.Config, error) { return config.Config{}, boom }
		}},
		{name: "egress", diag: "cynative mcp: egress failed\n", change: func(p *mcpTestPorts) {
			p.d.newEgress = func() (*auth.Egress, error) { return nil, boom }
		}},
		{name: "audit", change: func(p *mcpTestPorts) {
			p.d.loadConfig = func(string) (config.Config, error) {
				cfg := config.Config{}
				cfg.Audit.Enabled = true
				return cfg, nil
			}
			p.d.mcpPorts.openAudit = func(config.Config, *audit.AgentProvenance, auditSinkOptions) (audit.Sink, func() error, error) {
				return nil, nil, boom
			}
		}},
		{name: "tools", change: func(p *mcpTestPorts) {
			p.d.newCodeExecutionTool = func(
				[]schema.InvokableTool, io.Writer, int, audit.Sink, tools.Surface, *redact.Redactor,
			) (schema.InvokableTool, error) {
				return nil, boom
			}
		}},
		{name: "connect", change: func(p *mcpTestPorts) {
			p.d.mcpPorts.connect = func(context.Context, *mcpserver.Server, *mcpserver.Stdio) (mcpSession, error) {
				return mcpSession{}, boom
			}
		}},
		{name: "tools after discovery", change: func(p *mcpTestPorts) {
			build := p.d.newCodeExecutionTool
			var built atomic.Bool
			p.d.newCodeExecutionTool = func(
				inner []schema.InvokableTool, verbose io.Writer, n int, sink audit.Sink, s tools.Surface, r *redact.Redactor,
			) (schema.InvokableTool, error) {
				if built.Swap(true) {
					return nil, boom
				}
				return build(inner, verbose, n, sink, s, r)
			}
		}},
		{name: "stop during discovery", ok: true, change: func(p *mcpTestPorts) {
			p.d.getProvidersContext = func(
				context.Context, auth.HardeningConfig, bool, func(auth.ConnectorStatus),
			) []auth.Provider {
				stopMCPTestProcess(t, p)
				return nil
			}
		}},
		{name: "stop before configure", ok: true, change: func(p *mcpTestPorts) {
			p.d.loadConfig = func(string) (config.Config, error) {
				stopMCPTestProcess(t, p)
				return config.Config{}, nil
			}
		}},
		{name: "stop before attach", ok: true, change: func(p *mcpTestPorts) {
			build := p.d.newCodeExecutionTool
			p.d.newCodeExecutionTool = func(
				inner []schema.InvokableTool, verbose io.Writer, n int, sink audit.Sink, s tools.Surface, r *redact.Redactor,
			) (schema.InvokableTool, error) {
				stopMCPTestProcess(t, p)
				return build(inner, verbose, n, sink, s, r)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newMCPTestPorts(t)
			tc.change(p)
			if err := awaitMCP(t, p.execute(t, "mcp")); (err == nil) != tc.ok {
				t.Fatalf("startup result = %v", err)
			}
			if tc.diag != "" && p.diag.String() != tc.diag {
				t.Fatalf("diagnostics = %q, want %q", p.diag.String(), tc.diag)
			}
		})
	}
}

func stopMCPTestProcess(t *testing.T, p *mcpTestPorts) {
	t.Helper()
	awaitMCP(t, p.signals)()
	awaitMCP(t, p.d.mcp.root.Done())
}

func TestMCP_CobraErrors(t *testing.T) {
	t.Parallel()
	for _, argument := range []string{"unexpected", "--unexpected"} {
		t.Run(argument, func(t *testing.T) {
			t.Parallel()
			p := newMCPTestPorts(t)
			p.d.loadConfig = func(string) (config.Config, error) {
				t.Error("loaded config for an invalid invocation")
				return config.Config{}, nil
			}
			done := p.execute(t, "mcp", argument)
			if err := awaitMCP(t, done); err == nil || p.diag.String() != "cynative mcp: session failed\n" {
				t.Fatalf("argument error = %v, diagnostics = %q", err, p.diag.String())
			}
		})
	}
}

func TestMCP_SessionSettlement(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                    string
		closeErr, waitErr, want error
	}{
		{name: "close error", closeErr: io.ErrUnexpectedEOF, want: io.ErrUnexpectedEOF},
		{name: "clean SDK write during EOF", waitErr: io.ErrClosedPipe, want: io.EOF},
		{name: "SDK reply during own close", waitErr: &jsonrpc.Error{Code: -32004, Message: "connection is closing"}, want: io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := &mcpProcess{session: mcpSession{
				close: func() error { return tc.closeErr },
				wait:  func() error { return tc.waitErr },
			}}
			if err := p.closeSession(t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("closeSession = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestMCP_StuckSessionClose(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	block := func() error { <-release; return nil }
	for _, tc := range []struct {
		name    string
		session mcpSession
	}{
		{name: "close", session: mcpSession{close: block, wait: block}},
		{name: "wait", session: mcpSession{close: func() error { return nil }, wait: block}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newMCPTestPorts(t)
			connected := make(chan struct{})
			p.d.mcpPorts.connect = func(context.Context, *mcpserver.Server, *mcpserver.Stdio) (mcpSession, error) {
				close(connected)
				return tc.session, nil
			}
			done := p.execute(t, "mcp")
			awaitMCP(t, connected)
			_ = p.in.Close()
			// awaitMCP gives up long before the 50 s shutdown deadline.
			if err := awaitMCP(t, done); err == nil || awaitMCP(t, p.exits) != 1 ||
				p.diag.String() != "cynative mcp: session failed\n" {
				t.Fatalf("stuck session = %v, diagnostics = %q", err, p.diag.String())
			}
		})
	}
}

func writeMCPFrame(t *testing.T, w io.Writer, frame string) {
	t.Helper()
	if _, err := fmt.Fprintln(w, frame); err != nil {
		t.Fatal(err)
	}
}

func assertMCPFrame(t *testing.T, r *bufio.Reader, want ...string) {
	t.Helper()
	line, err := r.ReadString('\n')
	if err != nil || !json.Valid([]byte(line)) {
		t.Fatalf("expected protocol frame, got %q, %v", line, err)
	}
	for _, text := range want {
		if !strings.Contains(line, text) {
			t.Fatalf("frame missing %q: %s", text, line)
		}
	}
}

func TestMCP_InvalidCommandStreamFailure(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	boom := errors.New("stream setup failed")
	p.d.mcpPorts.openStreams = func() (mcpStreams, error) { return mcpStreams{}, boom }
	if err := awaitMCP(t, p.execute(t, "mcp", "--unexpected")); !errors.Is(err, boom) {
		t.Fatalf("invalid command with stream setup failure = %v", err)
	}
}

func TestMCP_ParentCancellation(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := NewRootCmd(p.d)
	root.SetArgs([]string{"mcp", "--verbose=false"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	writeMCPFrame(t, p.in, mcpInitialize)
	assertMCPFrame(t, p.read, "cynative")
	cancel()
	if err := awaitMCP(t, done); err != nil || awaitMCP(t, p.exits) != 0 {
		t.Fatalf("parent cancellation = %v", err)
	}
}

type barrierMCPWriter struct {
	entered chan struct{}
	release <-chan struct{}
}

func (w barrierMCPWriter) Write([]byte) (int, error) {
	close(w.entered)
	<-w.release
	return 0, io.ErrClosedPipe
}

func TestMCP_DrainReportsFailureAfterEOF(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	release := make(chan struct{})
	releaseWriter := sync.OnceFunc(func() { close(release) })
	defer releaseWriter()
	writer := barrierMCPWriter{entered: make(chan struct{}), release: release}
	open := p.d.mcpPorts.openStreams
	p.d.mcpPorts.openStreams = func() (mcpStreams, error) {
		streams, err := open()
		streams.Out = writer
		return streams, err
	}
	done := p.execute(t, "mcp")
	writeMCPFrame(t, p.in, mcpInitialize)
	awaitMCP(t, writer.entered)
	_ = p.in.Close()
	awaitMCP(t, p.d.mcp.root.Done())
	releaseWriter()
	if err := awaitMCP(t, done); err == nil || awaitMCP(t, p.exits) != 1 ||
		!strings.Contains(p.diag.String(), "cynative mcp: stdout write failed") {
		t.Fatalf("failed stdout during drain: %v, diagnostics = %q", err, p.diag.String())
	}
}

func TestMCP_StopWhileConnecting(t *testing.T) {
	t.Parallel()
	p := newMCPTestPorts(t)
	cfg := config.Config{}
	cfg.Audit.Enabled = true
	p.d.loadConfig = func(string) (config.Config, error) { return cfg, nil }
	auditClosed := make(chan struct{})
	p.d.mcpPorts.openAudit = func(
		config.Config, *audit.AgentProvenance, auditSinkOptions,
	) (audit.Sink, func() error, error) {
		return audit.New(io.Discard), func() error { close(auditClosed); return nil }, nil
	}
	connecting, release := make(chan struct{}), make(chan struct{})
	releaseConnect := sync.OnceFunc(func() { close(release) })
	defer releaseConnect()
	p.d.mcpPorts.connect = func(
		_ context.Context, _ *mcpserver.Server, stdio *mcpserver.Stdio,
	) (mcpSession, error) {
		close(connecting)
		<-release
		return mcpSession{
			close: func() error {
				select {
				case <-auditClosed:
				default:
					t.Error("session closed before audit")
				}
				return stdio.Close()
			},
			wait: func() error { return nil },
		}, nil
	}

	done := p.execute(t, "mcp")
	awaitMCP(t, connecting)
	stopMCPTestProcess(t, p)
	select {
	case <-p.d.mcp.startupDone:
		t.Fatal("startup completed before Connect returned")
	default:
	}
	releaseConnect()
	if err := awaitMCP(t, done); err != nil || awaitMCP(t, p.exits) != 0 {
		t.Fatalf("clean shutdown during Connect: %v", err)
	}
}

func TestSharedAuditBackupLimit(t *testing.T) {
	t.Parallel()

	for _, actor := range []string{"research", mcpCommandName} {
		t.Run(actor, func(t *testing.T) {
			t.Parallel()
			testAuditBackupLimit(t, actor)
		})
	}
}

func testAuditBackupLimit(t *testing.T, actor string) {
	t.Helper()
	dir := t.TempDir()
	cfg := validCfg()
	cfg.Audit.Enabled, cfg.Audit.Path, cfg.Audit.MaxSizeMB = true, filepath.Join(dir, "audit.log"), 1
	cfg.Audit.RetentionDays = 30
	const capBackups = 10
	now := time.Now().UTC().Add(-time.Hour)
	for i := range capBackups + 1 {
		stamp := now.Add(time.Duration(i) * time.Second).Format("2006-01-02T15-04-05.000")
		if err := os.WriteFile(filepath.Join(dir, "audit-"+stamp+".log"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cfg.Audit.Path, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	assertCount := func(want int) {
		t.Helper()
		archives, err := filepath.Glob(filepath.Join(dir, "audit-*.log*"))
		if err != nil || len(archives) != want {
			t.Fatalf("backups=%d want=%d err=%v", len(archives), want, err)
		}
	}
	open := newAuditSinkShell
	if actor == mcpCommandName {
		open = func(c config.Config, p *audit.AgentProvenance) (audit.Sink, func() error, error) {
			return openAuditSinkShell(c, p, auditSinkOptions{actor: mcpCommandName, diagnostics: io.Discard})
		}
	}
	sink, closeAudit, err := open(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertCount(capBackups + 1)
	if err = sink.Log(audit.Record{}); err != nil {
		t.Fatal(err)
	}
	if err = closeAudit(); err != nil {
		t.Fatal(err)
	}
	assertCount(capBackups)
}

// Delay the timer callback and move the settlement clock to the deadline
// only once the real active file has been created by the probe.
type probeClock struct {
	workgate.Clock

	path string
}

func (c probeClock) Now() time.Time {
	start := time.Unix(0, 0)
	if _, err := os.Stat(c.path); err == nil {
		return start.Add(mcpserver.AuditOpenTimeout)
	}
	return start
}

func (c probeClock) AfterFunc(d time.Duration, f func()) workgate.Timer {
	if d == mcpserver.AuditOpenTimeout {
		d = time.Hour
	}
	return c.Clock.AfterFunc(d, f)
}

func TestMCP_ExpiredProbeDoesNotClaimBackupNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit")
	p := newMCPTestPorts(t)
	p.d.mcpPorts.clock = probeClock{Clock: workgate.RealClock(), path: path}
	p.d.loadConfig = func(string) (config.Config, error) {
		cfg := validCfg()
		cfg.Audit.Enabled, cfg.Audit.Path = true, path
		return cfg, nil
	}
	if err := awaitMCP(t, p.execute(t, "mcp")); err == nil || !strings.Contains(p.diag.String(), "audit failed") {
		t.Fatalf("expected audit startup failure, got %v, %q", err, p.diag.String())
	}
	for _, name := range []string{path, path + ".lock"} {
		if info, err := os.Stat(name); err != nil || info.Size() != 0 {
			t.Fatalf("late probe left an unexpected claim on %q: %v, %v", name, info, err)
		}
	}
	next, err := audit.Open(audit.FileConfig{Path: path + ".gz"})
	if err != nil {
		t.Fatalf("sibling blocked by late MCP probe: %v", err)
	}
	if err = next.Close(); err != nil {
		t.Fatal(err)
	}
}

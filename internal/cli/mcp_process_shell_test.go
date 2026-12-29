//go:build unix || windows

package cli //nolint:testpackage // The subprocess fixture injects private composition ports.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log" //nolint:depguard // The fixture verifies the standard logger path.
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpToolCall   = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"code_execution","arguments":{"code":"await http_request({})"}}}`
	mcpCancelCall = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3}}`
	mcpCrashText  = "unhandled fixture crash on the runtime stderr handle"
)

type mcpChild struct {
	in, out        *os.File
	stdout, stderr *bufio.Reader
	exited         <-chan error
}

func TestMCP_ProcessStreams(t *testing.T) {
	t.Parallel()
	p := launchMCPChild(t, mcpFixture(t, "streams"), "")
	writeMCPFrame(t, p.in, mcpInitialize)
	assertMCPFrame(t, p.stdout, "cynative")
	// The child runs during discovery, which EOF would stop.
	const want = "cynative mcp: connector connector=github state=unavailable reason=error\n"
	if line, err := p.stderr.ReadString('\n'); err != nil || line != want {
		t.Fatalf("first stderr line = %q, %v", line, err)
	}
	if err := p.in.Close(); err != nil {
		t.Fatal(err)
	}
	p.expectExit(t, 0)
	if diag, err := io.ReadAll(p.stderr); err != nil || len(diag) != 0 {
		t.Fatalf("extra stderr = %q, %v", diag, err)
	}
	assertMCPNoOutput(t, p.stdout)
}

func TestMCP_FatalWithFullStderr(t *testing.T) {
	t.Parallel()
	stderr := launchMCPChild(t, mcpFixture(t, "fatal"), "stderr")
	stderr.expectExit(t, 2)
	got, err := io.ReadAll(stderr.stderr)
	if err != nil || len(got) == 0 || len(bytesWithoutPadding(got)) != 0 {
		t.Fatalf("raw fatal diagnostics reached peer: %q, %v", bytesWithoutPadding(got), err)
	}
	assertMCPNoOutput(t, stderr.stdout)
}

func bytesWithoutPadding(b []byte) string { return strings.TrimLeft(string(b), "x") }

func TestMCP_ProcessShutdown(t *testing.T) {
	t.Parallel()
	binary := buildMCPBinary(t)
	t.Run("built binary EOF", func(t *testing.T) {
		t.Parallel()
		cmd := mcpBinaryCommand(t, binary)
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		cmd.Env = append(cmd.Env, "CYNATIVE_AUDIT_PATH="+path)
		p := startMCPBinary(t, cmd)
		writeMCPFrame(t, p.in, mcpInitialized)
		runMCPFreshScripts(t, p)
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectExit(t, 0)
		assertMCPNoOutput(t, p.stdout)
		assertMCPCallRecords(t, path)
	})
	testMCPProcessSignals(t, binary)
	t.Run("audit closer after EOF", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "audit"), "")
		writeMCPFrame(t, p.in, mcpInitialize)
		assertMCPFrame(t, p.stdout, "cynative")
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectExit(t, 0)
		p.diagnostic(t, "fixture audit closer")
	})
}

func runMCPFreshScripts(t *testing.T, p *mcpChild) {
	t.Helper()
	for i, script := range []string{
		`globalThis.testState = 42; console.log("first script"); // ` + mcpFixtureToken,
		`console.log(typeof globalThis.testState)`,
	} {
		const call = `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"code_execution","arguments":{"code":%q}}}`
		writeMCPFrame(t, p.in, fmt.Sprintf(call, i+2, script))
		assertMCPFrame(t, p.stdout, []string{"first script", "undefined"}[i])
	}
}

func assertMCPCallRecords(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), mcpFixtureToken) {
		t.Fatal("audit arguments contained the fixture token")
	}
	var records []audit.Record
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		var rec audit.Record
		if decodeErr := json.Unmarshal([]byte(line), &rec); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		records = append(records, rec)
	}
	if len(records) != 4 {
		t.Fatalf("got %d audit records, want 4: %s", len(records), data)
	}
	first := records[0]
	for i, rec := range records {
		if rec.Actor != "mcp" || rec.Origin != "mcp" || rec.SessionID != first.SessionID ||
			rec.RunID != first.RunID || rec.CallID != records[i-i%2].CallID || rec.CallID == "" {
			t.Fatalf("unmatched MCP record: %+v", rec)
		}
		if i%2 == 1 && (rec.Phase != audit.PhaseResult || rec.Decision != audit.DecisionDelegated) {
			t.Fatalf("MCP result record = %+v", rec)
		}
	}
	if first.SessionID == "" || first.RunID == "" || first.CallID == records[2].CallID {
		t.Fatalf("missing or repeated IDs: %s", data)
	}
}

func TestMCP_ProcessStartupEOF(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode string
		code int
	}{
		{mode: "probe", code: 0},
		{mode: "stalled-probe", code: 1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			p := launchMCPChild(t, mcpFixture(t, tc.mode), "")
			p.diagnostic(t, "fixture probe started")
			writeMCPFrame(t, p.in, mcpInitialize)
			assertMCPFrame(t, p.stdout, "cynative")
			writeMCPFrame(t, p.in, mcpInitialized)
			// The fixture has one slot, so a busy reply shows that the other call holds it.
			writeMCPFrame(t, p.in, mcpToolCall)
			writeMCPFrame(t, p.in, strings.Replace(mcpToolCall, `"id":3`, `"id":4`, 1))
			assertMCPFrame(t, p.stdout, "busy, retry shortly")
			if err := p.in.Close(); err != nil {
				t.Fatal(err)
			}
			p.expectExit(t, tc.code)
			assertMCPNoOutput(t, p.stdout)
		})
	}
}

func TestMCP_ProcessBlockedPeer(t *testing.T) {
	t.Parallel()
	t.Run("cancel then EOF on unread stdout", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "audit"), "stdout")
		startMCPFixtureTool(t, p)
		writeMCPFrame(t, p.in, mcpCancelCall)
		p.diagnostic(t, "fixture call cancelled")
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectExit(t, 0)
		p.diagnostic(t, "fixture audit closer")
		out, err := io.ReadAll(p.stdout)
		if err != nil || strings.Contains(string(out), `"id":3`) {
			t.Fatalf("cancelled call wrote a reply: %q, %v", out, err)
		}
	})
	t.Run("duplicate active ID on unread stdout", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "audit"), "stdout")
		startMCPFixtureTool(t, p)
		writeMCPFrame(t, p.in, mcpToolCall)
		p.expectExit(t, 1)
		p.diagnostic(t, "duplicate request ID")
	})
	t.Run("unread stderr", func(t *testing.T) {
		t.Parallel()
		marker := filepath.Join(t.TempDir(), "closer")
		cmd := mcpFixture(t, "audit")
		cmd.Args = append(cmd.Args, marker)
		p := launchMCPChild(t, cmd, "stderr")
		writeMCPFrame(t, p.in, mcpInitialize)
		assertMCPFrame(t, p.stdout, "cynative")
		if err := p.in.Close(); err != nil {
			t.Fatal(err)
		}
		p.expectExit(t, 0)
		if _, err := os.Stat(marker); err != nil {
			t.Fatalf("audit closer did not run: %v", err)
		}
	})
	t.Run("closed stdout and open stdin", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "audit"), "")
		if err := p.out.Close(); err != nil {
			t.Fatal(err)
		}
		writeMCPFrame(t, p.in, mcpInitialize)
		p.expectExit(t, 1)
		p.diagnostic(t, "fixture audit closer")
		p.diagnostic(t, "cynative mcp: stdout write failed")
	})
}

func TestMCP_ProcessAuditStalls(t *testing.T) {
	t.Parallel()
	t.Run("append", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "stalled-append"), "")
		writeMCPFrame(t, p.in, mcpInitialize)
		assertMCPFrame(t, p.stdout, "cynative")
		writeMCPFrame(t, p.in, mcpInitialized)
		writeMCPFrame(t, p.in, mcpToolCall)
		p.diagnostic(t, "fixture audit appending")
		p.expectExit(t, 1)
		p.diagnostic(t, "audit incomplete")
		assertMCPNoOutput(t, p.stdout)
	})
	t.Run("open", func(t *testing.T) {
		t.Parallel()
		p := launchMCPChild(t, mcpFixture(t, "stalled-open"), "")
		p.diagnostic(t, "fixture audit opening")
		writeMCPFrame(t, p.in, mcpInitialize)
		p.expectExit(t, 1)
		p.diagnostic(t, "cynative mcp: audit failed")
		assertMCPNoOutput(t, p.stdout)
	})
}

func startMCPFixtureTool(t *testing.T, p *mcpChild) {
	t.Helper()
	writeMCPFrame(t, p.in, mcpInitialize)
	writeMCPFrame(t, p.in, mcpInitialized)
	writeMCPFrame(t, p.in, mcpToolCall)
	p.diagnostic(t, "fixture inner tool started")
}

func TestMCPFixture(_ *testing.T) {
	if len(os.Args) < 4 || os.Args[2] != "--" {
		return
	}
	mode := os.Args[3]
	var marker string
	if len(os.Args) > 4 {
		marker = os.Args[4]
	}
	if mode == "inherited-child" {
		runMCPInheritedStreams()
		os.Exit(0)
	}

	d := newProcessDeps()
	d.newEgress = func() (*auth.Egress, error) { return auth.NoProxy(), nil }
	d.loadConfig = func(string) (config.Config, error) {
		cfg := config.Config{}
		cfg.Audit.Enabled = mode == "audit" || strings.HasPrefix(mode, "stalled-")
		return cfg, nil
	}
	// Other modes use test-only stderr markers to synchronize across the process boundary.
	var fixtureDiag io.Writer
	d.mcpPorts.openStreams = func() (mcpStreams, error) {
		streams, err := openMCPStreams()
		fixtureDiag = streams.PeerDiag
		return streams, err
	}
	d.configuredConnectors = func(auth.HardeningConfig) []auth.Connector { return nil }
	d.getProvidersContext = func(
		ctx context.Context, cfg auth.HardeningConfig, verbose bool, status func(auth.ConnectorStatus),
	) []auth.Provider {
		return fixtureMCPDiscovery(mode, fixtureDiag)(ctx, cfg, verbose, status)
	}
	d.mcpPorts.openAudit = func(cfg config.Config, prov *audit.AgentProvenance, opts auditSinkOptions) (audit.Sink, func() error, error) {
		return fixtureMCPAudit(mode, marker, fixtureDiag)(cfg, prov, opts)
	}
	d.newHTTPRequestTool = func([]auth.Provider, *auth.Egress, tools.Surface, *redact.Redactor) schema.InvokableTool {
		return mcpFixtureTool{diag: fixtureDiag}
	}
	if strings.HasPrefix(mode, "stalled-") {
		d.mcpPorts.clock = shortMCPShutdownClock{Clock: workgate.RealClock()}
	}

	err := executeCommand([]string{"mcp"}, d, func(*deps) { panic("research wiring in MCP fixture") })
	os.Exit(ExitCodeFor(err))
}

type shortMCPShutdownClock struct{ workgate.Clock }

func (c shortMCPShutdownClock) AfterFunc(delay time.Duration, fn func()) workgate.Timer {
	if delay == mcpserver.ShutdownTimeout {
		delay = 400 * time.Millisecond
	}
	return c.Clock.AfterFunc(delay, fn)
}

func fixtureMCPDiscovery(mode string, fixtureDiag io.Writer) func(
	context.Context, auth.HardeningConfig, bool, func(auth.ConnectorStatus),
) []auth.Provider {
	return func(ctx context.Context, _ auth.HardeningConfig, _ bool, status func(auth.ConnectorStatus)) []auth.Provider {
		switch mode {
		case "streams":
			err := runMCPStreamsFixture(ctx)
			if err != nil {
				panic(err)
			}
			status(auth.ConnectorStatus{Name: "github", Reason: mcpFixtureToken, Actionable: true})
		case "audit":
			status(auth.ConnectorStatus{Name: "github", Available: true})
		case "fatal":
			go func() { panic(mcpCrashText) }()
			<-ctx.Done()
		case "probe":
			fmt.Fprintln(fixtureDiag, "fixture probe started")
			<-ctx.Done()
		case "stalled-probe":
			fmt.Fprintln(fixtureDiag, "fixture probe started")
			select {}
		}
		return nil
	}
}

func runMCPStreamsFixture(ctx context.Context) error {
	fmt.Fprintln(os.Stdout, "SDK stdout", mcpFixtureToken)
	log.Println("standard logger", mcpFixtureToken)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPFixture$", "--", "inherited-child")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func runMCPInheritedStreams() {
	if _, err := os.Stdin.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		os.Exit(3)
	}
	fmt.Fprintln(os.Stdout, "child stdin EOF")
	fmt.Fprintln(os.Stdout, "child stdout", mcpFixtureToken)
	fmt.Fprintln(os.Stderr, "child stderr\x1b", mcpFixtureToken)
}

type mcpFixtureAuditWriter struct {
	mode string
	diag io.Writer
}

func (w mcpFixtureAuditWriter) Write(p []byte) (int, error) {
	if w.mode == "stalled-append" {
		fmt.Fprintln(w.diag, "fixture audit appending")
		select {}
	}
	var rec audit.Record
	if err := json.Unmarshal(p, &rec); err != nil {
		return 0, err
	}
	if rec.Tool == "code_execution" && rec.Outcome == audit.OutcomeCancelled && rec.Actor == "mcp" &&
		rec.Origin == "mcp" && rec.Decision == audit.DecisionDelegated {
		fmt.Fprintln(w.diag, "fixture call cancelled")
	}
	return len(p), nil
}

func fixtureMCPAudit(
	mode, marker string, fixtureDiag io.Writer,
) func(config.Config, *audit.AgentProvenance, auditSinkOptions) (audit.Sink, func() error, error) {
	return func(_ config.Config, _ *audit.AgentProvenance, opts auditSinkOptions) (audit.Sink, func() error, error) {
		if mode == "stalled-open" {
			fmt.Fprintln(fixtureDiag, "fixture audit opening")
			select {}
		}
		w := mcpFixtureAuditWriter{mode: mode, diag: fixtureDiag}
		l := audit.New(w, append([]audit.Option{audit.WithActor(opts.actor)}, opts.options...)...)
		return l, l.Closer(func() error {
			if marker != "" {
				return os.WriteFile(marker, []byte("closed\n"), 0o600)
			}
			fmt.Fprintln(fixtureDiag, "fixture audit closer")
			return nil
		}), nil
	}
}

type mcpFixtureTool struct{ diag io.Writer }

func (mcpFixtureTool) Info() *schema.ToolInfo {
	return &schema.ToolInfo{Name: "http_request", Desc: "Blocking fixture", Params: schema.ReflectParams[struct{}]()}
}

func (f mcpFixtureTool) Run(ctx context.Context, _ string) (string, error) {
	fmt.Fprintln(f.diag, "fixture inner tool started")
	<-ctx.Done()
	return "", ctx.Err()
}

func (p *mcpChild) expectExit(t *testing.T, want int) {
	t.Helper()
	err := awaitMCP(t, p.exited)
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	if code != want {
		t.Fatalf("process exit code = %d, want %d (%v)", code, want, err)
	}
}

func (p *mcpChild) diagnostic(t *testing.T, want string) {
	t.Helper()
	var all strings.Builder
	for {
		line, err := p.stderr.ReadString('\n')
		all.WriteString(line)
		if strings.Contains(line, want) {
			return
		}
		if err != nil {
			t.Fatalf("diagnostic %q missing from %q: %v", want, all.String(), err)
		}
	}
}

func assertMCPNoOutput(t *testing.T, r io.Reader) {
	t.Helper()
	if out, err := io.ReadAll(r); err != nil || len(out) != 0 {
		t.Fatalf("unexpected protocol output %q: %v", out, err)
	}
}

func mcpFixture(t *testing.T, mode string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), mcpTestTimeout)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMCPFixture$", "--", mode)
	cmd.Env = append(cmd.Environ(), "GORACE=atexit_sleep_ms=0")
	return cmd
}

func launchMCPChild(t *testing.T, cmd *exec.Cmd, blocked string) *mcpChild {
	t.Helper()
	inR, inW := mcpPipe(t)
	outR, outW := mcpPipe(t)
	errR, errW := mcpPipe(t)
	switch blocked {
	case "stdout":
		fillMCPPipe(t, outW)
	case "stderr":
		fillMCPPipe(t, errW)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, errW
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = closeMCPFiles(inR, outW, errW)
	exited := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		exited <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-done
	})
	return &mcpChild{in: inW, out: outR, stdout: bufio.NewReader(outR), stderr: bufio.NewReader(errR), exited: exited}
}

func mcpPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = closeMCPFiles(r, w) })
	return r, w
}

func buildMCPBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "cynative-fixture.exe")
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binary, "../../cmd/cynative")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build real command: %v\n%s", err, out)
	}
	return binary
}

func mcpBinaryCommand(t *testing.T, binary string) *exec.Cmd {
	t.Helper()
	home := t.TempDir()
	path := filepath.Join(home, "config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Match clean_env in test/lib/mcp_smoke.py. Discovery must not depend
	// on a runner's metadata service or its credential helpers.
	metadata := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(metadata.Close)
	missing := filepath.Join(home, "missing")
	cmd := exec.CommandContext(t.Context(), binary, "--config", path, "mcp", "--verbose")
	cmd.Env = []string{
		"HOME=" + home, "USERPROFILE=" + home, "PATH=" + home, "XDG_CONFIG_HOME=" + home,
		"APPDATA=" + home, "LOCALAPPDATA=" + home, "TMPDIR=" + home, "TMP=" + home, "TEMP=" + home,
		"GH_CONFIG_DIR=" + home, "GLAB_CONFIG_DIR=" + home,
		"AWS_EC2_METADATA_DISABLED=true", "GOOGLE_APPLICATION_CREDENTIALS=" + missing,
		"KUBECONFIG=" + missing, "MSI_ENDPOINT=" + metadata.URL + "/dead-end",
	}
	return cmd
}

func startMCPBinary(t *testing.T, cmd *exec.Cmd) *mcpChild {
	t.Helper()
	start := time.Now()
	p := launchMCPChild(t, cmd, "")
	launched := time.Now()
	// CommandContext cannot interrupt a slow CreateProcess. Start the
	// protocol and shutdown budget only once the process exists.
	timer := time.AfterFunc(mcpTestTimeout, func() { _ = cmd.Process.Kill() })
	t.Cleanup(func() { timer.Stop() })
	_, sendErr := fmt.Fprintln(p.in, mcpInitialize)
	line, readErr := p.stdout.ReadString('\n')
	t.Logf("MCP launch=%s initialize=%s", launched.Sub(start), time.Since(launched))
	if sendErr != nil || readErr != nil || !json.Valid([]byte(line)) || !strings.Contains(line, "cynative") {
		_ = p.in.Close()
		awaitMCP(t, p.exited)
		expired := !timer.Stop()
		t.Fatalf("initialize failed: send=%v read=%v deadline=%t child=%v diagnostics=%s",
			sendErr, readErr, expired, cmd.ProcessState, mcpStartupDiagnostics(p.stderr))
	}
	return p
}

func mcpStartupDiagnostics(r io.Reader) string {
	// Never echo arbitrary child output, even on startup failure.
	const limit = 4096
	data, _ := io.ReadAll(io.LimitReader(r, limit))
	lines := string(data)
	for _, message := range []string{
		mcpserver.ErrConfig.Error(), mcpserver.ErrEgress.Error(), mcpserver.AuditErrorText,
		mcpserver.AuditIncomplete, mcpserver.ShutdownExpired, "cynative mcp: session failed",
	} {
		if strings.Contains(lines, message) {
			return message
		}
	}
	return fmt.Sprintf("connector_events=%d", strings.Count(lines, "cynative mcp: connector "))
}

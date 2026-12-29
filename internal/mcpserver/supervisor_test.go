package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/workgate"
)

type lifecycleFixture struct {
	sup  *mcpserver.Supervisor
	gate *workgate.Gate
	root context.Context
	exit chan int
	diag *bytes.Buffer
}

func newLifecycle(t *testing.T, setup func(*mcpserver.SupervisorConfig)) lifecycleFixture {
	t.Helper()
	root, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	f := lifecycleFixture{
		root: root, gate: workgate.New(root, workgate.Config{}),
		exit: make(chan int, 1), diag: new(bytes.Buffer),
	}
	cfg := mcpserver.SupervisorConfig{
		CancelRoot: cancel, Gate: f.gate, Exit: func(code int) { f.exit <- code },
		Diagnostics: mcpserver.NewDiagnostics(f.diag),
	}
	if setup != nil {
		setup(&cfg)
	}
	f.gate = cfg.Gate
	f.sup = mcpserver.NewSupervisor(cfg)
	return f
}

func (f lifecycleFixture) expectExit(t *testing.T, code int, want error) {
	t.Helper()
	if got := <-f.exit; got != code {
		t.Errorf("exit = %d, want %d", got, code)
	}
	if err := f.sup.Wait(t.Context()); !errors.Is(err, want) {
		t.Errorf("Wait = %v, want %v", err, want)
	}
	synctest.Wait()
	if len(f.exit) != 0 {
		t.Errorf("extra exit calls = %d", len(f.exit))
	}
}

func (f lifecycleFixture) openLogger(t *testing.T, closer func() error) {
	t.Helper()
	if !f.sup.ConfigureAudit(true) {
		t.Fatal("could not configure audit")
	}
	if sink, err := f.sup.OpenAudit(f.root, func() (audit.Sink, func() error, error) {
		return audit.New(io.Discard), closer, nil
	}); err != nil || sink == nil {
		t.Fatalf("OpenAudit = %v, %v", sink, err)
	}
}

type lifecycleClock struct {
	workgate.Clock

	arm    func(time.Duration)
	offset atomic.Int64
}

func (c *lifecycleClock) Now() time.Time {
	return c.Clock.Now().Add(time.Duration(c.offset.Load()))
}

func (c *lifecycleClock) AfterFunc(d time.Duration, f func()) workgate.Timer {
	if c.arm != nil {
		c.arm(d)
	}
	return c.Clock.AfterFunc(d, f)
}

type manualLifecycleClock struct {
	now    time.Time
	offset atomic.Int64
	timers chan *manualLifecycleTimer
}

type manualLifecycleTimer struct {
	delay   time.Duration
	run     func()
	stopped atomic.Bool
}

func (c *manualLifecycleClock) Now() time.Time {
	return c.now.Add(time.Duration(c.offset.Load()))
}

func (c *manualLifecycleClock) AfterFunc(d time.Duration, f func()) workgate.Timer {
	timer := &manualLifecycleTimer{delay: d, run: f}
	c.timers <- timer
	return timer
}

func (c *manualLifecycleClock) advance(t *testing.T, want time.Duration) {
	t.Helper()
	timer := <-c.timers
	if timer.delay != want || !timer.Stop() {
		t.Fatalf("clock timer = %+v, want active timer at %v", timer, want)
	}
	c.offset.Add(int64(timer.delay))
	timer.run()
}

func (t *manualLifecycleTimer) Stop() bool { return !t.stopped.Swap(true) }

func TestMCP_ShutdownOrder(t *testing.T) {
	t.Parallel()
	t.Run("startup, handler, work, audit, session, writer", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testShutdownOrder)
	})
	t.Run("trigger sources", testShutdownTriggers)
	t.Run("failure draining after clean EOF", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testShutdownStdoutFailure)
	})
	t.Run("audit holds finish before deadline", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testShutdownAuditHold)
	})
}

func testShutdownOrder(t *testing.T) {
	t.Helper()
	startup := make(chan struct{})
	steps := make(chan string, 8)
	server := mcpserver.New(configFor(t))
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		gate := cfg.Gate
		cfg.StartupDone = startup
		cfg.Clock = &lifecycleClock{Clock: workgate.RealClock(), arm: func(d time.Duration) {
			if d == mcpserver.ShutdownTimeout {
				steps <- "timer"
				checkBeforeStop(t, gate, server)
			}
		}}
		cancel := cfg.CancelRoot
		cfg.CancelRoot = func() {
			if _, err := mcpserver.AdmitForTest(t.Context(), server); !errors.Is(err, workgate.ErrShutdown) {
				t.Errorf("admission was not closed before root cancellation: %v", err)
			}
			if !errors.Is(gate.Reason(), workgate.ErrShutdown) {
				t.Errorf("gate did not close before root cancellation: %v", gate.Reason())
			}
			steps <- "cancel"
			cancel()
		}
		cfg.CloseSession = func(context.Context) error { steps <- "session"; return nil }
		cfg.DrainWriter = func(context.Context) error { steps <- "drain"; return nil }
	})
	f.openLogger(t, func() error { steps <- "audit"; return nil })
	if !f.sup.AttachServer(server) || f.sup.AttachServer(server) {
		t.Fatal("server attachment is not one-shot")
	}
	f.checkEarlyWait(t)
	checkShutdownWaits(t, f, server, startup, steps)
}

func checkBeforeStop(t *testing.T, gate *workgate.Gate, server *mcpserver.Server) {
	t.Helper()
	if gate.Reason() != nil {
		t.Error("gate closed before the shutdown timer was armed")
	}
	release, err := mcpserver.AdmitForTest(t.Context(), server)
	if errors.Is(err, workgate.ErrShutdown) {
		t.Errorf("admission closed before shutdown timer: %v", err)
	}
	if release != nil {
		release()
	}
}

func (f lifecycleFixture) checkEarlyWait(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.sup.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait before stop = %v", err)
	}
}

func checkShutdownWaits(
	t *testing.T, f lifecycleFixture, server *mcpserver.Server, startup chan struct{}, steps <-chan string,
) {
	t.Helper()
	// Hold a handler and a committed unit to observe each wait independently.
	releaseHandler, err := mcpserver.AdmitForTest(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseHandler()
	releaseWork, err := f.gate.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer releaseWork()

	f.sup.Stop(io.EOF)
	f.sup.Stop(nil)
	if first, second := <-steps, <-steps; first != "timer" || second != "cancel" {
		t.Fatalf("start order = %s, %s", first, second)
	}
	synctest.Wait()
	waitingAt(t, steps, "startup")
	close(startup)
	synctest.Wait()
	waitingAt(t, steps, "handler")
	releaseHandler()
	synctest.Wait()
	waitingAt(t, steps, "work")
	releaseWork()
	if first, second, third := <-steps, <-steps, <-steps; first != "audit" || second != "session" || third != "drain" {
		t.Fatalf("teardown order = %s, %s, %s", first, second, third)
	}
	f.expectExit(t, 0, nil)
	if len(steps) != 0 || f.diag.Len() != 0 || f.sup.AttachServer(server) || f.sup.ConfigureAudit(true) {
		t.Fatal("teardown repeated a step, emitted a diagnostic or accepted startup work")
	}
}

func waitingAt(t *testing.T, steps <-chan string, state string) {
	t.Helper()
	if len(steps) != 0 {
		t.Fatalf("teardown advanced during %s: %s", state, <-steps)
	}
}

type shutdownTrigger struct {
	name   string
	frame  string
	inErr  error
	direct bool
	reason error
	diag   string
}

func testShutdownTriggers(t *testing.T) {
	t.Parallel()
	for _, tc := range []shutdownTrigger{
		{name: "signal", direct: true},
		{name: "SDK close"},
		{
			name: "SDK failure", direct: true, reason: errors.New("private SDK detail"),
			diag: "cynative mcp: session failed",
		},
		{name: "read failure", inErr: errors.New("private stdin detail"), diag: "cynative mcp: stdin read failed"},
		{name: "invalid frame", frame: "private frame\n", diag: "cynative mcp: invalid stdio frame"},
		{name: "frame limit", frame: "private oversize frame", diag: "cynative mcp: stdio frame limit exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { checkShutdownTrigger(t, tc) })
		})
	}
}

func checkShutdownTrigger(t *testing.T, tc shutdownTrigger) {
	t.Helper()
	f := newLifecycle(t, nil)
	if tc.direct {
		f.sup.Stop(tc.reason)
	} else {
		in, peer := io.Pipe()
		defer peer.Close()
		stdio := mcpserver.NewStdio(in, io.Discard, mcpserver.StdioConfig{
			OnStop: f.sup.Stop, Limits: mcpserver.StdioLimits{FrameBytes: len("private frame\n")},
		})
		stdio.Start()
		triggerStdioStop(t, stdio, peer, tc.inErr, tc.frame)
	}
	if tc.diag == "" {
		f.expectExit(t, 0, nil)
		return
	}
	if got := <-f.exit; got != 1 {
		t.Errorf("exit = %d", got)
	}
	if err := f.sup.Wait(t.Context()); err == nil || f.diag.String() != tc.diag+"\n" {
		t.Fatalf("Wait = %v, diagnostics = %q", err, f.diag.String())
	}
}

func triggerStdioStop(t *testing.T, stdio *mcpserver.Stdio, peer *io.PipeWriter, inErr error, frame string) {
	t.Helper()
	switch {
	case inErr != nil:
		if err := peer.CloseWithError(inErr); err != nil {
			t.Fatal(err)
		}
	case frame != "":
		if _, err := io.WriteString(peer, frame); err != nil {
			t.Fatal(err)
		}
	default:
		if err := stdio.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func testShutdownStdoutFailure(t *testing.T) {
	t.Helper()
	in, peer := io.Pipe()
	defer peer.Close()
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	var stdio *mcpserver.Stdio
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		cfg.DrainWriter = func(ctx context.Context) error { return stdio.Drain(ctx) }
	})
	stdio = mcpserver.NewStdio(in, writeFunc(func([]byte) (int, error) {
		close(started)
		<-release
		return 0, io.ErrShortWrite
	}), mcpserver.StdioConfig{OnStop: f.sup.Stop})
	stdio.Start()
	if _, err := io.WriteString(stdio, notice+"\n"); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	<-f.root.Done()
	close(release)
	if code := <-f.exit; code != 1 {
		t.Errorf("exit = %d", code)
	}
	if err := f.sup.Wait(t.Context()); err == nil ||
		f.diag.String() != "cynative mcp: stdout write failed\n" {
		t.Fatalf("Wait = %v, diagnostics = %q", err, f.diag.String())
	}
}

func testShutdownAuditHold(t *testing.T) {
	t.Helper()
	const holdBound = 40 * time.Second
	held := make(chan struct{})
	logger := audit.New(io.Discard, audit.WithDrain(holdBound), audit.WithDrainNotice(func(time.Duration) {
		close(held)
	}))
	release, err := logger.Hold()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	f := newLifecycle(t, nil)
	f.openLogger(t, logger.Closer(func() error { return nil }))
	start := time.Now()
	f.sup.Stop(nil)
	<-held
	f.expectExit(t, 1, audit.ErrLog)
	if elapsed := time.Since(start); elapsed != holdBound {
		t.Fatalf("hold finished after %v, want %v", elapsed, holdBound)
	}
	if text := f.diag.String(); text != mcpserver.AuditErrorText+"\n" {
		t.Fatalf("hold diagnostic = %q", text)
	}
}

func TestMCP_ShutdownDeadline(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		block func(*testing.T, chan struct{}, *mcpserver.SupervisorConfig) func(lifecycleFixture)
		diag  string
	}{
		{name: "unopened discovery", block: blockStartup, diag: mcpserver.ShutdownExpired},
		{name: "audit disabled", block: blockDisabledStartup, diag: mcpserver.ShutdownExpired},
		{name: "active handler", block: blockHandler, diag: mcpserver.AuditIncomplete},
		{name: "detached slot", block: blockDetached, diag: mcpserver.AuditIncomplete},
		{name: "audit closer", block: blockCloser, diag: mcpserver.AuditIncomplete},
		{name: "SDK close", block: blockSession, diag: mcpserver.ShutdownExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { testShutdownDeadline(t, tc.block, tc.diag) })
		})
	}
	t.Run("blocked stderr", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) { testDeadlineNotice(t, true) })
	})
	t.Run("reserved deadline line", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) { testDeadlineNotice(t, false) })
	})
	t.Run("reserved stop reason", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testReservedStopReason)
	})
	t.Run("no diagnostics", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Diagnostics = nil })
			f.sup.Stop(audit.ErrLog)
			f.expectExit(t, 1, audit.ErrLog)
		})
	})
	t.Run("stdout grace", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testWriterGrace)
	})
}

func testShutdownDeadline(
	t *testing.T,
	block func(*testing.T, chan struct{}, *mcpserver.SupervisorConfig) func(lifecycleFixture),
	diag string,
) {
	t.Helper()
	unblock := make(chan struct{})
	defer close(unblock)
	var prepare func(lifecycleFixture)
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		prepare = block(t, unblock, cfg)
	})
	prepare(f)
	start := time.Now()
	f.sup.Stop(nil)
	f.expectExit(t, 1, context.DeadlineExceeded)
	if elapsed := time.Since(start); elapsed != mcpserver.ShutdownTimeout {
		t.Fatalf("deadline elapsed after %v", elapsed)
	}
	if got := strings.TrimSpace(f.diag.String()); got != diag {
		t.Fatalf("diagnostic = %q, want %q", got, diag)
	}
}

func blockStartup(_ *testing.T, unblock chan struct{}, cfg *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	cfg.StartupDone = unblock
	return func(lifecycleFixture) {}
}

func TestMCP_PublishToolsStopsWithShutdown(t *testing.T) {
	t.Parallel()
	for _, stopped := range []bool{false, true} {
		t.Run(strconv.FormatBool(stopped), func(t *testing.T) {
			t.Parallel()
			f := newLifecycle(t, nil)
			cfg := configFor(t, fixtureTool{name: httpToolName})
			cfg.Root, cfg.Deferred = f.root, true
			server := mcpserver.New(cfg)
			if !f.sup.ConfigureAudit(false) || !f.sup.AttachServer(server) {
				t.Fatal("could not attach the server")
			}
			if stopped {
				// Publication must fail as soon as Stop returns, before the gate closes.
				f.sup.Stop(nil)
			}
			if f.sup.PublishTools(nil) == stopped {
				t.Fatalf("published tools after shutdown began = %t", stopped)
			}
			f.sup.Stop(nil)
			if err := f.sup.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func blockDisabledStartup(t *testing.T, unblock chan struct{}, cfg *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	t.Helper()
	cfg.StartupDone = unblock
	return func(f lifecycleFixture) {
		if !f.sup.ConfigureAudit(false) {
			t.Fatal("could not disable audit")
		}
		sink, err := f.sup.OpenAudit(f.root, func() (audit.Sink, func() error, error) {
			t.Error("disabled audit called the opener")
			return nil, nil, audit.ErrLog
		})
		if err != nil || sink != nil || !f.sup.AttachServer(mcpserver.New(configFor(t))) {
			t.Fatalf("disabled audit = %v, %v", sink, err)
		}
	}
}

func blockHandler(t *testing.T, unblock chan struct{}, _ *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	t.Helper()
	return func(f lifecycleFixture) {
		f.openLogger(t, func() error { return nil })
		s := mcpserver.New(configFor(t))
		if !f.sup.AttachServer(s) {
			t.Fatal("could not attach server")
		}
		release, err := mcpserver.AdmitForTest(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		go func() { <-unblock; release() }()
	}
}

func blockDetached(t *testing.T, unblock chan struct{}, _ *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	t.Helper()
	return func(f lifecycleFixture) {
		f.openLogger(t, func() error { return nil })
		if err := f.gate.Spawn(t.Context(), func() { <-unblock }); err != nil {
			t.Fatal(err)
		}
	}
}

func blockCloser(t *testing.T, unblock chan struct{}, _ *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	t.Helper()
	return func(f lifecycleFixture) {
		f.openLogger(t, func() error { <-unblock; return nil })
	}
}

func blockSession(t *testing.T, unblock chan struct{}, cfg *mcpserver.SupervisorConfig) func(lifecycleFixture) {
	t.Helper()
	cfg.CloseSession = func(context.Context) error { <-unblock; return nil }
	cfg.DrainWriter = func(context.Context) error {
		t.Error("drain ran after the deadline")
		return nil
	}
	return func(f lifecycleFixture) {
		f.openLogger(t, func() error { return nil })
	}
}

func testDeadlineNotice(t *testing.T, stalled bool) {
	t.Helper()
	unblockStartup := make(chan struct{})
	defer close(unblockStartup)
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	var output bytes.Buffer
	var diag *mcpserver.Diagnostics
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		cfg.StartupDone = unblockStartup
		diag = mcpserver.NewDiagnostics(writeFunc(func(p []byte) (int, error) {
			if output.Len() == 0 {
				close(started)
				<-release
			}
			return output.Write(p)
		}))
		cfg.Diagnostics = diag
	})
	mcpserver.WithSupervisorTimeouts(f.sup, mcpserver.ShutdownTimeout, mcpserver.AuditOpenTimeout,
		mcpserver.WriterGrace, mcpserver.DiagnosticFlush)
	f.openLogger(t, func() error { return nil })
	diag.AuditDrain(time.Second)
	<-started
	for range mcpserver.DiagnosticLines {
		diag.AuditDrain(2 * time.Second)
	}
	start := time.Now()
	f.sup.Stop(nil)
	time.Sleep(mcpserver.ShutdownTimeout)
	synctest.Wait()
	if len(f.exit) != 0 || time.Since(start) != mcpserver.ShutdownTimeout {
		t.Fatalf("exit before diagnostic window: %d after %v", len(f.exit), time.Since(start))
	}
	if stalled {
		f.expectExit(t, 1, context.DeadlineExceeded)
		if elapsed := time.Since(start); elapsed != mcpserver.ShutdownTimeout+mcpserver.DiagnosticFlush {
			t.Fatalf("stalled diagnostic delayed exit by %v", elapsed-mcpserver.ShutdownTimeout)
		}
		return
	}
	close(release)
	f.expectExit(t, 1, context.DeadlineExceeded)
	want := "cynative mcp: audit_wait duration_ms=1000\n" + mcpserver.AuditIncomplete + "\n" +
		strings.Repeat("cynative mcp: audit_wait duration_ms=2000\n", mcpserver.DiagnosticLines)
	if output.String() != want {
		t.Fatalf("reserved notice output = %q", output.String())
	}
}

// A full queue drops events, but never the line that says why the server exited.
func testReservedStopReason(t *testing.T) {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	var output bytes.Buffer
	diag := mcpserver.NewDiagnostics(writeFunc(func(p []byte) (int, error) {
		if output.Len() == 0 {
			close(started)
			<-release
		}
		return output.Write(p)
	}))
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Diagnostics = diag })
	diag.AuditDrain(time.Second)
	<-started
	for range mcpserver.DiagnosticLines {
		diag.AuditDrain(2 * time.Second)
	}
	f.sup.Stop(errors.New("private SDK detail"))
	synctest.Wait()
	close(release)
	if code := <-f.exit; code != 1 {
		t.Errorf("exit = %d", code)
	}
	want := "cynative mcp: audit_wait duration_ms=1000\ncynative mcp: session failed\n" +
		strings.Repeat("cynative mcp: audit_wait duration_ms=2000\n", mcpserver.DiagnosticLines)
	if output.String() != want {
		t.Fatalf("stop reason output = %q", output.String())
	}
}

func testWriterGrace(t *testing.T) {
	t.Helper()
	in, input := io.Pipe()
	defer input.Close()
	pipe, out := io.Pipe()
	defer pipe.Close()
	defer out.Close()
	started := make(chan struct{})
	var stdio *mcpserver.Stdio
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		cfg.CloseSession = func(context.Context) error { return stdio.Close() }
		cfg.DrainWriter = func(ctx context.Context) error { return stdio.Drain(ctx) }
	})
	stdio = mcpserver.NewStdio(in, writeFunc(func(p []byte) (int, error) {
		close(started)
		return out.Write(p)
	}), mcpserver.StdioConfig{OnStop: f.sup.Stop})
	stdio.Start()
	if _, err := io.WriteString(stdio, notice+"\n"); err != nil {
		t.Fatal(err)
	}
	<-started
	start := time.Now()
	f.sup.Stop(nil)
	f.expectExit(t, 0, nil)
	if elapsed := time.Since(start); elapsed != mcpserver.WriterGrace {
		t.Fatalf("stalled stdout joined after %v", elapsed)
	}
}

func TestMCP_AuditAppendSettlement(t *testing.T) {
	t.Parallel()

	for _, tc := range []appendCase{
		{name: "timely"},
		{name: "failed write under logger mutex", fail: true},
		{name: "short write under logger mutex", short: true},
		{name: "EOF before expiry callback", eofFirst: true, expire: true},
		{name: "EOF after expiry callback", expire: true},
		{name: "completion after deadline before callback", eofFirst: true, clockFirst: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { testAppendSettlement(t, tc) })
		})
	}
	t.Run("stalled append with peer pipes live", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testAppendDeadline)
	})
	t.Run("marshal failure under logger mutex", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testMarshalFailure)
	})
}

type appendCase struct {
	name                  string
	fail, short, eofFirst bool
	expire, clockFirst    bool
}

func testAppendSettlement(t *testing.T, tc appendCase) {
	t.Helper()
	clock := &lifecycleClock{Clock: workgate.RealClock()}
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) {
		cfg.Clock = clock
		cfg.Gate = workgate.New(cfg.Gate.Root(), workgate.Config{OnAuditFailure: func() {}})
	})
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	logger := audit.New(writeFunc(func(p []byte) (int, error) {
		close(started)
		<-release
		switch {
		case tc.fail:
			return 0, errors.New("private audit write diagnostic")
		case tc.short:
			return len(p) - 1, nil
		default:
			return len(p), nil
		}
	}), audit.WithAppendSettlement(f.gate.StartAppend, mcpserver.AuditAppendTimeout))
	f.openLogger(t, logger.Closer(func() error { return nil }))
	logged := startAuditAppend(f, logger)
	<-started
	commit := awaitingCommit(t, f.gate)
	var commitErr error
	if tc.eofFirst {
		f.sup.Stop(io.EOF)
		<-f.root.Done()
		commitErr = <-commit
	}
	if tc.expire {
		time.Sleep(mcpserver.AuditAppendTimeout)
		<-f.root.Done()
		f.sup.Stop(io.EOF)
	}
	if tc.clockFirst {
		clock.offset.Store(int64(mcpserver.AuditAppendTimeout))
	}
	close(release)
	err := <-logged
	if !tc.eofFirst {
		commitErr = <-commit
	}
	checkAppendOutcome(t, tc, f, logger, err, commitErr)
}

func startAuditAppend(f lifecycleFixture, logger *audit.Logger) <-chan error {
	logged := make(chan error, 1)
	go func() {
		logged <- logger.Log(audit.Record{Phase: audit.PhaseAttempt, AdmissionContext: f.root})
	}()
	return logged
}

func testMarshalFailure(t *testing.T) {
	t.Helper()
	f := newLifecycle(t, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	logger := audit.New(writeFunc(func(p []byte) (int, error) {
		t.Error("marshal failure reached the writer")
		return len(p), nil
	}), audit.WithAppendSettlement(f.gate.StartAppend, mcpserver.AuditAppendTimeout),
		audit.WithProjection(func(r audit.Record) audit.Record { return r }),
		audit.WithTextRedactor(func(text string) string {
			close(entered)
			<-release
			return text
		}))
	f.openLogger(t, logger.Closer(func() error { return nil }))
	logged := make(chan error, 1)
	go func() {
		logged <- logger.Log(audit.Record{AdmissionContext: f.root, Arguments: json.RawMessage("invalid")})
	}()
	<-entered
	commit := awaitingCommit(t, f.gate)
	close(release)
	checkAppendOutcome(t, appendCase{fail: true}, f, logger, <-logged, <-commit)
}

type countedWireSend struct {
	sent atomic.Int64
}

func (tr *countedWireSend) RoundTrip(*http.Request) (*http.Response, error) {
	tr.sent.Add(1)
	return &http.Response{StatusCode: http.StatusOK}, nil
}

func awaitingCommit(t *testing.T, gate *workgate.Gate) <-chan error {
	t.Helper()
	commit := make(chan error, 1)
	wire := new(countedWireSend)
	request, requestErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://fixture.invalid", nil)
	if requestErr != nil {
		t.Fatal(requestErr)
	}
	go func() {
		_, err := gate.WrapHTTP(wire).RoundTrip(request)
		if err != nil && wire.sent.Load() != 0 {
			t.Error("refused commit reached the wire")
		}
		commit <- err
	}()
	synctest.Wait()
	if len(commit) != 0 {
		t.Fatal("downstream commit did not wait for append")
	}
	return commit
}

func checkAppendOutcome(
	t *testing.T, tc appendCase, f lifecycleFixture, logger *audit.Logger, logErr, commitErr error,
) {
	t.Helper()
	if !tc.fail && !tc.short && !tc.expire && !tc.clockFirst {
		if logErr != nil || commitErr != nil {
			t.Fatalf("timely append = %v, commit = %v", logErr, commitErr)
		}
		f.sup.Stop(nil)
		f.expectExit(t, 0, nil)
		return
	}

	// Log must return even if the supervisor is about to call Logger.Closer.
	// The gate callback was invoked under the logger mutex on completion.
	if !errors.Is(logErr, audit.ErrLog) || !errors.Is(logger.Log(audit.Record{}), logErr) {
		t.Fatalf("append did not latch its error: %v", logErr)
	}
	if tc.eofFirst {
		if !errors.Is(commitErr, workgate.ErrShutdown) {
			t.Fatalf("commit before failure upgrade = %v", commitErr)
		}
	} else if !errors.Is(commitErr, workgate.ErrAuditFailure) {
		t.Fatalf("commit after failed append = %v", commitErr)
	}
	if _, err := f.gate.Begin(t.Context()); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("commit after audit failure = %v", err)
	}
	f.expectExit(t, 1, audit.ErrLog)
	if got := f.diag.String(); got != mcpserver.AuditErrorText+"\n" {
		t.Fatalf("append diagnostic = %q", got)
	}
}

func testAppendDeadline(t *testing.T) {
	t.Helper()
	// A closer blocked on the logger mutex prevents synctest's automatic clock
	// from advancing. Drive these two timers explicitly while the writer holds it.
	clock := &manualLifecycleClock{now: time.Now(), timers: make(chan *manualLifecycleTimer, 4)}
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Clock = clock })
	stdio, input := liveProtocol(t, f.sup.Stop, io.Discard)
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	logger := audit.New(writeFunc(func(p []byte) (int, error) {
		close(started)
		<-release
		return len(p), nil
	}), audit.WithAppendSettlement(f.gate.StartAppend, mcpserver.AuditAppendTimeout))
	closing := make(chan struct{})
	closeLogger := logger.Closer(func() error { return nil })
	f.openLogger(t, func() error {
		close(closing)
		return closeLogger()
	})
	<-clock.timers // Open finished before its timer.
	if _, err := io.WriteString(input, initLegacy+"\n"); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if mcpserver.PendingCount(stdio) != 1 {
		t.Fatal("initialize did not stay buffered")
	}
	logged := startAuditAppend(f, logger)
	<-started
	clock.advance(t, mcpserver.AuditAppendTimeout)
	<-closing
	clock.advance(t, mcpserver.ShutdownTimeout)
	if f.diag.String() != mcpserver.AuditIncomplete+"\n" {
		t.Fatalf("stalled append diagnostics = %q", f.diag.String())
	}
	close(release)
	if err := <-logged; !errors.Is(err, audit.ErrLog) {
		t.Fatalf("late append = %v", err)
	}
	f.expectExit(t, 1, context.DeadlineExceeded)
}

func liveProtocol(t *testing.T, stop func(error), output io.Writer) (*mcpserver.Stdio, *io.PipeWriter) {
	t.Helper()
	in, input := io.Pipe()
	peer, out := io.Pipe()
	t.Cleanup(func() {
		_ = input.Close()
		_ = peer.Close()
		_ = out.Close()
	})
	stdio := mcpserver.NewStdio(in, io.MultiWriter(output, out), mcpserver.StdioConfig{OnStop: stop})
	stdio.Start()
	t.Cleanup(func() { _ = stdio.Close() })
	return stdio, input
}

func TestMCP_AuditOpenTimeout(t *testing.T) {
	t.Parallel()

	t.Run("startup preconditions and ordinary failure", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testOpenFailure)
	})
	t.Run("timely open and EOF", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testTimelyOpen)
	})
	t.Run("closing gate refuses open", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testGateRefusesOpen)
	})
	t.Run("opener missing required sink", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testInvalidOpen)
	})
	t.Run("cancelled startup and failed late close", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testLateCloseFailure)
	})
	for _, tc := range []openCase{
		{name: "expiry then EOF", eofAfter: true},
		{name: "EOF then expiry with late result", eofFirst: true, late: true},
		{name: "late completion before callback", clockFirst: true, late: true},
		{name: "EOF before timely open publication", eofFirst: true, timely: true, late: true},
		{name: "isolated open timeout with both protocol pipes live"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { testOpenDeadline(t, tc) })
		})
	}
}

func testOpenFailure(t *testing.T) {
	t.Helper()
	f := newLifecycle(t, nil)
	server := mcpserver.New(configFor(t))
	open := func() (audit.Sink, func() error, error) {
		return nil, nil, errors.New("private audit open diagnostic")
	}
	if _, err := f.sup.OpenAudit(f.root, open); err == nil || f.sup.AttachServer(server) {
		t.Fatalf("unconfigured startup accepted: %v", err)
	}
	if !f.sup.ConfigureAudit(true) {
		t.Fatal("could not configure audit")
	}
	if !f.sup.ConfigureAudit(true) || f.sup.ConfigureAudit(false) ||
		f.sup.AttachServer(server) {
		t.Fatal("audit precondition was not held until open")
	}
	if sink, err := f.sup.OpenAudit(f.root, open); sink != nil || !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("open failure = %v, %v", sink, err)
	}
	f.expectExit(t, 1, audit.ErrLog)
	if f.diag.String() != mcpserver.AuditErrorText+"\n" {
		t.Fatalf("open diagnostic = %q", f.diag.String())
	}
}

func testTimelyOpen(t *testing.T) {
	t.Helper()
	var closes int
	f := newLifecycle(t, nil)
	f.openLogger(t, func() error { closes++; return nil })
	if _, err := f.sup.OpenAudit(f.root, nil); err == nil {
		t.Fatal("second open accepted")
	}
	f.sup.Stop(io.EOF)
	f.expectExit(t, 0, nil)
	if _, err := f.sup.OpenAudit(f.root, nil); !errors.Is(err, workgate.ErrShutdown) || closes != 1 {
		t.Fatalf("OpenAudit after stop = %v, closes = %d", err, closes)
	}
}

func testGateRefusesOpen(t *testing.T) {
	t.Helper()
	f := newLifecycle(t, nil)
	if !f.sup.ConfigureAudit(true) {
		t.Fatal("could not configure audit")
	}
	f.gate.Close(workgate.ErrShutdown)
	if _, err := f.sup.OpenAudit(f.root, nil); !errors.Is(err, workgate.ErrShutdown) {
		t.Fatalf("OpenAudit with closed gate = %v", err)
	}
	f.sup.Stop(nil)
	f.expectExit(t, 0, nil)
}

func testInvalidOpen(t *testing.T) {
	t.Helper()
	f := newLifecycle(t, nil)
	if !f.sup.ConfigureAudit(true) {
		t.Fatal("could not configure audit")
	}
	sink, err := f.sup.OpenAudit(f.root, func() (audit.Sink, func() error, error) {
		return nil, func() error { return nil }, nil
	})
	if sink != nil || !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("invalid opener returned %v, %v", sink, err)
	}
	f.expectExit(t, 1, audit.ErrLog)
}

func testLateCloseFailure(t *testing.T) {
	t.Helper()
	f := newLifecycle(t, nil)
	if !f.sup.ConfigureAudit(true) {
		t.Fatal("could not configure audit")
	}
	caller, cancel := context.WithCancel(f.root)
	defer cancel()
	started, release := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(release)
	result := make(chan error, 1)
	go func() {
		sink, err := f.sup.OpenAudit(caller, func() (audit.Sink, func() error, error) {
			close(started)
			<-release
			return audit.New(io.Discard), func() error { return errors.New("private close error") }, nil
		})
		if sink != nil {
			t.Error("cancelled open published its sink")
		}
		result <- err
	}()
	<-started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled OpenAudit = %v", err)
	}
	close(release)
	f.expectExit(t, 1, audit.ErrLog)
	if got := f.diag.String(); got != mcpserver.AuditErrorText+"\n" {
		t.Fatalf("late close diagnostic = %q", got)
	}
}

type openCase struct {
	name                       string
	eofFirst, eofAfter, timely bool
	clockFirst, late           bool
}

func testOpenDeadline(t *testing.T, tc openCase) {
	t.Helper()
	clock := &lifecycleClock{Clock: workgate.RealClock()}
	f := newLifecycle(t, func(cfg *mcpserver.SupervisorConfig) { cfg.Clock = clock })
	var wireWrites atomic.Int64
	stdio, input := liveProtocol(t, f.sup.Stop, writeFunc(func(p []byte) (int, error) {
		wireWrites.Add(1)
		return len(p), nil
	}))
	if _, err := io.WriteString(input, initLegacy+"\n"); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if mcpserver.PendingCount(stdio) != 1 || !f.sup.ConfigureAudit(true) {
		t.Fatal("initialize did not remain buffered before audit open")
	}
	testLateOpen(t, tc, f, clock, input)
	if wireWrites.Load() != 0 || f.sup.AttachServer(mcpserver.New(configFor(t))) ||
		strings.Contains(f.diag.String(), mcpserver.AuditIncomplete) {
		t.Fatalf(
			"expired audit startup published: wire writes = %d, diagnostics = %q",
			wireWrites.Load(),
			f.diag.String(),
		)
	}
}

func testLateOpen(t *testing.T, tc openCase, f lifecycleFixture, clock *lifecycleClock, peer *io.PipeWriter) {
	t.Helper()
	started, releaseOpen := make(chan struct{}), make(chan struct{})
	closing, releaseClose := make(chan struct{}), make(chan struct{})
	defer closeIfOpen(releaseOpen)
	defer closeIfOpen(releaseClose)
	result := make(chan error, 1)
	go func() {
		sink, err := f.sup.OpenAudit(f.root, func() (audit.Sink, func() error, error) {
			close(started)
			<-releaseOpen
			return audit.New(io.Discard), func() error {
				close(closing)
				<-releaseClose
				return nil
			}, nil
		})
		if sink != nil {
			t.Error("late sink published")
		}
		result <- err
	}()
	<-started
	if tc.eofFirst {
		closeInput(t, peer)
		<-f.root.Done()
	}
	if tc.clockFirst {
		clock.offset.Store(int64(mcpserver.AuditOpenTimeout))
		close(releaseOpen)
	}
	if tc.timely {
		close(releaseOpen)
		<-closing
	}
	checkLateOpen(t, tc, f, peer, result, releaseOpen, closing)
}

func checkLateOpen(
	t *testing.T, tc openCase, f lifecycleFixture, peer *io.PipeWriter,
	result <-chan error, releaseOpen, closing chan struct{},
) {
	t.Helper()
	want := workgate.ErrAuditFailure
	if tc.eofFirst {
		want = workgate.ErrShutdown
	}
	if err := <-result; !errors.Is(err, want) {
		t.Fatalf("unpublished open = %v, want %v", err, want)
	}
	if tc.eofAfter {
		closeInput(t, peer)
	}

	if tc.late && !tc.timely && !tc.clockFirst {
		time.Sleep(mcpserver.AuditOpenTimeout)
		close(releaseOpen)
	}
	if tc.late && !tc.timely {
		<-closing
	}
	f.expectExit(t, 1, context.DeadlineExceeded)
}

func closeInput(t *testing.T, input *io.PipeWriter) {
	t.Helper()
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
}

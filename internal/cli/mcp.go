package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/cynative/cynative/internal/agent"
	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/config"
	"github.com/cynative/cynative/internal/mcpserver"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/tools"
	"github.com/cynative/cynative/internal/ui"
	"github.com/cynative/cynative/internal/workgate"
)

const mcpCommandName = "mcp"

type mcpStreams struct {
	In               io.Reader
	Out, PeerDiag    io.Writer
	RouteDiagnostics func() error
	Close            func() error
}

type auditSinkOptions struct {
	actor       string
	diagnostics io.Writer
	auditFailed func() bool
	interrupted func() bool
	options     []audit.Option
}

type mcpPorts struct {
	openStreams func() (mcpStreams, error)
	signals     func(stop func()) func()
	exit        func(int)
	openAudit   func(config.Config, *audit.AgentProvenance, auditSinkOptions) (audit.Sink, func() error, error)
	newID       func() string
	connect     func(context.Context, *mcpserver.Server, *mcpserver.Stdio) (mcpSession, error)
	clock       workgate.Clock
}

type mcpSession struct {
	close func() error
	wait  func() error
}

type mcpProcess struct {
	deps        *deps
	root        context.Context
	startupDone chan struct{}
	gate        *workgate.Gate
	diag        *mcpserver.Diagnostics
	redactor    *redact.Redactor
	stdio       *mcpserver.Stdio
	supervisor  *mcpserver.Supervisor
	session     mcpSession // Published to the supervisor by closing startupDone.
	cleanup     func()
	verbose     bool
}

func newMCPCmd(d *deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   mcpCommandName,
		Short: "Serve guarded connector tools to an MCP client over stdio",
		Args: func(cmd *cobra.Command, args []string) error {
			if err := cobra.NoArgs(cmd, args); err != nil {
				return d.rejectMCPCommand(cmd, err)
			}
			return nil
		},
		RunE: func(_ *cobra.Command, _ []string) error { return d.mcp.run(d.cfg, nil) },
	}
	cmd.SetFlagErrorFunc(d.rejectMCPCommand)
	cmd.Flags().BoolVarP(&d.mcpVerbose, "verbose", "v", false, "Emit fixed tool call events to stderr")
	return cmd
}

func (d *deps) loadMCPConfig(cmd *cobra.Command, path string) error {
	p, err := d.beginMCPCommand(cmd)
	if err != nil {
		return err
	}
	cfg, err := d.loadConfig(path)
	if err != nil {
		return p.finishStartup(mcpserver.ErrConfig)
	}
	d.cfg = cfg
	return nil
}

func (d *deps) rejectMCPCommand(cmd *cobra.Command, reason error) error {
	p, err := d.beginMCPCommand(cmd)
	if err != nil {
		return err
	}
	return p.finishStartup(reason)
}

func (d *deps) beginMCPCommand(cmd *cobra.Command) (*mcpProcess, error) {
	// Startup errors go through supervised diagnostics. Descriptor failures
	// must be able to exit even if the original stderr is full.
	cmd.SilenceErrors = true
	p, err := d.startMCP(cmd.Context())
	if err != nil {
		return nil, err
	}
	cmd.Root().SetErr(io.Discard)
	d.mcp = p
	return p, nil
}

func (d *deps) startMCP(ctx context.Context) (*mcpProcess, error) {
	ports := d.mcpPorts
	streams, err := ports.openStreams()
	if err != nil {
		return nil, fmt.Errorf("cynative mcp: open process streams: %w", err)
	}

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	diag := mcpserver.NewDiagnostics(streams.PeerDiag)
	if routeErr := streams.RouteDiagnostics(); routeErr != nil {
		_ = streams.Close()
		return nil, fmt.Errorf("cynative mcp: route diagnostics: %w", routeErr)
	}
	d.errOut = io.Discard

	root, cancel := context.WithCancel(context.WithoutCancel(ctx))
	p := &mcpProcess{
		deps: d, root: root, startupDone: make(chan struct{}),
		gate: workgate.New(root, workgate.Config{}), diag: diag, redactor: r, verbose: d.mcpVerbose,
	}
	supervision := mcpserver.SupervisorConfig{
		CancelRoot: cancel, Gate: p.gate, Exit: ports.exit, Clock: ports.clock,
		Diagnostics: diag, StartupDone: p.startupDone,
	}
	var interrupted error
	if d.doctorMCP {
		// A stopped check must never look like a readiness pass.
		interrupted = ErrDoctorNotReady
	} else {
		supervision.CloseSession = p.closeSession
		supervision.DrainWriter = func(ctx context.Context) error { return p.stdio.Drain(ctx) }
	}
	p.supervisor = mcpserver.NewSupervisor(supervision)
	p.stdio = mcpserver.NewStdio(streams.In, streams.Out, mcpserver.StdioConfig{
		OnStop: p.supervisor.Stop, Redact: r.Redact, Diagnostics: p.verboseDiagnostics(),
	})
	stop := func() { p.supervisor.Stop(interrupted) }
	stopSignals := ports.signals(stop)
	stopContext := context.AfterFunc(ctx, stop)
	p.cleanup = func() {
		stopContext()
		stopSignals()
		cancel()
		_ = streams.Close()
	}
	if !d.doctorMCP {
		p.stdio.Start()
	}
	return p, nil
}

func (p *mcpProcess) run(cfg config.Config, expected []string) error {
	return p.finishStartup(p.start(cfg, expected))
}

func (p *mcpProcess) start(cfg config.Config, expected []string) error {
	if !p.supervisor.ConfigureAudit(cfg.Audit.Enabled) {
		return workgate.ErrShutdown
	}
	egress, err := p.deps.resolveEgress()
	if err != nil {
		return mcpserver.ErrEgress
	}
	egress = egress.WithWorkGate(p.gate)
	providers, views := p.discover(cfg, egress)
	sink, err := p.supervisor.OpenAudit(p.root, func() (audit.Sink, func() error, error) {
		return p.deps.mcpPorts.openAudit(cfg, nil, auditSinkOptions{
			actor: mcpCommandName, diagnostics: io.Discard,
			auditFailed: p.gate.AuditFailed,
			options: []audit.Option{
				audit.WithAppendSettlement(p.gate.StartAppend, mcpserver.AuditAppendTimeout),
				audit.WithTextRedactor(p.redactor.Redact),
				audit.WithProjection(mcpserver.ProjectAudit(p.redactor.Redact)),
				audit.WithDrainNotice(p.diag.AuditDrain),
			},
		})
	})
	if err != nil {
		return err
	}
	if p.verbose {
		sink = p.diag.ObserveCalls(sink)
	}
	set, err := p.deps.buildRawToolSet(providers, egress, cfg, nil, sink, tools.SurfaceMCP, p.redactor)
	if err != nil {
		return err
	}
	meta := connectorMeta(views, managedClusterRoles(cfg))
	newID := p.deps.mcpPorts.newID
	// Bound total simultaneous script processes and their independent inner
	// call pools. A single-slot operator configuration remains serial.
	const processSlots = 2
	server := mcpserver.New(mcpserver.ServerConfig{
		MaxActive: min(processSlots, cfg.SandboxMaxConcurrency),
		Version:   version,
		Root:      p.root, Tools: set, Instructions: agent.ConnectorInstructions(providers, meta, p.redactor.Redact),
		Sink: sink, SessionID: newID(), RunID: newID(), NewID: newID,
		Redact: p.redactor.Redact, StopReason: p.gate.Reason, RequestContext: p.stdio.RequestContext,
		OnStop: p.supervisor.Stop, Diagnostics: p.verboseDiagnostics(),
	})
	if !p.supervisor.AttachServer(server) {
		return workgate.ErrShutdown
	}
	if p.deps.doctorMCP {
		return server.CheckReadiness(p.diag, cfg.Audit.Enabled, providers, expected)
	}
	p.session, err = p.deps.mcpPorts.connect(p.root, server, p.stdio)
	if err == nil && p.verbose {
		p.diag.Ready()
	}
	return err
}

func (p *mcpProcess) verboseDiagnostics() *mcpserver.Diagnostics {
	if p.verbose {
		return p.diag
	}
	return nil
}

func (p *mcpProcess) discover(cfg config.Config, egress *auth.Egress) ([]auth.Provider, []ui.ConnectorView) {
	hc := connectorHardening(cfg, egress, p.diag.ConnectorWarnings())
	var views []ui.ConnectorView
	providers := p.deps.getProvidersContext(p.root, hc, p.verbose || p.deps.doctorMCP, func(s auth.ConnectorStatus) {
		views = append(views, statusToView(s))
		p.diag.Connector(s)
	})
	return providers, views
}

func (p *mcpProcess) finishStartup(err error) error {
	if err != nil || p.deps.doctorMCP {
		p.supervisor.Stop(err)
	}
	close(p.startupDone)
	defer p.cleanup()
	return p.supervisor.Wait(context.Background())
}

var errSessionClose = errors.New("cynative mcp: session did not close")

// closeSession stops waiting when ctx ends and reports a failure, so a stuck
// close never looks like a clean exit. Its goroutine lasts until process exit.
func (p *mcpProcess) closeSession(ctx context.Context) error {
	done := make(chan error, 1)
	go func() { done <- p.settleSession() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return errSessionClose
	}
}

func (p *mcpProcess) settleSession() error {
	if p.session.close == nil {
		return p.stdio.Close()
	}
	if err := p.session.close(); err != nil {
		return err
	}
	err := p.session.wait()
	// EOF can stop the adapter between the SDK checking the connection and
	// writing an in-flight reply. The adapter returns ErrClosedPipe for that
	// clean stop and latches actual stdout failures separately for Drain. Our
	// own Close racing that reply surfaces as the SDK's bare closing error.
	if errors.Is(err, io.ErrClosedPipe) || mcpserver.ClosedBySelf(err) {
		return io.EOF
	}
	return err
}

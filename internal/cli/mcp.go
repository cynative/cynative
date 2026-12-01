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
	"github.com/cynative/cynative/internal/workgate"
)

const (
	mcpCommandName  = "mcp"
	mcpAuditBackups = 10
)

type mcpStreams struct {
	In               io.Reader
	Out, PeerDiag    io.Writer
	RouteDiagnostics func(io.Writer) error
	Close            func() error
}

type auditSinkOptions struct {
	actor       string
	diagnostics io.Writer
	maxBackups  int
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
		RunE: func(_ *cobra.Command, _ []string) error { return d.mcp.run(d.cfg) },
	}
	cmd.SetFlagErrorFunc(d.rejectMCPCommand)
	cmd.Flags().BoolVarP(&d.mcpVerbose, "verbose", "v", false, "Print tool call outputs to stderr")
	return cmd
}

func (d *deps) loadMCPConfig(cmd *cobra.Command, path string) error {
	p, err := d.beginMCPCommand(cmd)
	if err != nil {
		return err
	}
	cfg, err := d.loadConfig(path)
	if err != nil {
		return p.commandError(cmd, err)
	}
	d.cfg = cfg
	return nil
}

func (d *deps) rejectMCPCommand(cmd *cobra.Command, reason error) error {
	p, err := d.beginMCPCommand(cmd)
	if err != nil {
		return err
	}
	return p.commandError(cmd, reason)
}

func (d *deps) beginMCPCommand(cmd *cobra.Command) (*mcpProcess, error) {
	// Startup errors go through supervised diagnostics. Descriptor failures
	// must be able to exit even if the original stderr is full.
	cmd.SilenceErrors = true
	p, err := d.startMCP(cmd.Context())
	if err != nil {
		return nil, err
	}
	cmd.Root().SetErr(p.diag)
	d.mcp = p
	return p, nil
}

func (p *mcpProcess) commandError(cmd *cobra.Command, err error) error {
	cmd.PrintErrln(cmd.ErrPrefix(), err)
	return p.finishStartup(err)
}

func (d *deps) startMCP(ctx context.Context) (*mcpProcess, error) {
	ports := d.mcpPorts
	streams, err := ports.openStreams()
	if err != nil {
		return nil, fmt.Errorf("cynative mcp: open process streams: %w", err)
	}

	r := redact.NewMCP(auth.IsSignedRedirectHost)
	diag := mcpserver.NewDiagnostics(streams.PeerDiag, r.Redact)
	if routeErr := streams.RouteDiagnostics(diag); routeErr != nil {
		_ = streams.Close()
		return nil, fmt.Errorf("cynative mcp: route diagnostics: %w", routeErr)
	}
	d.errOut = diag

	root, cancel := context.WithCancel(context.WithoutCancel(ctx))
	p := &mcpProcess{
		deps: d, root: root, startupDone: make(chan struct{}),
		gate: workgate.New(root, workgate.Config{}), diag: diag, redactor: r, verbose: d.mcpVerbose,
	}
	p.supervisor = mcpserver.NewSupervisor(mcpserver.SupervisorConfig{
		CancelRoot: cancel, Gate: p.gate, Exit: ports.exit, Clock: ports.clock,
		Diagnostics: diag, StartupDone: p.startupDone, CloseSession: p.closeSession,
		DrainWriter: func(ctx context.Context) error { return p.stdio.Drain(ctx) },
	})
	p.stdio = mcpserver.NewStdio(streams.In, streams.Out, mcpserver.StdioConfig{
		OnStop: p.supervisor.Stop, Redact: r.Redact,
	})
	stopSignals := ports.signals(func() { p.supervisor.Stop(nil) })
	stopContext := context.AfterFunc(ctx, func() { p.supervisor.Stop(context.Canceled) })
	p.cleanup = func() {
		stopContext()
		stopSignals()
		cancel()
		_ = streams.Close()
	}
	p.stdio.Start()
	return p, nil
}

func (p *mcpProcess) run(cfg config.Config) error {
	return p.finishStartup(p.start(cfg))
}

func (p *mcpProcess) start(cfg config.Config) error {
	if !p.supervisor.ConfigureAudit(cfg.Audit.Enabled) {
		return workgate.ErrShutdown
	}
	egress, err := p.deps.resolveEgress()
	if err != nil {
		return err
	}
	egress = egress.WithWorkGate(p.gate)
	hc := connectorHardening(cfg, egress, p.diag)
	providers, views := p.deps.renderProviders(func(onStatus func(auth.ConnectorStatus)) []auth.Provider {
		return p.deps.getProvidersContext(p.root, hc, p.verbose, onStatus)
	})
	sink, err := p.supervisor.OpenAudit(p.root, func() (audit.Sink, func() error, error) {
		return p.deps.mcpPorts.openAudit(cfg, nil, auditSinkOptions{
			actor: mcpCommandName, diagnostics: p.diag, maxBackups: mcpAuditBackups,
			options: []audit.Option{
				audit.WithAppendSettlement(p.gate.StartAppend, mcpserver.AuditAppendTimeout),
				audit.WithTextRedactor(p.redactor.Redact),
			},
		})
	})
	if err != nil {
		return err
	}
	var verbose io.Writer
	if p.verbose {
		verbose = p.diag
	}
	set, err := p.deps.buildRawToolSet(providers, egress, cfg, verbose, sink, tools.SurfaceMCP, p.redactor)
	if err != nil {
		return err
	}
	meta := connectorMeta(views, managedClusterRoles(cfg))
	newID := p.deps.mcpPorts.newID
	server := mcpserver.New(mcpserver.ServerConfig{
		Root: p.root, Tools: set, Instructions: agent.ConnectorInstructions(providers, meta, p.redactor.Redact),
		Sink: sink, SessionID: newID(), RunID: newID(), NewID: newID,
		Redact: p.redactor.Redact, StopReason: p.gate.Reason, RequestContext: p.stdio.RequestContext,
	})
	if !p.supervisor.AttachServer(server) {
		return workgate.ErrShutdown
	}
	p.session, err = p.deps.mcpPorts.connect(p.root, server, p.stdio)
	return err
}

func (p *mcpProcess) finishStartup(err error) error {
	if err != nil {
		p.supervisor.Stop(err)
	}
	close(p.startupDone)
	defer p.cleanup()
	return p.supervisor.Wait(context.Background())
}

func (p *mcpProcess) closeSession(_ context.Context) error {
	if p.session.close == nil {
		return p.stdio.Close()
	}
	if err := p.session.close(); err != nil {
		return err
	}
	err := p.session.wait()
	// EOF can stop the adapter between the SDK checking the connection and
	// writing an in-flight reply. The adapter returns ErrClosedPipe for that
	// clean stop and latches actual stdout failures separately for Drain.
	if errors.Is(err, io.ErrClosedPipe) {
		return io.EOF
	}
	return err
}

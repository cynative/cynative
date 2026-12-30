package mcpserver

import (
	"cmp"
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/workgate"
)

// MCP lifecycle and settlement bounds.
const (
	ShutdownTimeout    = 50 * time.Second
	AuditOpenTimeout   = 5 * time.Second
	AuditAppendTimeout = 5 * time.Second
	WriterGrace        = 250 * time.Millisecond
	DiagnosticFlush    = 100 * time.Millisecond
	sessionFailedText  = "cynative mcp: session failed"
)

// Fixed startup failures. Stop reports their text and never the underlying error.
var (
	ErrConfig = errors.New("cynative mcp: config failed")
	ErrEgress = errors.New("cynative mcp: egress failed")
)

var (
	errLifecycleFailure = errors.New(sessionFailedText)
	errAuditState       = errors.New("cynative mcp: invalid audit startup state")
)

// SupervisorConfig supplies the process lifecycle ports. Construct the supervisor
// before using Gate, starting the stdio pump or launching discovery. A nil Clock
// uses the real clock. StartupDone, CloseSession, DrainWriter and Diagnostics
// may be nil when there is no corresponding work to settle. A Report replaces the
// final lifecycle line on Diagnostics.
type SupervisorConfig struct {
	CancelRoot   context.CancelFunc
	Gate         *workgate.Gate
	Clock        workgate.Clock
	Exit         func(int)
	Diagnostics  *Diagnostics
	Report       *DoctorReport
	StartupDone  <-chan struct{}
	CloseSession func(context.Context) error
	DrainWriter  func(context.Context) error
}

// Supervisor owns startup publication, orderly shutdown and the process deadline.
type Supervisor struct {
	cfg SupervisorConfig

	shutdownTimeout time.Duration
	openTimeout     time.Duration
	writerGrace     time.Duration
	diagnosticFlush time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	result error // Published by closing done.

	mu              sync.Mutex
	timer           workgate.Timer
	deadline        time.Time
	reason          error
	finished        bool
	server          *Server
	auditConfigured bool
	auditEnabled    bool
	openDone        chan struct{}
	closeAudit      func() error
	auditClosedAt   time.Time
}

type auditOpenResult struct {
	sink audit.Sink
	err  error
}

// NewSupervisor binds the process's audit failure notification before startup.
func NewSupervisor(cfg SupervisorConfig) *Supervisor {
	if cfg.Clock == nil {
		cfg.Clock = workgate.RealClock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Supervisor{
		cfg: cfg, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		shutdownTimeout: ShutdownTimeout, openTimeout: AuditOpenTimeout,
		writerGrace: WriterGrace, diagnosticFlush: DiagnosticFlush,
	}
	cfg.Gate.BindAuditLifecycle(cfg.Clock, func() {
		// The logger mutex may be held here. The gate has already recorded the
		// failure. Only hand off to the supervisor. Never call Log, Err or Closer.
		go s.Stop(audit.ErrLog)
	})
	return s
}

// Stop records a trigger and starts shutdown once. Nil or EOF indicates clean shutdown.
func (s *Supervisor) Stop(reason error) {
	reason = fixedStopReason(reason)
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.finished {
		return
	}
	if s.reason == nil || errors.Is(reason, audit.ErrLog) {
		s.reason = reason
	}
	if s.timer != nil {
		return
	}

	s.deadline = s.cfg.Clock.Now().Add(s.shutdownTimeout)
	s.timer = s.cfg.Clock.AfterFunc(s.shutdownTimeout, func() { s.finish(true) })
	go s.shutdown(s.server, s.openDone)
}

// ConfigureAudit records the startup audit precondition, if shutdown has not started.
func (s *Supervisor) ConfigureAudit(enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil || s.cfg.Gate.Reason() != nil {
		return false
	}
	if s.auditConfigured {
		return s.auditEnabled == enabled
	}
	s.auditConfigured, s.auditEnabled = true, enabled
	return true
}

// AttachServer publishes the server once the audit precondition is satisfied.
func (s *Supervisor) AttachServer(server *Server) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil || s.cfg.Gate.Reason() != nil || s.server != nil ||
		!s.auditConfigured || (s.auditEnabled && s.closeAudit == nil) {
		return false
	}
	s.server = server
	return true
}

// PublishTools releases the attached server's waiting calls, unless shutdown has started.
func (s *Supervisor) PublishTools(tools []schema.InvokableTool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil || s.cfg.Gate.Reason() != nil {
		return false
	}
	s.server.Publish(tools)
	return true
}

// OpenAudit settles audit open before allowing startup to use the sink. The
// opener and any late close may outlive the caller but remain part of shutdown.
func (s *Supervisor) OpenAudit(
	root context.Context, open func() (audit.Sink, func() error, error),
) (audit.Sink, error) {
	result, err := s.startAuditOpen(root, open)
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, nil //nolint:nilnil // Disabled audit intentionally supplies no sink.
	}

	select {
	case opened := <-result:
		return opened.sink, opened.err
	case <-root.Done():
		return nil, cmp.Or(s.cfg.Gate.Reason(), root.Err())
	}
}

// Wait reports the final shutdown outcome if the injected exit function returns.
func (s *Supervisor) Wait(ctx context.Context) error {
	if err := waitFor(ctx, s.done); err != nil {
		return err
	}
	return s.result
}

func (s *Supervisor) startAuditOpen(
	root context.Context, open func() (audit.Sink, func() error, error),
) (<-chan auditOpenResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.timer != nil:
		return nil, s.startupStopReason()
	case !s.auditConfigured || s.openDone != nil:
		return nil, errAuditState
	case !s.auditEnabled:
		return nil, nil //nolint:nilnil // Disabled audit needs no worker.
	}

	settle, err := s.cfg.Gate.StartOpen(s.openTimeout)
	if err != nil {
		return nil, err
	}
	s.openDone = make(chan struct{})
	result := make(chan auditOpenResult, 1)
	go s.runAuditOpen(root, open, settle, result, s.openDone)
	return result, nil
}

func (s *Supervisor) runAuditOpen(
	root context.Context, open func() (audit.Sink, func() error, error),
	settle func(error) error, result chan<- auditOpenResult, done chan<- struct{},
) {
	defer close(done)
	sink, closer, err := open()
	if err == nil && (sink == nil || closer == nil) {
		err = errAuditState
	}
	err = s.publishAudit(root, closer, settle, err)
	if err == nil {
		result <- auditOpenResult{sink: sink}
		return
	}

	result <- auditOpenResult{err: err}
	if closer != nil && closer() != nil {
		s.Stop(audit.ErrLog)
	}
}

func (s *Supervisor) publishAudit(
	root context.Context, closer func() error, settle func(error) error, openErr error,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := settle(openErr); err != nil || s.timer != nil {
		return s.startupStopReason()
	}
	if err := root.Err(); err != nil {
		return err
	}
	s.closeAudit = closer
	return nil
}

// startupStopReason is used while holding mu to report the fixed reason.
func (s *Supervisor) startupStopReason() error {
	return cmp.Or(s.cfg.Gate.Reason(), workgate.ErrShutdown)
}

func (s *Supervisor) shutdown(server *Server, openDone <-chan struct{}) {
	if server != nil {
		server.StopAdmission()
	}
	s.mu.Lock()
	auditFailed := errors.Is(s.reason, audit.ErrLog)
	s.mu.Unlock()
	if auditFailed {
		s.cfg.Gate.Close(workgate.ErrAuditFailure)
	} else {
		s.cfg.Gate.Close(workgate.ErrShutdown)
	}
	s.cfg.CancelRoot()

	if waitFor(s.ctx, s.cfg.StartupDone) != nil || (server != nil && server.Wait(s.ctx) != nil) ||
		s.cfg.Gate.Wait(s.ctx) != nil || waitFor(s.ctx, openDone) != nil {
		return
	}
	s.finishAudit()
	s.gracefulStep(s.cfg.CloseSession)
	s.gracefulStep(s.cfg.DrainWriter)
	s.finish(false)
}

func (s *Supervisor) finishAudit() {
	s.mu.Lock()
	closer := s.closeAudit
	s.mu.Unlock()
	if closer == nil {
		return
	}

	err := closer()
	closedAt := s.cfg.Clock.Now()
	s.mu.Lock()
	s.auditClosedAt = closedAt
	if err != nil {
		s.reason = audit.ErrLog
	}
	s.mu.Unlock()
}

func (s *Supervisor) gracefulStep(step func(context.Context) error) {
	if step == nil || s.ctx.Err() != nil {
		return
	}
	ctx, cancel := s.graceContext(s.ctx, s.writerGrace)
	defer cancel()
	if err := step(ctx); err != nil && !errors.Is(err, ctx.Err()) {
		s.Stop(err)
	}
}

func (s *Supervisor) finish(expired bool) {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.finished = true
	expired = expired || !s.cfg.Clock.Now().Before(s.deadline)
	incomplete := expired && s.closeAudit != nil &&
		(s.auditClosedAt.IsZero() || !s.auditClosedAt.Before(s.deadline))
	reason := s.reason
	if errors.Is(s.cfg.Gate.Reason(), workgate.ErrAuditFailure) {
		reason = audit.ErrLog
	}
	s.mu.Unlock()

	s.timer.Stop()
	s.cancel()
	s.flushDiagnostics(expired, incomplete, reason)
	if expired {
		reason = context.DeadlineExceeded
	}
	s.result = reason
	code := 0
	if reason != nil {
		code = 1
	}
	s.cfg.Exit(code)
	close(s.done)
}

func (s *Supervisor) flushDiagnostics(expired, incomplete bool, reason error) {
	d := s.cfg.Diagnostics
	if d == nil {
		return
	}
	switch {
	case s.cfg.Report != nil:
		d.enqueue(s.cfg.Report.render(expired, incomplete, reason), true)
	case incomplete:
		d.enqueue(AuditIncomplete+"\n", true)
	case errors.Is(reason, audit.ErrLog):
		d.enqueue(AuditErrorText+"\n", true)
	case reason != nil:
		d.enqueue(lifecycleLine(reason)+"\n", true)
	case expired:
		d.enqueue(ShutdownExpired+"\n", true)
	}
	ctx, cancel := s.graceContext(context.Background(), s.diagnosticFlush)
	defer cancel()
	_ = d.Flush(ctx)
}

func (s *Supervisor) graceContext(parent context.Context, bound time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	timer := s.cfg.Clock.AfterFunc(bound, cancel)
	return ctx, func() {
		timer.Stop()
		cancel()
	}
}

// waitFor waits for a lifecycle step to finish. A nil channel means there is no work to drain.
func waitFor(ctx context.Context, done <-chan struct{}) error {
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func fixedStopReason(reason error) error {
	switch {
	case reason == nil, errors.Is(reason, io.EOF), errors.Is(reason, context.Canceled),
		errors.Is(reason, workgate.ErrShutdown):
		return nil
	case isAuditFailure(reason):
		return audit.ErrLog
	}

	if text := lifecycleLine(reason); text != sessionFailedText {
		return errors.New(text)
	}
	return errLifecycleFailure
}

func lifecycleLine(reason error) string {
	message := reason.Error()
	for _, line := range [...]string{
		invalidFrameText, duplicateIDText, frameLimitText, inboundLimitText, pendingLimitText,
		outboundLimitText, stdinFailedText, stdoutFailedText, ErrConfig.Error(), ErrEgress.Error(),
		errWorkerProbe.Error(), errConnectorMissing.Error(),
	} {
		if message == line {
			return line
		}
	}
	return sessionFailedText
}

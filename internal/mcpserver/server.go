// Package mcpserver serves the guarded tools through the MCP SDK.
package mcpserver

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
	"github.com/cynative/cynative/internal/transport"
	"github.com/cynative/cynative/internal/workgate"
)

// ServerConfig supplies the tools and process-wide policies for an MCP server.
type ServerConfig struct {
	Root context.Context
	// Tools are listed as soon as a client connects. They also run its calls unless Deferred is set.
	Tools []schema.InvokableTool
	// Deferred holds admitted calls until Publish supplies the tools that run them.
	Deferred     bool
	Instructions string
	// Version is the short build version reported as serverInfo.version.
	// Empty defaults to "dev" for unstamped builds.
	Version   string
	Sink      audit.Sink
	SessionID string
	RunID     string
	NewID     func() string
	Redact    func(string) string
	// StopReason reports the work gate's latched shutdown or audit failure.
	StopReason func() error
	// OnStop reports a fatal audit failure after releasing the admission lock.
	OnStop func(error)
	// MaxActive bounds simultaneous outer calls. Zero defaults to one.
	MaxActive int
	// RequestContext links a pending request to the SDK context. A nil port keeps SDK cancellation.
	RequestContext func(context.Context, jsonrpc.ID) (context.Context, func())
	// AllowRequest is used when the transport has no request limiter.
	AllowRequest func() bool
	Diagnostics  *Diagnostics
}

// Server shares its tool slots across all SDK sessions.
type Server struct {
	cfg       ServerConfig
	sdk       *mcp.Server
	newNonce  func() string
	redirects func(context.Context, string) (context.Context, func() string)
	tools     []schema.InvokableTool // Published by closing ready.
	ready     chan struct{}

	mu          sync.Mutex
	stopping    bool
	active      chan struct{}
	running     int
	auditFailed bool
}

// New registers the tools with the SDK's raw argument handlers.
func New(cfg ServerConfig) *Server {
	cfg.MaxActive = max(1, cfg.MaxActive)
	s := &Server{
		cfg: cfg, newNonce: randomNonce, redirects: transport.WithRedirects, ready: make(chan struct{}),
		sdk: mcp.NewServer(
			&mcp.Implementation{Name: "cynative", Version: cmp.Or(cfg.Version, "dev")},
			&mcp.ServerOptions{
				Instructions: cfg.Instructions,
				Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
			},
		),
	}
	s.sdk.AddReceivingMiddleware(s.receive)
	for _, tool := range cfg.Tools {
		info := tool.Info()
		desc, meta := info.Desc, mcp.Meta(nil)
		if info.Name == httpRequest {
			// Antigravity saves the instructions and tool definitions to files that its
			// model may never open. This mark puts the tool in the prompt at once, so let
			// its description carry the rule that opens the instructions.
			rule, _, _ := strings.Cut(cfg.Instructions, "\n")
			desc, meta = rule+"\n\n"+desc, mcp.Meta{"antigravity/alwaysLoad": true}
		}
		s.sdk.AddTool(&mcp.Tool{
			Meta: meta, Name: info.Name, Description: desc, InputSchema: info.Params,
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: new(true)},
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			// A client can omit the arguments of a tool that takes none.
			return s.call(ctx, info.Name, cmp.Or(string(req.Params.Arguments), "{}"))
		})
	}
	if !cfg.Deferred {
		s.Publish(cfg.Tools)
	}

	return s
}

// Publish supplies the tools that run calls and releases the waiting ones. Call
// it once, and only on a Deferred server.
func (s *Server) Publish(tools []schema.InvokableTool) {
	s.tools = tools
	close(s.ready)
}

// Connect returns once the SDK has bound the transport to its session.
func (s *Server) Connect(ctx context.Context, tr mcp.Transport) (*mcp.ServerSession, error) {
	session, err := s.sdk.Connect(ctx, tr, nil)
	if err != nil {
		return nil, sessionError(ctx, err)
	}
	return session, nil
}

// Run serves the transport on a lifecycle context owned by the caller.
func (s *Server) Run(ctx context.Context, tr mcp.Transport) error {
	session, err := s.Connect(ctx, tr)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = session.Close() })
	defer stop()
	return sessionError(ctx, session.Wait())
}

func sessionError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, workgate.ErrShutdown):
		return workgate.ErrShutdown
	}
	// An SDK transport error can include raw fields from an inbound frame.
	return errLifecycleFailure
}

// StopAdmission prevents future tool calls from taking a slot.
func (s *Server) StopAdmission() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopping = true
}

// Wait waits for all active tool calls to settle. StopAdmission prevents new calls.
func (s *Server) Wait(ctx context.Context) error {
	s.mu.Lock()
	active := s.active
	s.mu.Unlock()
	return waitFor(ctx, active)
}

func (s *Server) receive(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		id := req.GetID()
		if !id.IsValid() {
			return next(ctx, method, req)
		}
		if s.cfg.RequestContext != nil {
			requestCtx, release := s.cfg.RequestContext(ctx, id)
			ctx = requestCtx
			defer release()
		}
		if s.cfg.AllowRequest != nil && !s.cfg.AllowRequest() {
			s.cfg.Diagnostics.refused(rateLimited)
			if method == "tools/call" {
				return busyResult(s.cfg.Redact), nil
			}
			return nil, s.rpcError(CodeWireRate)
		}
		return next(ctx, method, req)
	}
}

func (s *Server) call(ctx context.Context, name, args string) (*mcp.CallToolResult, error) {
	err := s.admit(ctx)
	switch {
	case errors.Is(err, errBusy):
		s.cfg.Diagnostics.refused(slotsFull)
		return busyResult(s.cfg.Redact), nil
	case err != nil:
		return nil, s.replyError(err)
	}
	defer s.releaseSlot()

	ctx, cancel := workgate.LinkedContext(ctx, s.cfg.Root, 0)
	defer cancel()

	// Set up the call identity and redirects before the audit attempt.
	ctx, suffix := s.redirects(ctx, s.newNonce())
	scope := audit.Scope{SessionID: s.cfg.SessionID, RunID: s.cfg.RunID, CallID: s.cfg.NewID(), Origin: "mcp"}
	reply, outcome, err := toolcall.Invoke(ctx, toolcall.Invocation{
		Sink: s.cfg.Sink, Tool: findTool(s.cfg.Tools, name), Name: name, Args: args, Delegated: true, Scope: scope,
		Redact: s.cfg.Redact, ReplySuffix: suffix, StopReason: s.stopReason,
		Run: func(ctx context.Context, args string) (string, error) { return s.runPublished(ctx, name, args) },
	})
	s.latchAuditFailure(err)
	// Process shutdown or an audit failure takes precedence over per-call errors.
	if err = cmp.Or(s.stopReason(), err, ctx.Err()); err != nil {
		return nil, s.replyError(err)
	}

	return toolResult(name, scope.CallID, reply, outcome), nil
}

// runPublished waits for Publish, so a call that is cancelled first still has
// its audit records. A stop during the wait wins over publication.
func (s *Server) runPublished(ctx context.Context, name, args string) (string, error) {
	if err := cmp.Or(waitFor(ctx, s.ready), s.stopReason(), ctx.Err()); err != nil {
		return "", err
	}
	tool := findTool(s.tools, name)
	if tool == nil {
		return "", errUnpublished
	}

	return tool.Run(ctx, args)
}

func findTool(tools []schema.InvokableTool, name string) schema.InvokableTool {
	i := slices.IndexFunc(tools, func(t schema.InvokableTool) bool { return t.Info().Name == name })
	if i < 0 {
		return nil
	}
	return tools[i]
}

var (
	errBusy        = errors.New(BusyText)
	errUnpublished = errors.New("cynative mcp: tool unavailable")
)

func (s *Server) admit(ctx context.Context) error {
	reason := s.gateReason()
	s.mu.Lock()
	defer s.mu.Unlock()
	if stop := s.checkStopLocked(reason); stop != nil {
		return stop
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.running >= s.cfg.MaxActive {
		return errBusy
	}
	if s.running == 0 {
		s.active = make(chan struct{})
	}
	s.running++
	return nil
}

func (s *Server) releaseSlot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running--
	if s.running == 0 {
		close(s.active)
		s.active = nil
	}
}

func (s *Server) stopReason() error {
	reason := s.gateReason()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkStopLocked(reason)
}

func (s *Server) gateReason() error {
	if s.cfg.StopReason != nil {
		return s.cfg.StopReason()
	}
	return nil
}

func (s *Server) checkStopLocked(reason error) error {
	if s.auditFailed || isAuditFailure(reason) {
		return audit.ErrLog
	}
	if s.stopping || errors.Is(reason, workgate.ErrShutdown) || s.cfg.Root.Err() != nil {
		return workgate.ErrShutdown
	}
	return nil
}

func (s *Server) replyError(err error) error {
	switch {
	case errors.Is(err, workgate.ErrShutdown):
		return s.rpcError(CodeShutdown)
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		return context.Canceled
	default:
		return s.rpcError(CodeAuditFailure)
	}
}

func isAuditFailure(err error) bool {
	return errors.Is(err, audit.ErrLog) || errors.Is(err, workgate.ErrAuditFailure)
}

func (s *Server) latchAuditFailure(err error) {
	if err == nil {
		return
	}
	stopped := errors.Is(err, workgate.ErrShutdown) || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
	if stopped && !isAuditFailure(err) {
		return
	}
	// Any other error escaping Invoke represents a sink or child audit failure.
	s.mu.Lock()
	first := !s.auditFailed
	s.auditFailed = true
	s.mu.Unlock()
	if first && s.cfg.OnStop != nil {
		s.cfg.OnStop(audit.ErrLog)
	}
}

func randomNonce() string {
	const nonceBytes = 16
	var value [nonceBytes]byte
	// Go's crypto/rand.Read fills the buffer or terminates the process.
	_, _ = rand.Read(value[:])
	return hex.EncodeToString(value[:])
}

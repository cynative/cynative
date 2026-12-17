// Package workgate accounts for committed downstream work in the MCP process.
package workgate

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Default admission limits for one MCP process.
const (
	DefaultWireRate      rate.Limit = 32
	DefaultWireBurst     int        = 64
	DefaultDetachedSlots int        = 16
)

var (
	ErrShutdown     = errors.New("cynative mcp: shutting down")
	ErrAuditFailure = errors.New("cynative mcp: audit failed")
	ErrDetachedBusy = errors.New("cynative mcp: detached work is busy")
)

// Timer is the cancellation handle for a scheduled clock callback.
type Timer interface {
	Stop() bool
}

// Clock provides the time and timers used by the gate.
type Clock interface {
	Now() time.Time
	AfterFunc(time.Duration, func()) Timer
}

type realClock struct{}

func (realClock) Now() time.Time                             { return time.Now() }
func (realClock) AfterFunc(d time.Duration, fn func()) Timer { return time.AfterFunc(d, fn) }

// RealClock returns the process wall clock and timers.
func RealClock() Clock { return realClock{} }

// Config sets the process's admission limits. Zero uses the default limits.
type Config struct {
	WireRate       rate.Limit
	WireBurst      int
	DetachedSlots  int
	OnAuditFailure func()
}

// Gate orders downstream send commits against shutdown and audit failure.
// A nil Gate leaves callers on the ungated path.
type Gate struct {
	root         context.Context
	cfg          Config
	limiter      *rate.Limiter
	clock        Clock
	beforeCommit func()

	mu       sync.Mutex
	detached int
	reason   error
	closed   chan struct{}
	active   int // Committed work, detached workers and pending settlements.
	drained  chan struct{}
	pending  map[*settlement]struct{}
	settled  chan struct{}
}

// New builds the work gate for one process under root.
func New(root context.Context, cfg Config) *Gate {
	if cfg.WireRate <= 0 {
		cfg.WireRate = DefaultWireRate
	}
	if cfg.WireBurst <= 0 {
		cfg.WireBurst = DefaultWireBurst
	}
	if cfg.DetachedSlots <= 0 {
		cfg.DetachedSlots = DefaultDetachedSlots
	}

	return &Gate{
		root:         root,
		cfg:          cfg,
		limiter:      rate.NewLimiter(cfg.WireRate, cfg.WireBurst),
		clock:        RealClock(),
		beforeCommit: func() {},
		closed:       make(chan struct{}),
		pending:      make(map[*settlement]struct{}),
	}
}

// Begin waits for a token and commits a downstream unit. The returned function
// releases the unit and is safe to call more than once.
func (g *Gate) Begin(ctx context.Context) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	if err := g.stopReason(ctx); err != nil {
		return nil, err
	}
	if !g.waitToken(ctx) {
		if err := g.stopReason(ctx); err != nil {
			return nil, err
		}

		return nil, context.DeadlineExceeded
	}

	g.beforeCommit()

	for {
		g.mu.Lock()
		if err := g.stopReasonLocked(ctx); err != nil {
			g.mu.Unlock()

			return nil, err
		}
		if len(g.pending) == 0 {
			g.acquireLocked()
			g.mu.Unlock()

			return sync.OnceFunc(g.release), nil
		}
		pending := g.settled
		g.mu.Unlock()

		g.waitFor(ctx, pending)
	}
}

// waitFor wakes on readiness or any stop signal. Begin always rechecks
// admission under the gate lock before committing a unit.
func (g *Gate) waitFor(ctx context.Context, ready <-chan struct{}) bool {
	select {
	case <-ready:
		return true
	case <-ctx.Done():
	case <-g.root.Done():
	case <-g.closed:
	}
	return false
}

// stopReason reads the closed reason ahead of either context's cancellation.
func (g *Gate) stopReason(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.stopReasonLocked(ctx)
}

func (g *Gate) stopReasonLocked(ctx context.Context) error {
	if g.reason != nil {
		return g.reason
	}
	if err := g.root.Err(); err != nil {
		return err
	}

	return ctx.Err()
}

// waitToken implements the rate.Limiter wait with the injected clock.
// One token always fits the burst, which New keeps positive.
func (g *Gate) waitToken(ctx context.Context) bool {
	now := g.clock.Now()
	reservation := g.limiter.ReserveN(now, 1)
	delay := reservation.DelayFrom(now)
	if delay == 0 {
		return true
	}
	if deadline, ok := ctx.Deadline(); ok && delay > deadline.Sub(now) {
		reservation.CancelAt(now)

		return false
	}
	ready := make(chan struct{})
	timer := g.clock.AfterFunc(delay, func() { close(ready) })
	defer timer.Stop()

	if g.waitFor(ctx, ready) {
		return true
	}

	reservation.CancelAt(g.clock.Now())

	return false
}

func (g *Gate) acquireLocked() {
	if g.active == 0 {
		g.drained = make(chan struct{})
	}
	g.active++
}

func (g *Gate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.releaseLocked()
}

func (g *Gate) releaseLocked() {
	g.active--
	if g.active == 0 {
		close(g.drained)
	}
}

// Close stops new commits. An audit failure upgrades shutdown and signals the
// callback once after publishing the reason.
func (g *Gate) Close(reason error) {
	if g == nil {
		return
	}

	auditFailure := errors.Is(reason, ErrAuditFailure)
	g.mu.Lock()
	notify := g.closeLocked(auditFailure)
	g.mu.Unlock()
	g.signalAuditFailure(notify)
}

func (g *Gate) closeLocked(auditFailure bool) bool {
	if g.reason == nil {
		g.reason = ErrShutdown
		close(g.closed)
	}
	if auditFailure && !errors.Is(g.reason, ErrAuditFailure) {
		g.reason = ErrAuditFailure

		return true
	}

	return false
}

func (g *Gate) signalAuditFailure(notify bool) {
	if notify && g.cfg.OnAuditFailure != nil {
		g.cfg.OnAuditFailure()
	}
}

// Reason returns the gate's current fixed stop reason, if it is closed.
func (g *Gate) Reason() error {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	return g.reason
}

// Wait waits for committed work, detached workers and pending audit settlement, even after the gate closes.
func (g *Gate) Wait(ctx context.Context) error {
	if g == nil {
		return nil
	}

	g.mu.Lock()
	active, drained := g.active, g.drained
	g.mu.Unlock()
	if active == 0 {
		return nil
	}

	select {
	case <-drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

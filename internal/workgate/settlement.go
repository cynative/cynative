package workgate

import (
	"context"
	"errors"
	"time"
)

// BindAuditLifecycle shares the supervisor's clock and adds its failure notification.
// Call it during construction, before the gate is used. The notification runs
// after the gate unlocks and may still run under the audit logger mutex.
func (g *Gate) BindAuditLifecycle(clock Clock, notify func()) {
	g.clock = clock
	previous := g.cfg.OnAuditFailure
	g.cfg.OnAuditFailure = func() {
		notify()
		if previous != nil {
			previous()
		}
	}
}

// AuditFailed lets the writer check the same deadlines that decide settlement
// before starting more file operations. A timer callback can run late. The
// settling caller or timer still owns closing the gate and notifying the
// supervisor. Orderly shutdown alone must not drop admitted result records.
func (g *Gate) AuditFailed() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if errors.Is(g.reason, ErrAuditFailure) {
		return true
	}
	now := g.clock.Now()
	for ticket := range g.pending {
		if !now.Before(ticket.deadline) {
			return true
		}
	}
	return false
}

// StartAppend checks admission for an outer attempt and blocks new downstream
// commits until the append settles. A nil admission denotes already-admitted
// work, which can still log during orderly shutdown.
func (g *Gate) StartAppend(admission context.Context, timeout time.Duration) (func(error) error, error) {
	if g == nil {
		return passSettlement, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if errors.Is(g.reason, ErrAuditFailure) {
		return nil, g.reason
	}
	if admission != nil {
		if err := g.stopReasonLocked(admission); err != nil {
			return nil, err
		}
	}

	return g.startSettlementLocked(timeout, false), nil
}

// StartOpen starts the deadline before opening the audit file. The returned
// function accepts open success only before expiry and while the gate is open.
func (g *Gate) StartOpen(timeout time.Duration) (func(error) error, error) {
	if g == nil {
		return passSettlement, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.stopReasonLocked(g.root); err != nil {
		return nil, err
	}

	return g.startSettlementLocked(timeout, true), nil
}

func passSettlement(err error) error { return err }

type settlement struct {
	deadline time.Time
	opening  bool
	timer    Timer
	done     bool
	err      error
}

func (g *Gate) startSettlementLocked(timeout time.Duration, opening bool) func(error) error {
	ticket := &settlement{deadline: g.clock.Now().Add(timeout), opening: opening}
	if len(g.pending) == 0 {
		g.settled = make(chan struct{})
	}
	g.pending[ticket] = struct{}{}
	g.acquireLocked()
	ticket.timer = g.clock.AfterFunc(timeout, func() { _ = g.settle(ticket, ErrAuditFailure) })

	return func(err error) error { return g.settle(ticket, err) }
}

func (g *Gate) settle(ticket *settlement, err error) error {
	g.mu.Lock()
	if ticket.done {
		err = ticket.err
		g.mu.Unlock()

		return err
	}

	// The clock decides expiry even when the writer resumes before the timer callback runs.
	if !g.clock.Now().Before(ticket.deadline) {
		err = ErrAuditFailure
	}
	notify := false
	switch {
	case err != nil:
		notify = g.closeLocked(true)
	case errors.Is(g.reason, ErrAuditFailure):
		err = g.reason
	case ticket.opening:
		err = g.stopReasonLocked(g.root)
	}
	ticket.done, ticket.err = true, err
	ticket.timer.Stop()
	delete(g.pending, ticket)
	if len(g.pending) == 0 {
		close(g.settled)
	}
	g.releaseLocked()
	g.mu.Unlock()
	g.signalAuditFailure(notify)

	return err
}

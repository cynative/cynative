package workgate

import (
	"context"
	"time"
)

// Root returns the process context. A nil gate has no process cancellation.
func (g *Gate) Root() context.Context {
	if g == nil {
		return context.Background()
	}

	return g.root
}

// DetachedContext retains caller values under the owner's timeout and root cancellation.
// The owner must call the returned cleanup when work ends to unlink the root callback.
func DetachedContext(caller, root context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	values := context.WithoutCancel(caller)
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(values, timeout)
	} else {
		ctx, cancel = context.WithCancel(values)
	}

	stop := context.AfterFunc(root, cancel)
	if root.Err() != nil {
		cancel()
	}

	return ctx, func() {
		stop()
		cancel()
	}
}

// Spawn starts a detached worker if it can reserve a slot immediately. The
// worker holds its slot until it returns, including after shutdown starts.
func (g *Gate) Spawn(caller context.Context, work func()) error {
	if g == nil {
		go work()

		return nil
	}
	if err := g.reserveDetached(caller); err != nil {
		return err
	}

	go func() {
		defer g.releaseDetached()
		work()
	}()

	return nil
}

func (g *Gate) reserveDetached(caller context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.stopReasonLocked(caller); err != nil {
		return err
	}
	if g.detached == g.cfg.DetachedSlots {
		return ErrDetachedBusy
	}
	g.detached++
	g.acquireLocked()

	return nil
}

func (g *Gate) releaseDetached() {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.detached--
	g.releaseLocked()
}

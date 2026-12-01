package auth

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

// TestBootstrapCache exposes the bootstrap cache's ordinary get path to tests.
type TestBootstrapCache[T any] struct{ cache syncCache[T] }

// NewTestBootstrapCache configures a cache with test limits and ownership.
func NewTestBootstrapCache[T any](
	root context.Context, gate *workgate.Gate, timeout time.Duration, capacity int,
) *TestBootstrapCache[T] {
	return &TestBootstrapCache[T]{
		cache: syncCache[T]{root: root, gate: gate, timeout: timeout, capacity: capacity},
	}
}

// WithBootstrapClock injects the clock before the cache is used.
func WithBootstrapClock[T any](c *TestBootstrapCache[T], clock workgate.Clock) {
	c.cache.clock = clock
}

// Get returns the result of the ordinary bootstrap lookup.
func (c *TestBootstrapCache[T]) Get(
	ctx context.Context,
	key string,
	fetch func(context.Context) (T, error),
) (T, error) {
	return c.cache.get(ctx, key, fetch)
}

// TestBootstrapRoot counts the cancellation links registered on its root.
type TestBootstrapRoot struct {
	context.Context

	Callbacks atomic.Int32
}

// Value hides the underlying cancel context so [context.AfterFunc] uses the hook.
func (*TestBootstrapRoot) Value(any) any { return nil }

// AfterFunc counts the registration until it is stopped or called.
func (r *TestBootstrapRoot) AfterFunc(fn func()) func() bool {
	r.Callbacks.Add(1)
	stop := context.AfterFunc(r.Context, func() {
		r.Callbacks.Add(-1)
		fn()
	})

	return func() bool {
		if !stop() {
			return false
		}
		r.Callbacks.Add(-1)

		return true
	}
}

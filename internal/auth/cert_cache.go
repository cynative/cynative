package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

const mcpBootstrapCapacity = 128

var errClusterResolutionEvicted = errors.New("k8s_hardening: cluster resolution evicted during policy fetch")

// syncCache shares cache-owned Kubernetes bootstrap flights and keeps successful
// results in insertion order when a capacity is configured.
type syncCache[T any] struct {
	mu       sync.Mutex
	items    map[string]T
	order    []string
	flights  map[string]*bootstrapFlight[T]
	timeout  time.Duration
	root     context.Context
	gate     *workgate.Gate
	clock    workgate.Clock
	capacity int
	onEvict  func(string)
}

type bootstrapFlight[T any] struct {
	done     chan struct{}
	ctx      context.Context
	root     context.Context
	now      func() time.Time
	deadline time.Time
	timeout  time.Duration
	cleanup  func()

	// Published by closing done.
	value T
	err   error
}

// bind configures a cache before its provider is published.
func (c *syncCache[T]) bind(gate *workgate.Gate) {
	c.root = gate.Root()
	c.gate = gate
	if gate != nil {
		c.capacity = mcpBootstrapCapacity
	}
}

// get joins or starts a shared fetch. A caller leaving only ends its own wait.
func (c *syncCache[T]) get(ctx context.Context, key string, fetch func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	if value, ok := c.items[key]; ok {
		c.mu.Unlock()

		return value, nil
	}
	f := c.flights[key]
	var err error
	if f == nil {
		f, err = c.startLocked(ctx, key, fetch)
	}
	c.mu.Unlock()

	var zero T
	if err != nil {
		return zero, err
	}

	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-f.done:
		return f.value, f.err
	}
}

func (c *syncCache[T]) startLocked(
	ctx context.Context, key string, fetch func(context.Context) (T, error),
) (*bootstrapFlight[T], error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeout := c.timeout
	if timeout == 0 {
		timeout = k8sBootstrapFetchTimeout
	}
	root := c.root
	if root == nil {
		root = c.gate.Root()
	}
	worker, cancel := workgate.DetachedContext(ctx, root, timeout)
	deadline, _ := worker.Deadline()
	f := &bootstrapFlight[T]{
		done: make(chan struct{}), ctx: worker, root: root, now: time.Now,
		deadline: deadline, timeout: timeout,
	}
	if c.clock != nil {
		f.now = c.clock.Now
		f.deadline = f.now().Add(timeout)
	}
	published := make(chan struct{})
	if err := c.gate.Spawn(ctx, func() {
		<-published
		value, err := fetch(worker)
		c.finish(key, f, value, err)
	}); err != nil {
		cancel()

		return nil, err
	}
	if c.flights == nil {
		c.flights = make(map[string]*bootstrapFlight[T])
	}
	c.flights[key] = f
	c.watchFlight(key, f, cancel)
	close(published)

	return f, nil
}

// watchFlight binds retirement to the owner's context. An injected clock can
// also advance the owner deadline independently of the runtime's timer.
func (c *syncCache[T]) watchFlight(key string, f *bootstrapFlight[T], cancel context.CancelFunc) {
	var zero T
	stop := context.AfterFunc(f.ctx, func() { c.finish(key, f, zero, f.ctx.Err()) })
	f.cleanup = func() {
		stop()
		cancel()
	}
	if c.clock != nil {
		timer := c.clock.AfterFunc(f.deadline.Sub(f.now()), func() {
			c.finish(key, f, zero, context.DeadlineExceeded)
		})
		cleanup := f.cleanup
		f.cleanup = func() {
			timer.Stop()
			cleanup()
		}
	}
}

func (c *syncCache[T]) finish(key string, f *bootstrapFlight[T], value T, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.flights[key] != f {
		return
	}
	switch rootErr := f.root.Err(); {
	case rootErr != nil:
		err = rootErr
	case !f.now().Before(f.deadline) || f.ctx.Err() == context.DeadlineExceeded:
		err = fmt.Errorf("k8s_hardening: bootstrap fetch %q exceeded %s: %w", key, f.timeout, context.DeadlineExceeded)
	}
	if err == nil {
		f.value = value
		c.retain(key, value)
	}
	c.completeLocked(key, f, err)
}

func (c *syncCache[T]) completeLocked(key string, f *bootstrapFlight[T], err error) {
	f.err = err
	delete(c.flights, key)
	f.cleanup()
	close(f.done)
}

// invalidate drops a dependent policy and retires any fetch from the old resolution.
func (c *syncCache[T]) invalidate(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.items, key)
	c.order = slices.DeleteFunc(c.order, func(entry string) bool { return entry == key })
	if f := c.flights[key]; f != nil {
		c.completeLocked(key, f, errClusterResolutionEvicted)
	}
}

func (c *syncCache[T]) retain(key string, value T) {
	if c.items == nil {
		c.items = make(map[string]T)
	}
	if c.capacity > 0 {
		if len(c.order) == c.capacity {
			evicted := c.order[0]
			delete(c.items, evicted)
			c.order[0] = ""
			c.order = c.order[1:]
			// Invalidate dependent entries before another resolution can start.
			if c.onEvict != nil {
				c.onEvict(evicted)
			}
		}
		c.order = append(c.order, key)
	}
	c.items[key] = value
}

package sandbox

import (
	"context"
	"time"
)

// WithRunTimeout replaces the deadline factory for a test.
func WithRunTimeout(s *Sandbox, f func(context.Context, time.Duration) (context.Context, context.CancelFunc)) {
	s.withTimeout = f
}

// SetGlobal installs a synchronous lifecycle probe in the current runtime.
func SetGlobal(s *Sandbox, name string, value any) error {
	return s.vm.Set(name, value)
}

// WithPendingLimit replaces the pending tool bound for a test.
func WithPendingLimit(s *Sandbox, limit int) {
	s.pendingLimit = limit
}

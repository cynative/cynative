package workgate_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

type clock struct {
	mu     sync.Mutex
	now    time.Time
	timers chan *timer
}

type timer struct {
	delay time.Duration
	fire  func()
	done  atomic.Bool
}

func newClock() *clock {
	return &clock{now: time.Date(2036, time.January, 1, 0, 0, 0, 0, time.UTC), timers: make(chan *timer, 1)}
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.now
}

func (c *clock) AfterFunc(delay time.Duration, fn func()) workgate.Timer {
	timer := &timer{delay: delay, fire: fn}
	c.timers <- timer

	return timer
}

func (c *clock) advance(timer *timer) {
	c.mu.Lock()
	c.now = c.now.Add(timer.delay)
	c.mu.Unlock()
	if timer.Stop() {
		timer.fire()
	}
}

func (t *timer) Stop() bool { return !t.done.Swap(true) }

func newGate(root context.Context, burst int) (*workgate.Gate, *clock) {
	g := workgate.New(root, workgate.Config{WireRate: 1, WireBurst: burst})
	c := newClock()
	workgate.WithClock(g, c)

	return g, c
}

func TestWorkGate_CommitOrder(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		stop func(*workgate.Gate)
		want error
	}{
		{"client cancellation", func(*workgate.Gate) {}, context.Canceled},
		{"shutdown", func(g *workgate.Gate) { g.Close(workgate.ErrShutdown) }, workgate.ErrShutdown},
		{"audit failure", func(g *workgate.Gate) { g.Close(workgate.ErrAuditFailure) }, workgate.ErrAuditFailure},
		{"audit upgrades shutdown", func(g *workgate.Gate) {
			g.Close(workgate.ErrShutdown)
			g.Close(workgate.ErrAuditFailure)
			g.Close(workgate.ErrShutdown)
		}, workgate.ErrAuditFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			testCommitOrder(t, tc.stop, tc.want)
		})
	}
}

func testCommitOrder(t *testing.T, stop func(*workgate.Gate), want error) {
	t.Helper()

	g, c := newGate(t.Context(), 1)
	first, beginErr := g.Begin(t.Context())
	if beginErr != nil {
		t.Fatal(beginErr)
	}
	defer first()

	parked, resume := make(chan struct{}), make(chan struct{})
	workgate.WithBeforeCommit(g, func() {
		close(parked)
		<-resume
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	result := make(chan error, 1)
	sent := 0
	go func() {
		release, err := g.Begin(ctx)
		if err == nil {
			sent++
			release()
		}
		result <- err
	}()

	c.advance(<-c.timers)
	<-parked
	stop(g)
	cancel()
	close(resume)

	if err := <-result; !errors.Is(err, want) || sent != 0 {
		t.Fatalf("send count = %d, Begin error = %v, want 0 and %v", sent, err, want)
	}
	assertWorkPending(t, g)
	first()
	if err := g.Wait(ctx); err != nil {
		t.Fatalf("drained gate: %v", err)
	}
}

func assertWorkPending(t *testing.T, g *workgate.Gate) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait = %v, want an outstanding committed unit", err)
	}
}

func TestWorkGate_WakesRateWaiters(t *testing.T) {
	t.Parallel()

	for _, stop := range []string{"caller", "root", "shutdown", "audit"} {
		t.Run(stop, func(t *testing.T) {
			t.Parallel()

			testRateWaitStop(t, stop)
		})
	}
}

func testRateWaitStop(t *testing.T, stop string) {
	t.Helper()

	root, cancelRoot := context.WithCancel(t.Context())
	defer cancelRoot()
	caller, cancelCaller := context.WithCancel(t.Context())
	defer cancelCaller()
	g, c := newGate(root, 1)
	first, beginErr := g.Begin(caller)
	if beginErr != nil {
		t.Fatal(beginErr)
	}
	first()

	result := make(chan error, 1)
	go func() {
		release, err := g.Begin(caller)
		if err == nil {
			release()
		}
		result <- err
	}()

	timer := <-c.timers
	want := context.Canceled
	switch stop {
	case "caller":
		cancelCaller()
	case "root":
		cancelRoot()
	case "shutdown":
		want = workgate.ErrShutdown
		g.Close(want)
	case "audit":
		want = workgate.ErrAuditFailure
		g.Close(want)
	}

	if err := <-result; !errors.Is(err, want) || !timer.done.Load() {
		t.Fatalf("Begin = %v, want %v with timer stopped", err, want)
	}
	if _, err := g.Begin(caller); !errors.Is(err, want) {
		t.Fatalf("new Begin = %v, want %v", err, want)
	}
}

func TestWorkGate_AuditFailureCallback(t *testing.T) {
	t.Parallel()

	var calls int
	var g *workgate.Gate
	g = workgate.New(t.Context(), workgate.Config{OnAuditFailure: func() {
		calls++
		if !errors.Is(g.Reason(), workgate.ErrAuditFailure) {
			t.Error("callback ran before audit failure was published")
		}
	}})
	g.Close(workgate.ErrShutdown)
	g.Close(workgate.ErrShutdown)
	g.Close(workgate.ErrAuditFailure)
	g.Close(workgate.ErrAuditFailure)
	if calls != 1 {
		t.Fatalf("audit callback called %d times", calls)
	}
}

func TestWorkGate_DeadlineAndRelease(t *testing.T) {
	t.Parallel()

	g, c := newGate(t.Context(), 1)
	release, beginErr := g.Begin(t.Context())
	if beginErr != nil {
		t.Fatal(beginErr)
	}

	ctx, cancel := context.WithDeadline(t.Context(), c.Now().Add(time.Millisecond))
	defer cancel()
	if _, err := g.Begin(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Begin = %v, want deadline refusal", err)
	}

	result := make(chan error, 1)
	drain := drainContext{Context: t.Context(), entered: make(chan struct{})}
	go func() { result <- g.Wait(drain) }()
	<-drain.entered
	release()
	release()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

type drainContext struct {
	context.Context

	entered chan struct{}
}

func (c drainContext) Done() <-chan struct{} {
	close(c.entered)

	return c.Context.Done()
}

func TestWorkGate_NilGate(t *testing.T) {
	t.Parallel()

	var g *workgate.Gate
	g.Close(workgate.ErrAuditFailure)
	if g.Reason() != nil {
		t.Fatal("nil gate published a stop reason")
	}
	release, err := g.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	release()
	if waitErr := g.Wait(t.Context()); waitErr != nil {
		t.Fatal(waitErr)
	}
}

func TestWorkGate_RealClock(t *testing.T) {
	t.Parallel()

	c := workgate.RealClock()
	if c.Now().IsZero() {
		t.Fatal("real clock returned zero time")
	}
	timer := c.AfterFunc(time.Hour, func() {})
	if !timer.Stop() {
		t.Fatal("could not stop a scheduled timer")
	}
}

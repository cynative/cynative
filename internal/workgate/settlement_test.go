package workgate_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

const settlementTimeout = 5 * time.Second

func TestWorkGate_AppendSettlement(t *testing.T) {
	t.Parallel()

	t.Run("admission and orderly shutdown", func(t *testing.T) {
		t.Parallel()

		root, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		g, c := newGate(root, 1)
		caller, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := g.StartAppend(caller, settlementTimeout); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled admission = %v", err)
		}
		if g.Reason() != nil || len(c.timers) != 0 {
			t.Fatal("cancelled admission closed the gate or armed a timer")
		}

		caller, cancel = context.WithCancel(t.Context())
		defer cancel()
		finish := startAppend(caller, t, g)
		armed := <-c.timers
		cancel()
		g.Close(workgate.ErrShutdown)
		cancelRoot()
		assertWorkPending(t, g)
		if err := finish(nil); err != nil || !armed.done.Load() {
			t.Fatalf("admitted append = %v, timer stopped = %t", err, armed.done.Load())
		}
		if _, err := g.StartAppend(caller, settlementTimeout); !errors.Is(err, workgate.ErrShutdown) {
			t.Fatalf("attempt after shutdown = %v", err)
		}
		var admitted context.Context
		finish = startAppend(admitted, t, g)
		if err := finish(nil); err != nil {
			t.Fatalf("result during shutdown = %v", err)
		}
		if err := g.Wait(caller); err != nil {
			t.Fatalf("Wait after settlement = %v", err)
		}
	})

	t.Run("expiry arbitration", func(t *testing.T) {
		t.Parallel()

		for _, timerFirst := range []bool{true, false} {
			testAppendExpiry(t, timerFirst)
		}
	})
	t.Run("failure while another append is pending", func(t *testing.T) {
		t.Parallel()

		testOverlappingAppends(t)
	})
	t.Run("waiter returns only after the last of two appends settles", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, testOverlappingWakeup)
	})
}

// testOverlappingWakeup parks a commit on the first append's settlement, then
// starts a second append. Begin must not return until both settle. It may wake
// and park again in between; the test observes only that it has not returned.
func testOverlappingWakeup(t *testing.T) {
	t.Helper()

	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	g, c := newGate(t.Context(), 1)
	first := startAppend(caller, t, g)
	<-c.timers

	result := make(chan error, 1)
	go func() {
		release, err := g.Begin(caller)
		if err == nil {
			release()
		}
		result <- err
	}()
	synctest.Wait()
	second := startAppend(caller, t, g)
	<-c.timers

	if err := first(nil); err != nil {
		t.Fatalf("first append = %v", err)
	}
	synctest.Wait()
	if len(result) != 0 {
		t.Fatal("the first of two pending appends released the waiter")
	}
	if err := second(nil); err != nil {
		t.Fatalf("second append = %v", err)
	}
	synctest.Wait()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Begin = %v", err)
		}
	default:
		t.Fatal("the last append to settle did not wake the waiter")
	}
}

func testOverlappingAppends(t *testing.T) {
	t.Helper()

	g, c, failures := settlementGate(t)
	first := startAppend(t.Context(), t, g)
	<-c.timers
	second := startAppend(t.Context(), t, g)
	<-c.timers
	writeErr := errors.New("write failed")
	if err := first(writeErr); !errors.Is(err, writeErr) {
		t.Fatalf("first append = %v, want %v", err, writeErr)
	}
	assertWorkPending(t, g)
	if err := second(nil); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("second append = %v, want audit failure", err)
	}
	if err := g.Wait(t.Context()); err != nil || *failures != 1 {
		t.Fatalf("Wait = %v, callbacks = %d", err, *failures)
	}
}

func startAppend(ctx context.Context, t *testing.T, g *workgate.Gate) func(error) error {
	t.Helper()

	finish, err := g.StartAppend(ctx, settlementTimeout)
	if err != nil {
		t.Fatal(err)
	}

	return finish
}

func testAppendExpiry(t *testing.T, timerFirst bool) {
	t.Helper()

	g, c, failures := settlementGate(t)
	finish := startAppend(t.Context(), t, g)
	armed := <-c.timers
	g.Close(workgate.ErrShutdown)
	assertWorkPending(t, g)

	if timerFirst {
		c.advance(armed)
		if !errors.Is(g.Reason(), workgate.ErrAuditFailure) {
			t.Fatal("timer failed to upgrade shutdown while append was pending")
		}
		if err := g.Wait(t.Context()); err != nil {
			t.Fatalf("Wait after timer won = %v", err)
		}
	} else {
		c.elapse(armed.delay)
	}
	if err := finish(nil); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("late append with timerFirst=%t = %v", timerFirst, err)
	}
	armed.fire() // A callback already scheduled may still reach the gate after completion.
	if !errors.Is(g.Reason(), workgate.ErrAuditFailure) || *failures != 1 {
		t.Fatalf("gate reason = %v, callbacks = %d", g.Reason(), *failures)
	}
	var admitted context.Context
	if _, err := g.StartAppend(admitted, settlementTimeout); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("append after audit failure = %v", err)
	}
}

type openSettlementCase struct {
	name       string
	closeFirst bool
	expire     bool
	openErr    error
	want       error
	wantReason error
}

func TestWorkGate_OpenSettlement(t *testing.T) {
	t.Parallel()

	diskErr := errors.New("open failed")
	for _, tc := range []openSettlementCase{
		{name: "timely"},
		{name: "ordinary failure", openErr: diskErr, want: diskErr, wantReason: workgate.ErrAuditFailure},
		{name: "shutdown", closeFirst: true, want: workgate.ErrShutdown, wantReason: workgate.ErrShutdown},
		{
			name: "late open upgrades shutdown", closeFirst: true, expire: true,
			want: workgate.ErrAuditFailure, wantReason: workgate.ErrAuditFailure,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			testOpenSettlement(t, tc)
		})
	}
}

func testOpenSettlement(t *testing.T, tc openSettlementCase) {
	t.Helper()

	g, c, failures := settlementGate(t)
	finish, startErr := g.StartOpen(settlementTimeout)
	if startErr != nil {
		t.Fatal(startErr)
	}
	armed := <-c.timers
	if tc.closeFirst {
		g.Close(workgate.ErrShutdown)
	}
	if tc.expire {
		c.elapse(armed.delay)
	}
	if err := finish(tc.openErr); !errors.Is(err, tc.want) || !errors.Is(g.Reason(), tc.wantReason) {
		t.Fatalf("open settlement = %v, gate reason = %v, want %v and %v",
			err, g.Reason(), tc.want, tc.wantReason)
	}
	if tc.wantReason != nil {
		if _, err := g.StartOpen(settlementTimeout); !errors.Is(err, tc.wantReason) {
			t.Fatalf("open after stop = %v", err)
		}
	}
	wantFailures := 0
	if errors.Is(tc.wantReason, workgate.ErrAuditFailure) {
		wantFailures = 1
	}
	if *failures != wantFailures {
		t.Fatalf("audit failure callbacks = %d, want %d", *failures, wantFailures)
	}
}

func settlementGate(t *testing.T) (*workgate.Gate, *clock, *int) {
	t.Helper()

	var failures int
	var g *workgate.Gate
	g = workgate.New(t.Context(), workgate.Config{OnAuditFailure: func() {
		failures++
		if !errors.Is(g.Reason(), workgate.ErrAuditFailure) {
			t.Error("audit failure callback ran before the gate published the failure")
		}
	}})
	c := newClock()
	g.BindAuditLifecycle(c, func() {})

	return g, c, &failures
}

func TestWorkGate_AuditFailed(t *testing.T) {
	t.Parallel()
	var unguarded *workgate.Gate
	if unguarded.AuditFailed() {
		t.Fatal("absent gate reported an audit failure")
	}
	g, c, failures := settlementGate(t)
	finish, err := g.StartOpen(settlementTimeout)
	if err != nil {
		t.Fatal(err)
	}
	opened := <-c.timers
	if g.AuditFailed() || finish(nil) != nil {
		t.Fatal("timely open failed")
	}
	c.elapse(opened.delay)
	if g.AuditFailed() {
		t.Fatal("settled open still has a deadline")
	}

	first := startAppend(t.Context(), t, g)
	expiring := <-c.timers
	c.elapse(time.Second)
	second := startAppend(t.Context(), t, g)
	<-c.timers
	g.Close(workgate.ErrShutdown)
	c.elapse(expiring.delay - time.Second - time.Nanosecond)
	if g.AuditFailed() {
		t.Fatal("orderly shutdown or a future deadline stopped admitted work")
	}
	c.elapse(time.Nanosecond)
	if !g.AuditFailed() || *failures != 0 || !errors.Is(g.Reason(), workgate.ErrShutdown) {
		t.Fatal("expected expiry before either timer callback or settlement")
	}
	if !errors.Is(first(nil), workgate.ErrAuditFailure) || !errors.Is(second(nil), workgate.ErrAuditFailure) {
		t.Fatal("expiry did not fail both settlements")
	}
	if !g.AuditFailed() || *failures != 1 {
		t.Fatal("audit failure was not latched exactly once")
	}
}

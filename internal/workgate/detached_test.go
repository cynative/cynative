package workgate_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/workgate"
)

func TestWorkGate_DetachedSlots(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var ungated *workgate.Gate
		run := make(chan struct{})
		if err := ungated.Spawn(ungated.Root(), func() { close(run) }); err != nil {
			t.Fatal(err)
		}
		<-run
		root, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		g := workgate.New(root, workgate.Config{DetachedSlots: 1})
		if g.Root() != root {
			t.Fatal("gate lost the process root")
		}
		worker := make(chan struct{})
		release := sync.OnceFunc(func() { close(worker) })
		defer release()
		if err := g.Spawn(t.Context(), func() { <-worker }); err != nil {
			t.Fatal(err)
		}
		mustRefuse := func(ctx context.Context, want error) {
			t.Helper()
			if err := g.Spawn(ctx, func() { t.Error("refused worker launched") }); !errors.Is(err, want) {
				t.Errorf("Spawn = %v, want %v", err, want)
			}
		}
		mustRefuse(t.Context(), workgate.ErrDetachedBusy)
		caller, cancelCaller := context.WithCancel(t.Context())
		cancelCaller()
		mustRefuse(caller, context.Canceled)
		release()
		if err := g.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}

		worker = make(chan struct{})
		releaseAgain := sync.OnceFunc(func() { close(worker) })
		defer releaseAgain()
		if err := g.Spawn(t.Context(), func() { <-worker }); err != nil {
			t.Fatal(err)
		}
		g.Close(workgate.ErrShutdown)
		cancelRoot()
		mustRefuse(caller, workgate.ErrShutdown)
		if err := g.Wait(caller); !errors.Is(err, context.Canceled) {
			t.Errorf("Wait released a live worker after close: %v", err)
		}
		releaseAgain()
		if err := g.Wait(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

type detachedValueKey struct{}

type countedRoot struct {
	context.Context

	callbacks atomic.Int32
}

// Hide the underlying cancel context so [context.AfterFunc] uses this registration hook.
func (*countedRoot) Value(any) any { return nil }

func (r *countedRoot) AfterFunc(fn func()) func() bool {
	r.callbacks.Add(1)
	stop := context.AfterFunc(r.Context, func() {
		r.callbacks.Add(-1)
		fn()
	})

	return func() bool {
		if !stop() {
			return false
		}
		r.callbacks.Add(-1)

		return true
	}
}

func TestWorkGate_DetachedContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		root, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		counted := &countedRoot{Context: root}
		caller, cancelCaller := context.WithTimeout(t.Context(), time.Second)
		defer cancelCaller()
		caller = context.WithValue(caller, detachedValueKey{}, "caller")

		linked, unlink := workgate.LinkedContext(caller, counted, time.Minute)
		defer unlink()
		child, cleanup := workgate.DetachedContext(caller, counted, 0)
		defer cleanup()
		if deadline, ok := linked.Deadline(); !ok || time.Until(deadline) != time.Second ||
			linked.Value(detachedValueKey{}) != "caller" || counted.callbacks.Load() != 2 {
			t.Fatal("linked context lost the caller's deadline, values or process callback")
		}
		cancelCaller()
		if !errors.Is(linked.Err(), context.Canceled) || root.Err() != nil {
			t.Fatal("caller cancellation must stop just the linked request")
		}
		unlink()
		if _, ok := child.Deadline(); ok || child.Err() != nil ||
			child.Value(detachedValueKey{}) != "caller" || counted.callbacks.Load() != 1 {
			t.Fatalf("child did not preserve only caller values: %v", child)
		}
		cleanup()
		if !errors.Is(child.Err(), context.Canceled) || counted.callbacks.Load() != 0 {
			t.Fatal("cleanup did not cancel child and unregister the root callback")
		}

		timed, stopTimed := workgate.DetachedContext(caller, counted, time.Second)
		defer stopTimed()
		<-timed.Done()
		if !errors.Is(timed.Err(), context.DeadlineExceeded) {
			t.Errorf("timed child = %v", timed.Err())
		}
		stopTimed()
		if counted.callbacks.Load() != 0 {
			t.Fatal("timeout cleanup did not unregister the root callback")
		}
	})
}

func TestWorkGate_ProcessCancellation(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		root, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		counted := &countedRoot{Context: root}
		live, stopLive := workgate.DetachedContext(t.Context(), counted, 0)
		defer stopLive()
		cancelRoot()
		<-live.Done()
		already, stopAlready := workgate.LinkedContext(t.Context(), counted, 0)
		defer stopAlready()
		if !errors.Is(live.Err(), context.Canceled) || !errors.Is(already.Err(), context.Canceled) {
			t.Fatal("root cancellation did not reach both children")
		}
		synctest.Wait()
		if counted.callbacks.Load() != 0 {
			t.Fatal("ended root retained callbacks")
		}
	})
}

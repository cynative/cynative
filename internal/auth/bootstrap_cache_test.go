package auth_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

type bootstrapClock struct {
	now    time.Time
	timers []*bootstrapTimer
}

type bootstrapTimer struct {
	fire    func()
	stopped bool
}

func (c *bootstrapClock) Now() time.Time { return c.now }

func (c *bootstrapClock) AfterFunc(_ time.Duration, fn func()) workgate.Timer {
	timer := &bootstrapTimer{fire: fn}
	c.timers = append(c.timers, timer)

	return timer
}

func (t *bootstrapTimer) Stop() bool {
	wasActive := !t.stopped
	t.stopped = true

	return wasActive
}

type bootstrapResult struct {
	value string
	err   error
}

func startBootstrap(
	ctx context.Context, c *auth.TestBootstrapCache[string], fetch func(context.Context) (string, error),
) <-chan bootstrapResult {
	result := make(chan bootstrapResult, 1)
	go func() {
		value, err := c.Get(ctx, "key", fetch)
		result <- bootstrapResult{value: value, err: err}
	}()

	return result
}

func TestBootstrapCache_FlightExpiry(t *testing.T) {
	t.Parallel()

	synctest.Test(t, testBootstrapCacheFlightExpiry)
}

func testBootstrapCacheFlightExpiry(t *testing.T) {
	t.Helper()

	rootCtx, cancelRoot := context.WithCancel(t.Context())
	defer cancelRoot()
	root := &auth.TestBootstrapRoot{Context: rootCtx}
	gate := workgate.New(root, workgate.Config{DetachedSlots: 2})
	c := auth.NewTestBootstrapCache[string](root, gate, time.Hour, 2)
	clock := &bootstrapClock{now: time.Now()}
	auth.WithBootstrapClock(c, clock)

	old := make(chan struct{})
	stopOld := sync.OnceFunc(func() { close(old) })
	defer stopOld()
	caller, cancelCaller := context.WithTimeout(t.Context(), time.Second)
	defer cancelCaller()
	first := startBootstrap(caller, c, func(ctx context.Context) (string, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) != time.Hour {
			t.Error("worker inherited the caller's deadline")
		}
		<-old

		return "stale", nil
	})
	synctest.Wait()
	unexpected := func(context.Context) (string, error) {
		t.Error("join or cache hit launched a worker")

		return "", errors.New("unexpected fetch")
	}
	peer, cancelPeer := context.WithCancel(t.Context())
	defer cancelPeer()
	joined := startBootstrap(peer, c, unexpected)
	synctest.Wait()
	free := make(chan struct{})
	releaseFree := sync.OnceFunc(func() { close(free) })
	defer releaseFree()
	if err := gate.Spawn(root, func() { <-free }); err != nil {
		t.Fatalf("join charged a slot: %v", err)
	}
	releaseFree()
	cancelCaller()
	cancelPeer()
	if a, b := <-first, <-joined; !errors.Is(a.err, context.Canceled) || !errors.Is(b.err, context.Canceled) {
		t.Fatalf("cancelled waiters: %v, %v", a, b)
	}
	synctest.Wait()
	clock.now = clock.now.Add(time.Hour)
	clock.timers[0].fire()
	if root.Callbacks.Load() != 0 {
		t.Fatal("expiry kept the root cancellation link")
	}

	replacement := make(chan struct{})
	stopReplacement := sync.OnceFunc(func() { close(replacement) })
	defer stopReplacement()
	winner := startBootstrap(root, c, func(context.Context) (string, error) {
		<-replacement

		return "replacement", nil
	})
	synctest.Wait()
	busy := gate.Spawn(root, func() { t.Error("unexpected extra worker") })
	if !errors.Is(busy, workgate.ErrDetachedBusy) {
		t.Fatalf("retired worker lost its slot before exit: %v", busy)
	}
	stopOld()
	synctest.Wait()
	hit := startBootstrap(root, c, unexpected)
	synctest.Wait()
	stopReplacement()
	for _, result := range []<-chan bootstrapResult{winner, hit} {
		if got := <-result; got.value != "replacement" || got.err != nil {
			t.Errorf("replacement = %+v", got)
		}
	}
	if got, err := c.Get(root, "key", unexpected); got != "replacement" || err != nil {
		t.Errorf("cached result = %q, %v", got, err)
	}
	if root.Callbacks.Load() != 0 {
		t.Fatal("completed flight kept the root cancellation link")
	}
}

func TestBootstrapCache_Retention(t *testing.T) {
	t.Parallel()

	root := t.Context()
	gate := workgate.New(root, workgate.Config{DetachedSlots: 16})
	c := auth.NewTestBootstrapCache[string](root, gate, time.Hour, 2)
	type parentKey struct{}
	var observations []string
	for _, step := range []struct{ key, caller, want string }{
		{"a", "old-call", "old-call"},
		{"b", "second-call", "second-call"},
		{"a", "hit-a", "old-call"},
		{"c", "third-call", "third-call"},
		{"b", "hit-b", "second-call"},
		{"a", "new-call", "new-call"},
	} {
		obs := bootstrapRecordingObserver{record: func(phase string) {
			observations = append(observations, phase+":"+step.caller)
		}}
		ctx := auth.WithBootstrapObserver(context.WithValue(root, parentKey{}, step.caller), obs)
		got, err := c.Get(ctx, step.key, func(ctx context.Context) (string, error) {
			o, ok := auth.BootstrapObserverFrom(ctx)
			if !ok {
				return "", errors.New("fetch lost its bootstrap observer")
			}
			end, err := o.Begin("eks", "DescribeCluster", step.key)
			if err != nil {
				return "", err
			}
			defer end(nil)
			value, _ := ctx.Value(parentKey{}).(string)

			return value, nil
		})
		if got != step.want || err != nil {
			t.Fatalf("Get(%q) = %q, %v, want %q", step.key, got, err, step.want)
		}
	}
	want := []string{
		"attempt:old-call", "result:old-call", "attempt:second-call", "result:second-call",
		"attempt:third-call", "result:third-call", "attempt:new-call", "result:new-call",
	}
	if !slices.Equal(observations, want) {
		t.Errorf("fetch observations = %v, want %v", observations, want)
	}
}

type bootstrapRecordingObserver struct{ record func(string) }

func (o bootstrapRecordingObserver) Begin(_, _, _ string) (func(error), error) {
	o.record("attempt")

	return func(error) { o.record("result") }, nil
}

func TestBootstrapCache_CompletionAfterDeadline(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		root := t.Context()
		c := auth.NewTestBootstrapCache[string](root, nil, time.Hour, 0)
		clock := &bootstrapClock{now: time.Now()}
		auth.WithBootstrapClock(c, clock)
		release := make(chan struct{})
		defer close(release)
		result := startBootstrap(root, c, func(context.Context) (string, error) {
			<-release

			return "late", nil
		})
		synctest.Wait()
		clock.now = clock.now.Add(time.Hour)
		// The completion sees the crossed deadline before the callback fires.
		release <- struct{}{}
		if got := <-result; got.value != "" || !errors.Is(got.err, context.DeadlineExceeded) {
			t.Fatalf("late completion = %+v", got)
		}
		if !clock.timers[0].stopped {
			t.Error("late completion did not stop the timer")
		}
		if got, err := c.Get(root, "key", func(context.Context) (string, error) {
			return "fresh", nil
		}); got != "fresh" || err != nil {
			t.Fatalf("retry = %q, %v", got, err)
		}
	})
}

func TestBootstrapCache_RootRetiresFlight(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		root, cancelRoot := context.WithCancel(t.Context())
		defer cancelRoot()
		gate := workgate.New(root, workgate.Config{DetachedSlots: 1})
		c := auth.NewTestBootstrapCache[string](root, gate, time.Hour, 1)
		worker := make(chan context.Context, 1)
		release := make(chan struct{})
		defer close(release)
		result := startBootstrap(t.Context(), c, func(ctx context.Context) (string, error) {
			worker <- ctx
			<-release

			return "late", nil
		})
		ctx := <-worker
		gate.Close(workgate.ErrShutdown)
		if _, err := c.Get(t.Context(), "other", func(context.Context) (string, error) {
			t.Error("fetch started after gate close")

			return "", nil
		}); !errors.Is(err, workgate.ErrShutdown) {
			t.Fatalf("new flight after gate close: %v", err)
		}
		cancelRoot()
		if got := <-result; got.value != "" || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("retired flight = %+v", got)
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("root cancellation did not reach the worker: %v", ctx.Err())
		}
		if err := gate.Wait(root); !errors.Is(err, context.Canceled) {
			t.Fatalf("retired flight stopped counting as active: %v", err)
		}
	})
}

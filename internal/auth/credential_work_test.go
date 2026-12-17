package auth_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/workgate"
)

func TestWorkGate_OpaqueHelpers(t *testing.T) {
	t.Parallel()

	t.Run("gh", func(t *testing.T) {
		t.Parallel()
		testOpaqueGitHub(t)
	})
	t.Run("gh static and CLI", func(t *testing.T) {
		t.Parallel()
		testGitHubStaticCredential(t)
	})
	t.Run("glab", func(t *testing.T) {
		t.Parallel()
		testOpaqueGlab(t)
	})
	t.Run("glab serialization", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, testQueuedGlab)
	})
	t.Run("closed glab gate", func(t *testing.T) {
		t.Parallel()
		testGlabClosedGate(t)
	})
	t.Run("Google ADC", func(t *testing.T) {
		t.Parallel()
		testOpaqueADC(t)
	})
}

func testOpaqueGitHub(t *testing.T) {
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
	started, finish := make(chan struct{}), make(chan struct{})
	caller, cancel := context.WithCancel(t.Context())
	defer cancel()
	finishHelper := sync.OnceFunc(func() { close(finish) })
	defer finishHelper()

	absent := func(string) (string, string) { return "", "" }
	done := make(chan error, 1)
	go func() {
		_, _, err := auth.GithubCredentialForTest(caller, gate, absent, func(context.Context, string) (string, error) {
			close(started)
			<-finish

			return "fixture", nil
		})
		done <- err
	}()
	awaitMCPTest(t, started)

	other, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err := gate.Begin(other); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("gh lookup should own the only wire token, admission = %v", err)
	}

	cancel()
	if err := awaitMCPTest(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("gh waiter returned %v", err)
	}
	waitForRetainedWork(t, gate)
	gate.Close(workgate.ErrAuditFailure)

	if _, _, err := auth.GithubCredentialForTest(
		t.Context(),
		gate,
		absent,
		func(context.Context, string) (string, error) {
			t.Error("closed gate launched gh")

			return "", nil
		},
	); !errors.Is(
		err,
		workgate.ErrAuditFailure,
	) {
		t.Fatalf("closed gh returned %v", err)
	}
	finishHelper()
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func testGitHubStaticCredential(t *testing.T) {
	const fixture = "fixture"
	gate := workgate.New(t.Context(), workgate.Config{WireBurst: 1, WireRate: 0.001})
	release, admitErr := gate.Begin(t.Context())
	if admitErr != nil {
		t.Fatal(admitErr)
	}
	defer release()

	static := func(string) (string, string) { return fixture, "" }
	unexpected := func(context.Context, string) (string, error) {
		t.Error("unexpected credential lookup")

		return "", nil
	}
	if token, present, err := auth.GithubCredentialForTest(t.Context(), gate, static, unexpected); token != fixture ||
		!present || err != nil {
		t.Fatalf("static token available=%v, err=%v", present, err)
	}
	if token, present, err := auth.GithubCredentialForTest(
		t.Context(),
		nil,
		func(string) (string, string) { t.Error("CLI called static lookup"); return "", "" },
		func(context.Context, string) (string, error) { return fixture, nil },
	); token != fixture ||
		!present ||
		err != nil {
		t.Fatalf("CLI token available=%v, err=%v", present, err)
	}

	// A detached worker that could start still needs to win its commit point.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	absent := func(string) (string, string) { return "", "" }
	if _, _, err := auth.GithubCredentialForTest(
		ctx,
		gate,
		absent,
		unexpected,
	); !errors.Is(
		err,
		context.DeadlineExceeded,
	) {
		t.Fatalf("exhausted gh returned %v", err)
	}
}

func testOpaqueGlab(t *testing.T) {
	root, cancel := context.WithCancel(t.Context())
	defer cancel()
	gate := workgate.New(root, workgate.Config{})
	started, finish := make(chan struct{}), make(chan struct{})
	finishHelper := sync.OnceFunc(func() { close(finish) })
	defer finishHelper()

	var launches atomic.Int32
	discover, source := auth.GlabCredentialsForTest(gate, func(ctx context.Context) ([]byte, error) {
		const expired = `{"type":"success","instance_url":"https://gitlab.com",` +
			`"token":{"type":"oauth2","token":"fixture","expiry_timestamp":"2000-01-01T00:00:00Z"}}`
		if launches.Add(1) == 1 {
			if ctx == root {
				t.Error("startup glab must use the caller's context")
			}

			return []byte(expired), nil
		}
		if ctx != root {
			t.Error("contextless glab refresh must use the process root")
		}
		close(started)
		<-finish

		return nil, errors.New("helper exited")
	})
	cred, discoveryErr := discover(t.Context())
	if discoveryErr != nil {
		t.Fatal(discoveryErr)
	}
	tokens := source(cred)
	refresh := make(chan error, 1)
	go func() {
		_, err := tokens.Token()
		refresh <- err
	}()
	awaitMCPTest(t, started)

	blocked, stop := context.WithCancel(t.Context())
	stop()
	if _, err := discover(blocked); !errors.Is(err, context.Canceled) {
		t.Fatalf("glab startup waiting for refresh returned %v", err)
	}

	waitForRetainedWork(t, gate)
	gate.Close(workgate.ErrAuditFailure)
	cancel()
	if _, err := tokens.Token(); !errors.Is(err, context.Canceled) {
		t.Fatalf("second refresh waiter returned %v", err)
	}
	if launches.Load() != 2 {
		t.Fatalf("glab launched %d times, want one startup and one refresh", launches.Load())
	}
	finishHelper()
	if err := awaitMCPTest(t, refresh); err == nil {
		t.Fatal("fake refresh should fail")
	}
	if err := gate.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func testGlabClosedGate(t *testing.T) {
	gate := workgate.New(t.Context(), workgate.Config{})
	var launches int
	discover, tokenSource := auth.GlabCredentialsForTest(gate, func(context.Context) ([]byte, error) {
		launches++

		return []byte(`{"type":"success","instance_url":"https://gitlab.com",` +
			`"token":{"type":"oauth2","token":"fixture","expiry_timestamp":"2099-01-01T00:00:00Z"}}`), nil
	})
	cred, discoveryErr := discover(t.Context())
	if discoveryErr != nil {
		t.Fatal(discoveryErr)
	}
	cached := tokenSource(cred)
	gate.Close(workgate.ErrAuditFailure)

	if _, err := discover(t.Context()); !errors.Is(err, workgate.ErrAuditFailure) {
		t.Fatalf("closed glab discovery returned %v", err)
	}
	if _, err := cached.Token(); err != nil {
		t.Fatalf("cached glab token returned %v", err)
	}
	cred.Expiry = time.Unix(0, 0)
	if _, err := tokenSource(cred).Token(); err == nil {
		t.Fatal("expired token returned successfully after gate closure")
	}
	if launches != 1 {
		t.Fatalf("launched glab %d times, want only startup", launches)
	}
}

func waitForRetainedWork(t *testing.T, gate *workgate.Gate) {
	t.Helper()
	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if err := gate.Wait(wait); !errors.Is(err, context.Canceled) {
		t.Fatalf("gate released a helper before it returned: %v", err)
	}
}

func testQueuedGlab(t *testing.T) {
	gate := workgate.New(t.Context(), workgate.Config{})
	first, finish := make(chan struct{}), make(chan struct{})
	started, results := make(chan struct{}, 2), make(chan error, 2)
	calls := 0
	discover, _ := auth.GlabCredentialsForTest(gate, func(context.Context) ([]byte, error) {
		calls++
		started <- struct{}{}
		if calls == 1 {
			<-finish
		}

		return []byte(
			`{"type":"success","instance_url":"https://gitlab.com","token":{"type":"pat","token":"fixture"}}`,
		), nil
	})
	run := func() {
		_, err := discover(t.Context())
		results <- err
	}
	go run()
	<-started
	go func() {
		close(first)
		run()
	}()
	<-first
	synctest.Wait()
	if calls != 1 {
		t.Errorf("glab launches while first helper held the lock = %d, want one", calls)
	}
	close(finish)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("glab launches = %d, want both serialized launches", calls)
	}
}

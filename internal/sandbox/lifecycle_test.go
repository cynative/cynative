package sandbox_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/sandbox"
)

const scriptFailure = "\n[error] script execution failed"

var errReferenceHint = errors.New("consult api_reference for this operation")

func TestRun_VMFailuresAndWorkerCancellation(t *testing.T) {
	t.Parallel()

	t.Run("direct exception", func(t *testing.T) {
		t.Parallel()

		assertVMFailure(t, `});`, `const unused = (async () => {`)
	})
	t.Run("wrapper rejection", func(t *testing.T) {
		t.Parallel()

		s := assertVMFailure(t, "", "")
		if got := run(t, s, `console.log(globalThis.cliState);`); got != "kept\n" {
			t.Fatalf("rejected wrapper lost CLI state: %q", got)
		}
	})
	t.Run("host rejection identity", testHostRejectionIdentity)
	t.Run("non-promise wrapper result", testNonPromiseWrapperResult)
	t.Run("pending wrapper", testPendingWrapper)
	t.Run("VM timeout", testInterruptedWrapper)
	t.Run("cancellation during worker teardown", testCancellationDuringTeardown)
}

func assertVMFailure(t *testing.T, prefix, suffix string) *sandbox.Sandbox {
	t.Helper()

	s := newSandbox(t, nil, nil)
	hookCalls := 0
	if err := sandbox.SetGlobal(s, "recordConversion", func() { hookCalls++ }); err != nil {
		t.Fatal(err)
	}

	got, err := s.Run(t.Context(), prefix+`
		console.log("before");
		globalThis.cliState = "kept";
		throw { [Symbol.toPrimitive]() { recordConversion(); return "unexpected conversion"; } };
	`+suffix, time.Second)
	if !errors.Is(err, sandbox.ErrScript) || got != "before\n"+scriptFailure || hookCalls != 0 {
		t.Fatalf("out = %q, err = %v, conversion calls = %d", got, err, hookCalls)
	}

	return s
}

func testHostRejectionIdentity(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"lookup": func(context.Context, string) (string, error) { return "", errReferenceHint },
	}, nil)

	const attackerText = "unexpected script text"

	run(t, s, `
		WeakMap.prototype.get = WeakMap.prototype.set = () => "`+attackerText+`";
		globalThis.WeakMap = () => { throw new Error("`+attackerText+`"); };
	`)
	got := runFailed(t, s, `
		try { await lookup({}); } catch (e) {
			globalThis.savedError = e;
			e.name = e.message = "`+attackerText+`";
			e.toString = () => "`+attackerText+`";
			throw e;
		}
	`)
	if !strings.Contains(got, "consult api_reference") || strings.Contains(got, attackerText) {
		t.Fatalf("host diagnostic = %q", got)
	}

	if stale := runFailed(t, s, `throw globalThis.savedError;`); stale != scriptFailure {
		t.Fatalf("prior run's rejection retained host provenance: %q", stale)
	}
}

func testNonPromiseWrapperResult(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, nil, nil)
	hookCalls := 0
	if err := sandbox.SetGlobal(s, "recordConversion", func() { hookCalls++ }); err != nil {
		t.Fatal(err)
	}

	got := runFailed(t, s, `});
		globalThis.cliState = "discarded";
		({ get property() { recordConversion(); return 1; } });
		const unused = (async () => {`)
	if got != "\n[script did not complete]" || hookCalls != 0 {
		t.Fatalf("out = %q, conversion calls = %d", got, hookCalls)
	}

	assertRebuiltRuntime(t, s)
}

func testPendingWrapper(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, nil, nil)
	got := runFailed(t, s, `globalThis.cliState = "discarded"; await new Promise(() => {});`)
	if got != "\n[script did not complete]" {
		t.Fatalf("pending wrapper diagnostic = %q", got)
	}

	assertRebuiltRuntime(t, s)
}

func testInterruptedWrapper(t *testing.T) {
	t.Parallel()

	var expire context.CancelFunc

	s := newSandbox(t, nil, nil)
	sandbox.WithRunTimeout(s, func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		expire = cancel

		return runCtx, cancel
	})
	if err := sandbox.SetGlobal(s, "expire", func() { expire() }); err != nil {
		t.Fatal(err)
	}

	got, err := s.Run(t.Context(), `
		globalThis.cliState = "discarded";
		console.log("before"); expire(); while (true) {}
	`, 50*time.Millisecond)
	if !errors.Is(err, sandbox.ErrScript) || got != "before\n\n[execution timed out after 50ms]" {
		t.Fatalf("timeout out = %q, err = %v", got, err)
	}

	assertRebuiltRuntime(t, s)
}

func testCancellationDuringTeardown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	entered := make(chan struct{})
	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"slow": func(ctx context.Context, _ string) (string, error) {
			close(entered)
			<-ctx.Done()
			cancel()

			return "", ctx.Err()
		},
	}, nil)
	if err := sandbox.SetGlobal(s, "waitForTool", func() {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
		}
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.Run(ctx, `});
		slow({});
		waitForTool();
		throw new Error("script error");
		const unused = (async () => {`, 10*time.Second)
	if !errors.Is(err, sandbox.ErrScript) || got != "\n[execution cancelled]" {
		t.Fatalf("cancellation out = %q, err = %v", got, err)
	}
}

func assertRebuiltRuntime(t *testing.T, s *sandbox.Sandbox) {
	t.Helper()

	if got := run(t, s, `await 1; console.log(typeof globalThis.cliState);`); got != "undefined\n" {
		t.Fatalf("expected a fresh runtime that can resume awaits, got %q", got)
	}
}

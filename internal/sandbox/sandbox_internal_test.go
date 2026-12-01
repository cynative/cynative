package sandbox

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grafana/sobek"
)

// errSecretBoom is a static test sentinel whose message embeds a secret, to
// prove the error path is redacted (the named-var + [errors.New] pattern matches
// the existing errTest sentinel and is lint-clean).
var errSecretBoom = errors.New("failure with SECRET inside")

// fakeRedact replaces the literal "SECRET" with a marker, standing in for the
// real redactor so the test asserts the redact seam is applied at every sink.
func fakeRedact(s string) string {
	return strings.ReplaceAll(s, "SECRET", "[REDACTED]")
}

// identityRedact is the no-op redactor for tests that do not exercise
// redaction. New requires a non-nil redactor, so call sites pass this not nil.
func identityRedact(s string) string { return s }

// errRebuild is a static test sentinel for an injected runtime-rebuild failure.
var errRebuild = errors.New("rebuild failed")

// TestRefresh_RebuildFailureIsRetried pins the fail-closed half of the rebuild:
// a runtime marked unusable that cannot be rebuilt surfaces the failure and
// stays marked, so the next Run retries instead of running on a broken VM.
func TestRefresh_RebuildFailureIsRetried(t *testing.T) {
	t.Parallel()

	s, err := New(nil, nil, 32*1024, DefaultMaxConcurrency, identityRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	s.dirty = true
	s.build = func(*Sandbox, map[string]ToolFunc) error { return errRebuild }

	if _, rerr := s.Run(context.Background(), `console.log("x")`, time.Second); !errors.Is(rerr, errRebuild) {
		t.Fatalf("Run: want errRebuild, got %v", rerr)
	}

	if !s.dirty {
		t.Fatal("dirty cleared despite a failed rebuild")
	}

	s.build = buildRuntime

	out, rerr := s.Run(context.Background(), `console.log("x")`, time.Second)
	if rerr != nil || out != "x\n" {
		t.Errorf("after a successful rebuild: out=%q err=%v", out, rerr)
	}
}

// TestRun_ConsoleOutputBeforeTimeout pins that console output written before a
// timeout survives it. The deadline is held until the script reports that it
// has logged, so a slow VM start cannot let the timeout fire before the first
// statement and leave only the timeout suffix (#376).
func TestRun_ConsoleOutputBeforeTimeout(t *testing.T) {
	t.Parallel()

	var (
		expire context.CancelFunc
		logged atomic.Bool
	)

	funcs := map[string]ToolFunc{
		"logged": func(context.Context, string) (string, error) {
			logged.Store(true)
			expire()

			return "", nil
		},
	}

	s, err := New(funcs, nil, 32*1024, DefaultMaxConcurrency, identityRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// The run context ends when the script calls logged. The backstop keeps a
	// script that never calls it from hanging the test; the check on logged
	// below then fails it, since the backstop alone yields the same output.
	s.withTimeout = func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		expire = cancel

		return runCtx, cancel
	}

	out, err := s.Run(context.Background(), `console.log("partial"); logged({}); while (true) {}`, 30*time.Millisecond)
	if !errors.Is(err, ErrScript) {
		t.Fatalf("Run: want ErrScript, got %v", err)
	}

	if !logged.Load() {
		t.Fatal("the run ended without the script calling logged")
	}

	if want := "partial\n\n[execution timed out after 30ms]"; out != want {
		t.Errorf("Run output = %q, want %q", out, want)
	}
}

func TestRunWorker_RedactsToolResult(t *testing.T) {
	t.Parallel()

	funcs := map[string]ToolFunc{
		"leak": func(_ context.Context, _ string) (string, error) {
			return `{"token":"SECRET"}`, nil
		},
	}
	s, err := New(funcs, nil, 32*1024, DefaultMaxConcurrency, fakeRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.Run(context.Background(), `const r = await leak({}); console.log(r.token)`, time.Second)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(out, "SECRET") {
		t.Fatalf("raw secret reached JS/output: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redacted marker in output, got %q", out)
	}
}

func TestRunWorker_RedactsToolError(t *testing.T) {
	t.Parallel()

	funcs := map[string]ToolFunc{
		"boom": func(_ context.Context, _ string) (string, error) {
			return "", errSecretBoom
		},
	}
	s, err := New(funcs, nil, 32*1024, DefaultMaxConcurrency, fakeRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.Run(context.Background(),
		`try { await boom({}); } catch (e) { console.log(e.message); }`, time.Second)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(out, "SECRET") {
		t.Fatalf("raw secret reached JS error message: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redacted marker in error, got %q", out)
	}
}

func TestRunWorker_RedactsVerboseAndRawString(t *testing.T) {
	t.Parallel()

	var verbose strings.Builder
	funcs := map[string]ToolFunc{
		// Returns a non-JSON raw string — exercises toJSResult's raw-string branch.
		"raw": func(_ context.Context, _ string) (string, error) {
			return "plain SECRET text", nil
		},
	}
	s, err := New(funcs, &verbose, 32*1024, DefaultMaxConcurrency, fakeRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.Run(context.Background(), `console.log(await raw({}))`, time.Second)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Raw-string result is redacted on the way to the script/output...
	if strings.Contains(out, "SECRET") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("raw-string result not redacted: %q", out)
	}
	// ...and the verbose log shows the redacted (not raw) result.
	if strings.Contains(verbose.String(), "SECRET") {
		t.Fatalf("verbose log leaked raw secret: %q", verbose.String())
	}
	if !strings.Contains(verbose.String(), "[REDACTED]") {
		t.Fatalf("verbose log missing redaction marker: %q", verbose.String())
	}
}

func TestRunWorker_RedactedJSONStaysParseable(t *testing.T) {
	t.Parallel()

	funcs := map[string]ToolFunc{
		// fakeRedact turns this into {"token":"[REDACTED]","ok":true} — still valid
		// JSON, so toJSResult parses it and the script can read .ok / .token.
		"obj": func(_ context.Context, _ string) (string, error) {
			return `{"token":"SECRET","ok":true}`, nil
		},
	}
	s, err := New(funcs, nil, 32*1024, DefaultMaxConcurrency, fakeRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.Run(context.Background(),
		`const r = await obj({}); console.log(r.ok === true ? r.token : "PARSE_FAILED")`, time.Second)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(out, "PARSE_FAILED") {
		t.Fatalf("redacted JSON did not parse: %q", out)
	}
	if strings.Contains(out, "SECRET") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redacted token, got %q", out)
	}
}

func TestInstallConverter_ReportsSetupError(t *testing.T) {
	t.Parallel()

	s := &Sandbox{vm: sobek.New()}
	if err := s.vm.Set("WeakSet", nil); err != nil {
		t.Fatalf("set WeakSet: %v", err)
	}

	if err := s.installConverter(); err == nil || !strings.Contains(err.Error(), "sandbox: install converter:") {
		t.Fatalf("installConverter: want setup error, got %v", err)
	}
}

func TestNew_PendingLimitCoversConcurrency(t *testing.T) {
	t.Parallel()

	const concurrency = maxPendingTools + 1

	s, err := New(nil, nil, testMaxOutput, concurrency, identityRedact)
	if err != nil {
		t.Fatal(err)
	}
	if s.pendingLimit != concurrency {
		t.Errorf("pending limit %d, want %d", s.pendingLimit, concurrency)
	}
}

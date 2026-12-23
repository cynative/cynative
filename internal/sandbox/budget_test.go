package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/sandbox"
)

const (
	callRefusal = "sandbox: script reached its limit of 256 tool calls"
	callPrelude = `
		const msg = e => e.message;
		const calls = async n => { for (let i = 0; i < n; i++) await probe({}); };
	`
	callTimeout = time.Minute
)

var errDenied = errors.New("denied")

// newCallSandbox returns a sandbox with one tool, probe, and the count of its
// host invocations.
func newCallSandbox(t *testing.T) (*sandbox.Sandbox, *atomic.Int32) {
	t.Helper()

	var hits atomic.Int32

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) {
			hits.Add(1)

			if strings.Contains(args, `"deny":true`) {
				return "", errDenied
			}

			return "ok", nil
		},
	}, nil)

	return s, &hits
}

// checkRun compares the whole output and the error.
func checkRun(t *testing.T, s *sandbox.Sandbox, code, want string, wantErr error) {
	t.Helper()

	out, err := s.Run(t.Context(), callPrelude+code, callTimeout)
	if !errors.Is(err, wantErr) {
		t.Errorf("Run error = %v, want %v", err, wantErr)
	}

	if out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
}

func checkHits(t *testing.T, hits *atomic.Int32, want int32) {
	t.Helper()

	if got := hits.Load(); got != want {
		t.Errorf("host calls = %d, want %d", got, want)
	}
}

func TestRun_CallLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		pending  int
		code     string
		want     string
		wantErr  error
		wantHits int32
	}{
		{
			name:     "at limit",
			code:     `await calls(256); console.log("done");`,
			want:     "done\n",
			wantHits: 256,
		},
		{
			name: "one over",
			code: `await calls(256);
				let reads = 0;
				const got = await probe({ get x() { reads++; return 1; } }).catch(msg);
				console.log(got, reads);`,
			want:     callRefusal + " 0\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 256,
		},
		{
			name: "Promise.all",
			code: `let refused = 0;
				for (let b = 0; b < 6; b++) {
					await Promise.all(Array.from({ length: 50 }, () => probe({}).catch(() => { refused++; })));
				}
				console.log(refused);`,
			want:     "44\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 256,
		},
		{
			name: "mapConcurrent",
			code: `let refused = 0;
				await mapConcurrent(Array.from({ length: 300 }, (_, i) => i),
					() => probe({}).catch(() => { refused++; }));
				console.log(refused);`,
			want:     "44\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 256,
		},
		{
			name: "mapConcurrent uncaught",
			code: `console.log("before");
				await mapConcurrent(Array.from({ length: 300 }, (_, i) => i), () => probe({}));`,
			want:     "before\n" + "\n[error] " + callRefusal,
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 256,
		},
		{
			name: "helpers are free",
			code: `for (let i = 0; i < 300; i++) {
					xml.parse("<a>1</a>");
					jmespath.search({ a: 1 }, "a");
				}
				await calls(256);
				console.log("done");`,
			want:     "done\n",
			wantHits: 256,
		},
		{
			name: "failed conversion is 256th",
			code: `await calls(255);
				const first = await probe({ get x() { throw 1; } }).catch(msg);
				const second = await probe({}).catch(msg);
				console.log(first, second);`,
			want:     "sandbox: value conversion failed " + callRefusal + "\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 255,
		},
		{
			name: "tool error is 256th",
			code: `await calls(255);
				const first = await probe({ deny: true }).catch(msg);
				const second = await probe({}).catch(msg);
				console.log(first, second);`,
			want:     "denied " + callRefusal + "\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 256,
		},
		{
			name: "reentry is 256th",
			code: `await calls(254);
				let nested, over;
				await probe({ get x() {
					nested = probe({}).catch(msg);
					over = probe({}).catch(msg);
					return 1;
				} });
				console.log(await nested, await over);`,
			want:     "sandbox: conversion already in progress " + callRefusal + "\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 255,
		},
		{
			name:    "pending overflow is 256th",
			pending: 1,
			code: `await calls(254);
				const held = probe({});
				const full = probe({}).catch(msg);
				const over = probe({}).catch(msg);
				await held;
				console.log(await full, await over);`,
			want:     "sandbox: too many pending tool calls " + callRefusal + "\n",
			wantErr:  sandbox.ErrInnerCallLimit,
			wantHits: 255,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s, hits := newCallSandbox(t)
			if tt.pending > 0 {
				sandbox.WithPendingLimit(s, tt.pending)
			}

			checkRun(t, s, tt.code, tt.want, tt.wantErr)
			checkHits(t, hits, tt.wantHits)
		})
	}
}

func TestRun_CallLimitKeepsStopReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		cancelCaller bool
		want         string
	}{
		{name: "timeout", want: "\n[execution timed out after 1m0s]"},
		{name: "cancelled", cancelCaller: true, want: "\n[execution cancelled]"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s, hits := newCallSandbox(t)

			ctx, cancelCaller := context.WithCancel(t.Context())
			defer cancelCaller()

			var cancelRun context.CancelFunc

			sandbox.WithRunTimeout(s, func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
				runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				cancelRun = cancel

				return runCtx, cancel
			})

			refused := -1

			if err := sandbox.SetGlobal(s, "end", func(count int) {
				refused = count

				if tt.cancelCaller {
					cancelCaller()
				} else {
					cancelRun()
				}
			}); err != nil {
				t.Fatalf("SetGlobal: %v", err)
			}

			out, err := s.Run(ctx, callPrelude+`
				await calls(256);
				let refused = 0;
				for (let i = 0; i < 100; i++) {
					try { await probe({}); } catch (e) {
						if (e.message === "`+callRefusal+`") refused++;
					}
				}
				end(refused);
				while (true) { try { await probe({}); } catch (e) {} }
			`, time.Minute)
			if !errors.Is(err, sandbox.ErrInnerCallLimit) {
				t.Errorf("Run error = %v, want ErrInnerCallLimit", err)
			}

			if out != tt.want {
				t.Errorf("output = %q, want %q", out, tt.want)
			}

			if refused != 100 {
				t.Errorf("refused calls = %d, want 100", refused)
			}

			checkHits(t, hits, 256)
		})
	}
}

func TestRun_CallLimitKeepsText(t *testing.T) {
	t.Parallel()

	// Going over the limit changes only the error. The text, which overflows both
	// sections here, stays the same. Every redaction pass marks the text, so an
	// extra pass over the limit would change it.
	run := func(count int) (string, error) {
		mark := func(text string, _ bool) string {
			return strings.Replace(strings.Replace(text, "x", "z", 1), "y", "w", 1)
		}
		long := errors.New(strings.Repeat("y", 2000))
		probe := func(context.Context, string) (string, error) { return "", long }

		s, err := sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, 512, 1, mark)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		out, err := s.Run(t.Context(), fmt.Sprintf(`
			console.log("printed" + "x".repeat(2000));
			let first;
			for (let i = 0; i < %d; i++) await probe({}).catch(e => { first ??= e; });
			throw first;
		`, count), callTimeout)

		return out, err
	}

	within, withinErr := run(256)
	over, overErr := run(257)

	if within != over || strings.Count(over, "[output truncated at 512 bytes]") != 2 {
		t.Errorf("output within the limit %q, over it %q", within, over)
	}

	if !errors.Is(withinErr, sandbox.ErrScript) || errors.Is(withinErr, sandbox.ErrInnerCallLimit) {
		t.Errorf("error within the limit = %v, want only ErrScript", withinErr)
	}

	if !errors.Is(overErr, sandbox.ErrScript) || !errors.Is(overErr, sandbox.ErrInnerCallLimit) {
		t.Errorf("error over the limit = %v, want ErrScript and ErrInnerCallLimit", overErr)
	}
}

func TestRun_ErasedDiagnosticStillFails(t *testing.T) {
	t.Parallel()

	erase := func(string, bool) string { return "" }

	s, err := sandbox.New(nil, nil, 512, 1, erase)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, err = s.Run(t.Context(), `throw new Error("boom");`, callTimeout); !errors.Is(err, sandbox.ErrScript) {
		t.Errorf("Run error = %v, want ErrScript", err)
	}
}

func TestRun_CallLimitResets(t *testing.T) {
	t.Parallel()

	s, hits := newCallSandbox(t)

	checkRun(t, s, `globalThis.saved = "kept"; await calls(256); await probe({}).catch(msg);`,
		"[script completed with no output]", sandbox.ErrInnerCallLimit)
	checkRun(t, s, `await calls(256); console.log(saved);`, "kept\n", nil)
	checkHits(t, hits, 512)
}

func TestRun_CancelledCallsDoNotCarryOver(t *testing.T) {
	t.Parallel()

	var (
		started, active atomic.Int32
		quick           atomic.Bool
		once            sync.Once
	)

	entered := make(chan struct{})
	probe := func(ctx context.Context, _ string) (string, error) {
		started.Add(1)
		active.Add(1)
		defer active.Add(-1)

		if quick.Load() {
			return "ok", nil
		}

		once.Do(func() { close(entered) })
		<-ctx.Done()

		return "", ctx.Err()
	}

	s, err := sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, 32*1024, 1, identityRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	won := false

	if err = sandbox.SetGlobal(s, "waitEntered", func() {
		select {
		case <-entered:
			won = true
		case <-time.After(10 * time.Second):
		}
	}); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}

	if err = sandbox.SetGlobal(s, "cancelRun", func() { cancel() }); err != nil {
		t.Fatalf("SetGlobal: %v", err)
	}

	out, err := s.Run(ctx, `
		for (let i = 0; i < 10; i++) probe({});
		waitEntered();
		cancelRun();
		await new Promise(() => {});
	`, callTimeout)
	if !errors.Is(err, sandbox.ErrScript) {
		t.Errorf("Run error = %v, want ErrScript", err)
	}

	if out != "\n[execution cancelled]" {
		t.Errorf("output = %q", out)
	}

	if !won {
		t.Error("no call entered the tool before the wait expired")
	}

	if got := active.Load(); got != 0 {
		t.Errorf("active calls after Run = %d, want 0", got)
	}

	checkHits(t, &started, 1)

	quick.Store(true)
	checkRun(t, s, `await calls(256); console.log("done");`, "done\n", nil)
	checkHits(t, &started, 257)
}

func TestRun_CallLimitRefusalRunsNoScript(t *testing.T) {
	t.Parallel()

	s, hits := newCallSandbox(t)

	checkRun(t, s, `
		await calls(256);
		const first = await probe({}).catch(e => e);
		let ran = 0;
		for (const key of ["value", "message", "name"]) {
			const old = first[key];
			Object.defineProperty(Object.getPrototypeOf(first), key, {
				configurable: true, get() { return old; }, set() { ran++; },
			});
		}
		const e = await probe({}).catch(e => e);
		console.log(ran, e instanceof Error, e.name, e.message);
		e.message = "changed";
		throw e;
	`, "0 true GoError "+callRefusal+"\n\n[error] "+callRefusal, sandbox.ErrInnerCallLimit)
	checkHits(t, hits, 256)
}

// Building a host error must not run a setter the script put on the error
// prototype. A setter could call the tool again each time.
func TestRun_HostErrorsRunNoScript(t *testing.T) {
	t.Parallel()

	const traps = `
		let ran = 0;
		for (const key of ["value", "message", "name", "stack"]) {
			Object.defineProperty(GoError.prototype, key, {
				configurable: true, get() { ran++; return "old"; }, set() { ran++; probe({}).catch(() => {}); },
			});
		}
	`

	tests := []struct {
		name    string
		code    string
		message string
		// Script helpers keep the generic diagnostic when nothing catches them.
		generic  bool
		wantHits int32
	}{
		{
			name: "tool error", code: `await probe({ deny: true });`,
			message: "denied", wantHits: 1,
		},
		{
			name: "pending", code: `const held = probe({}); try { await probe({}); } finally { await held; }`,
			message: "sandbox: too many pending tool calls", wantHits: 1,
		},
		{
			name: "argument conversion", code: `await probe({ get x() { throw 1; } });`,
			message: "sandbox: value conversion failed",
		},
		{
			name: "console conversion", code: `console.log({ get x() { throw 1; } });`,
			message: "sandbox: value conversion failed",
		},
		{
			name: "search conversion", code: `jmespath.search({ get x() { throw 1; } }, "x");`,
			message: "sandbox: value conversion failed",
		},
		{
			name: "search reentry", code: `let e;
				console.log({ get x() { try { jmespath.search({}, "x"); } catch (err) { e = err; } return 1; } });
				throw e;`,
			message: "sandbox: conversion already in progress",
		},
		{
			name: "search query", code: `jmespath.search({}, "a".repeat(65537));`,
			message: "sandbox: value exceeds conversion limit",
		},
		{
			name: "search expression", code: `jmespath.search({}, "[");`,
			message: "sandbox: jmespath search: ", generic: true,
		},
		{
			name: "xml", code: `xml.parse("<a>");`,
			message: "sandbox: ", generic: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s, hits := newCallSandbox(t)
			sandbox.WithPendingLimit(s, 1)

			out, err := s.Run(t.Context(), traps+`
				try {`+tt.code+`} catch (e) {
					console.log("caught", ran, e instanceof Error, Object.keys(e).join(), e.message);
					throw e;
				}
			`, callTimeout)
			if !errors.Is(err, sandbox.ErrScript) {
				t.Errorf("Run error = %v, want ErrScript", err)
			}

			if !strings.Contains(out, "caught 0 true value "+tt.message) {
				t.Errorf("output = %q", out)
			}

			suffix := "\n[error] " + tt.message
			if tt.generic {
				suffix = "\n[error] script execution failed"
			}

			if !strings.HasSuffix(out, suffix) {
				t.Errorf("output = %q, want suffix %q", out, suffix)
			}

			checkHits(t, hits, tt.wantHits)
		})
	}
}

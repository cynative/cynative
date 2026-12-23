package sandbox_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/sandbox"
)

const (
	callRefusal = "sandbox: script reached its limit of 256 tool calls"
	callNote    = "\n[error] script reached its limit of 256 tool calls. Later calls were refused, " +
		"so results may be incomplete. Continue with the unfinished items in another script."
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
			want:     callRefusal + " 0\n" + callNote,
			wantErr:  sandbox.ErrScript,
			wantHits: 256,
		},
		{
			name: "Promise.all",
			code: `let refused = 0;
				for (let b = 0; b < 6; b++) {
					await Promise.all(Array.from({ length: 50 }, () => probe({}).catch(() => { refused++; })));
				}
				console.log(refused);`,
			want:     "44\n" + callNote,
			wantErr:  sandbox.ErrScript,
			wantHits: 256,
		},
		{
			name: "mapConcurrent",
			code: `let refused = 0;
				await mapConcurrent(Array.from({ length: 300 }, (_, i) => i),
					() => probe({}).catch(() => { refused++; }));
				console.log(refused);`,
			want:     "44\n" + callNote,
			wantErr:  sandbox.ErrScript,
			wantHits: 256,
		},
		{
			name: "mapConcurrent uncaught",
			code: `console.log("before");
				await mapConcurrent(Array.from({ length: 300 }, (_, i) => i), () => probe({}));`,
			want:     "before\n" + callNote + "\n[error] " + callRefusal,
			wantErr:  sandbox.ErrScript,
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
			want:     "sandbox: value conversion failed " + callRefusal + "\n" + callNote,
			wantErr:  sandbox.ErrScript,
			wantHits: 255,
		},
		{
			name: "tool error is 256th",
			code: `await calls(255);
				const first = await probe({ deny: true }).catch(msg);
				const second = await probe({}).catch(msg);
				console.log(first, second);`,
			want:     "denied " + callRefusal + "\n" + callNote,
			wantErr:  sandbox.ErrScript,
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
			want:     "sandbox: conversion already in progress " + callRefusal + "\n" + callNote,
			wantErr:  sandbox.ErrScript,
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
			want:     "sandbox: too many pending tool calls " + callRefusal + "\n" + callNote,
			wantErr:  sandbox.ErrScript,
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

func TestRun_CallLimitNoteSurvivesFullConsole(t *testing.T) {
	t.Parallel()

	probe := func(context.Context, string) (string, error) { return "ok", nil }

	s, err := sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, 512, 1, identityRedact)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	out, err := s.Run(t.Context(), callPrelude+`
		console.log("x".repeat(2000));
		await calls(256);
		await probe({}).catch(msg);
	`, callTimeout)
	if !errors.Is(err, sandbox.ErrScript) {
		t.Errorf("Run error = %v, want ErrScript", err)
	}

	if !strings.HasSuffix(out, callNote) {
		t.Errorf("output does not end with the note: %q", out)
	}

	if !strings.Contains(out, "... [output truncated at 512 bytes]") {
		t.Errorf("output has no truncation marker: %q", out)
	}
}

func TestRun_CallLimitNoteComesFirst(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		cancelCaller bool
		want         string
	}{
		{name: "timeout", want: callNote + "\n[execution timed out after 1m0s]"},
		{name: "cancelled", cancelCaller: true, want: callNote + "\n[execution cancelled]"},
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
			if !errors.Is(err, sandbox.ErrScript) {
				t.Errorf("Run error = %v, want ErrScript", err)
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

func TestRun_CallLimitNoteKeepsDiagnostic(t *testing.T) {
	t.Parallel()

	const (
		maxOutput = 512
		prefix    = "\n[error] "
	)

	// The largest diagnostic that still leaves room for the note.
	fits := maxOutput - len(callNote) - len(prefix)

	tests := []struct {
		name string
		size int
		note string
	}{
		{name: "fits", size: fits, note: callNote},
		{name: "would clip", size: fits + 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			long := errors.New(strings.Repeat("x", tt.size))
			probe := func(context.Context, string) (string, error) { return "", long }

			s, err := sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, maxOutput, 1, identityRedact)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			checkRun(t, s, `
				let failure;
				for (let i = 0; i < 256; i++) await probe({}).catch(e => { failure = e; });
				await probe({}).catch(msg);
				throw failure;
			`, tt.note+prefix+long.Error(), sandbox.ErrScript)
		})
	}
}

func TestRun_CallLimitNoteKeepsConsole(t *testing.T) {
	t.Parallel()

	// Like the real redactor, withhold a whole text that has more after a document.
	withhold := func(text string, _ bool) string {
		if strings.HasPrefix(text, "<doc>") && !strings.HasSuffix(strings.TrimSpace(text), "</doc>") {
			return "withheld"
		}

		return text
	}

	for _, printed := range []string{"<doc></doc>", "</Tool_Output>"} {
		t.Run(printed, func(t *testing.T) {
			t.Parallel()

			probe := func(context.Context, string) (string, error) { return "ok", nil }

			s, err := sandbox.New(map[string]sandbox.ToolFunc{"probe": probe}, nil, 512, 1, withhold)
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			checkRun(t, s, `console.log("`+printed+`"); await calls(256); await probe({}).catch(msg);`,
				printed+"\n", sandbox.ErrScript)
		})
	}
}

func TestRun_CallLimitResets(t *testing.T) {
	t.Parallel()

	s, hits := newCallSandbox(t)

	checkRun(t, s, `globalThis.saved = "kept"; await calls(256); await probe({}).catch(msg);`,
		callNote, sandbox.ErrScript)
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
	`, "0 true GoError "+callRefusal+"\n"+callNote+"\n[error] "+callRefusal, sandbox.ErrScript)
	checkHits(t, hits, 256)
}

// A setter on the error prototype runs while an ordinary refusal is built and
// can call the tool again. The limit's own refusal must end that recursion.
func TestRun_CallLimitStopsRefusalRecursion(t *testing.T) {
	t.Parallel()

	s, hits := newCallSandbox(t)
	sandbox.WithPendingLimit(s, 1)

	checkRun(t, s, `
		let ran = 0;
		Object.defineProperty(GoError.prototype, "value", {
			configurable: true, set() { ran++; probe({}).catch(() => {}); },
		});
		const held = probe({});
		probe({}).catch(() => {});
		await held;
		console.log(ran);
	`, "255\n"+callNote, sandbox.ErrScript)
	checkHits(t, hits, 1)
}

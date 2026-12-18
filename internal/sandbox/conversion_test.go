package sandbox_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/sandbox"
)

func TestRun_InnerAdmission(t *testing.T) {
	t.Parallel()

	var started atomic.Int32

	inside := make(chan struct{})
	release := make(chan struct{})
	s, err := sandbox.New(map[string]sandbox.ToolFunc{
		"probe": func(ctx context.Context, args string) (string, error) {
			started.Add(1)
			if args == `{"hold":true}` {
				close(inside)
				select {
				case <-release:
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}

			return "ok", nil
		},
	}, nil, 1024, 1, identityRedact)
	if err != nil {
		t.Fatal(err)
	}

	if setErr := sandbox.SetGlobal(s, "waitForWorker", func() {
		select {
		case <-inside:
		case <-time.After(time.Second):
			t.Error("worker never held the slot")
		}
	}); setErr != nil {
		t.Fatal(setErr)
	}

	if setErr := sandbox.SetGlobal(s, "releaseWorker", func() { close(release) }); setErr != nil {
		t.Fatal(setErr)
	}

	got := run(t, s, `
		let reads = 0;
		const pending = [probe({hold: true})];
		waitForWorker();
		for (let i = 1; i < 64; i++) pending.push(probe({}));
		const overflow = probe({get value() { reads++; }}).then(() => "accepted", e => e.message);
		releaseWorker();
		const finished = (await Promise.all(pending)).filter(x => x === "ok").length;
		console.log(await overflow, reads, finished);
	`)
	if want := "sandbox: too many pending tool calls 0 64\n"; got != want || started.Load() != 64 {
		t.Errorf("output %q, want %q; workers started %d, want 64", got, want, started.Load())
	}
}

func TestRun_BoundedConversion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		expr string
	}{
		{"nodes", `const arg = [];
			arg.length = 4097;
			Object.defineProperty(arg, "0", {get() { reads++; }});`},
		{"depth", `let arg = {get unread() { reads++; }};
			for (let i = 0; i < 33; i++) arg = {child: arg};`},
		{"bytes", `const arg = {value: "é".repeat(32768), get unread() { reads++; }};`},
		{"escaped bytes", `const arg = {value: "\n".repeat(32768), get unread() { reads++; }};`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var started atomic.Int32

			s := newSandbox(t, map[string]sandbox.ToolFunc{
				"probe": func(context.Context, string) (string, error) {
					started.Add(1)

					return "", nil
				},
			}, nil)

			got := run(t, s, "let reads = 0;\n"+tc.expr+`
				let result = "accepted";
				try { await probe(arg); } catch (e) { result = e.message; }
				console.log(result, reads);
			`)
			if want := "sandbox: value exceeds conversion limit 0\n"; got != want || started.Load() != 0 {
				t.Errorf("output %q, want %q; workers started %d, want 0", got, want, started.Load())
			}
		})
	}

	t.Run("console", func(t *testing.T) {
		t.Parallel()

		s, err := sandbox.New(nil, nil, 64, 1, identityRedact)
		if err != nil {
			t.Fatal(err)
		}

		got := run(t, s, `
			globalThis.reads = 0;
			const unread = {get value() { reads++; }};
			console.log("start");
			console.log("😀".repeat(32), unread);
			console.error(unread);
		`)
		if !utf8.ValidString(got) || strings.Count(got, "[output truncated at 64 bytes]") != 1 ||
			!strings.HasPrefix(got, "start\n") || run(t, s, "console.log(reads)") != "0\n" {
			t.Errorf("output %q, want valid UTF-8 with one marker and no getter reads", got)
		}
	})

	t.Run("console deadline in getter", func(t *testing.T) {
		t.Parallel()

		testConversionDeadline(t, "console.log")
	})
	t.Run("argument deadline in getter", func(t *testing.T) {
		t.Parallel()

		testConversionDeadline(t, "probe")
	})
}

func testConversionDeadline(t *testing.T, call string) {
	t.Helper()

	var expire context.CancelFunc

	entered := false
	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(context.Context, string) (string, error) {
			t.Error("started a worker after interruption")

			return "", nil
		},
	}, nil)
	sandbox.WithRunTimeout(s, func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		expire = cancel

		return runCtx, cancel
	})

	if setErr := sandbox.SetGlobal(s, "expire", func() {
		entered = true

		expire()
	}); setErr != nil {
		t.Fatal(setErr)
	}

	got := runFailed(t, s, `console.log("prefix"); `+call+`({get value() { expire(); while (true) {} }});`)
	if !entered || !strings.Contains(got, "[execution timed out after ") || !strings.HasPrefix(got, "prefix\n") {
		t.Errorf("getter entered %t, output %q", entered, got)
	}
}

func TestRun_ArgumentOwnEnumerableKeys(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) { return "json:" + args, nil },
	}, nil)

	got := run(t, s, `
		let inherited = 0, hidden = 0;
		const proto = {get inherited() { inherited++; }, get shadowed() { inherited++; }};
		const arg = Object.create(proto);
		Object.defineProperties(arg, {
			a: {value: 1, enumerable: true},
			shadowed: {value: 2, enumerable: true},
			hidden: {get() { hidden++; }},
			[Symbol("ignored")]: {get() { hidden++; }, enumerable: true}
		});
		const flood = {};
		for (let i = 0; i < 4097; i++) flood["key" + i] = i;
		const over = Object.create(flood);
		let result = "accepted";
		try { await probe(over); } catch (e) { result = e.message; }
			Object.prototype.propertyIsEnumerable = () => { throw new Error("overridden"); };
		WeakSet.prototype.has = WeakSet.prototype.add = WeakSet.prototype.delete =
			() => { throw new Error("overridden"); };
		Array.isArray = Function.prototype.call = JSON.stringify = () => { throw new Error("overridden"); };
		console.log(await probe(arg), inherited, hidden, result);
	`)
	want := "json:{\"a\":1,\"shadowed\":2} 0 0 sandbox: value exceeds conversion limit\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRun_ConversionReentry(t *testing.T) {
	t.Parallel()

	var started atomic.Int32

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(context.Context, string) (string, error) {
			started.Add(1)

			return "ok", nil
		},
	}, nil)

	sandbox.WithPendingLimit(s, 1)

	got := run(t, s, `
		let nested, reads = 0, outerError = "accepted";
		try {
			await probe({get fail() {
				nested = probe({get unread() { reads++; }}).then(() => "accepted", e => e.message);
				console.log({get unread() { reads++; return "nested output"; }});
				throw new Error("untrusted text");
			}});
		} catch (e) { outerError = e.message; }
		console.log(outerError, await nested, reads, await probe({}));
	`)
	want := "sandbox: value conversion failed sandbox: conversion already in progress 0 ok\n"
	if got != want || started.Load() != 1 {
		t.Errorf("output %q, want %q; workers started %d, want 1", got, want, started.Load())
	}
}

func TestRun_PendingEntryReleasedBeforeContinuation(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) { return args, nil },
	}, nil)
	sandbox.WithPendingLimit(s, 1)

	got := run(t, s, `console.log(await probe("first"), await probe("second"));`)
	if want := "\"first\" \"second\"\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRun_ConversionRepresentations(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) { return "json:" + args, nil },
	}, nil)

	got := run(t, s, `
		let reads = 0;
		const array = [, null, undefined, "😀", Symbol("desc"), 10n ** 19n];
		Object.setPrototypeOf(array, {get 0() { reads++; }});
		const circular = {get self() { return this; }};
		console.log(await probe(array), reads, await probe(circular), await probe(NaN));
		console.log(NaN, Infinity, "x", Symbol("s"), 2n);
		console.log(await probe("\"\\\b\f\n\r\t\u0001<>&\u2028\u2029"));
	`)
	want := "json:[null,null,null,\"😀\",\"desc\",10000000000000000000] 0 json:{} json:{}\n" +
		"NaN Infinity x s 2\n" + `json:"\"\\\b\f\n\r\t\u0001\u003c\u003e\u0026\u2028\u2029"` + "\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRun_ThrowingConversionPropertyCheck(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(context.Context, string) (string, error) {
			t.Error("started a worker after the property check threw")

			return "unexpected", nil
		},
	}, nil)

	got := run(t, s, `
		let checks = 0, reads = 0;
		const arg = new Proxy({value: true}, {
			getOwnPropertyDescriptor() { checks++; throw new Error("untrusted"); },
			get() { reads++; }
		});
		try { await probe(arg); } catch (e) { console.log(e.message, checks, reads); }
		try { console.log(arg); } catch (e) { console.log(e.message, checks, reads); }
	`)
	want := "sandbox: value conversion failed 1 0\nsandbox: value conversion failed 2 0\n"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRun_ConsoleDiagnosticAndRedaction(t *testing.T) {
	t.Parallel()

	const limit = 64

	s, err := sandbox.New(nil, nil, limit, 1, func(s string, _ bool) string {
		return strings.ReplaceAll(s, "SECRET", "hidden")
	})
	if err != nil {
		t.Fatal(err)
	}

	var expire context.CancelFunc

	sandbox.WithRunTimeout(s, func(ctx context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
		runCtx, cancel := context.WithCancel(ctx)
		expire = cancel

		return runCtx, cancel
	})
	if setErr := sandbox.SetGlobal(s, "expire", func() { expire() }); setErr != nil {
		t.Fatal(setErr)
	}

	got := runFailed(t, s, `console.log("SECRET" + "😀".repeat(32)); expire(); while (true) {}`)
	want := "hidden" + strings.Repeat("😀", 14) + "\n... [output truncated at 64 bytes]\n[execution timed out after 5s]"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRun_ConsoleBudgetEdges(t *testing.T) {
	t.Parallel()

	const marker = "\n... [output truncated at 2 bytes]"

	for _, tc := range []struct{ name, code, prefix string }{
		{"no room for separator", `console.log("AB", unread)`, "AB"},
		{"no room after separator", `console.log("A", unread)`, "A "},
		{"no room for JSON quotes", `console.log({a: 1})`, "{"},
		{"fallback exceeds cap", `console.log([function () {}])`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s, err := sandbox.New(nil, nil, 2, 1, identityRedact)
			if err != nil {
				t.Fatal(err)
			}

			got := run(t, s, `const unread = {get a() { throw new Error("read"); }};`+tc.code)
			if want := tc.prefix + marker; got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestRun_RedactsConsoleUnitsBeforeJoining(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, script, keep string
		limit              int
		cut                bool
	}{
		{
			"label and object", `console.log("env", {value:"private-value", name:"DB_PASSWORD", host:"db.local"})`,
			`env {"value":"[REDACTED:credential-field]","name":"DB_PASSWORD","host":"db.local"}`, 256, false,
		},
		{
			"label and YAML", `console.log("manifest", "value: private-value\nname: DB_PASSWORD\nhost: db.local")`,
			"host: db.local", 256, false,
		},
		{
			"cut before name", `console.log("env", {value:"private-value", padding:"x".repeat(128), name:"DB_PASSWORD"})`,
			"env [REDACTED:unparsed]", 64, true,
		},
		{
			"cut YAML", `console.log("manifest", "value: private-value\npadding: "+"x".repeat(128)+"\nname: DB_PASSWORD")`,
			"manifest [REDACTED:unparsed]", 64, true,
		},
		{
			"original byte budget", `console.log("password="+"x".repeat(80), "password="+"x".repeat(80), "private-tail")`,
			"password=[REDACTED:credential-field]", 128, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := sandbox.New(nil, nil, tc.limit, 1, redact.New().RedactUnit)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Run(t.Context(), tc.script, 5*time.Second)
			if err != nil || strings.Contains(got, "private-") || !strings.Contains(got, tc.keep) ||
				strings.Contains(got, "[output truncated") != tc.cut {
				t.Fatalf("console = %q (%v)", got, err)
			}
		})
	}
}

func TestRun_RejectsWithheldStructuredResult(t *testing.T) {
	t.Parallel()

	funcs := map[string]sandbox.ToolFunc{
		"http_request": func(context.Context, string) (string, error) {
			return `{"status":200,"body":"` + strings.Repeat("[", 140) + `","truncated":false}`, nil
		},
	}
	s, err := sandbox.New(funcs, nil, 1024, 1, redact.New().RedactUnit)
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, s, `try { await http_request({}); console.log("unexpected"); } catch(e) { console.log(e.message); }`)
	if !strings.Contains(
		got,
		"tool already ran. Result withheld during redaction. Check the outcome before retrying.",
	) ||
		strings.Contains(got, "unexpected") {
		t.Fatalf("script saw %q", got)
	}
}

func TestRun_ConversionCollectionsAndDates(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) { return "json:" + args, nil },
	}, nil)
	got := run(t, s, `
		const date = new Date(0);
		const set = new Set([1, 2, 1]);
		const typed = new Int16Array([-2, 3]);
		const map = new Map([["ids",set],[3,date]]);
		const input = {date, set, typed, map};
		const bad = () => { throw new Error("overridden"); };
		date.toJSON = date.toISOString = date[Symbol.toPrimitive] = bad;
		Set.prototype.forEach = Map.prototype.forEach = Date.prototype.toISOString = bad;
		set[Symbol.iterator] = map[Symbol.iterator] = ArrayBuffer.isView = bad;
		Object.defineProperty(typed, "length", {get: bad});
		Object.defineProperty(set, Symbol.toStringTag, {get: bad});
		console.log(date);
		console.log(input);
		console.log(await probe(input));
	`)
	const date = "1970-01-01T00:00:00.000Z"
	const obj = `{"date":"` + date + `","set":[1,2],"typed":[-2,3],"map":[["ids",[1,2]],[3,"` + date + `"]]}`
	if want := date + "\n" + obj + "\njson:" + obj + "\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRun_ConversionCollectionLimits(t *testing.T) {
	t.Parallel()

	const (
		limit  = "sandbox: value exceeds conversion limit\n"
		failed = "sandbox: value conversion failed\n"
	)
	for _, tc := range []struct{ name, setup, want string }{
		{"typed array", `const v = new Uint8Array(4096);`, limit},
		{"mutating set", `
			const v = new Set();
			const item = {get x() { v.delete(item); v.add(item); return 1; }};
			v.add(item);`, limit},
		{"map", `const v = new Map(); for (let i = 0; i < 1400; ++i) v.set(i, i);`, limit},
		{"invalid date", `const v = new Date(NaN);`, failed},
		{"data view", `const v = new DataView(new ArrayBuffer(1));`, failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSandbox(t, map[string]sandbox.ToolFunc{
				"probe": func(context.Context, string) (string, error) {
					t.Error("argument conversion dispatched invalid data")
					return "", nil
				},
			}, nil)
			got := run(t, s, tc.setup+`try { await probe({v}); } catch (e) { console.log(e.message); }`)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRun_ConversionErrorOwnKeys(t *testing.T) {
	t.Parallel()

	s := newSandbox(t, map[string]sandbox.ToolFunc{
		"probe": func(_ context.Context, args string) (string, error) { return "json:" + args, nil },
	}, nil)
	got := run(t, s, `
		const err = new TypeError("boom");
		err.code = 42;
		let reads = 0;
		const fail = () => { reads++; throw new Error("accessor ran"); };
		Object.defineProperty(err, "name", {get: fail});
		Object.defineProperty(err, "message", {get: fail});
		Object.keys = fail;
		console.log(err, await probe(err), reads);
	`)
	if want := "{\"code\":42} json:{\"code\":42} 0\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRun_ConsoleRollback(t *testing.T) {
	t.Parallel()

	s, err := sandbox.New(nil, nil, 16, 1, func(text string, _ bool) string {
		return strings.ReplaceAll(text, "first", "x")
	})
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, s, `
		console.log("first");
		const bad = {get a() { throw new Error("broken"); }};
		try { console.log("p", bad); } catch {}
		console.log("recovered");
		console.log("more!");
	`)
	if want := "x\nrecovered\n\n... [output truncated at 16 bytes]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRun_SurrogatePreservesSuffix(t *testing.T) {
	t.Parallel()
	if got := run(t, newSandbox(t, nil, nil), `console.log("x\ud800y")`); got != "x�y\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRun_JMESPathConversion(t *testing.T) {
	t.Parallel()
	got := run(t, newSandbox(t, nil, nil), `
		const circular = { get self() { return this; } };
		for (const [v, query] of [[[], "a".repeat(65537)], [new Uint8Array(65536), "@"], [circular, "@"]]) {
			try { jmespath.search(v, query); } catch (e) { console.log(e.message); }
		}
		let nested;
		const obj = {get a() {
			try { jmespath.search({a:1}, "a"); } catch(e) { nested = e.message; }
			return 4;
		}};
		console.log(jmespath.search(obj, "a"), nested);
		console.log(jmespath.search(null, "@"), jmespath.search(new Set([1,2]), "[1]"));
	`)
	want := strings.Repeat("sandbox: value exceeds conversion limit\n", 2) +
		"sandbox: value conversion failed\n4 sandbox: conversion already in progress\nnull 2\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRun_JMESPathGetterDeadline(t *testing.T) {
	t.Parallel()
	testConversionDeadline(t, "(value => jmespath.search(value, 'value'))")
}

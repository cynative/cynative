package scriptworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/sandbox"
)

func unchanged(text string, _ bool) string { return text }

func TestIsCommand(t *testing.T) {
	t.Parallel()
	args := []string{"cynative", Command}
	if runtime.GOOS == "windows" {
		args = append(args, "8")
	}
	if !IsCommand(args) || IsCommand(args[:len(args)-1]) || IsCommand(append(args, "extra")) {
		t.Fatal("private command must match the exact platform arguments")
	}
	args[1] = "mcp"
	if IsCommand(args) {
		t.Fatal("ordinary MCP invocation entered the worker")
	}
}

func pipeWorker(ctx context.Context) (*process, error) {
	childIn, parentOut := io.Pipe()
	parentIn, childOut := io.Pipe()
	finished := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { _ = parentOut.Close(); _ = parentIn.Close() })
	go func() {
		err := Serve(childIn, childOut, unchanged)
		_ = childOut.Close()
		_ = childIn.Close()
		finished <- err
	}()
	return &process{in: parentOut, out: parentIn, wait: func() error { defer stop(); return <-finished }}, nil
}

func TestRunner_ConcurrentCalls(t *testing.T) {
	t.Parallel()
	const private = "private-fixture"
	redact := func(s string, _ bool) string { return strings.ReplaceAll(s, private, "masked") }
	both := make(chan struct{})
	var started atomic.Int32
	type contextKey struct{}
	var probeKey contextKey
	ctx := context.WithValue(t.Context(), probeKey, "local state")
	tools := map[string]sandbox.ToolFunc{"probe": func(ctx context.Context, args string) (string, error) {
		if ctx.Value(probeKey) != "local state" {
			t.Error("lost host call state")
		}
		if started.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
		case <-ctx.Done():
			return "", ctx.Err()
		}
		if args == `{"reject":true}` {
			return "", errors.New(private)
		}
		return `{"label":"private-fixture"}`, nil
	}}
	r := New(tools, 2, redact)
	r.launch = pipeWorker
	got, err := r.Run(ctx, `
		const values=await Promise.all([probe({}),probe({reject:true}).catch(e=>e.message)]);
		console.log(values[0].label,values[1]);
	`, 5*time.Second)
	if err != nil || got != "masked masked\n" || started.Load() != 2 {
		t.Fatalf("reply %q, err=%v, starts=%d", got, err, started.Load())
	}
}

func TestRunner_Execution(t *testing.T) {
	t.Parallel()

	r := New(nil, 0, unchanged)
	r.launch = pipeWorker
	got, err := r.Run(t.Context(), `throw new Error("private");`, time.Second)
	if !errors.Is(err, sandbox.ErrScript) || !strings.Contains(got, "script execution failed") ||
		strings.Contains(got, "private") {
		t.Fatalf("script error: %q, %v", got, err)
	}
	got, err = r.Run(t.Context(), `console.log("ready")`, time.Second)
	if err != nil || got != "ready\n" {
		t.Fatalf("next call: %q, %v", got, err)
	}

	r.tools = map[string]sandbox.ToolFunc{"undefined": nil}
	got, err = r.Run(t.Context(), "1", time.Second)
	if !errors.Is(err, sandbox.ErrScript) || !strings.Contains(got, "build sandbox") {
		t.Fatalf("setup failure: %q, %v", got, err)
	}
}

type discardWriter struct{ io.Writer }

func (discardWriter) Close() error { return nil }

func encoded(t *testing.T, f frame) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := writeFrame(&buf, f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestRunner_Stops(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		want string
	}{
		{"start", workerFailure},
		{"start timeout", "[execution timed out after 0s]"},
		{"start cancel", "[execution cancelled]"},
		{"exit", workerFailure},
		{"init write", workerFailure},
		{"cancel", "[execution cancelled]"},
		{"timeout", "[execution timed out after 0s]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			r := New(nil, 1, unchanged)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			timeout := time.Second
			if strings.HasSuffix(test.name, "timeout") {
				timeout = 0
			}
			var waited bool
			r.launch = func(context.Context) (*process, error) {
				if strings.HasSuffix(test.name, "cancel") {
					cancel()
				}
				if strings.HasPrefix(test.name, "start") {
					return nil, io.ErrClosedPipe
				}
				in := discardWriter{io.Discard}
				if test.name == "init write" {
					in = discardWriter{brokenWriter{}}
				}
				data := encoded(t, frame{kind: complete, text: "must not escape"})
				return &process{
					in:   in,
					out:  bytes.NewReader(data),
					wait: func() error { waited = true; return io.ErrUnexpectedEOF },
				}, nil
			}
			got, err := r.Run(ctx, "1", timeout)
			if !errors.Is(err, sandbox.ErrScript) || got != test.want ||
				waited == strings.HasPrefix(test.name, "start") ||
				errors.Is(err, context.DeadlineExceeded) != (timeout == 0) {
				t.Fatalf("reply %q, err=%v, reaped=%v", got, err, waited)
			}
		})
	}
}

func TestRunner_RejectsWorkerInput(t *testing.T) {
	t.Parallel()

	r := New(map[string]sandbox.ToolFunc{"registered": func(context.Context, string) (string, error) {
		t.Error("unexpected dispatch")
		return "", nil
	}}, 1, unchanged)
	for _, data := range [][]byte{
		{},
		encoded(t, frame{kind: resolve, id: 1}), encoded(t, frame{kind: call, id: 2, text: "registered\x00{}"}),
		encoded(t, frame{kind: call, id: 1, text: "unregistered\x00{}"}),
		encoded(t, frame{kind: call, id: 1, text: "registered\x00{"}),
		encoded(t, frame{kind: call, id: 1, text: "registered\x00" + strings.Repeat(" ", sandbox.MaxArgumentBytes) + "{}"}),
	} {
		r.launch = func(context.Context) (*process, error) {
			return &process{
				in:   discardWriter{io.Discard},
				out:  bytes.NewReader(data),
				wait: func() error { return nil },
			}, nil
		}
		got, err := r.Run(t.Context(), "1", time.Second)
		if !errors.Is(err, sandbox.ErrScript) || got != workerFailure {
			t.Fatalf("invalid worker input: %q, %v", got, err)
		}
	}
}

func TestSession_AdmissionAndFailure(t *testing.T) {
	t.Parallel()

	f := frame{kind: call, id: 1, text: "probe\x00{}"}
	for _, mode := range []string{"full", "cancelled", "audit", "write"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var hits atomic.Int32
			tools := map[string]sandbox.ToolFunc{"probe": func(context.Context, string) (string, error) {
				hits.Add(1)
				if mode == "audit" {
					return "", audit.ErrLog
				}
				return "ok", nil
			}}
			s := session{
				runner: New(tools, 1, unchanged), ctx: ctx, kill: cancel,
				slots: make(chan struct{}, 1), proc: &process{in: discardWriter{brokenWriter{}}},
			}
			if mode == "full" {
				s.slots <- struct{}{}
			}
			if mode == "cancelled" {
				cancel()
			}
			ok := s.dispatch(f)
			s.work.Wait()
			wantCall := mode == "audit" || mode == "write"
			if ok == (mode == "full") || (hits.Load() == 1) != wantCall || (ctx.Err() != nil) != ok {
				t.Fatalf("admitted=%t, calls=%d, stop=%v", ok, hits.Load(), ctx.Err())
			}
		})
	}
}

func TestServe_RejectsMissingParent(t *testing.T) {
	t.Parallel()
	for _, f := range []frame{{kind: start, text: "{}"}, {kind: call, text: "{}"}, {kind: start, text: "{"}} {
		if err := Serve(bytes.NewReader(encoded(t, f)), io.Discard, unchanged); !errors.Is(err, errProtocol) {
			t.Fatalf("invalid setup: %v", err)
		}
	}
	data, err := json.Marshal(setup{Code: "while(true){}", Timeout: time.Second, Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	in := encoded(t, frame{kind: start, text: string(data)})
	if err = Serve(bytes.NewReader(in), io.Discard, unchanged); !errors.Is(err, errProtocol) {
		t.Fatalf("EOF: %v", err)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrShortWrite }

type headerWriter struct{}

func (headerWriter) Write(p []byte) (int, error) {
	if len(p) != headerBytes {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

func TestProtocol_Framing(t *testing.T) {
	t.Parallel()

	packet := frame{kind: call, id: 3, text: "abc"}
	valid := encoded(t, packet)
	if f, err := readFrame(bytes.NewReader(valid), 3); err != nil || f != packet {
		t.Fatalf("packet %+v, err=%v", f, err)
	}
	if _, err := readFrame(bytes.NewReader(valid), 2); !errors.Is(err, errProtocol) {
		t.Fatalf("oversize: %v", err)
	}
	if _, err := readFrame(bytes.NewReader(valid[:len(valid)-1]), 3); !errors.Is(err, errProtocol) {
		t.Fatalf("truncated: %v", err)
	}
	if err := writeFrame(headerWriter{}, packet); !errors.Is(err, errProtocol) {
		t.Fatalf("payload write: %v", err)
	}
	for _, f := range []frame{{kind: 0, text: "bad"}, {kind: call, text: strings.Repeat("x", maxWorkerBytes+1)}} {
		if err := writeFrame(io.Discard, f); !errors.Is(err, errProtocol) {
			t.Fatalf("oversized or unknown frame: %v", err)
		}
	}
}

func TestClient_ProtocolErrors(t *testing.T) {
	t.Parallel()
	c := &client{out: brokenWriter{}, waiting: make(map[uint32]chan frame)}
	if _, err := c.invoke(t.Context(), "probe", "{}"); !errors.Is(err, errProtocol) {
		t.Fatalf("write failure: %v", err)
	}
	c.out = io.Discard
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.invoke(ctx, "probe", "{}"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
	c.listen(bytes.NewReader(encoded(t, frame{kind: resolve, id: 99})))
}

// countingWorker makes calls one at a time and requires a good reply to each.
func countingWorker(calls uint32, exited chan<- error) func(context.Context) (*process, error) {
	return func(ctx context.Context) (*process, error) {
		childIn, parentOut := io.Pipe()
		parentIn, childOut := io.Pipe()
		finished := make(chan struct{})
		stop := context.AfterFunc(ctx, func() { _ = parentOut.Close(); _ = parentIn.Close() })
		go func() {
			defer close(finished)
			defer func() { _ = childOut.Close(); _ = childIn.Close() }()
			exited <- sendCalls(childIn, childOut, calls)
		}()
		return &process{in: parentOut, out: parentIn, wait: func() error { defer stop(); <-finished; return nil }}, nil
	}
}

func sendCalls(in io.Reader, out io.Writer, calls uint32) error {
	if f, err := readFrame(in, maxSetupBytes); err != nil || f.kind != start {
		return fmt.Errorf("start frame %+v: %w", f, err)
	}
	for id := uint32(1); id <= calls; id++ {
		if err := writeFrame(out, frame{kind: call, id: id, text: "probe\x00{}"}); err != nil {
			return fmt.Errorf("call %d: %w", id, err)
		}
		f, err := readFrame(in, maxResponseBytes)
		if err != nil {
			return fmt.Errorf("reply %d: %w", id, err)
		}
		if f.kind != resolve || f.id != id || f.text == "" {
			return fmt.Errorf("reply %d: got %+v", id, f)
		}
	}
	return writeFrame(out, frame{kind: complete, text: "done"})
}

func TestRunner_ParentCallLimit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		calls   uint32
		want    string
		wantErr error
		worker  string
	}{
		{name: "at limit", calls: 256, want: "done"},
		{name: "one over", calls: 257, want: workerFailure, wantErr: sandbox.ErrInnerCallLimit, worker: "reply 257: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var host atomic.Int32
			r := New(map[string]sandbox.ToolFunc{"probe": func(context.Context, string) (string, error) {
				host.Add(1)
				return "{}", nil
			}}, 1, unchanged)
			exited := make(chan error, 1)
			r.launch = countingWorker(tc.calls, exited)
			got, err := r.Run(t.Context(), "unused", 30*time.Second)
			worker := <-exited
			if got != tc.want || !errors.Is(err, tc.wantErr) || host.Load() != 256 {
				t.Errorf("reply %q, err=%v, host calls=%d", got, err, host.Load())
			}
			if (worker == nil) != (tc.worker == "") ||
				worker != nil && !strings.HasPrefix(worker.Error(), tc.worker) {
				t.Errorf("worker ended with %v, want %q", worker, tc.worker)
			}
		})
	}
}

func TestRunner_CallLimit(t *testing.T) {
	t.Parallel()
	var host atomic.Int32
	r := New(map[string]sandbox.ToolFunc{"probe": func(context.Context, string) (string, error) {
		host.Add(1)
		return "{}", nil
	}}, 4, unchanged)
	r.launch = pipeWorker
	got, err := r.Run(t.Context(), `
		let refused = 0;
		await mapConcurrent(Array.from({length: 300}), async () => {
			try { await probe({}); } catch { refused++; }
		});
		console.log(refused);
	`, 30*time.Second)
	if got != "44\n" || !errors.Is(err, sandbox.ErrInnerCallLimit) || host.Load() != 256 {
		t.Fatalf("reply %q, err=%v, host calls=%d", got, err, host.Load())
	}

	// Attempts refused in the worker count but send no frame, so the parent
	// cannot work out from the frames that the script passed the limit.
	host.Store(0)
	got, err = r.Run(t.Context(), `
		for (let i = 0; i < 257; i++) await probe({ get x() { throw 1; } }).catch(() => {});
		console.log("done");
	`, 30*time.Second)
	if got != "done\n" || !errors.Is(err, sandbox.ErrInnerCallLimit) || host.Load() != 0 {
		t.Fatalf("no dispatch: reply %q, err=%v, host calls=%d", got, err, host.Load())
	}
}

// finalWorker sends one final frame and exits, or holds until the run ends.
func finalWorker(final frame, wait func(context.Context) error) func(context.Context) (*process, error) {
	return func(ctx context.Context) (*process, error) {
		var out bytes.Buffer
		if err := writeFrame(&out, final); err != nil {
			return nil, err
		}
		return &process{in: nopWriteCloser{io.Discard}, out: &out, wait: func() error { return wait(ctx) }}, nil
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestRunner_FinalFrame(t *testing.T) {
	t.Parallel()
	const timedOut = "[execution timed out after 50ms]"
	exits := func(context.Context) error { return nil }
	hangs := func(ctx context.Context) error { <-ctx.Done(); return nil }
	crashes := func(context.Context) error { return errors.New("exit status 2") }
	for _, tc := range []struct {
		name   string
		final  frame
		wait   func(context.Context) error
		cancel bool
		want   string
		is     []error
		isNot  error
	}{
		{name: "complete", final: frame{kind: complete, text: "out"}, wait: exits, want: "out", isNot: sandbox.ErrScript},
		{
			name: "failed", final: frame{kind: failed, text: "out"}, wait: exits, want: "out",
			is: []error{sandbox.ErrScript}, isNot: sandbox.ErrInnerCallLimit,
		},
		{
			name: "limited", final: frame{kind: limited, text: "out"}, wait: exits, want: "out",
			is: []error{sandbox.ErrInnerCallLimit}, isNot: context.DeadlineExceeded,
		},
		{
			name: "limited with a call id", final: frame{kind: limited, id: 1, text: "out"}, wait: exits,
			want: workerFailure, is: []error{sandbox.ErrScript}, isNot: sandbox.ErrInnerCallLimit,
		},
		{
			name: "limited then deadline", final: frame{kind: limited, text: "out"}, wait: hangs, want: timedOut,
			is: []error{sandbox.ErrScript, context.DeadlineExceeded, sandbox.ErrInnerCallLimit},
		},
		{
			name: "failed then deadline", final: frame{kind: failed, text: "out"}, wait: hangs, want: timedOut,
			is: []error{sandbox.ErrScript, context.DeadlineExceeded}, isNot: sandbox.ErrInnerCallLimit,
		},
		{
			name: "limited then cancelled", final: frame{kind: limited, text: "out"}, wait: hangs, cancel: true,
			want: "[execution cancelled]", is: []error{sandbox.ErrInnerCallLimit}, isNot: context.DeadlineExceeded,
		},
		{
			name: "limited then crash", final: frame{kind: limited, text: "out"}, wait: crashes,
			want: workerFailure, is: []error{sandbox.ErrInnerCallLimit},
		},
		{
			name: "failed then crash", final: frame{kind: failed, text: "out"}, wait: crashes,
			want: workerFailure, is: []error{sandbox.ErrScript}, isNot: sandbox.ErrInnerCallLimit,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			timeout := 30 * time.Second
			if tc.want == timedOut {
				timeout = 50 * time.Millisecond
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := New(nil, 1, unchanged)
			r.launch = finalWorker(tc.final, func(ctx context.Context) error {
				if tc.cancel {
					cancel()
				}
				return tc.wait(ctx)
			})
			got, err := r.Run(ctx, "unused", timeout)
			if got != tc.want {
				t.Errorf("reply %q, want %q", got, tc.want)
			}
			assertErrorIs(t, err, tc.is, tc.isNot)
		})
	}
}

// assertErrorIs checks that err matches every error in is and not isNot. An
// empty is means no error.
func assertErrorIs(t *testing.T, err error, is []error, isNot error) {
	t.Helper()
	if len(is) == 0 && err != nil {
		t.Errorf("err=%v, want nil", err)
	}
	for _, target := range is {
		if !errors.Is(err, target) {
			t.Errorf("err=%v, want %v", err, target)
		}
	}
	if isNot != nil && errors.Is(err, isNot) {
		t.Errorf("err=%v, must not match %v", err, isNot)
	}
}

func TestRunner_CallLimitPerRun(t *testing.T) {
	t.Parallel()
	type countKey struct{}
	both := make(chan struct{})
	var arrived atomic.Int32
	r := New(map[string]sandbox.ToolFunc{"probe": func(ctx context.Context, _ string) (string, error) {
		count, _ := ctx.Value(countKey{}).(*atomic.Int32)
		if count.Add(1) == 1 {
			if arrived.Add(1) == 2 {
				close(both)
			}
			select {
			case <-both:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "{}", nil
	}}, 4, unchanged)
	r.launch = pipeWorker

	var runs sync.WaitGroup
	for range 2 {
		runs.Go(func() {
			var count atomic.Int32
			ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), countKey{}, &count), 30*time.Second)
			defer cancel()
			got, err := r.Run(ctx, `
				for (let i = 0; i < 256; i++) await probe({});
				console.log("done");
			`, 30*time.Second)
			if got != "done\n" || err != nil || count.Load() != 256 {
				t.Errorf("reply %q, err=%v, host calls=%d", got, err, count.Load())
			}
		})
	}
	runs.Wait()
}

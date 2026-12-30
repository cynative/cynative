package scriptworker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/sandbox"
)

// Serve runs a single script. The process exits as soon as it loses the parent,
// even when the interpreter is blocked in non-interruptible native code.
func Serve(in io.Reader, out io.Writer, redact func(string, bool) string) error {
	init, err := readFrame(in, maxSetupBytes)
	var spec setup
	if err != nil || init.kind != start || init.id != 0 || json.Unmarshal([]byte(init.text), &spec) != nil ||
		spec.Concurrency < 1 || spec.Concurrency > maxCalls || spec.Timeout <= 0 || spec.Timeout > MaxTimeoutSeconds*time.Second {
		return errProtocol
	}
	client := &client{out: out, waiting: make(map[uint32]chan frame)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lost := make(chan struct{})
	done := make(chan frame, 1)
	go func() {
		client.listen(in)
		close(lost)
	}()
	go func() { done <- client.run(ctx, spec, redact) }()
	select {
	case <-lost:
		return errProtocol
	case final := <-done:
		return writeFrame(out, final)
	}
}

type client struct {
	out     io.Writer
	mu      sync.Mutex
	next    uint32
	waiting map[uint32]chan frame
}

func (c *client) run(ctx context.Context, spec setup, redact func(string, bool) string) frame {
	tools := make(map[string]sandbox.ToolFunc, len(spec.Tools))
	for _, name := range spec.Tools {
		tools[name] = func(callCtx context.Context, args string) (string, error) {
			return c.invoke(callCtx, name, args)
		}
	}
	vm, err := sandbox.New(tools, nil, MaxOutput, spec.Concurrency, redact)
	if err != nil {
		return frame{kind: failed, text: "[error] cannot build sandbox"}
	}
	ctx, hints := audit.WithHints(ctx)
	out, err := vm.Run(ctx, spec.Code, spec.Timeout)
	last := frame{kind: complete, hints: hints.Value(), text: out}
	switch {
	case errors.Is(err, sandbox.ErrInnerCallLimit):
		last.kind = limited
	case err != nil:
		last.kind = failed
	}

	return last
}

func (c *client) listen(in io.Reader) {
	for {
		f, err := readFrame(in, maxResponseBytes)
		if err != nil || (f.kind != resolve && f.kind != reject) {
			return
		}

		c.mu.Lock()
		reply := c.waiting[f.id]
		delete(c.waiting, f.id)
		c.mu.Unlock()

		if reply == nil {
			return
		}
		reply <- f
	}
}

type rejection struct{ text string }

func (e rejection) Error() string { return e.text }

func (c *client) invoke(ctx context.Context, name, args string) (string, error) {
	reply := make(chan frame, 1)
	c.mu.Lock()
	c.next++
	c.waiting[c.next] = reply
	err := writeFrame(c.out, frame{kind: call, id: c.next, text: name + "\x00" + args})
	c.mu.Unlock()
	if err != nil {
		return "", err
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case f := <-reply:
		if f.kind == reject {
			return "", rejection{text: f.text}
		}
		return f.text, nil
	}
}

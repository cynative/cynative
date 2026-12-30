package scriptworker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/sandbox"
)

const (
	workerFailure = "[error] script worker failed or reached its memory limit"
	// programChanged states what the server saw. The worker may have failed for
	// another reason, so it doesn't call the change the cause.
	programChanged = "[error] script worker failed. The cynative program file changed or was removed " +
		"after this server started. Restart the MCP server, or the client that runs it."
)

type process struct {
	in   io.WriteCloser
	out  io.Reader
	wait func() error
}

// Runner starts a fresh, resource-limited process for each script.
type Runner struct {
	tools       map[string]sandbox.ToolFunc
	concurrency int
	redact      func(string, bool) string
	launch      func(context.Context) (*process, error)
	// program describes the file that the next worker starts from. started is
	// that file when the server built its tools, or nil if it was unreadable.
	program func() (fs.FileInfo, error)
	started fs.FileInfo
}

// New exposes only the supplied tools through the worker protocol.
func New(tools map[string]sandbox.ToolFunc, concurrency int, redact func(string, bool) string) *Runner {
	if concurrency < 1 {
		concurrency = sandbox.DefaultMaxConcurrency
	}
	// Without this file the runner can't detect an update, but scripts still run.
	started, _ := programFile()

	return &Runner{
		tools: tools, concurrency: min(concurrency, maxCalls), redact: redact, launch: launch,
		program: programFile, started: started,
	}
}

// Run enforces the deadline from outside the VM, including compilation and
// native built-ins. Reap the child and drain all parent-side calls before
// inspecting the outer audit recorders or returning the server slot.
func (r *Runner) Run(ctx context.Context, code string, timeout time.Duration) (string, error) {
	deadline, stop := context.WithTimeout(ctx, timeout)
	defer stop()
	reply, err := r.runWorker(deadline, code, timeout)
	cause := sandbox.ErrScript
	if reply.kind == limited || errors.Is(err, sandbox.ErrInnerCallLimit) {
		cause = sandbox.ErrInnerCallLimit
	}
	switch {
	case errors.Is(deadline.Err(), context.DeadlineExceeded):
		text := fmt.Sprintf("[execution timed out after %s]", timeout)
		return text, fmt.Errorf("%w: %w", cause, context.DeadlineExceeded)
	case ctx.Err() != nil:
		return "[execution cancelled]", cause
	case err != nil:
		return r.failure(), cause
	case reply.kind == limited || reply.kind == failed:
		// A stopped or crashed worker never gets here, so its hints are dropped.
		audit.MarkHint(ctx, reply.hints)

		return reply.text, cause
	default:
		return reply.text, nil
	}
}

// failure picks the message for a worker that gave no usable reply. Each worker
// starts from the program file on disk, so after an update a running server
// starts another version, which may not understand this one's frames.
func (r *Runner) failure() string {
	if r.started == nil {
		return workerFailure
	}
	now, err := r.program()
	if errors.Is(err, fs.ErrNotExist) {
		return programChanged
	}
	// Windows looks up a file's ID when it is first compared, so a replaced file
	// matches itself there. The modification times still differ.
	if err == nil && (!os.SameFile(r.started, now) || !r.started.ModTime().Equal(now.ModTime())) {
		return programChanged
	}

	return workerFailure
}

func (r *Runner) runWorker(ctx context.Context, code string, timeout time.Duration) (frame, error) {
	child, kill := context.WithCancel(ctx)
	defer kill()

	p, err := r.launch(child)
	if err != nil {
		return frame{}, err
	}
	calls, cancelCalls := context.WithCancel(child)
	s := session{runner: r, ctx: calls, kill: kill, proc: p, slots: make(chan struct{}, r.concurrency)}
	reply, exchangeErr := s.exchange(code, timeout)
	cancelCalls()
	if exchangeErr != nil {
		kill()
	}
	s.work.Wait()
	_ = p.in.Close()
	waitErr := p.wait()
	return reply, errors.Join(exchangeErr, waitErr, child.Err())
}

type session struct {
	runner *Runner
	ctx    context.Context
	kill   func()
	proc   *process
	slots  chan struct{}
	work   sync.WaitGroup
	send   sync.Mutex
}

func (s *session) exchange(code string, timeout time.Duration) (frame, error) {
	spec := setup{
		Code: code, Tools: slices.Sorted(maps.Keys(s.runner.tools)),
		Concurrency: s.runner.concurrency, Timeout: timeout,
	}
	// Only strings and integers enter the initializer.
	data, _ := json.Marshal(spec)
	if writeFrame(s.proc.in, frame{kind: start, text: string(data)}) != nil {
		return frame{}, errProtocol
	}

	for id := uint32(1); ; id++ {
		f, err := readFrame(s.proc.out, maxWorkerBytes)
		if err != nil {
			return frame{}, err
		}
		if f.final() {
			return f, nil
		}
		if f.kind != call || f.id != id || f.hints != 0 {
			return frame{}, errProtocol
		}
		if id > sandbox.MaxInnerCalls {
			return frame{}, sandbox.ErrInnerCallLimit
		}
		if !s.dispatch(f) {
			return frame{}, errProtocol
		}
	}
}

func (s *session) dispatch(f frame) bool {
	name, args, ok := strings.Cut(f.text, "\x00")
	fn := s.runner.tools[name]
	if !ok || fn == nil || len(args) > sandbox.MaxArgumentBytes || !json.Valid([]byte(args)) {
		return false
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return false
	}
	s.work.Go(func() {
		reply := s.invoke(f.id, fn, args)
		s.send.Lock()
		defer s.send.Unlock()
		// A worker can submit another request immediately upon reading the
		// response. Return this slot before making the reply visible.
		<-s.slots
		if s.ctx.Err() == nil && writeFrame(s.proc.in, reply) != nil {
			s.kill()
		}
	})
	return true
}

func (s *session) invoke(id uint32, fn sandbox.ToolFunc, args string) frame {
	if s.ctx.Err() != nil {
		return frame{}
	}
	call, seen := audit.WithHints(s.ctx)
	out, err := fn(call, args)
	fatal, _ := audit.FatalFrom(s.ctx)
	if errors.Is(err, audit.ErrLog) || fatal.Err() != nil {
		s.kill()
		return frame{}
	}
	clean, err := sandbox.RedactResult(s.ctx, seen.Value(), out, err, s.runner.redact)
	if err != nil {
		return frame{kind: reject, id: id, text: err.Error()}
	}
	return frame{kind: resolve, id: id, text: clean}
}

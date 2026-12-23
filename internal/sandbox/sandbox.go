// Package sandbox runs untrusted JavaScript in an embedded sobek runtime,
// exposing host capabilities to scripts only through explicitly registered tool
// functions. One runtime persists across Runs, so state set by one Run is
// visible to later Runs, but only when the script actually finished: a Run that
// leaves its script interrupted or suspended forces a rebuild (and a fresh,
// empty globalThis) before the next Run.
package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/grafana/sobek"
)

// ErrScript signals that a Run failed — a compile/syntax error, an uncatchable
// runtime error, a timeout/cancellation, or an uncaught rejection. The returned
// result string carries a diagnostic for the model; the error lets
// the caller record the failure (e.g. in an audit log) without parsing the text.
var ErrScript = errors.New("sandbox: script execution failed")

// ToolFunc is a host capability exposed to scripts as a JS function. It receives
// the call's argument object encoded as a JSON string and returns a result
// string. A returned error is surfaced to the script as a thrown JS exception.
// It runs on a worker goroutine and MUST honor ctx: a Run cancels ctx as it
// ends and then waits for every in-flight tool call to finish before it returns,
// so a call that ignores ctx keeps Run waiting after its run is over.
type ToolFunc func(ctx context.Context, argsJSON string) (string, error)

const (
	noOutputMessage   = "[script completed with no output]"
	incompleteMessage = "[script did not complete]"
	emptyObject       = "{}"
	interruptReason   = "sandbox: execution interrupted"
	scriptErrorSuffix = "\n[error] script execution failed"
)

// DefaultMaxConcurrency is the default cap on how many inner tool calls run
// simultaneously; callers pass it to New. New also falls back to it when asked
// for a non-positive cap.
const DefaultMaxConcurrency = 16

// Sandbox is a persistent JavaScript runtime guarded by a mutex. Build it with
// New; drive it with Run.
type Sandbox struct {
	mu           sync.Mutex
	vm           *sobek.Runtime
	out          *bytes.Buffer
	maxOutput    int
	verbose      io.Writer
	redact       func(string, bool) string
	sem          chan struct{}
	pendingLimit int
	converter    sobek.Callable

	// funcs is retained so a runtime left unusable by an interrupted Run can be
	// rebuilt; build is the runtime factory, defaulted branch-free to the
	// shell's buildRuntime so a test can inject a failing one. dirty records
	// that the last Run left the runtime unusable, so the next one rebuilds
	// before running anything.
	funcs map[string]ToolFunc
	build func(s *Sandbox, funcs map[string]ToolFunc) error
	dirty bool

	// withTimeout derives each Run's context from the caller's and the timeout.
	// It is context.WithTimeout outside tests; a test swaps it to hold the
	// deadline until the script has reached a known point.
	withTimeout func(context.Context, time.Duration) (context.Context, context.CancelFunc)

	// Capture the VM's WeakMap operations and error prototype before scripts can
	// replace them.
	weakMapConstructor sobek.Value
	getRejection       sobek.Callable
	setRejection       sobek.Callable
	goErrorPrototype   *sobek.Object

	// Per-run state, owned by the loop goroutine (set under mu at the start of
	// each Run). runCtx is the worker context, cancelled before done is closed.
	// pending carries worker postbacks to the loop; inFlight counts outstanding
	// calls and calls counts every attempt, refused ones included; workers tracks
	// their goroutines so they all leave before Run returns. rejections holds
	// the weak association for errors created during this run.
	runCtx          context.Context
	pending         chan func() error
	done            chan struct{}
	inFlight        int
	calls           int
	workers         sync.WaitGroup
	rejections      *sobek.Object
	converting      bool
	outputTruncated bool
	captured        int // Bytes before redaction, including separators.
}

// New builds a sandbox whose runtime exposes console.log/console.error plus one
// JS function per entry in funcs. verbose, when non-nil, receives a fixed line
// naming the tool when each inner call starts and when it settles, never its
// arguments or result. maxOutput caps console capture and the host diagnostic
// separately. Each section that exceeds the cap adds a truncation marker. The
// diagnostic follows the console section. redact sees each argument before joining, the joined console output,
// every diagnostic and every tool result and error message at the sandbox boundary (ahead
// of the verbose log, resolve, and reject) and MUST be non-nil: it is a security
// boundary, so a nil redact is a programming error that panics on first use
// rather than silently leaking unredacted content.
func New(
	funcs map[string]ToolFunc, verbose io.Writer, maxOutput, maxConcurrency int, redact func(string, bool) string,
) (*Sandbox, error) {
	if maxConcurrency < 1 {
		// A zero-capacity semaphore would park every tool call until the Run
		// timeout (and a negative one panics in make), so a non-positive cap
		// falls back to the default.
		maxConcurrency = DefaultMaxConcurrency
	}

	s := &Sandbox{ //nolint:exhaustruct // per-run fields are set in Run.
		out:          &bytes.Buffer{},
		maxOutput:    max(maxOutput, 0),
		pendingLimit: max(maxPendingTools, maxConcurrency),
		verbose:      verbose,
		redact:       redact,
		sem:          make(chan struct{}, maxConcurrency),
		funcs:        funcs,
		build:        buildRuntime,
		withTimeout:  context.WithTimeout,
	}

	return s, s.build(s, funcs)
}

// Run executes code on the persistent runtime and returns its captured output.
// Script errors and timeouts are included in the result string so the caller can
// hand them to the model, AND are signaled by returning ErrScript so the caller
// can record the failure (e.g. in an audit log) without parsing the text. A
// successful run returns a nil error.
func (s *Sandbox) Run(ctx context.Context, code string, timeout time.Duration) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.refresh(); err != nil {
		return "", err
	}

	s.out.Reset()
	s.outputTruncated = false
	s.captured = 0

	runCtx, cancel := s.withTimeout(ctx, timeout)
	defer cancel()

	workerCtx, cancelWorkers := context.WithCancel(runCtx)
	s.runCtx = workerCtx
	s.pending = make(chan func() error)
	s.done = make(chan struct{})
	s.inFlight = 0
	s.calls = 0
	s.workers = sync.WaitGroup{}

	var watch sync.WaitGroup

	stopWatch := make(chan struct{})
	// Keep the original deadline active through result inspection. Worker
	// teardown uses its own cancellation because the VM is still in use.
	watch.Go(func() {
		select {
		case <-runCtx.Done():
			s.vm.Interrupt(interruptReason)
		case <-stopWatch:
		}
	})

	var (
		value   sobek.Value
		execErr error
	)

	prog, compileErr := compileWrapped(code)
	if compileErr == nil {
		value, execErr = s.execute(prog)
	}

	// Cancel immediately so a worker that wins a slot during teardown sees the
	// ended context. Closing done releases the workers still parked for a slot
	// or trying to post back to the loop.
	cancelWorkers()
	close(s.done)
	s.workers.Wait()

	suffix, rebuild := s.inspectResult(value, compileErr, execErr)
	s.dirty = rebuild
	s.rejections = nil

	// Join the watchdog before clearing, so no late interrupt can reach a
	// runtime being reused.
	close(stopWatch)
	watch.Wait()
	s.vm.ClearInterrupt()

	if runCtx.Err() != nil {
		suffix = ctxSuffix(ctx, timeout)
	}

	console, suffix := s.redact(s.out.String(), false), s.redact(suffix, false)
	out := s.finalize(console, suffix)

	if s.calls > MaxInnerCalls {
		return s.withCallLimitNote(out, console, suffix), ErrScript
	}

	if suffix != "" {
		return out, ErrScript
	}

	return out, nil
}

// withCallLimitNote returns the result with the call limit note before any
// other diagnostic. It returns out, the result without the note, when adding
// the note could cost script output or clip that diagnostic.
func (s *Sandbox) withCallLimitNote(out, console, suffix string) string {
	suffix = callLimitNote() + suffix
	if len(suffix) > s.maxOutput {
		return out
	}

	// Callers redact the joined result again, where text after a document can
	// make the redactor withhold all of it. The research CLI also escapes the
	// tool_output closing tag first, so a result naming that tag can change.
	noted := s.finalize(console, suffix)
	if strings.Contains(strings.ToLower(noted), "tool_output") || s.redact(noted, false) != noted {
		return out
	}

	return noted
}

// refresh rebuilds the runtime when the previous Run left it unusable. It runs
// under the Run mutex, before anything touches the VM. The dirty flag is
// cleared only once a rebuild succeeds, so a failed rebuild is retried by the
// next Run rather than leaving a broken runtime in service.
func (s *Sandbox) refresh() error {
	if !s.dirty {
		return nil
	}

	if err := s.build(s, s.funcs); err != nil {
		return fmt.Errorf("sandbox: rebuild runtime: %w", err)
	}

	s.dirty = false

	return nil
}

func (s *Sandbox) execute(prog *sobek.Program) (sobek.Value, error) {
	// The captured native constructor cannot throw with no initializer.
	s.rejections, _ = s.vm.New(s.weakMapConstructor)
	value, err := s.vm.RunProgram(prog)
	if err != nil {
		return nil, err
	}

	return value, s.loop()
}

// inspectResult returns a diagnostic suffix and whether the runtime needs a
// rebuild. A VM error can leave Sobek's call stack stranded. A result other
// than a settled wrapper promise can leave a script suspended for a later run.
func (s *Sandbox) inspectResult(value sobek.Value, compileErr, execErr error) (string, bool) {
	if compileErr != nil {
		return "\n[error] " + compileErr.Error(), false
	}

	if execErr != nil {
		// Sobek returns the exception directly. Its Unwrap reads script properties.
		if ex, ok := execErr.(*sobek.Exception); ok { //nolint:errorlint // Avoid exception unwrapping.
			return s.rejectionSuffix(ex.Value()), true
		}

		return scriptErrorSuffix, true
	}

	p := wrapperPromise(value)
	switch {
	case p == nil || p.State() == sobek.PromiseStatePending:
		return "\n" + incompleteMessage, true
	case p.State() == sobek.PromiseStateRejected:
		return s.rejectionSuffix(p.Result()), false
	default:
		return "", false
	}
}

// wrapperPromise verifies the native type before Export. Only native promises
// export their pointer without walking script properties or invoking traps.
func wrapperPromise(value sobek.Value) *sobek.Promise {
	obj, ok := value.(*sobek.Object)
	if !ok || obj.ExportType() != reflect.TypeFor[*sobek.Promise]() {
		return nil
	}

	promise, _ := obj.Export().(*sobek.Promise)
	return promise
}

// ctxSuffix renders a timeout vs. a parent cancellation.
func ctxSuffix(ctx context.Context, timeout time.Duration) string {
	if ctx.Err() != nil {
		return "\n[execution cancelled]"
	}

	return fmt.Sprintf("\n[execution timed out after %s]", timeout)
}

// finalize caps the console and diagnostic sections independently.
func (s *Sandbox) finalize(console, suffix string) string {
	console, consoleClipped := s.clipOutput(console)
	suffix, suffixClipped := s.clipOutput(suffix)

	if s.outputTruncated || consoleClipped {
		console += s.truncationMarker()
	}
	if suffixClipped {
		suffix += s.truncationMarker()
	}
	if console == "" && suffix == "" {
		return noOutputMessage
	}

	return strings.ToValidUTF8(console+suffix, "\uFFFD")
}

func (s *Sandbox) clipOutput(text string) (string, bool) {
	text = strings.ToValidUTF8(text, "�")
	return truncateUTF8(text, s.maxOutput), len(text) > s.maxOutput
}

func (s *Sandbox) truncationMarker() string {
	return fmt.Sprintf("\n... [output truncated at %d bytes]", s.maxOutput)
}

// registerAll sets each entry on the runtime via set, wrapping the first failure
// with the offending name. Pure over the injected setter so it is unit-tested with
// a fake setter (covering both the success and error-wrap paths) instead of a live
// sobek runtime — keeping buildRuntime (the shell) under the thin-shell budget.
func registerAll(set func(name string, value any) error, entries map[string]any) error {
	for name, value := range entries {
		if err := set(name, value); err != nil {
			return fmt.Errorf("sandbox: register %q: %w", name, err)
		}
	}
	return nil
}

// consoleLog appends arguments with the remaining console byte budget.
func (s *Sandbox) consoleLog(call sobek.FunctionCall) sobek.Value {
	if !s.converting && !s.outputTruncated {
		s.captureConsole(call.Arguments)
	}

	return sobek.Undefined()
}

func (s *Sandbox) captureConsole(args []sobek.Value) {
	start, captured := s.out.Len(), s.captured

	for i, arg := range args {
		if i > 0 && !s.writeConsoleByte(' ') {
			return
		}
		if s.captured == s.maxOutput {
			s.outputTruncated = true

			return
		}

		text, err := s.convert(arg, consoleConversion, s.maxOutput-s.captured)
		s.captured += len(text)

		//nolint:errorlint // These are direct sentinels or an interrupt. Do not unwrap VM errors.
		switch err {
		case nil:
			s.out.WriteString(s.redact(text, false))
		case errConversionLimit:
			s.out.WriteString(s.redact(text, true))
			s.outputTruncated = true

			return
		case errConversionFailed:
			s.out.Truncate(start)
			s.captured = captured
			panic(s.hostError(err.Error()))
		default:
			panic(err) // A watchdog interrupt must escape through the VM.
		}
	}

	s.writeConsoleByte('\n')
}

func (s *Sandbox) writeConsoleByte(b byte) bool {
	if s.captured == s.maxOutput {
		s.outputTruncated = true

		return false
	}

	s.out.WriteByte(b)
	s.captured++

	return true
}

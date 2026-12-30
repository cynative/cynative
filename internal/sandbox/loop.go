package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/grafana/sobek"

	"github.com/cynative/cynative/internal/audit"
)

// sanitizedError carries a redacted message surfaced to the script (as a thrown
// JS error) and to the verbose log. Using a named type instead of [errors.New]
// keeps the redacted message off the linter's dynamic-error radar.
type sanitizedError struct{ msg string }

func (e sanitizedError) Error() string { return e.msg }

// wrapPrefix/wrapSuffix wrap a script in an async IIFE so top-level await is
// legal and top-level declarations are call-scoped. No newline after the
// prefix keeps line numbers aligned for lines 2+.
const (
	wrapPrefix = "(async () => {"
	wrapSuffix = "\n})()"
)

// compileWrapped compiles the user's code wrapped in an async IIFE. Invalid
// JavaScript (e.g. syntax errors) produces a non-nil error that Run surfaces as
// a script error in the result string.
func compileWrapped(code string) (*sobek.Program, error) {
	return sobek.Compile("<code_execution>", wrapPrefix+code+wrapSuffix, false)
}

// loop applies worker postbacks until no inner tool call is in flight. Each
// postback runs on this (the loop) goroutine and calls resolve/reject, which
// drains the microtask queue (running await/.then continuations that may issue
// further tool calls). It returns a non-nil error only for uncatchable VM
// errors (e.g. an interrupt raised mid-drain).
func (s *Sandbox) loop() error {
	for s.inFlight > 0 {
		select {
		case <-s.runCtx.Done():
			return nil // Run reports the timeout or cancellation from its deadline context.
		case pb := <-s.pending:
			if err := pb(); err != nil {
				return err
			}
		}
	}

	return nil
}

var (
	errPendingTools = errors.New("sandbox: too many pending tool calls")
	errCallLimit    = fmt.Errorf("sandbox: script reached its limit of %d tool calls", MaxInnerCalls)
)

// toolFunc adapts a ToolFunc into an async sobek function returning a Promise.
// It reserves and converts on the VM goroutine. Only admitted, converted
// calls spawn a worker, which handles waiting for a concurrency slot.
func (s *Sandbox) toolFunc(name string, fn ToolFunc) func(sobek.FunctionCall) sobek.Value {
	return func(call sobek.FunctionCall) sobek.Value {
		promise, resolve, reject := s.vm.NewPromise()
		if err := s.reserveTool(); err != nil {
			s.rejectAdmission(reject, err)

			return s.vm.ToValue(promise)
		}

		argsJSON, err := s.convert(call.Argument(0), argumentConversion, MaxArgumentBytes)
		if err != nil {
			s.inFlight--
			s.rejectAdmission(reject, err)

			return s.vm.ToValue(promise)
		}

		if s.verbose != nil {
			fmt.Fprintf(s.verbose, "\u2192 %s\n", name)
		}

		s.workers.Go(func() {
			s.runWorker(s.runCtx, name, fn, argsJSON, resolve, reject)
		})

		return s.vm.ToValue(promise)
	}
}

// reserveTool counts the attempt, then holds one pending entry from before
// conversion until settlement. The count comes first and is never refunded, so
// refused and failed calls use the allowance too.
func (s *Sandbox) reserveTool() error {
	s.calls++

	switch {
	case s.calls > MaxInnerCalls:
		return errCallLimit
	case s.converting:
		return errConversionReentry
	case s.inFlight >= s.pendingLimit:
		return errPendingTools
	}

	s.inFlight++

	return nil
}

func (s *Sandbox) rejectAdmission(reject func(any) error, err error) {
	//nolint:errorlint // These are direct sentinels or an interrupt. Unwrapping a VM error can execute script code.
	switch err {
	case errConversionFailed, errConversionLimit, errConversionReentry:
		// The promise is still private and has no continuations to run.
		_ = reject(s.conversionError(err))
	case errPendingTools:
		audit.MarkHint(s.runCtx, audit.HintPending)
		_ = s.rejectHost(reject, err.Error())
	case errCallLimit:
		_ = s.rejectHost(reject, err.Error())
	default:
		panic(err) // Preserve an interrupt raised during argument conversion.
	}
}

// runWorker runs the blocking ToolFunc off the loop goroutine, then posts a
// closure back to the loop to settle the promise. resolve/reject are only ever
// called from inside that closure (i.e. on the loop goroutine).
func (s *Sandbox) runWorker(
	ctx context.Context,
	name string,
	fn ToolFunc,
	argsJSON string,
	resolve, reject func(any) error,
) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()

		// Winning this arm does not prove the run is still going. The slot this
		// call waited for is released by a worker the teardown just woke, and the
		// loop can drain a postback and free one even earlier, so both arms are
		// ready together often enough to matter and Go picks between them
		// uniformly. Run cancels the run context ahead of closing done, so a
		// cancelled context is the reliable signal. It is read here, inside the
		// arm that won the slot, because a call that reads it before parking
		// cannot see a run that ends while it waits. Starting fn on an ended run
		// means a credentialed call (host gate, credential injection, audit
		// records) that nobody is listening for. What is left is a check then an
		// act: a call that reads a live context here can be descheduled and reach
		// fn as the run ends, which leaves it where a call that started a moment
		// before the deadline already is, and is what ctx on ToolFunc covers.
		if ctx.Err() != nil {
			return
		}
	case <-s.done:
		// The run ended before this call got a slot: abandon it rather than
		// start a call on a run that is already over.
		return
	}

	call, seen := audit.WithHints(ctx)
	result, err := fn(call, argsJSON)

	// Layer 1 (sandbox-ingress): redact at the source — before the verbose log,
	// before toJSResult/resolve, and before reject — so a raw secret never
	// reaches model-authored JS, the verbose writer, or (via transform) the model.
	clean, err := RedactResult(ctx, seen.Value(), result, err, s.redact)

	settle := func() error {
		s.inFlight--

		if s.verbose != nil {
			if err != nil {
				fmt.Fprintf(s.verbose, "\u2190 %s error\n", name)
			} else {
				fmt.Fprintf(s.verbose, "\u2190 %s returned\n", name)
			}
		}

		if err != nil {
			return s.rejectHost(reject, err.Error())
		}

		return resolve(toJSResult(s.vm, clean))
	}

	select {
	case s.pending <- settle:
	case <-s.done:
	}
}

// RedactResult guards a tool result before it crosses either the worker pipe
// or the JavaScript boundary. A withheld envelope must reject the promise.
// Resolving a string would silently discard status and truncation fields.
//
// seen holds what this call recorded. It is passed on with a result the script
// receives. A withheld result replaces it, because the script cannot see the rest.
func RedactResult(
	ctx context.Context, seen audit.Hints, result string, err error, redact func(string, bool) string,
) (string, error) {
	if err != nil {
		audit.MarkHint(ctx, seen)

		return "", sanitizedError{msg: redact(err.Error(), false)}
	}
	clean := redact(result, false)
	if clean != result && !json.Valid([]byte(clean)) && json.Valid([]byte(result)) {
		audit.MarkHint(ctx, audit.HintWithheld)

		return "", sanitizedError{
			msg: "tool already ran. Result withheld during redaction. Check the outcome before retrying.",
		}
	}
	audit.MarkHint(ctx, seen)

	return clean, nil
}

// rejectHost records the redacted diagnostic before JavaScript sees the error.
func (s *Sandbox) rejectHost(reject func(any) error, message string) error {
	return reject(s.hostError(message))
}

// hostError builds an error whose message is shown when no script code catches it.
func (s *Sandbox) hostError(message string) *sobek.Object {
	obj := s.newError(message)
	// The captured WeakMap.set receives its private map and a native object key.
	_, _ = s.setRejection(s.rejections, obj, s.vm.ToValue(message))
	return obj
}

// conversionError builds the host error for a value the host could not convert.
func (s *Sandbox) conversionError(err error) *sobek.Object {
	audit.MarkHint(s.runCtx, audit.HintConversion)

	return s.hostError(err.Error())
}

// helperError builds the error for input xml.parse or jmespath.search rejected.
// Its message can quote the input, so only the script sees it.
func (s *Sandbox) helperError(err error) *sobek.Object {
	audit.MarkHint(s.runCtx, audit.HintHelper)

	return s.newError(err.Error())
}

// helperTypeError builds the TypeError for a missing or mistyped helper argument.
func (s *Sandbox) helperTypeError(message string) *sobek.Object {
	audit.MarkHint(s.runCtx, audit.HintHelper)

	return s.vm.NewTypeError(message)
}

// newError builds a GoError without running script code. NewGoError assigns the
// value property, which can run a setter the script put on a prototype, and
// formatting its stack later reads the name, which can run a getter. Either one
// could call a tool again each time.
func (s *Sandbox) newError(message string) *sobek.Object {
	// Defining data properties on a fresh ordinary object cannot fail.
	obj := s.vm.CreateObject(s.goErrorPrototype)
	_ = obj.DefineDataProperty("message", s.vm.ToValue(message),
		sobek.FLAG_TRUE, sobek.FLAG_TRUE, sobek.FLAG_FALSE)
	_ = obj.DefineDataProperty("value", s.vm.ToValue(sanitizedError{msg: message}),
		sobek.FLAG_TRUE, sobek.FLAG_TRUE, sobek.FLAG_TRUE)
	return obj
}

// rejectionSuffix reads only the host-owned association. WeakMap.get compares
// object identity without reading properties and returns undefined for primitives.
func (s *Sandbox) rejectionSuffix(value sobek.Value) (string, audit.Hints) {
	// The captured WeakMap.get with its private map cannot throw.
	stored, _ := s.getRejection(s.rejections, value)
	if message, ok := stored.(sobek.String); ok {
		return "\n[error] " + message.String(), 0
	}

	return scriptErrorSuffix, audit.HintUnknown
}

// toJSResult resolves a tool's string result to a JS value: if it looks like a
// JSON object or array and parses, it becomes a JS object/array; otherwise it
// stays a string. This is what gives http_request's structured JSON a JS-object
// shape inside the sandbox.
func toJSResult(vm *sobek.Runtime, result string) any {
	trimmed := strings.TrimLeft(result, " \t\r\n")
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if json.Unmarshal([]byte(result), &parsed) == nil {
			return vm.ToValue(parsed)
		}
	}

	return result
}

package audit

import (
	"context"
	"sync/atomic"
)

// Hints is a set of conditions the host observed while one script ran. Each bit selects a fixed message, so nothing a
// script or a provider wrote can travel in it.
type Hints uint32

const (
	// HintWithheld marks a tool result withheld during parsing or redaction. The operation may have completed.
	HintWithheld Hints = 1 << iota
	// HintCut marks a response over its size limit.
	HintCut
	// HintArguments marks tool arguments that did not match the published schema.
	HintArguments
	// HintSyntax marks a script that did not compile.
	HintSyntax
	// HintConversion marks a JavaScript value the host could not convert.
	HintConversion
	// HintPending marks a tool call refused because too many were pending.
	HintPending
	// HintHelper marks input rejected by xml.parse or jmespath.search.
	HintHelper
	// HintOutput marks clipped console output.
	HintOutput
	// HintUnsettled marks a script that ended while awaiting a promise.
	HintUnsettled
	// HintUnknown marks a failure the host cannot classify.
	HintUnknown

	hintsEnd
)

// Valid reports whether h holds only defined conditions.
func (h Hints) Valid() bool { return h < hintsEnd }

// HintRecorder collects the conditions of one script or one of its tool calls.
type HintRecorder struct {
	bits atomic.Uint32
}

// WithHints installs a fresh recorder, so a script or a call never reports what another one did.
func WithHints(ctx context.Context) (context.Context, *HintRecorder) {
	r := &HintRecorder{}

	return context.WithValue(ctx, hintsKey, r), r
}

// MarkHint adds observed conditions. It is a no-op outside a script and safe to call from concurrent workers.
func MarkHint(ctx context.Context, h Hints) {
	if r, ok := ctx.Value(hintsKey).(*HintRecorder); ok {
		r.bits.Or(uint32(h))
	}
}

// Value returns the conditions observed so far.
func (r *HintRecorder) Value() Hints { return Hints(r.bits.Load()) }

// MarkScriptHints puts the conditions of a failed script on the outer call's result.
func MarkScriptHints(ctx context.Context, h Hints) {
	if r, ok := ctx.Value(resultKey).(*Result); ok {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.facts.ScriptHints = h
	}
}

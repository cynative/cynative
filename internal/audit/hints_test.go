package audit_test

import (
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/audit"
)

func TestHints_Recorder(t *testing.T) {
	t.Parallel()

	audit.MarkHint(t.Context(), audit.HintCut) // No recorder is installed.
	first, one := audit.WithHints(t.Context())
	second, two := audit.WithHints(first)

	var calls sync.WaitGroup
	for range 32 {
		calls.Go(func() { audit.MarkHint(first, audit.HintCut) })
		calls.Go(func() { audit.MarkHint(first, audit.HintPending) })
	}
	calls.Wait()

	if got := one.Value(); got != audit.HintCut|audit.HintPending {
		t.Errorf("hints = %b, want cut and pending", got)
	}
	if got := two.Value(); got != 0 {
		t.Errorf("a new recorder kept %b from an earlier script", got)
	}
	audit.MarkHint(second, audit.HintOutput)
	if one.Value()&audit.HintOutput != 0 || two.Value() != audit.HintOutput {
		t.Errorf("hints crossed scripts: %b and %b", one.Value(), two.Value())
	}
}

func TestHints_Valid(t *testing.T) {
	t.Parallel()

	const all = audit.HintUnknown<<1 - 1
	for _, h := range []audit.Hints{0, audit.HintWithheld, all} {
		if !h.Valid() {
			t.Errorf("Hints(%b) is not valid", h)
		}
	}
	for _, h := range []audit.Hints{all + 1, 1 << 31} {
		if h.Valid() {
			t.Errorf("undefined Hints(%b) is valid", h)
		}
	}
}

func TestMarkScriptHints(t *testing.T) {
	t.Parallel()

	audit.MarkScriptHints(t.Context(), audit.HintCut) // No recorder is installed.
	ctx, result := audit.WithResult(t.Context())
	audit.MarkScriptHints(ctx, audit.HintCut)
	if got := result.Facts().ScriptHints; got != audit.HintCut {
		t.Errorf("script hints = %b, want cut", got)
	}
}

func TestRefused(t *testing.T) {
	t.Parallel()

	if audit.Refused(t.Context()) {
		t.Error("a call without a recorder counts as refused")
	}
	ctx, _ := audit.WithResult(t.Context())
	for _, tc := range []struct {
		reason audit.Reason
		want   bool
	}{
		{"", false}, {audit.ReasonRefused, true}, {audit.ReasonGateDenied, false}, {audit.ReasonTransportError, false},
	} {
		audit.MarkReason(ctx, tc.reason)
		if got := audit.Refused(ctx); got != tc.want {
			t.Errorf("reason %q: refused = %t, want %t", tc.reason, got, tc.want)
		}
	}
}

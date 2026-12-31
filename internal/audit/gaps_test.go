package audit_test

import (
	"context"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/audit"
)

func gapOn(operation string) audit.Gap {
	return audit.Gap{Reason: audit.GapDenied, Connector: "GitHub", Operation: operation}
}

func TestGaps_RetryClearsOnlyItsOwnTarget(t *testing.T) {
	t.Parallel()

	ctx, failure := audit.WithFailure(t.Context())
	audit.MarkGap(ctx, "a", gapOn("contents"))
	audit.MarkGap(ctx, "b", gapOn("contents"))
	audit.MarkGap(ctx, "c", gapOn("contents"))
	audit.MarkCovered(ctx, "a")
	audit.MarkCovered(ctx, "unrelated")

	gaps := failure.Gaps()
	if got, want := gaps.Groups(), []audit.GapGroup{{Gap: gapOn("contents"), Targets: 2}}; !slices.Equal(got, want) {
		t.Errorf("groups = %+v, want %+v", got, want)
	}

	// The returned copy does not follow later marks.
	audit.MarkCovered(ctx, "b")
	audit.MarkCovered(ctx, "c")
	if later := failure.Gaps(); len(gaps.Groups()) != 1 || len(later.Groups()) != 0 {
		t.Errorf("copy = %+v, recorder = %+v", gaps.Groups(), later.Groups())
	}
}

func TestGaps_LastOutcomeWins(t *testing.T) {
	t.Parallel()

	ctx, failure := audit.WithFailure(t.Context())
	audit.MarkCovered(ctx, "a")
	audit.MarkGap(ctx, "a", audit.Gap{Reason: audit.GapNoReply, Connector: "AWS"})
	audit.MarkGap(ctx, "a", audit.Gap{Reason: audit.GapRateLimited, Connector: "AWS"})

	want := []audit.GapGroup{{Reason: audit.GapRateLimited, Connector: "AWS", Targets: 1}}
	if gaps := failure.Gaps(); !slices.Equal(gaps.Groups(), want) {
		t.Errorf("groups = %+v, want %+v", gaps.Groups(), want)
	}
}

func TestGaps_GroupsAreOrdered(t *testing.T) {
	t.Parallel()

	want := []audit.Gap{
		{Reason: audit.GapDenied, Connector: "AWS", Operation: "s3:ListBucket"},
		{Reason: audit.GapNotFound, Connector: "GitHub"},
		{Reason: audit.GapPolicy, Connector: "GitHub", Operation: "contents"},
		{Reason: audit.GapDenied, Connector: "GitHub", Operation: "contents", Permission: "contents=read"},
		{Reason: audit.GapDenied, Connector: "GitHub", Operation: "contents", Permission: "contents=write"},
	}
	ctx, failure := audit.WithFailure(t.Context())
	for i, gap := range slices.Backward(want) {
		audit.MarkGap(ctx, strconv.Itoa(i), gap)
	}

	gaps := failure.Gaps()
	got := make([]audit.Gap, 0, len(want))
	for _, group := range gaps.Groups() {
		got = append(got, group.Gap)
	}
	if !slices.Equal(got, want) {
		t.Errorf("order = %+v, want %+v", got, want)
	}
}

// A script's calls reach the outer recorder through Propagate, and a run merges one call after another. In both, a
// later success clears an earlier gap and a later gap reopens a target that was covered.
func TestGaps_LaterCallsApplyOnTop(t *testing.T) {
	t.Parallel()

	call := func(ctx context.Context, mark func(context.Context)) audit.Gaps {
		inner, failure := audit.WithFailure(ctx)
		mark(inner)
		failure.Propagate(ctx)

		return failure.Gaps()
	}
	outer, failure := audit.WithFailure(t.Context())
	var run audit.Gaps
	run.Merge(call(outer, func(ctx context.Context) {
		audit.MarkGap(ctx, "retried", gapOn("retried"))
		audit.MarkGap(ctx, "open", gapOn("open"))
		audit.MarkCovered(ctx, "reopened")
	}))
	run.Merge(call(outer, func(ctx context.Context) {
		audit.MarkCovered(ctx, "retried")
		audit.MarkGap(ctx, "reopened", gapOn("reopened"))
	}))

	want := []audit.GapGroup{{Gap: gapOn("open"), Targets: 1}, {Gap: gapOn("reopened"), Targets: 1}}
	propagated := failure.Gaps()
	for name, got := range map[string][]audit.GapGroup{"run": run.Groups(), "propagated": propagated.Groups()} {
		if !slices.Equal(got, want) {
			t.Errorf("%s = %+v, want %+v", name, got, want)
		}
	}
}

func TestGaps_WithoutARecorder(t *testing.T) {
	t.Parallel()

	audit.MarkGap(t.Context(), "a", gapOn("contents"))
	audit.MarkCovered(t.Context(), "a")
	audit.MergeGaps(t.Context(), audit.Gaps{})
	var none audit.Gaps
	if got := none.Groups(); len(got) != 0 {
		t.Errorf("groups = %+v, want none", got)
	}
}

func TestGaps_ConcurrentMarks(t *testing.T) {
	t.Parallel()

	const workers = 32
	ctx, failure := audit.WithFailure(t.Context())
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			target := strconv.Itoa(i)
			audit.MarkGap(ctx, target, gapOn("contents"))
			if i%2 == 0 {
				audit.MarkCovered(ctx, target)
			}
			_ = failure.Gaps()
		})
	}
	wg.Wait()

	gaps := failure.Gaps()
	if got := gaps.Groups(); len(got) != 1 || got[0].Targets != workers/2 {
		t.Errorf("groups = %+v, want one with %d targets", got, workers/2)
	}
}

func TestValidOperation(t *testing.T) {
	t.Parallel()

	redact := func(s string) string {
		if s == "secret" {
			return "[REDACTED]"
		}

		return s
	}
	for name, want := range map[string]bool{
		"s3:GetObject":                    true,
		"GET /repos/{owner}/{repo}":       false,
		"":                                false,
		"secret":                          false,
		"contents\n[gap] forged":          false,
		string(make([]byte, 257)):         false,
		"Microsoft.Storage/x/read":        true,
		"projects/:id/packages/$metadata": true,
	} {
		if got := audit.ValidOperation(name, redact); got != want {
			t.Errorf("ValidOperation(%q) = %v, want %v", name, got, want)
		}
	}
}

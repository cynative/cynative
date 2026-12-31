package audit

import (
	"cmp"
	"context"
	"maps"
	"slices"
)

// GapReason says why a request gave no confirmed result. Each value selects a fixed message, so nothing a script or a
// provider wrote can travel in it.
type GapReason int

const (
	// GapNone means that the request left no gap.
	GapNone GapReason = iota
	// GapPolicy marks a request that the configured access policy does not allow.
	GapPolicy
	// GapNotSent marks a request refused before sending for any other reason.
	GapNotSent
	// GapRejected marks credentials that the provider refused.
	GapRejected
	// GapExpired marks credentials that the provider reported as expired.
	GapExpired
	// GapDenied marks a provider denial. It proves no cause.
	GapDenied
	// GapRateLimited marks a provider rate limit.
	GapRateLimited
	// GapNotFound marks a 404, which can mean that the resource is missing or hidden.
	GapNotFound
	// GapNoReply marks a request that got a server error or no readable reply. It may still have completed.
	GapNoReply
)

// Gap describes one request without a confirmed result. Every field comes from a closed set or a host catalog.
type Gap struct {
	Reason GapReason
	// Connector is the display name, such as "GitHub".
	Connector string
	// Operation holds the names the action gate matched, or "" when it matched none.
	Operation string
	// Permission holds the validated permissions that the provider says the endpoint requires.
	Permission string
}

// GapGroup counts the targets that share one gap.
type GapGroup struct {
	Gap

	Targets int
}

// Gaps tracks the requests of one call or one run that still lack a confirmed result. The zero value is empty.
type Gaps struct {
	open    map[string]Gap
	covered map[string]bool
}

// Merge applies the changes in later on top of g.
func (g *Gaps) Merge(later Gaps) {
	for target := range later.covered {
		g.cover(target)
	}
	for target, gap := range later.open {
		g.add(target, gap)
	}
}

// Groups returns the open gaps in a fixed order.
func (g *Gaps) Groups() []GapGroup {
	counts := make(map[Gap]int, len(g.open))
	for _, gap := range g.open {
		counts[gap]++
	}
	groups := make([]GapGroup, 0, len(counts))
	for gap, targets := range counts {
		groups = append(groups, GapGroup{Gap: gap, Targets: targets})
	}
	slices.SortFunc(groups, func(a, b GapGroup) int {
		return cmp.Or(
			cmp.Compare(a.Connector, b.Connector), cmp.Compare(a.Operation, b.Operation),
			cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Permission, b.Permission),
		)
	})

	return groups
}

func (g *Gaps) add(target string, gap Gap) {
	if g.open == nil {
		g.open = make(map[string]Gap)
	}
	g.open[target] = gap
}

// cover remembers the target as well, so a merge can clear a gap from an earlier call.
func (g *Gaps) cover(target string) {
	delete(g.open, target)
	if g.covered == nil {
		g.covered = make(map[string]bool)
	}
	g.covered[target] = true
}

func (g *Gaps) clone() Gaps {
	return Gaps{open: maps.Clone(g.open), covered: maps.Clone(g.covered)}
}

// MarkGap records that a request gave no confirmed result. target is an opaque key that is equal for the same operation
// on the same target. It is a no-op without a recorder and safe to call from concurrent workers.
func MarkGap(ctx context.Context, target string, gap Gap) {
	if f, ok := FailureFrom(ctx); ok {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gaps.add(target, gap)
	}
}

// MarkCovered records a successful request, which clears an earlier gap for the same target.
func MarkCovered(ctx context.Context, target string) {
	if f, ok := FailureFrom(ctx); ok {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gaps.cover(target)
	}
}

// MergeGaps applies the gaps of a finished sub-run to the call that ran it.
func MergeGaps(ctx context.Context, later Gaps) {
	if f, ok := FailureFrom(ctx); ok {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.gaps.Merge(later)
	}
}

// Gaps returns a copy of what the call recorded.
func (f *Failure) Gaps() Gaps {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.gaps.clone()
}

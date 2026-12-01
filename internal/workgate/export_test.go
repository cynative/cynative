package workgate

// WithClock injects a clock before the gate is used by concurrent callers.
func WithClock(g *Gate, c Clock) {
	g.clock = c
}

// WithBeforeCommit injects a hook after the rate wait and before commit.
func WithBeforeCommit(g *Gate, f func()) {
	g.beforeCommit = f
}

package agent

import (
	"fmt"

	"github.com/cynative/cynative/internal/toolcall"
)

const (
	// maxGapSummary bounds the lines in the run summary. The rest are counted.
	maxGapSummary = 20

	gapHeading = "\n⚠️  Incomplete results. These requests gave no confirmed result, so do not treat them as checked:"
)

// reportGaps lists the requests of the run and its sub-agents that still lack a confirmed result. The host writes it,
// so it does not depend on what the model chose to mention.
func (rs *runState) reportGaps() {
	lines := toolcall.GapLines(rs.gaps, maxGapSummary)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintln(rs.out, gapHeading)
	for _, line := range lines {
		fmt.Fprintln(rs.out, "- "+line)
	}
}

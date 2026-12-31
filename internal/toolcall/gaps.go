package toolcall

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cynative/cynative/internal/audit"
)

const (
	gapPrefix = "[gap] "
	// maxGapNotes bounds the lines in one reply. The rest are counted.
	maxGapNotes = 10
	moreGaps    = "%d more not listed."
)

// The parts of a gap line that are not fixed text. Each one is already validated where the gap is recorded.
const (
	permissionPattern = `[a-z_]+=[a-z]+`
	subjectPattern    = `[A-Za-z]+ (?:request|` + audit.OperationPattern + `(?: or ` + audit.OperationPattern + `)*)` +
		`(?: \([0-9]+ targets\))?`
	providerPattern = `[A-Za-z]+`
	requiredPattern = permissionPattern + `(?:(?: and |, or )` + permissionPattern + `)*`
)

// gapText is the fixed message for one reason. Its verbs take the subject, the provider and the permission, in order.
type gapText struct {
	reason audit.GapReason
	format string
}

// Each line states what the host saw and leaves an unproven cause open.
func gapTexts() []gapText {
	return []gapText{
		{audit.GapPolicy, "%s was not sent. Cynative's access policy does not allow it."},
		{audit.GapNotSent, "%s was not sent. Cynative could not authorize it or attach credentials."},
		{audit.GapRejected, "%s did not complete. %s rejected the credentials."},
		{audit.GapExpired, "%s did not complete. %s reported that the credentials expired."},
		{audit.GapDenied, "%s did not complete. %s denied access. The cause is not confirmed."},
		{audit.GapRateLimited, "%s did not complete. %s limited the request rate. Retry later."},
		{audit.GapNotFound, "%s returned 404. The resource can be missing or hidden from these credentials."},
		{audit.GapNoReply, "%s did not complete. No usable reply arrived, so its result is unknown."},
	}
}

// deniedWithPermission replaces the GapDenied text when the provider named what the endpoint requires. The token may
// have that permission, because other limits also produce a denial.
const deniedWithPermission = "%s did not complete. %s denied access. This endpoint requires %s. " +
	"The token, its repository selection or an organization policy can be the cause."

// gapNotes matches the notes that GapNotes writes at the start of a reply, and nothing else.
var gapNotes = regexp.MustCompile(gapNotesPattern())

func gapNotesPattern() string {
	formats := []string{deniedWithPermission, moreGaps}
	for _, text := range gapTexts() {
		formats = append(formats, text.format)
	}
	for i, format := range formats {
		line := strings.Replace(regexp.QuoteMeta(format), "%d", "[0-9]+", 1)
		for _, part := range []string{subjectPattern, providerPattern, requiredPattern} {
			line = strings.Replace(line, "%s", part, 1)
		}
		formats[i] = line
	}

	return "^(?:" + regexp.QuoteMeta(gapPrefix) + "(?:" + strings.Join(formats, "|") + ")\n)*"
}

// GapLines renders the open gaps, at most limit of them. Requests that share a message share a line.
func GapLines(gaps audit.Gaps, limit int) []string {
	groups := gaps.Groups()
	shown := groups[:min(len(groups), limit)]
	lines := make([]string, 0, len(shown)+1)
	for _, group := range shown {
		lines = append(lines, gapLine(group))
	}
	if more := len(groups) - len(shown); more > 0 {
		lines = append(lines, fmt.Sprintf(moreGaps, more))
	}

	return lines
}

// GapNotes renders the host notes placed before the fence of a reply.
func GapNotes(gaps audit.Gaps) string {
	var notes strings.Builder
	for _, line := range GapLines(gaps, maxGapNotes) {
		notes.WriteString(gapPrefix + line + "\n")
	}

	return notes.String()
}

func gapLine(group audit.GapGroup) string {
	subject := group.Connector + " request"
	if group.Operation != "" {
		subject = group.Connector + " " + group.Operation
	}
	if group.Targets > 1 {
		subject += fmt.Sprintf(" (%d targets)", group.Targets)
	}
	format := deniedWithPermission
	if group.Permission == "" {
		for _, text := range gapTexts() {
			if text.reason == group.Reason {
				format = text.format
			}
		}
	}
	values := []any{subject, group.Connector, group.Permission}

	return fmt.Sprintf(format, values[:strings.Count(format, "%s")]...)
}

package toolcall_test

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/toolcall"
)

const maxReplyGaps = 10

func gapsOf(gaps ...audit.Gap) audit.Gaps {
	ctx, failure := audit.WithFailure(context.Background())
	for i, gap := range gaps {
		audit.MarkGap(ctx, strconv.Itoa(i), gap)
	}

	return failure.Gaps()
}

// wantGapLines pins the message for each reason.
func wantGapLines() []struct {
	gap  audit.Gap
	line string
} {
	on := func(reason audit.GapReason) audit.Gap {
		return audit.Gap{Reason: reason, Connector: "GitHub", Operation: "contents"}
	}
	permission := on(audit.GapDenied)
	permission.Permission = "issues=read, or pull_requests=read and contents=read"

	return []struct {
		gap  audit.Gap
		line string
	}{
		{on(audit.GapPolicy), "GitHub contents was not sent. Cynative's access policy does not allow it."},
		{
			on(audit.GapNotSent),
			"GitHub contents was not sent. Cynative could not authorize it or attach credentials.",
		},
		{on(audit.GapRejected), "GitHub contents did not complete. GitHub rejected the credentials."},
		{on(audit.GapExpired), "GitHub contents did not complete. GitHub reported that the credentials expired."},
		{
			on(audit.GapDenied),
			"GitHub contents did not complete. GitHub denied access. The cause is not confirmed.",
		},
		{
			permission, "GitHub contents did not complete. GitHub denied access. " +
				"This endpoint requires issues=read, or pull_requests=read and contents=read. " +
				"The token, its repository selection or an organization policy can be the cause.",
		},
		{
			on(audit.GapRateLimited),
			"GitHub contents did not complete. GitHub limited the request rate. Retry later.",
		},
		{
			on(audit.GapNotFound),
			"GitHub contents returned 404. The resource can be missing or hidden from these credentials.",
		},
		{
			on(audit.GapNoReply),
			"GitHub contents did not complete. No usable reply arrived, so its result is unknown.",
		},
	}
}

func TestGapLines(t *testing.T) {
	t.Parallel()

	for _, tc := range wantGapLines() {
		if got := toolcall.GapLines(gapsOf(tc.gap), 1); !slices.Equal(got, []string{tc.line}) {
			t.Errorf("reason %d: lines = %q, want %q", tc.gap.Reason, got, tc.line)
		}
	}

	denied := audit.Gap{Reason: audit.GapPolicy, Connector: "AWS", Operation: "s3:GetObject or s3:HeadObject"}
	unnamed := audit.Gap{Reason: audit.GapPolicy, Connector: "GCP"}
	got := toolcall.GapLines(gapsOf(unnamed, denied, denied, denied), maxReplyGaps)
	want := []string{
		"AWS s3:GetObject or s3:HeadObject (3 targets) was not sent. Cynative's access policy does not allow it.",
		"GCP request was not sent. Cynative's access policy does not allow it.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
	if got = toolcall.GapLines(audit.Gaps{}, maxReplyGaps); len(got) != 0 {
		t.Errorf("no gaps: lines = %q", got)
	}
}

func manyGaps(n int) audit.Gaps {
	gaps := make([]audit.Gap, 0, n)
	for i := range n {
		gaps = append(
			gaps,
			audit.Gap{Reason: audit.GapPolicy, Connector: "AWS", Operation: fmt.Sprintf("s3:Op%02d", i)},
		)
	}

	return gapsOf(gaps...)
}

func TestGapNotes_Limit(t *testing.T) {
	t.Parallel()

	notes := toolcall.GapNotes(manyGaps(maxReplyGaps))
	if strings.Count(notes, "\n") != maxReplyGaps || strings.Contains(notes, "more not listed") {
		t.Errorf("at the limit: %q", notes)
	}
	notes = toolcall.GapNotes(manyGaps(maxReplyGaps + 3))
	if strings.Count(notes, "\n") != maxReplyGaps+1 || !strings.HasSuffix(notes, "\n[gap] 3 more not listed.\n") {
		t.Errorf("over the limit: %q", notes)
	}
}

// The notes sit between the hints and the fence, on both surfaces and with or without an audit log. The logged result
// and the counts do not change.
func TestInvoke_GapNotes(t *testing.T) {
	t.Parallel()

	gap := wantGapLines()[4]
	for _, delegated := range []bool{false, true} {
		for _, logged := range []bool{false, true} {
			var last audit.Record
			in := toolcall.Invocation{
				Tool: testTool(func(ctx context.Context, _ string) (string, error) {
					audit.MarkFailed(ctx)
					audit.MarkGap(ctx, "target", gap.gap)
					audit.MarkScriptHints(ctx, audit.HintOutput)

					return "text", nil
				}),
				Name: "http_request", Args: "{}", Delegated: delegated,
			}
			if logged {
				in.Sink = sinkFunc(func(rec audit.Record) error { last = rec; return nil })
			}
			reply, outcome, err := toolcall.Invoke(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			want := wantHints()[7].line + "[gap] " + gap.line + "\n" + toolcall.WrapUntrusted("http_request", "text")
			if reply != want {
				t.Errorf("reply %q, want %q", reply, want)
			}
			if outcome.Failures != 1 || outcome.Result != "text" || logged && last.Result != "text" {
				t.Errorf("outcome = %+v, audited %q", outcome, last.Result)
			}
		}
	}
}

func TestRedactToolReply_GapNotes(t *testing.T) {
	t.Parallel()

	const key = "password=synthetic"
	mask := strings.NewReplacer(key, "[masked]", "contents=read", "[altered]", "GitHub", "[altered]").Replace
	fence, masked := toolcall.WrapUntrusted("code_execution", key), toolcall.WrapUntrusted("code_execution", "[masked]")

	// Every line that the host can write stays whole on the way to the model.
	notes := []string{toolcall.GapNotes(manyGaps(maxReplyGaps + 1)), toolcall.GapNotes(gapsOf(
		audit.Gap{Reason: audit.GapDenied, Connector: "GitHub"},
		audit.Gap{Reason: audit.GapDenied, Connector: "GitHub"},
		audit.Gap{Reason: audit.GapNotSent, Connector: "GitLab", Operation: "projects/:id/$metadata"},
		audit.Gap{Reason: audit.GapNotFound, Connector: "AKS", Operation: "get:pods or list:pods/log"},
	))}
	for _, tc := range wantGapLines() {
		notes = append(notes, toolcall.GapNotes(gapsOf(tc.gap)))
	}
	for _, note := range notes {
		if got := toolcall.RedactToolReply(limitNote+note+fence, mask); got != limitNote+note+masked {
			t.Errorf("RedactToolReply changed %q to %q", note, got)
		}
	}

	note := "[gap] " + wantGapLines()[5].line + "\n"
	for name, text := range map[string]string{
		"other text":            "[gap] GitHub contents=read was granted.\n" + fence,
		"added text":            strings.TrimSuffix(note, "\n") + " " + key + "\n" + fence,
		"secret as a name":      "[gap] GitHub x " + key + " was not sent. Cynative's access policy does not allow it.\n" + fence,
		"before the call limit": note + limitNote + fence,
		"without a fence":       note + key,
	} {
		if got := toolcall.RedactToolReply(text, mask); got != mask(text) {
			t.Errorf("%s: RedactToolReply = %q, want %q", name, got, mask(text))
		}
	}
	printed := toolcall.WrapUntrusted("code_execution", note)
	if got := toolcall.RedactToolReply(printed, mask); got != toolcall.WrapUntrusted("code_execution", mask(note)) {
		t.Errorf("printed by the script: RedactToolReply = %q", got)
	}
}

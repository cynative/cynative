package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/metrics"
	"github.com/cynative/cynative/internal/schema"
	"github.com/cynative/cynative/internal/toolcall"
)

const (
	aTargetLine = "- GitHub contents did not complete. GitHub denied access. The cause is not confirmed.\n"
	bTargetLine = "- GitHub issues did not complete. GitHub denied access. The cause is not confirmed.\n"
)

// gapTool reports the outcome that its arguments name: "deny X" or "read X".
type gapTool struct{}

func (gapTool) Info() *schema.ToolInfo { return &schema.ToolInfo{Name: "http_request"} }

func (gapTool) Run(ctx context.Context, args string) (string, error) {
	verb, target, _ := strings.Cut(args, " ")
	if verb == "read" {
		audit.MarkCovered(ctx, target)

		return "ok", nil
	}
	audit.MarkGap(ctx, target, audit.Gap{Reason: audit.GapDenied, Connector: "GitHub", Operation: target})

	return "denied", nil
}

// gapRun runs the given calls one per turn and returns the output of the run.
func gapRun(t *testing.T, last *schema.Message, calls ...string) (string, error) {
	t.Helper()

	var msgs []*schema.Message
	for i, args := range calls {
		name := "http_request"
		if strings.HasPrefix(args, "{") {
			name = taskToolName
		}
		msgs = append(msgs, toolCall(strconv.Itoa(i), name, args))
	}
	if last != nil {
		msgs = append(msgs, last)
	}
	cfg := baseConfig()
	cfg.Model = &scriptedModel{msgs: msgs}
	cfg.Tools = []schema.InvokableTool{gapTool{}}
	cfg.Metrics = metrics.NewAccumulator("p", "m")
	cfg.Cfg.MaxIterations = 30

	var out bytes.Buffer
	err := New(t.Context(), cfg).Run(t.Context(), "q", &out)

	return out.String(), err
}

func TestRun_GapSummary(t *testing.T) {
	t.Parallel()

	answer := schema.AssistantMessage("All repositories are clean.", nil)
	for name, tc := range map[string]struct {
		calls []string
		want  string
	}{
		"no gaps":                         {[]string{"read contents"}, ""},
		"open gap":                        {[]string{"deny contents", "read issues"}, aTargetLine},
		"successful retry":                {[]string{"deny contents", "read contents"}, ""},
		"retry of one target":             {[]string{"deny contents", "deny issues", "read contents"}, bTargetLine},
		"failure after an earlier answer": {[]string{"read contents", "deny contents"}, aTargetLine},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, err := gapRun(t, answer, tc.calls...)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.want != "" {
				want = gapHeading + "\n" + tc.want
			}
			_, summary, _ := strings.Cut(out, answer.Text())
			if strings.TrimLeft(summary, "\n") != strings.TrimLeft(want, "\n") {
				t.Errorf("after the answer: %q, want %q", summary, want)
			}
		})
	}
}

func TestRun_GapSummaryLimit(t *testing.T) {
	t.Parallel()

	ctx, failure := audit.WithFailure(t.Context())
	for i := range maxGapSummary + 2 {
		audit.MarkGap(ctx, strconv.Itoa(i), audit.Gap{
			Reason: audit.GapPolicy, Connector: "AWS", Operation: fmt.Sprintf("s3:Op%02d", i),
		})
	}
	var out bytes.Buffer
	rs := rootState(&out)
	rs.gaps = failure.Gaps()
	rs.reportGaps()
	if got := strings.Count(out.String(), "\n- "); got != maxGapSummary+1 ||
		!strings.HasSuffix(out.String(), "\n- 2 more not listed.\n") {
		t.Errorf("summary with %d lines: %q", got, out.String())
	}
}

// A run that ends without an answer still says what it could not check.
func TestRun_GapSummaryWithoutAnAnswer(t *testing.T) {
	t.Parallel()

	t.Run("model error", func(t *testing.T) {
		t.Parallel()

		out, err := gapRun(t, nil, "deny contents")
		if err == nil || !strings.HasSuffix(out, gapHeading+"\n"+aTargetLine) {
			t.Errorf("err = %v, output = %q", err, out)
		}
	})
	t.Run("interrupt", func(t *testing.T) {
		t.Parallel()

		cfg := baseConfig()
		cfg.Model = &scriptedModel{msgs: []*schema.Message{toolCall("c1", "http_request", "deny contents")}}
		cfg.Tools = []schema.InvokableTool{gapTool{}}
		// The checks before and after the model's turn pass. The one after the call stops the run.
		cfg.Interrupter = &countInterrupter{target: 3}

		var out bytes.Buffer
		err := New(t.Context(), cfg).Run(t.Context(), "q", &out)
		notice := strings.Index(out.String(), "Stopped.")
		if !errors.Is(err, ErrInterrupted) || notice < 0 ||
			!strings.HasSuffix(out.String()[notice:], gapHeading+"\n"+aTargetLine) {
			t.Errorf("err = %v, output = %q", err, out.String())
		}
	})
}

func checkTaskAudit(t *testing.T, recs []audit.Record, want string) {
	t.Helper()

	for _, rec := range recs {
		if strings.Contains(rec.Result, "[gap]") {
			t.Errorf("%s audit record holds a gap note: %q", rec.Tool, rec.Result)
		}
	}
	if last := recs[len(recs)-1]; last.Tool != taskToolName || !strings.Contains(last.Result, want) {
		t.Errorf("last record = %+v", last)
	}
}

// A sub-agent's gaps reach its parent as host notes and count in the parent's run, where a later success can still
// clear them. The audit log records the result without the notes.
func TestTaskTool_ReportsGaps(t *testing.T) {
	t.Parallel()

	note := "[gap] " + strings.TrimPrefix(aTargetLine, "- ")
	for name, tc := range map[string]struct {
		msgs []*schema.Message
		want string
	}{
		"answer": {
			[]*schema.Message{schema.AssistantMessage("all clean", nil)}, WrapUntrustedForTest(taskToolName, "all clean"),
		},
		"stopped":     {[]*schema.Message{toolCall("c2", "http_request", "read issues")}, "iteration limit"},
		"model error": {nil, "Error executing tool"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			model := &scriptedModel{msgs: append(
				[]*schema.Message{toolCall("c1", "http_request", "deny contents")}, tc.msgs...,
			)}
			sink := &recordingSink{} //nolint:exhaustruct // never fails.
			a := auditAgent(sink, map[string]schema.InvokableTool{"http_request": gapTool{}})
			a.model, a.maxSubagentIter = model, 2
			a.tools.tools[taskToolName] = newTaskTool(a)

			rs := rootState(io.Discard)
			turn, _, err := a.dispatchAndTrack(t.Context(), rs, dispatchTC(taskToolName, `{"description":"scan"}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			reply, _ := turn[0].Content[0].(schema.ToolResultBlock)
			if !strings.HasPrefix(reply.Content, note) || !strings.Contains(reply.Content, tc.want) {
				t.Errorf("reply = %q, want %q then %q", reply.Content, note, tc.want)
			}
			checkTaskAudit(t, sink.recs, tc.want)
			if lines := toolcall.GapLines(rs.gaps, maxGapSummary); len(lines) != 1 {
				t.Errorf("parent gaps = %q", lines)
			}
			if _, _, err = a.dispatchAndTrack(
				t.Context(),
				rs,
				dispatchTC("http_request", "read contents"),
				nil,
			); err != nil {
				t.Fatal(err)
			}
			if lines := toolcall.GapLines(rs.gaps, maxGapSummary); len(lines) != 0 {
				t.Errorf("parent gaps after a successful read = %q", lines)
			}
		})
	}
}

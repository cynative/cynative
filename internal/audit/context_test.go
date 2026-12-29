package audit_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cynative/cynative/internal/audit"
	"github.com/cynative/cynative/internal/redact"
)

func TestFailure_MarkAndNoRecorder(t *testing.T) {
	t.Parallel()

	ctx, f := audit.WithFailure(context.Background())
	if f.Failed() {
		t.Fatal("fresh Failure should be false")
	}
	audit.MarkFailed(ctx)
	if !f.Failed() {
		t.Error("MarkFailed did not record")
	}

	// No recorder installed: MarkFailed is a safe no-op.
	audit.MarkFailed(context.Background())
}

func TestScope_RoundTripAndMiss(t *testing.T) {
	t.Parallel()

	ctx := audit.WithScope(context.Background(), audit.Scope{SessionID: "S", RunID: "R", Depth: 2})
	got, ok := audit.ScopeFrom(ctx)
	if !ok || got.SessionID != "S" || got.RunID != "R" || got.Depth != 2 {
		t.Fatalf("ScopeFrom: %+v ok=%v", got, ok)
	}
	if _, found := audit.ScopeFrom(context.Background()); found {
		t.Error("ScopeFrom on bare ctx should be ok=false")
	}
}

func TestDecision_RecordAndNoRecorder(t *testing.T) {
	t.Parallel()

	ctx, dec := audit.WithDecision(context.Background())
	audit.RecordDecision(ctx, true)
	if !dec.Decided || !dec.Approved {
		t.Fatalf("decision not recorded: %+v", dec)
	}

	// No recorder installed: RecordDecision is a safe no-op.
	audit.RecordDecision(context.Background(), false)
}

func TestDecision_Delegated(t *testing.T) {
	t.Parallel()

	if audit.Delegated(t.Context()) {
		t.Fatal("a context without a decision recorder reported delegation")
	}
	ctx, dec := audit.WithDecision(t.Context())
	if audit.Delegated(ctx) {
		t.Fatal("a new decision recorder reported delegation")
	}
	dec.Delegated = true
	if !audit.Delegated(ctx) || audit.SessionApproved(ctx) {
		t.Fatalf("delegated call has the wrong approval state: %+v", dec)
	}
}

func TestFatal_FirstWriteWinsAndMiss(t *testing.T) {
	t.Parallel()

	ctx, f := audit.WithFatal(context.Background())
	if f.Err() != nil {
		t.Fatal("fresh Fatal should be nil")
	}
	first := errors.New("first")
	f.Set(first)
	f.Set(errors.New("second"))
	if !errors.Is(f.Err(), first) {
		t.Errorf("first-write-wins violated: %v", f.Err())
	}

	got, ok := audit.FatalFrom(ctx)
	if !ok || got != f {
		t.Error("FatalFrom mismatch")
	}
	if _, found := audit.FatalFrom(context.Background()); found {
		t.Error("FatalFrom on bare ctx should be ok=false")
	}
}

func TestFatal_ConcurrentSet(t *testing.T) {
	t.Parallel()

	_, f := audit.WithFatal(context.Background())
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { f.Set(errors.New("e")) })
	}
	wg.Wait()
	if f.Err() == nil {
		t.Error("expected an error latched")
	}
}

func TestSessionApproval_RecordAndNoRecorder(t *testing.T) {
	t.Parallel()

	ctx, dec := audit.WithDecision(context.Background())
	audit.RecordSessionApproval(ctx)
	if !dec.Decided || !dec.Approved || !dec.Session {
		t.Errorf("recorder = %+v, want all true", dec)
	}
	if !audit.SessionApproved(ctx) {
		t.Error("SessionApproved should report true after RecordSessionApproval")
	}

	// No recorder installed: both are safe and report false.
	bare := context.Background()
	audit.RecordSessionApproval(bare) // must not panic
	if audit.SessionApproved(bare) {
		t.Error("SessionApproved on a recorder-less context must be false")
	}
}

func TestSessionApproved_PlainApprovalIsNotSession(t *testing.T) {
	t.Parallel()

	ctx, _ := audit.WithDecision(context.Background())
	audit.RecordDecision(ctx, true)
	if audit.SessionApproved(ctx) {
		t.Error("a plain RecordDecision(true) must not look like a session approval")
	}
}

func TestFailure_CountsEachMark(t *testing.T) {
	t.Parallel()

	ctx, f := audit.WithFailure(context.Background())
	if f.Count() != 0 {
		t.Errorf("fresh Count = %d, want 0", f.Count())
	}
	audit.MarkFailed(ctx)
	audit.MarkFailed(ctx)
	if f.Count() != 2 {
		t.Errorf("Count after two marks = %d, want 2", f.Count())
	}
	if !f.Failed() {
		t.Error("Failed() must be true after marks")
	}
}

func TestFailure_Propagate(t *testing.T) {
	t.Parallel()

	parent, total := audit.WithFailure(t.Context())
	audit.MarkProgress(parent)
	child, counts := audit.WithFailure(parent)
	audit.MarkFailed(child)
	audit.MarkFailed(child)
	audit.MarkAnswered(parent, "a")
	audit.MarkAnswered(child, "b")
	audit.MarkAnswered(child, "b")
	audit.MarkProgress(child)
	counts.Propagate(parent)
	if total.Count() != 2 || total.Progress() != 2 || counts.Progress() != 1 ||
		!slices.Equal(total.Answers(), []string{"a", "b", "b"}) {
		t.Errorf(
			"parent failures/progress = %d/%d, answers = %q, child progress = %d",
			total.Count(),
			total.Progress(),
			total.Answers(),
			counts.Progress(),
		)
	}
}

func TestMarkAnswered_WithoutRecorder(t *testing.T) {
	t.Parallel()

	audit.MarkAnswered(t.Context(), "a") // No recorder installed: a safe no-op.
}

func TestFailure_CountsProgress(t *testing.T) {
	t.Parallel()

	ctx, f := audit.WithFailure(context.Background())
	if f.Progress() != 0 {
		t.Errorf("fresh Progress = %d, want 0", f.Progress())
	}
	audit.MarkProgress(ctx)
	audit.MarkProgress(ctx)
	if f.Progress() != 2 {
		t.Errorf("Progress after two marks = %d, want 2", f.Progress())
	}

	// No recorder installed: MarkProgress is a safe no-op.
	audit.MarkProgress(context.Background())
}

func TestFailure_ScriptIncompletePreservesTallies(t *testing.T) {
	t.Parallel()

	audit.MarkScriptIncomplete(t.Context())
	ctx, f := audit.WithFailure(t.Context())
	audit.MarkProgress(ctx)
	audit.MarkFailed(ctx)
	if f.ScriptIncomplete() {
		t.Fatal("inner outcomes marked the script incomplete")
	}
	audit.MarkScriptIncomplete(ctx)
	audit.MarkScriptIncomplete(ctx)
	if !f.ScriptIncomplete() || f.Progress() != 1 || f.Count() != 1 {
		t.Fatalf("incomplete = %t, progress = %d, failures = %d", f.ScriptIncomplete(), f.Progress(), f.Count())
	}
}

func TestFailureFrom(t *testing.T) {
	t.Parallel()

	if _, ok := audit.FailureFrom(context.Background()); ok {
		t.Error("FailureFrom on a bare context must report absent")
	}
	ctx, f := audit.WithFailure(context.Background())
	got, ok := audit.FailureFrom(ctx)
	if !ok || got != f {
		t.Errorf("FailureFrom must return the installed recorder, got ok=%v", ok)
	}
}

func TestRecordUnprompted_RecordAndNoRecorder(t *testing.T) {
	t.Parallel()

	ctx, dec := audit.WithDecision(context.Background())
	audit.RecordUnprompted(ctx)
	if !dec.Unprompted || dec.Decided {
		t.Fatalf("unprompted not recorded alone: %+v", dec)
	}

	// No recorder installed: RecordUnprompted is a safe no-op.
	audit.RecordUnprompted(context.Background())
}

func TestScope_CarriesTheCallID(t *testing.T) {
	t.Parallel()

	got, _ := audit.ScopeFrom(audit.WithScope(context.Background(), audit.Scope{CallID: "C"}))
	if got.CallID != "C" {
		t.Fatalf("ScopeFrom: %+v", got)
	}
}

func TestResultFacts(t *testing.T) {
	t.Parallel()
	ctx, parent := audit.WithResult(t.Context())
	audit.MarkReason(ctx, audit.ReasonScriptError)
	child, result := audit.WithResult(ctx)
	audit.MarkHTTP(child, 403, 27, true)
	if got, want := result.Facts(), (audit.ResultFacts{Status: 403, ResponseBytes: 27, Truncated: true}); got != want {
		t.Fatalf("child facts = %+v, want %+v", got, want)
	}
	if got := parent.Facts(); got != (audit.ResultFacts{Reason: audit.ReasonScriptError}) {
		t.Fatalf("parent facts = %+v", got)
	}
	audit.MarkScriptCallLimit(ctx)
	if got := parent.Facts(); !got.ScriptCallLimit || got.Reason != audit.ReasonScriptError {
		t.Fatalf("parent facts after the call limit = %+v", got)
	}
	if result.Facts().ScriptCallLimit {
		t.Fatal("the call limit reached a child result")
	}
	audit.MarkHTTP(t.Context(), 200, 0, false)
	audit.MarkReason(t.Context(), audit.ReasonOK)
	audit.MarkScriptCallLimit(t.Context())
}

func TestOperationRecorderIsolation(t *testing.T) {
	t.Parallel()
	scrub := redact.New().Redact
	mcp := audit.WithScope(t.Context(), audit.Scope{Origin: "mcp"})
	ctx, parent := audit.WithResult(mcp)
	audit.OperationRecorder(ctx, scrub)("parent")
	child, result := audit.WithResult(ctx)
	cli, cliResult := audit.WithResult(audit.WithScope(ctx, audit.Scope{Origin: "cli"}))
	if audit.OperationRecorder(cli, scrub) != nil || audit.OperationRecorder(mcp, scrub) != nil {
		t.Fatal("only MCP calls with a result recorder should collect operations")
	}
	record := audit.OperationRecorder(child, scrub)
	record("two")
	first := result.Facts()
	record("one")
	record("two")
	ops, _ := first.Operations()
	if !slices.Equal(ops, []string{"two"}) {
		t.Fatalf("snapshot changed after later matches: %q", ops)
	}
	ops[0] = "mutated"
	for _, tc := range []struct {
		facts audit.ResultFacts
		want  []string
	}{
		{parent.Facts(), []string{"parent"}},
		{result.Facts(), []string{"one", "two"}},
		{first, []string{"two"}},
		{cliResult.Facts(), nil},
	} {
		if got, truncated := tc.facts.Operations(); truncated || !slices.Equal(got, tc.want) {
			t.Fatalf("operations = %q, truncated = %v, want %q", got, truncated, tc.want)
		}
	}
}

func TestOperationRecorderLimits(t *testing.T) {
	t.Parallel()
	ctx, r := audit.WithResult(audit.WithScope(t.Context(), audit.Scope{Origin: "mcp"}))
	scrub := func(s string) string { return strings.ReplaceAll(s, "sensitive", "[removed]") }
	record := audit.OperationRecorder(ctx, scrub)
	want := strings.Split("abcdefghijklmnop", "")
	for name := range strings.SplitSeq("bcdefghijklmnopq", "") {
		record(name)
	}
	record("q")
	if names, truncated := r.Facts().Operations(); truncated || len(names) != len(want) {
		t.Fatalf("set at capacity = %q, truncated = %v", names, truncated)
	}
	record("z")
	record("a")
	if names, truncated := r.Facts().Operations(); !truncated || !slices.Equal(names, want) {
		t.Fatalf("bounded operations = %q, truncated = %v", names, truncated)
	}

	boundary := strings.Repeat("a", 256)
	for _, bad := range []string{"", boundary + "x", "path?private", "a b", "a&b", "a%27b", `a"b`, "multi\nline", "non-ascii-界", "sensitive"} {
		child, result := audit.WithResult(ctx)
		add := audit.OperationRecorder(child, scrub)
		add(boundary)
		add(bad)
		if names, truncated := result.Facts().Operations(); !truncated || !slices.Equal(names, []string{boundary}) {
			t.Fatalf("with invalid %q, operations = %q, truncated = %v", bad, names, truncated)
		}
	}
}

// TestOperationRecorderKeepsCatalogNames runs the catalog names with the rarest characters through the recorder with the
// MCP redactor. GitLab's come from its OpenAPI document and Azure's from providerOperations.
func TestOperationRecorderKeepsCatalogNames(t *testing.T) {
	t.Parallel()
	const project = "GET:/api/v4/projects/{id}/packages/"
	const odata = "GET:/api/v4/projects/{project_id}/packages/nuget/v2/"
	scrub := redact.NewMCP(func(string) bool { return false }).Redact
	for _, name := range []string{
		"GET:/api/v4/groups/{id}/-/packages/nuget/v2/$metadata",
		project + "nuget/v2/$metadata",
		project + "go/{module_name}/@v/list",
		project + "go/{module_name}/@v/{module_version}.info",
		project + "go/{module_name}/@v/{module_version}.mod",
		project + "go/{module_name}/@v/{module_version}.zip",
		odata + "FindPackagesById()",
		odata + "Packages()",
		odata + "Packages(Id='{package_name}',Version='{package_version}')",
		"microsoft.devices/iothubs/routing/$testall/action",
	} {
		ctx, result := audit.WithResult(audit.WithScope(t.Context(), audit.Scope{Origin: "mcp"}))
		audit.OperationRecorder(ctx, scrub)(name)
		if names, truncated := result.Facts().Operations(); truncated || !slices.Equal(names, []string{name}) {
			t.Errorf("recorded %q as %q, truncated = %v", name, names, truncated)
		}
	}
}

func TestResultReasonCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, outcome string
		err           error
		facts         audit.ResultFacts
		want          audit.Reason
	}{
		{"audit error", audit.OutcomeError, audit.ErrLog, audit.ResultFacts{}, audit.ReasonAuditError},
		{"canceled context", audit.OutcomeError, context.Canceled, audit.ResultFacts{}, audit.ReasonCancelled},
		{"deadline", audit.OutcomeError, context.DeadlineExceeded, audit.ResultFacts{}, audit.ReasonTimeout},
		{"cancelled outcome", audit.OutcomeCancelled, nil, audit.ResultFacts{}, audit.ReasonCancelled},
		{"explicit code", audit.OutcomeError, nil, audit.ResultFacts{Reason: audit.ReasonRefused}, audit.ReasonRefused},
		{"incomplete", audit.OutcomeError, nil, audit.ResultFacts{ScriptIncomplete: true}, audit.ReasonScriptIncomplete},
		{"HTTP error", audit.OutcomeError, nil, audit.ResultFacts{Status: 404}, audit.ReasonHTTPError},
		{"denied", audit.OutcomeDenied, nil, audit.ResultFacts{}, audit.ReasonGateDenied},
		{"ok", audit.OutcomeOK, nil, audit.ResultFacts{}, audit.ReasonOK},
		{"unmapped", audit.OutcomeError, errors.New("upstream"), audit.ResultFacts{}, audit.ReasonError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.facts.ReasonCode(tc.outcome, tc.err); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

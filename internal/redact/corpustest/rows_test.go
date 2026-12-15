package corpustest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/redact/corpustest"
)

// wantTuples pins every row/scenario with its runner and first item: the SHA-256 of the sorted
// "row/scenario runner first" lines joined by newlines. A dropped or renamed scenario changes it; the failure
// prints the lines so the reviewer sees the change.
const (
	wantTuples = "b8a7ad8aa156e2a49039882d06e2ecd1c9fbf8ec8c5c835887f0dca244503bf3"
	wantCount  = 108
)

type fakeTB struct {
	cleanups []func()
	errs     []string
}

func (*fakeTB) Helper()                     {}
func (f *fakeTB) Cleanup(fn func())         { f.cleanups = append(f.cleanups, fn) }
func (f *fakeTB) Errorf(s string, a ...any) { f.errs = append(f.errs, fmt.Sprintf(s, a...)) }

func TestRows_TuplesMatchTable(t *testing.T) {
	t.Parallel()
	var got []string
	for _, r := range corpustest.Rows() {
		for _, s := range r.Scenarios {
			got = append(got, r.ID+"/"+s.Name+" "+s.Runner+" "+s.First)
		}
	}
	slices.Sort(got)
	sum := sha256.Sum256([]byte(strings.Join(got, "\n")))
	if len(got) != wantCount || hex.EncodeToString(sum[:]) != wantTuples {
		t.Fatalf("tuples differ from the pinned table (%d lines):\n%s", len(got), strings.Join(got, "\n"))
	}
}

func TestRows_CellsAreValid(t *testing.T) {
	t.Parallel()
	rows := corpustest.Rows()
	if len(rows) != 43 {
		t.Fatalf("got %d rows, want 43", len(rows))
	}
	for _, r := range rows {
		checkRow(t, r)
		for _, s := range r.Scenarios {
			checkScenario(t, r.ID+"/"+s.Name, s)
		}
	}
}

func checkRow(t *testing.T, r corpustest.Row) {
	t.Helper()
	if r.Composition.State == corpustest.Inventory || r.Composition.State == corpustest.NA {
		t.Errorf("%s: composition state %d is sanitizer-only", r.ID, r.Composition.State)
	}
	if r.Composition.State != r.CompositionState() {
		t.Errorf("%s: composition cell is not derived", r.ID)
	}
	for name, c := range map[string]corpustest.Cell{"sanitizer": r.Sanitizer, "composition": r.Composition} {
		if c.State == 0 || (c.State != corpustest.NA && c.Owner == "") {
			t.Errorf("%s: %s cell has no state or owner", r.ID, name)
		}
		if c.State == corpustest.Limit && (c.Limit < 1 || c.Limit > 6) {
			t.Errorf("%s: %s limit %d is out of range", r.ID, name, c.Limit)
		}
	}
}

func checkScenario(t *testing.T, id string, s corpustest.Scenario) {
	t.Helper()
	landed := []string{"0", "1b", "1a", "6"}
	if s.State != corpustest.Pass && s.State != corpustest.Pending && s.State != corpustest.Limit {
		t.Errorf("%s: state %d is not Pass, Limit or Pending", id, s.State)
	}
	if s.State != corpustest.Pass && s.Owner == "" {
		t.Errorf("%s: owner is empty", id)
	}
	if (s.State == corpustest.Limit) != (s.Limit != 0) || s.Limit < 0 || s.Limit > 6 {
		t.Errorf("%s: limit %d does not fit state %d", id, s.Limit, s.State)
	}
	if s.State == corpustest.Pending && slices.Contains(landed, s.Owner) {
		t.Errorf("%s: pending on landed owner %s", id, s.Owner)
	}
	if s.Runner == "" || s.First == "" || len(s.Plants)+len(s.Keep) == 0 {
		t.Errorf("%s: runner, first or content is missing", id)
	}
	for _, p := range s.Plants {
		if !strings.HasPrefix(p, "CANARY") || !strings.Contains(s.Input, p) {
			t.Errorf("%s: plant %q is not a synthetic CANARY plant in the input", id, p)
		}
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	r, ok := corpustest.Get("xml-cut")
	if !ok || r.ID != "xml-cut" {
		t.Fatalf("Get(xml-cut) = %q, %v", r.ID, ok)
	}
	if _, found := corpustest.Get("no-such-row"); found {
		t.Fatal("Get found an absent row")
	}
}

func TestRows_AreFreshPerCall(t *testing.T) {
	t.Parallel()
	a, b := corpustest.Rows(), corpustest.Rows()
	a[0].Scenarios[0].Name = "mutated"
	if b[0].Scenarios[0].Name == "mutated" {
		t.Fatal("Rows shares scenarios between calls")
	}
}

func TestAssigned(t *testing.T) {
	t.Parallel()
	tb := &fakeTB{}
	got := corpustest.Assigned(tb, "TestCorpusAdvisory")
	if len(got) != 1 || got[0].Row != "b-d9-advisory" || got[0].Name != "drift" {
		t.Fatalf("Assigned = %+v", got)
	}
	for _, fn := range tb.cleanups {
		fn()
	}
	if len(tb.errs) != 1 || !strings.Contains(tb.errs[0], "b-d9-advisory/drift") {
		t.Fatalf("undispatched scenario was not reported: %q", tb.errs)
	}

	tb = &fakeTB{}
	for _, n := range corpustest.Assigned(tb, "TestCorpusAdvisory") {
		n.Done()
	}
	for _, fn := range tb.cleanups {
		fn()
	}
	if len(tb.errs) != 0 {
		t.Fatalf("dispatched scenario was reported: %q", tb.errs)
	}
}

func TestDeferred(t *testing.T) {
	t.Parallel()
	got := corpustest.Deferred("TestCorpusReference")
	if len(got) != 1 || got[0].Name != "direct-run" || got[0].First != "5" {
		t.Fatalf("Deferred = %+v", got)
	}
	if now := corpustest.Assigned(&fakeTB{}, "TestCorpusReference"); len(now) != 2 {
		t.Fatalf("Assigned excluded wrongly: %d scenarios", len(now))
	}
}

func TestCompositionState(t *testing.T) {
	t.Parallel()
	row := func(states ...corpustest.State) corpustest.Row {
		var r corpustest.Row
		for _, s := range states {
			r.Scenarios = append(r.Scenarios, corpustest.Scenario{State: s})
		}
		return r
	}
	tests := []struct {
		name string
		row  corpustest.Row
		want corpustest.State
	}{
		{"pass", row(corpustest.Pass, corpustest.Pass), corpustest.Pass},
		{"limit", row(corpustest.Pass, corpustest.Limit), corpustest.Limit},
		{"pending wins", row(corpustest.Limit, corpustest.Pending, corpustest.Pass), corpustest.Pending},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.row.CompositionState(); got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

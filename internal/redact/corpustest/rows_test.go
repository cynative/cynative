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

// wantTuples is the SHA-256 of the sorted "row/scenario runner first" lines joined by newlines, so a dropped or
// renamed scenario changes it; the failure prints the lines for the reviewer.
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
		if s := r.Composition.State; s == corpustest.Inventory || s == corpustest.NA || s != r.CompositionState() {
			t.Errorf("%s: composition state %d is sanitizer-only or not derived", r.ID, s)
		}
		for _, c := range []corpustest.Cell{r.Sanitizer, r.Composition} {
			if c.State == 0 || (c.State != corpustest.NA && c.Owner == "") ||
				(c.State == corpustest.Limit && (c.Limit < 1 || c.Limit > 6)) {
				t.Errorf("%s: bad cell %+v", r.ID, c)
			}
		}
		for _, s := range r.Scenarios {
			checkScenario(t, r.ID+"/"+s.Name, s)
		}
	}
}

func checkScenario(t *testing.T, id string, s corpustest.Scenario) {
	landed := []string{"0", "1b", "1a", "6"}
	if s.State != corpustest.Pass && s.State != corpustest.Pending && s.State != corpustest.Limit ||
		s.State != corpustest.Pass && s.Owner == "" || (s.State == corpustest.Limit) != (s.Limit != 0) ||
		s.Limit < 0 || s.Limit > 6 || s.State == corpustest.Pending && slices.Contains(landed, s.Owner) ||
		s.Runner == "" || s.First == "" || len(s.Plants)+len(s.Keep) == 0 {
		t.Errorf("%s: invalid state, owner, limit, runner or content: %+v", id, s)
	}
	for _, p := range s.Plants {
		if !strings.HasPrefix(p, "CANARY") || !strings.Contains(s.Input, p) {
			t.Errorf("%s: plant %q is not a synthetic CANARY plant in the input", id, p)
		}
	}
}

func TestGet(t *testing.T) {
	t.Parallel()
	_, found := corpustest.Get("no-such-row")
	if r, ok := corpustest.Get("xml-cut"); !ok || r.ID != "xml-cut" || found {
		t.Fatalf("Get(xml-cut) = %q, %v, absent row found = %v", r.ID, ok, found)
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
	corpustest.Assigned(tb, "TestCorpusAdvisory")[0].Done()
	tb.cleanups[0]()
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
}

package corpustest_test

import (
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cynative/cynative/internal/redact/corpustest"
)

func TestViewsAndCount(t *testing.T) {
	t.Parallel()
	nested, deep := `{"a":"{\"b\":\"p%25611\"}"}`, "pa1"
	for range 9 {
		deep = strconv.Quote(deep)
	}
	if toks, err := corpustest.Strings(nested); err != nil || len(toks) != 2 {
		t.Fatalf("Strings = %q, %v", toks, err)
	}
	if _, err := corpustest.Strings(`{"a":]`); err == nil {
		t.Fatal("a malformed document parsed")
	}
	for text, want := range map[string]int{nested: 1, "pa1 pa1": 2, "a%zz": 0, deep: 1} {
		if got := corpustest.Count(text, "pa1"); got != want {
			t.Errorf("Count(%q) = %d, want %d", text, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	n := &corpustest.Named{Plants: []string{"P1"}, State: corpustest.Pending}
	if corpustest.Pins(&corpustest.Named{State: corpustest.Pass}, 1) != nil ||
		corpustest.Pins(&corpustest.Named{State: corpustest.Pending}, 1) != nil || corpustest.Pins(n, 2)["P1"] != 2 {
		t.Fatal("Pins")
	}
	for _, tt := range []struct {
		out  string
		pin  int
		errs int
	}{{"P1 ok", 1, 0}, {"ok", 0, 0}, {"P1 ok", 0, 1}, {"P1", 1, 1}, {`"P1 P%31" ok`, 1, 1}} {
		tb := &fakeTB{}
		corpustest.Check(tb, n, tt.out, map[string]int{"P1": tt.pin}, "ok")
		if len(tb.errs) != tt.errs {
			t.Errorf("Check(%q, %d) errors = %q, want %d", tt.out, tt.pin, tb.errs, tt.errs)
		}
	}
	tb := &fakeTB{}
	corpustest.Fixed(tb, "a", strings.ToUpper)
	corpustest.Fixed(tb, "A", strings.ToUpper)
	if len(tb.errs) != 1 {
		t.Fatalf("Fixed errors = %q", tb.errs)
	}
}

func TestRun(t *testing.T) {
	t.Parallel()
	var ran atomic.Int32
	t.Run("group", func(t *testing.T) {
		t.Parallel()
		corpustest.Run(t, "TestCorpusReference", func(*testing.T, *corpustest.Named) { ran.Add(1) })
	})
	t.Cleanup(func() {
		if ran.Load() != 2 {
			t.Errorf("ran %d scenarios, want 2", ran.Load())
		}
	})
}

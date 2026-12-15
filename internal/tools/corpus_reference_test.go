package tools_test

import (
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/auth"
	"github.com/cynative/cynative/internal/redact"
	"github.com/cynative/cynative/internal/redact/corpustest"
)

// corpusRefPins lists the plants that a Pending api_reference scenario still returns and their exact copies in the
// raw answer, which api_reference does not redact itself (the toolcall layer does downstream).
var corpusRefPins = map[string]int{"b-api-reference-sdk/result": 1} //nolint:gochecknoglobals // immutable pin table.

func TestCorpusReference(t *testing.T) {
	t.Parallel()
	corpustest.Run(t, "TestCorpusReference", func(t *testing.T, n *corpustest.Named) {
		res := apiref.Result{Outcome: apiref.OutcomeNotFound, Reason: n.Input} // reason-cap
		switch n.Name {
		case "result":
			res = apiref.Result{Outcome: apiref.OutcomeFound, Reference: &apiref.Reference{
				Connector: "aws", Operation: "Op", Method: "GET", PathTemplate: "/", Summary: n.Input,
			}}
		case "reason-cap":
		default:
			t.Fatalf("unknown scenario %s/%s", n.Row, n.Name)
		}
		corpusRefCheck(t, n, res)
	})
}

// corpusRefCheck runs api_reference over the provider result and applies the assertions to its raw answer.
func corpusRefCheck(t *testing.T, n *corpustest.Named, res apiref.Result) {
	t.Helper()
	raw, out, fail := runRef(t, []auth.Provider{&docProvider{name: "aws", res: res}},
		`{"connector":"aws","operation":"Op"}`)
	if failed := n.Name == "reason-cap"; fail.Failed() != failed || (fail.Progress() > 0) == failed {
		t.Errorf("failed %v progress %d, outcome %q", fail.Failed(), fail.Progress(), out.Outcome)
	}
	if got := len([]rune(out.Reason)); got > apiref.MaxReason {
		t.Errorf("reason has %d runes, cap %d", got, apiref.MaxReason)
	}
	corpustest.Check(t, n, raw, corpustest.Pins(n, corpusRefPins[n.Row+"/"+n.Name]), n.Keep...)
	// The cap is 500 runes (apiref.MaxReason) and the plant starts at rune 492, so a clip keeps only its first
	// five runes before the ellipsis: the delivered prefix, which holds fewer than eight.
	if n.Name == "reason-cap" && (!strings.HasSuffix(out.Reason, corpustest.Secret[:5]+"...") ||
		strings.Contains(out.Reason, corpustest.Secret[:8])) {
		t.Errorf("the plant did not straddle the cap, or its prefix survives: %q", out.Reason[len(out.Reason)-20:])
	}
	if once := redact.New().Redact(raw); redact.New().Redact(once) != once {
		t.Errorf("second pass changed the answer:\n%.300s", once)
	}
}

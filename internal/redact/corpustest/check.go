package corpustest

import (
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
)

// viewDepth bounds how many decodings of decodings Views follows.
const viewDepth = 6

// Run runs the runner's scenarios as parallel subtests and skips its deferred ones by name.
func Run(t *testing.T, runner string, fn func(*testing.T, *Named)) {
	t.Helper()
	for _, n := range Assigned(t, runner) {
		n.Done()
		t.Run(n.Row+"/"+n.Name, func(t *testing.T) { t.Parallel(); fn(t, n) })
	}
	for _, n := range Deferred(runner) {
		t.Run(n.Row+"/"+n.Name, func(t *testing.T) { t.Parallel(); t.Skipf("first runs in item %s", n.First) })
	}
}

// Strings returns the string tokens of s in order, duplicates included. A parse error ends the walk and is returned
// with the tokens read so far.
func Strings(s string) ([]string, error) {
	var out []string
	dec := json.NewDecoder(strings.NewReader(s))
	for {
		tok, err := dec.Token()
		if str, ok := tok.(string); ok {
			out = append(out, str)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return out, err
		}
	}
}

// Views returns s, its percent-decoded forms, and the same for every JSON string inside any of them.
func Views(s string) []string { return views(s, 0) }

func views(s string, depth int) []string {
	out := []string{s}
	if depth == viewDepth {
		return out
	}
	if u, err := url.PathUnescape(s); err == nil && u != s {
		out = append(out, views(u, depth+1)...)
	}
	toks, _ := Strings(s)
	for _, tok := range toks {
		out = append(out, views(tok, depth+1)...)
	}
	return out
}

// Count is the most copies of plant that any one view of s holds, so a sibling copy in another encoding counts and one
// source field read through two views does not.
func Count(s, plant string) int {
	n := 0
	for _, v := range Views(s) {
		n = max(n, strings.Count(v, plant))
	}
	return n
}

// Pins is the plant count a scenario leaves in what it discloses: none for Pass, else copies of the first plant.
func Pins(n *Named, copies int) map[string]int {
	if n.State == Pass || len(n.Plants) == 0 { // a pending kept scenario has no plant to pin
		return nil
	}
	return map[string]int{n.Plants[0]: copies}
}

// Check fails t unless out holds exactly pins[plant] copies of each plant of n, both raw and in the worst view, and
// every keep is in out.
func Check(t TB, n *Named, out string, pins map[string]int, keeps ...string) {
	t.Helper()
	for _, plant := range n.Plants {
		want := pins[plant]
		if raw, all := strings.Count(out, plant), Count(out, plant); raw != want || all != want {
			t.Errorf("plant %q: %d raw, %d in the worst view, want %d (state %d)\n%.300s", plant, raw, all, want,
				n.State, out)
		}
	}
	for _, keep := range keeps {
		if !strings.Contains(out, keep) {
			t.Errorf("keep %q missing\n%.300s", keep, out)
		}
	}
}

// Fixed fails t unless a second pass of redact over out changes nothing.
func Fixed(t TB, out string, redact func(string) string) {
	t.Helper()
	if again := redact(out); again != out {
		t.Errorf("a second pass changed %q to %q", out, again)
	}
}

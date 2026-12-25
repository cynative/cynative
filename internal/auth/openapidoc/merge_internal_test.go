package openapidoc

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/cynative/cynative/internal/apiref"
)

// scanMerge states what mergeParams returns as a plain scan for the first entry with the same name and location.
// It is quadratic, so it serves only as the oracle below.
func scanMerge(shared, own []DocParam) []DocParam {
	out := slices.Clone(shared)
	for _, p := range own {
		i := slices.IndexFunc(out, func(q DocParam) bool { return q.Name == p.Name && q.In == p.In })
		if i < 0 {
			out = append(out, p)
			continue
		}
		out[i] = p
	}
	return out
}

// paramLists returns every list of up to three parameters drawn from four name and location pairs, both nil and empty.
// Each entry's description names its list and position, so a merge that keeps the wrong one of two repeats shows.
func paramLists(source string) [][]DocParam {
	const maxLen = 3
	keys := []DocParam{
		{Name: "a", In: string(apiref.LocationQuery)},
		{Name: "a", In: string(apiref.LocationHeader)},
		{Name: "b", In: string(apiref.LocationQuery)},
		{},
	}
	lists := [][]DocParam{nil}
	for from, n := 0, 0; n < maxLen; n++ {
		to := len(lists)
		for _, list := range lists[from:to] {
			for _, p := range keys {
				p.Description = fmt.Sprintf("%s %d", source, n)
				lists = append(lists, append(slices.Clone(list), p))
			}
		}
		from = to
	}
	return append(lists, []DocParam{})
}

func TestMergeParams_MatchesTheScan(t *testing.T) {
	t.Parallel()
	sharedLists, ownLists := paramLists("shared"), paramLists("own")
	if want := 2 + 4 + 16 + 64; len(sharedLists) != want || len(ownLists) != want {
		t.Fatalf("lists = %d and %d, want %d", len(sharedLists), len(ownLists), want)
	}
	for _, shared := range sharedLists {
		for _, own := range ownLists {
			sharedBefore, ownBefore := slices.Clone(shared), slices.Clone(own)
			got, want := mergeParams(shared, own), scanMerge(shared, own)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("mergeParams(%+v, %+v) = %+v, want %+v", shared, own, got, want)
			}
			// Every operation of a path item merges the same shared list, so neither the merge nor a later write to
			// its result may reach that list. The operation's own list is held to the same rule.
			for i := range got {
				got[i] = DocParam{Name: "overwritten"}
			}
			if !slices.Equal(shared, sharedBefore) || !slices.Equal(own, ownBefore) {
				t.Fatalf("mergeParams(%+v, %+v) left its inputs as %+v and %+v", sharedBefore, ownBefore, shared, own)
			}
		}
	}
}

// BenchmarkMergeParams reports the cost per parameter. A linear merge raises it a few times over from the smallest
// count to the largest, as the map outgrows the CPU caches. A scan raises it in proportion to the count. A third of
// the operation's parameters replace a path-level one and the rest are appended.
func BenchmarkMergeParams(b *testing.B) {
	for _, n := range []int{100, 1000, 10000, 100000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			params := make([]DocParam, n)
			for i := range params {
				params[i] = DocParam{Name: fmt.Sprintf("p%07d", i), In: string(apiref.LocationQuery)}
			}
			shared, own := params[:n/2], params[n/4:]
			b.ReportAllocs()
			for b.Loop() {
				mergeParams(shared, own)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(len(shared)+len(own)), "ns/param")
		})
	}
}

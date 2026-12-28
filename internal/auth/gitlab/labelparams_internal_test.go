package gitlab

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/apiref"
	"github.com/cynative/cynative/internal/auth/openapidoc"
)

// scanLabelParams states what labelParams returns as a plain scan for the first path parameter with the label's name.
// It is quadratic, so it serves only as the oracle below.
func scanLabelParams(path string, params []openapidoc.DocParam) []openapidoc.DocParam {
	out := slices.Clone(params)
	for _, m := range docLabel.FindAllStringSubmatch(path, -1) {
		i := slices.IndexFunc(out, func(p openapidoc.DocParam) bool {
			return p.Name == m[1] && p.In == string(apiref.LocationPath)
		})
		if i < 0 {
			out = append(out, openapidoc.DocParam{
				Name: m[1], In: string(apiref.LocationPath), Type: "string", Required: true,
			})
			continue
		}
		out[i].Required = true
	}
	return out
}

// sequences returns every sequence of up to maxLen items, the empty one first.
func sequences[T any](items []T, maxLen int) [][]T {
	all := [][]T{nil}
	for from, n := 0, 0; n < maxLen; n++ {
		to := len(all)
		for _, seq := range all[from:to] {
			for _, item := range items {
				all = append(all, append(slices.Clone(seq), item))
			}
		}
		from = to
	}
	return all
}

func TestLabelParams_MatchesTheScan(t *testing.T) {
	t.Parallel()
	const maxLen = 3
	paths := sequences([]string{"/{a}", "/{b}", "/pre-{c}.tgz", "/lit"}, maxLen)
	lists := sequences([]openapidoc.DocParam{
		{Name: "a", In: string(apiref.LocationPath)},
		{Name: "a", In: string(apiref.LocationQuery)},
		{Name: "b", In: string(apiref.LocationPath), Required: true},
		{Name: "c", In: string(apiref.LocationPath)},
	}, maxLen)
	if want := 1 + 4 + 16 + 64; len(paths) != want || len(lists) != want {
		t.Fatalf("paths = %d and lists = %d, want %d", len(paths), len(lists), want)
	}
	// Each entry's description is its position, so a result that marks the wrong one of two repeats shows.
	for _, list := range lists {
		for i := range list {
			list[i].Description = strconv.Itoa(i)
		}
	}
	lists = append(lists, []openapidoc.DocParam{})
	for _, segments := range paths {
		path := strings.Join(segments, "")
		for _, params := range lists {
			before := slices.Clone(params)
			got, want := labelParams(path, params), scanLabelParams(path, params)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("labelParams(%q, %+v) = %+v, want %+v", path, params, got, want)
			}
			for i := range got {
				got[i] = openapidoc.DocParam{Name: "overwritten"}
			}
			if !slices.Equal(params, before) {
				t.Fatalf("labelParams(%q, %+v) left its input as %+v", path, before, params)
			}
		}
	}
}

// BenchmarkLabelParams reports the cost per label. A linear pass raises it a few times over from the smallest count to
// the largest, as the map outgrows the CPU caches. A scan raises it in proportion to the count. Half of the labels are
// declared and the rest are appended.
func BenchmarkLabelParams(b *testing.B) {
	for _, n := range []int{100, 1000, 10000, 100000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			var path strings.Builder
			params := make([]openapidoc.DocParam, n/2)
			for i := range n {
				name := fmt.Sprintf("p%07d", i)
				path.WriteString("/{" + name + "}")
				if i < len(params) {
					params[i] = openapidoc.DocParam{Name: name, In: string(apiref.LocationPath)}
				}
			}
			rendered := path.String()
			b.ReportAllocs()
			for b.Loop() {
				labelParams(rendered, params)
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(n), "ns/label")
		})
	}
}

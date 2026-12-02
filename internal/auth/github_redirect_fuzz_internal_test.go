package auth

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// redirectOptionalKeys is the test's own record of the keys each family may
// omit, so the oracle never reads the rule table it checks.
//
//nolint:gochecknoglobals // Immutable oracle table.
var redirectOptionalKeys = map[string][]string{
	"release-asset":      {"rscd", "rsct", "response-content-disposition", "response-content-type"},
	"release-asset-HEAD": {"rscd", "rsct", "response-content-disposition", "response-content-type"},
	"actions-artifact":   {"st", "rscd", "rsct"},
	"job-logs":           {"st", "rsct"},
}

// FuzzGitHubRedirectQuery reorders a captured signing query, drops pieces and
// may append one more. Order never matters, a query stays eligible exactly when
// every dropped key is optional, and a malformed, repeated or foreign extra
// piece makes it ineligible.
func FuzzGitHubRedirectQuery(f *testing.F) {
	fixtures := readRedirectFixtures(f)
	addRedirectQuerySeeds(f, fixtures)
	f.Fuzz(func(t *testing.T, family uint8, perm, drop uint64, extra string) {
		fixture := fixtures[int(family)%len(fixtures)]
		entry, ok := githubSignedRedirects[fixture.Template]
		if !ok {
			t.Fatalf("no redirect entry for %s", fixture.Template)
		}
		prefix, query, _ := strings.Cut(fixture.Location, "?")
		pieces := strings.Split(query, "&")
		if perm != 0 {
			rand.New(rand.NewPCG(perm, perm)).Shuffle(len(pieces), func(i, j int) {
				pieces[i], pieces[j] = pieces[j], pieces[i]
			})
		}
		kept, dropped := splitRedirectPieces(pieces, drop)
		want, decided := redirectQueryOracle(fixture, kept, dropped, extra)
		if !decided {
			return
		}
		if extra != "" {
			kept = append(kept, extra)
		}
		got := strings.Join(kept, "&")
		if entry.matchesQuery(got) != want || entry.matchesLocation(prefix+"?"+got) != want {
			t.Fatalf("%s query %q: eligibility != %t", fixture.Family, got, want)
		}
	})
}

// addRedirectQuerySeeds adds every fixture in and out of order, then drops,
// restores and appends pieces of the release-asset query.
func addRedirectQuerySeeds(f *testing.F, fixtures []redirectFixture) {
	f.Helper()

	for i := range fixtures {
		for _, perm := range []uint64{0, 1, 0x9e3779b97f4a7c15} {
			f.Add(uint8(i), perm, uint64(0), "")
		}
	}
	release := slices.IndexFunc(fixtures, func(fixture redirectFixture) bool {
		return fixture.Family == "release-asset"
	})
	_, query, _ := strings.Cut(fixtures[release].Location, "?")
	pieces := strings.Split(query, "&")
	var optional uint64
	firstOptional := -1
	for i, piece := range pieces {
		if key, _, _ := strings.Cut(piece, "="); slices.Contains(redirectOptionalKeys["release-asset"], key) {
			optional |= 1 << i
			if firstOptional < 0 {
				firstOptional = i
			}
		}
	}
	seed := uint8(release)
	f.Add(seed, uint64(0), uint64(1), "")                          // Drops sv, which is required.
	f.Add(seed, uint64(0), optional, "")                           // Drops every optional key.
	f.Add(seed, uint64(0), uint64(1), pieces[0])                   // Restores the dropped sv.
	f.Add(seed, uint64(0), optional, pieces[firstOptional])        // Restores one optional key.
	f.Add(seed, uint64(0), uint64(0), pieces[0])                   // Repeats a key.
	f.Add(seed, uint64(0), uint64(0), "sv=2018-11-09&sr=b")        // Two extra pieces, both repeats.
	for _, extra := range []string{"x", "=v", "k=", "unknown=v"} { // Malformed and foreign pieces.
		f.Add(seed, uint64(0), uint64(0), extra)
	}
}

// splitRedirectPieces drops piece i of the reordered query when bit i of drop is set.
func splitRedirectPieces(pieces []string, drop uint64) ([]string, map[string]string) {
	var kept []string
	dropped := make(map[string]string)
	for i, piece := range pieces {
		if i < 64 && drop&(1<<i) != 0 {
			key, _, _ := strings.Cut(piece, "=")
			dropped[key] = piece
		} else {
			kept = append(kept, piece)
		}
	}
	return kept, dropped
}

// redirectQueryOracle reports the expected eligibility, or false for decided
// when the extra piece is a dropped key with a value the oracle cannot judge.
func redirectQueryOracle(fixture redirectFixture, kept []string, dropped map[string]string, extra string) (bool, bool) {
	if extra != "" {
		key, _, _ := strings.Cut(extra, "=")
		if dropped[key] != extra {
			return false, !redirectExtraUnjudged(fixture, dropped, extra)
		}
		delete(dropped, key) // The extra piece restores a dropped one.
	}
	for key := range dropped {
		if !slices.Contains(redirectOptionalKeys[fixture.Family], key) {
			return false, true
		}
	}
	return len(kept) > 0 || extra != "", true
}

// redirectExtraUnjudged reports an extra piece that is well formed and names a
// dropped key with a new value: whether it is eligible depends on the value rule.
// Every other extra piece is malformed, foreign or a repeat, and is ineligible.
func redirectExtraUnjudged(fixture redirectFixture, dropped map[string]string, extra string) bool {
	key, value, hasValue := strings.Cut(extra, "=")
	_, wasDropped := dropped[key]
	return hasValue && key != "" && value != "" && wasDropped && slices.Contains(fixtureKeys(fixture), key)
}

func fixtureKeys(fixture redirectFixture) []string {
	_, query, _ := strings.Cut(fixture.Location, "?")
	var keys []string
	for piece := range strings.SplitSeq(query, "&") {
		key, _, _ := strings.Cut(piece, "=")
		keys = append(keys, key)
	}
	return keys
}

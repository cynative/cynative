package auth

import (
	"math/bits"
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
// may append one more. Order never matters, and a query missing a required key
// is ineligible whatever the extra piece is. Without an extra piece, the query
// stays eligible exactly when every dropped key is optional. An extra piece that
// restores a dropped one exactly counts as not dropped. A malformed, repeated or
// foreign extra piece makes the query ineligible.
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

// addRedirectQuerySeeds adds every fixture in and out of order, drops every
// optional key of each family that has one, then drops, restores and appends
// pieces of the release-asset query. Archive fixtures have one piece, so their
// shuffled seeds are the identity.
func addRedirectQuerySeeds(f *testing.F, fixtures []redirectFixture) {
	f.Helper()

	release := -1
	for i, fixture := range fixtures {
		for _, perm := range []uint64{0, 1, 0x9e3779b97f4a7c15} {
			f.Add(uint8(i), perm, uint64(0), "")
		}
		if mask := optionalPieceMask(fixture); mask != 0 {
			f.Add(uint8(i), uint64(0), mask, "") // Drops every optional key.
		}
		if fixture.Family == "release-asset" {
			release = i
		}
	}
	_, query, _ := strings.Cut(fixtures[release].Location, "?")
	pieces := strings.Split(query, "&")
	optional := optionalPieceMask(fixtures[release])
	firstOptional := bits.TrailingZeros64(optional)
	sr := slices.IndexFunc(pieces, func(piece string) bool { return strings.HasPrefix(piece, "sr=") })
	rscd := slices.IndexFunc(pieces, func(piece string) bool { return strings.HasPrefix(piece, "rscd=") })
	seed := uint8(release)
	f.Add(
		seed,
		uint64(0),
		uint64(1),
		"",
	) // Drops sv, which is required.
	f.Add(seed, uint64(0), uint64(1), pieces[0]) // Restores the dropped sv.
	f.Add(
		seed,
		uint64(0),
		optional,
		pieces[firstOptional],
	) // Restores one optional key.
	f.Add(seed, uint64(0), uint64(1<<sr|1<<rscd), "rscd=attachment%3B+filename%3Dother.dat") // Still lacks sr.
	f.Add(seed, uint64(0), uint64(0), pieces[0])                                             // Repeats a key.
	for _, extra := range []string{"x", "=v", "k=", "unknown=v"} {                           // Malformed and foreign pieces.
		f.Add(seed, uint64(0), uint64(0), extra)
	}
}

// optionalPieceMask sets bit i when piece i of the fixture's query is optional.
func optionalPieceMask(fixture redirectFixture) uint64 {
	var mask uint64
	for i, key := range fixtureKeys(fixture) {
		if slices.Contains(redirectOptionalKeys[fixture.Family], key) {
			mask |= 1 << i
		}
	}

	return mask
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
// when the verdict depends on a value rule the oracle does not restate, or when
// extra holds a raw '&' and so is more than one piece.
func redirectQueryOracle(fixture redirectFixture, kept []string, dropped map[string]string, extra string) (bool, bool) {
	if strings.Contains(extra, "&") {
		return false, false
	}
	extraKey, _, _ := strings.Cut(extra, "=")
	for key := range dropped {
		if extra != "" && key == extraKey {
			continue // The extra piece supplies this key.
		}
		if !slices.Contains(redirectOptionalKeys[fixture.Family], key) {
			return false, true
		}
	}
	if extra != "" && dropped[extraKey] != extra {
		return false, !redirectExtraUnjudged(fixture, kept, dropped, extra)
	}

	return len(kept) > 0 || extra != "", true
}

// redirectExtraUnjudged reports an extra piece that is well formed and supplies
// a key the query lacks: a dropped key with a new value, or an optional key the
// capture never carried. Whether it is eligible depends on the value rule. Every
// other extra piece is malformed, foreign or a repeat, and is ineligible.
func redirectExtraUnjudged(fixture redirectFixture, kept []string, dropped map[string]string, extra string) bool {
	key, value, hasValue := strings.Cut(extra, "=")
	if !hasValue || key == "" || value == "" {
		return false
	}
	if _, wasDropped := dropped[key]; wasDropped {
		return true
	}
	present := slices.ContainsFunc(kept, func(piece string) bool { return strings.HasPrefix(piece, key+"=") })

	return !present && slices.Contains(redirectOptionalKeys[fixture.Family], key)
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

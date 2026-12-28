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

// redirectVerdict is the eligibility the oracle expects from one matcher. An
// undecided verdict depends on a value rule the oracle does not restate.
type redirectVerdict struct {
	eligible, decided bool
}

// FuzzGitHubRedirectQuery reorders a captured signing query, drops pieces and
// may append an extra of one or more '&'-separated pieces. Order never matters,
// and a query missing a required key is ineligible whatever the extra is. An
// extra piece that restores a dropped one exactly counts as not dropped, and a
// malformed, repeated or foreign extra piece makes the query ineligible. With no
// other extra piece, the query stays eligible exactly when every key still
// dropped is optional. An extra that fails raw-URL syntax makes the location
// ineligible even when the query verdict is undecided.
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
		wantQuery, wantLocation := redirectOracle(fixture, kept, dropped, extra)
		if extra != "" {
			kept = append(kept, extra)
		}
		got := strings.Join(kept, "&")
		if wantLocation.decided && entry.matchesLocation(prefix+"?"+got) != wantLocation.eligible {
			t.Fatalf("%s query %q: location eligibility != %t", fixture.Family, got, wantLocation.eligible)
		}
		if wantQuery.decided && entry.matchesQuery(got) != wantQuery.eligible {
			t.Fatalf("%s query %q: query eligibility != %t", fixture.Family, got, wantQuery.eligible)
		}
	})
}

// addRedirectQuerySeeds adds every fixture in and out of order, drops every
// optional key of each family that has one, then exercises drops, restores,
// multi-piece extras and raw-URL rejections across the release-asset and
// repo-tarball queries. Archive fixtures have one piece, so their shuffled
// seeds are the identity.
func addRedirectQuerySeeds(f *testing.F, fixtures []redirectFixture) {
	f.Helper()

	release := -1
	tarball := -1
	for i, fixture := range fixtures {
		for _, perm := range []uint64{0, 1, 0x9e3779b97f4a7c15} {
			f.Add(uint8(i), perm, uint64(0), "")
		}
		if mask := optionalPieceMask(fixture); mask != 0 {
			f.Add(uint8(i), uint64(0), mask, "") // Drops every optional key.
		}
		switch fixture.Family {
		case "release-asset":
			release = i
		case "repo-tarball":
			tarball = i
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
	f.Add(seed, uint64(0), uint64(1<<rscd), "rscd=attachment%ZZfile")                        // Invalid escape.
	f.Add(seed, uint64(0), uint64(1|1<<sr), pieces[0]+"&"+pieces[sr])                        // Multi-piece restore.
	f.Add(seed, uint64(0), uint64(0), pieces[0])                                             // Repeats a key.
	f.Add(seed, uint64(0), uint64(1<<sr), pieces[sr]+"&"+pieces[sr])                         // Repeats a restored key.
	for _, extra := range []string{"x", "=v", "k=", "unknown=v"} {                           // Malformed and foreign pieces.
		f.Add(seed, uint64(0), uint64(0), extra)
	}
	tarballSeed := uint8(tarball)
	f.Add(tarballSeed, uint64(0), uint64(0), "x=#") // Foreign key that also fails the raw-URL check.
	for _, extra := range []string{
		"x=1&y=2",     // Multi-piece extra still lacks required token.
		"token=&y=2",  // Empty value does not supply required token.
		"token=#",     // Fragment byte rejected by raw-URL check.
		"token=a|b",   // Non-RFC-3986 byte rejected by raw-URL check.
		"token=%0",    // Truncated percent-escape rejected by raw-URL check.
		"token=%aG",   // Non-hex percent-escape rejected by raw-URL check.
		"token=a&y=#", // Multi-piece extra rejected by raw-URL check.
	} {
		f.Add(tarballSeed, uint64(0), uint64(1), extra)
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

// redirectOracle returns the verdicts expected of matchesQuery and
// matchesLocation. They differ only when extra fails raw-URL syntax, which
// matchesLocation rejects and matchesQuery does not check.
func redirectOracle(
	fixture redirectFixture, kept []string, dropped map[string]string, extra string,
) (redirectVerdict, redirectVerdict) {
	query := redirectQueryVerdict(fixture, kept, dropped, extra)
	if !validRedirectRawQuery(extra) {
		return query, redirectVerdict{eligible: false, decided: true}
	}

	return query, query
}

// redirectQueryVerdict judges each piece of extra against the captured query. A
// malformed, repeated or foreign piece, or a required key that stays missing,
// decides the query is ineligible. Otherwise the verdict is undecided when some
// piece has a new value for a dropped key, or an optional key the capture lacks.
func redirectQueryVerdict(
	fixture redirectFixture, kept []string, dropped map[string]string, extra string,
) redirectVerdict {
	ineligible := redirectVerdict{eligible: false, decided: true}
	optional := redirectOptionalKeys[fixture.Family]
	present := make(map[string]bool)
	for _, piece := range kept {
		key, _, _ := strings.Cut(piece, "=")
		present[key] = true
	}
	restoresOnly := true
	if extra != "" {
		for piece := range strings.SplitSeq(extra, "&") {
			key, value, hasValue := strings.Cut(piece, "=")
			if !hasValue || key == "" || value == "" || present[key] {
				return ineligible
			}
			original, wasDropped := dropped[key]
			if !wasDropped && !slices.Contains(optional, key) {
				return ineligible
			}
			restoresOnly = restoresOnly && piece == original
			present[key] = true
		}
	}
	for key := range dropped {
		if !present[key] && !slices.Contains(optional, key) {
			return ineligible
		}
	}

	return redirectVerdict{eligible: restoresOnly, decided: restoresOnly}
}

// validRedirectRawQuery reports whether extra contains only raw URL bytes
// allowed in a redirect query: RFC 3986 bytes other than '#' and valid
// two-digit hex percent-escapes.
func validRedirectRawQuery(extra string) bool {
	const pctEscapeDigits = 2
	for i := 0; i < len(extra); i++ {
		if extra[i] == '%' {
			if i+pctEscapeDigits >= len(extra) || !isHexByte(extra[i+1]) || !isHexByte(extra[i+2]) {
				return false
			}
			i += pctEscapeDigits

			continue
		}
		if !isRedirectURLByte(extra[i]) {
			return false
		}
	}

	return true
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isRedirectURLByte(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}

	return strings.IndexByte(":/?[]@!$&'()*+,;=._~-", b) >= 0
}

func TestRedirectOracle(t *testing.T) {
	t.Parallel()

	fixtures := readRedirectFixtures(t)
	byFamily := make(map[string]redirectFixture, len(fixtures))
	for _, fixture := range fixtures {
		byFamily[fixture.Family] = fixture
	}
	release := byFamily["release-asset"]
	_, releaseQuery, _ := strings.Cut(release.Location, "?")
	releasePieces := strings.Split(releaseQuery, "&")
	sr := slices.IndexFunc(releasePieces, func(piece string) bool { return strings.HasPrefix(piece, "sr=") })
	rscd := slices.IndexFunc(releasePieces, func(piece string) bool { return strings.HasPrefix(piece, "rscd=") })

	eligible := redirectVerdict{eligible: true, decided: true}
	ineligible := redirectVerdict{eligible: false, decided: true}
	undecided := redirectVerdict{eligible: false, decided: false}
	cases := map[string]struct {
		family       string
		drop         uint64
		extra        string
		wantQuery    redirectVerdict
		wantLocation redirectVerdict
	}{
		"dropped required key with multi-piece extra": {
			family: "repo-tarball", drop: 1, extra: "x=1&y=2", wantQuery: ineligible, wantLocation: ineligible,
		},
		"dropped required key with empty value in multi-piece extra": {
			family: "repo-tarball", drop: 1, extra: "token=&y=2", wantQuery: ineligible, wantLocation: ineligible,
		},
		"dropped required key with fragment byte": {
			family: "repo-tarball", drop: 1, extra: "token=#", wantQuery: undecided, wantLocation: ineligible,
		},
		"dropped required key with non-RFC-3986 byte": {
			family: "repo-tarball", drop: 1, extra: "token=a|b", wantQuery: undecided, wantLocation: ineligible,
		},
		"dropped required key with truncated escape": {
			family: "repo-tarball", drop: 1, extra: "token=%0", wantQuery: undecided, wantLocation: ineligible,
		},
		"dropped required key with non-hex escape": {
			family: "repo-tarball", drop: 1, extra: "token=%aG", wantQuery: undecided, wantLocation: ineligible,
		},
		"foreign key with fragment byte": {
			family: "repo-tarball", drop: 0, extra: "x=#", wantQuery: ineligible, wantLocation: ineligible,
		},
		"multi-piece extra with foreign key and fragment byte": {
			family: "repo-tarball", drop: 1, extra: "token=a&y=#", wantQuery: ineligible, wantLocation: ineligible,
		},
		"multi-piece extra supplying dropped required key and foreign key": {
			family: "repo-tarball", drop: 1, extra: "token=a&y=2", wantQuery: ineligible, wantLocation: ineligible,
		},
		"dropped required key with raw-URL-valid new value stays undecided": {
			family: "repo-tarball", drop: 1, extra: "token=OTHER", wantQuery: undecided, wantLocation: undecided,
		},
		"optional key with bad percent escape": {
			family: "release-asset", drop: 1 << rscd, extra: "rscd=attachment%ZZfile",
			wantQuery: undecided, wantLocation: ineligible,
		},
		"optional key with valid lowercase hex escape stays undecided": {
			family: "release-asset", drop: 1 << rscd, extra: "rscd=attachment%3b+filename%3Dfile.dat",
			wantQuery: undecided, wantLocation: undecided,
		},
		"multi-piece extra restoring two dropped required keys": {
			family: "release-asset", drop: 1 | 1<<sr, extra: releasePieces[0] + "&" + releasePieces[sr],
			wantQuery: eligible, wantLocation: eligible,
		},
		"multi-piece extra restoring one of two dropped required keys stays undecided": {
			family: "release-asset", drop: 1 | 1<<sr, extra: releasePieces[0] + "&sr=OTHER",
			wantQuery: undecided, wantLocation: undecided,
		},
		"multi-piece extra repeating a restored key": {
			family: "release-asset", drop: 1 << sr, extra: releasePieces[sr] + "&" + releasePieces[sr],
			wantQuery: ineligible, wantLocation: ineligible,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fixture := byFamily[tc.family]
			_, query, _ := strings.Cut(fixture.Location, "?")
			kept, dropped := splitRedirectPieces(strings.Split(query, "&"), tc.drop)
			gotQuery, gotLocation := redirectOracle(fixture, kept, dropped, tc.extra)
			if gotQuery != tc.wantQuery || gotLocation != tc.wantLocation {
				t.Fatalf(
					"redirectOracle = (%+v, %+v), want (%+v, %+v)",
					gotQuery,
					gotLocation,
					tc.wantQuery,
					tc.wantLocation,
				)
			}
		})
	}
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

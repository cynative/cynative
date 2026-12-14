package auth //nolint:testpackage // Exercises GitHub's internal cache and the provider's authorization lifecycle.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/cynative/cynative/internal/auth/authreq"
	"github.com/cynative/cynative/internal/auth/exposure"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
)

type redirectFixture struct {
	Family            string `json:"family"`
	Method            string `json:"method"`
	Status            int    `json:"status"`
	Template          string `json:"template"`
	RequestPath       string `json:"request_path"`
	Location          string `json:"location"`
	VendorSource      string `json:"vendor_source"`
	CaptureProvenance string `json:"capture_provenance"`
	SigningProvenance string `json:"signing_provenance"`
}

const redirectIssuerURL = "https://api.github.com"

func TestGitHub_EligibleRedirectHostGate(t *testing.T) {
	t.Parallel()
	fixtures := readRedirectFixtures(t)
	p := redirectProvider(t, fixtures, "", githubhardening.BaselineExposure())
	for family, admitted := range map[string]bool{"actions-artifact": false, "job-logs": false, "repo-tarball": true} {
		t.Run(family, func(t *testing.T) {
			t.Parallel()
			index := slices.IndexFunc(fixtures, func(f redirectFixture) bool { return f.Family == family })
			if index < 0 {
				t.Fatalf("missing %s fixture", family)
			}
			fixture := fixtures[index]
			ctx, req := authorizeRedirectFixture(t, p, fixture)
			if !EligibleRedirect(ctx, p.Name(), []Provider{p}, req, fixture.Status, fixture.Location) {
				t.Fatal("fixture redirect is ineligible")
			}
			host := actionView(t, http.MethodGet, fixture.Location).Hostname
			if got, err := p.AuthorizesHost(ctx, host, authreq.ProviderArgs{}); err != nil || got != admitted {
				t.Fatalf("host gate for %s = %t, %v, want %t", host, got, err, admitted)
			}
		})
	}
}

func TestGitHub_SignedRedirectEligibility(t *testing.T) {
	t.Parallel()

	fixtures := readRedirectFixtures(t)
	p := redirectProvider(t, fixtures, "", githubhardening.BaselineExposure())
	for _, fixture := range fixtures {
		t.Run(fixture.Family, func(t *testing.T) {
			t.Parallel()

			ctx, req := authorizeRedirectFixture(t, p, fixture)
			providers := []Provider{p}
			want := fixture.Method == http.MethodGet
			if got := EligibleRedirect(ctx, p.Name(), providers, req, fixture.Status, fixture.Location); got != want {
				t.Fatalf("eligibility = %v, want %v", got, want)
			}
			if !want {
				return
			}

			t.Run("port 443", func(t *testing.T) {
				t.Parallel()
				if !EligibleRedirect(ctx, p.Name(), providers, req, fixture.Status, withRedirectPort(fixture, "443")) {
					t.Fatal("explicit HTTPS port was denied")
				}
			})
			testRedirectURLMutations(ctx, t, p, req, fixture)
			testRedirectQueryMutations(ctx, t, p, req, fixture)
		})
	}
}

type redirectValueCase struct {
	name, key, value string
	want             bool
}

func TestGitHub_SignedRedirectValueBounds(t *testing.T) {
	t.Parallel()

	const disposition = "attachment%3B+filename%3Dparcel-kit_2.7.1_linux~amd64.tar.gz"
	const contentType = "text%2Fx_~+plain"
	release := []redirectValueCase{
		{"base64url JWT", "jwt", "AQ-_." + strings.Repeat("B", 240) + ".Aw", true},
		{"two JWT parts", "jwt", "A." + strings.Repeat("B", 240), false},
		{"padded JWT", "jwt", "AQ=." + strings.Repeat("B", 240) + ".Aw", false},
		{"JWT at lower bound", "jwt", "A." + strings.Repeat("B", 236) + ".C", true},
		{"JWT below lower bound", "jwt", "A." + strings.Repeat("B", 235) + ".C", false},
		{"JWT at upper bound", "jwt", "A." + strings.Repeat("B", 602) + ".C", true},
		{"JWT above upper bound", "jwt", "A." + strings.Repeat("B", 603) + ".C", false},
	}
	sas := slices.Concat(lowerBoundCases("sig", "A", 44), lowerBoundCases("se", "2", sasTimestampMin),
		lowerBoundCases("skt", "2", sasTimestampMin), lowerBoundCases("ske", "2", sasTimestampMin))
	release = slices.Concat(release, sas,
		redirectResponseValueCases("rscd", disposition, dispositionMin, 76),
		redirectResponseValueCases("response-content-disposition", disposition, dispositionMin, 80),
		redirectResponseValueCases("rsct", contentType, contentTypeMin, 52),
		redirectResponseValueCases("response-content-type", contentType, contentTypeMin, 52))
	blob := slices.Concat(sas, lowerBoundCases("st", "2", sasTimestampMin))
	cases := map[string][]redirectValueCase{
		"repo-tarball":  lowerBoundCases("token", "A", 24),
		"release-asset": release,
		"actions-artifact": slices.Concat(blob,
			redirectResponseValueCases("rscd", disposition, dispositionMin, 118),
			redirectResponseValueCases("rsct", contentType, contentTypeMin, 34)),
		"run-logs": slices.Concat(lowerBoundCases("filename", "a", 14), lowerBoundCases("signature", "a", 60)),
		"job-logs": slices.Concat(blob, redirectResponseValueCases("rsct", contentType, contentTypeMin, 24)),
	}

	fixtures := readRedirectFixtures(t)
	p := redirectProvider(t, fixtures, "", githubhardening.BaselineExposure())
	for _, fixture := range fixtures {
		for _, tc := range cases[fixture.Family] {
			t.Run(fixture.Family+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				ctx, req := authorizeRedirectFixture(t, p, fixture)
				prefix, query, _ := strings.Cut(fixture.Location, "?")
				pieces := strings.Split(query, "&")
				index := slices.IndexFunc(pieces, func(piece string) bool {
					return strings.HasPrefix(piece, tc.key+"=")
				})
				if index < 0 {
					t.Fatalf("fixture is missing %s", tc.key)
				}
				pieces[index] = tc.key + "=" + tc.value
				location := prefix + "?" + strings.Join(pieces, "&")
				if got := EligibleRedirect(
					ctx,
					p.Name(),
					[]Provider{p},
					req,
					fixture.Status,
					location,
				); got != tc.want {
					t.Fatalf("eligibility = %v, want %v", got, tc.want)
				}
			})
		}
	}
}

// Lower bounds in raw bytes for the SAS timestamps and response overrides.
const (
	sasTimestampMin = 20
	dispositionMin  = 12
	contentTypeMin  = 5
)

func redirectResponseValueCases(key, sample string, minBytes, maxBytes int) []redirectValueCase {
	atLimit := sample + strings.Repeat("x", maxBytes-len(sample))
	return append([]redirectValueCase{
		{key + " response value", key, sample, true},
		{key + " at upper bound", key, atLimit, true},
		{key + " above upper bound", key, atLimit + "x", false},
		{key + " invalid escape", key, strings.Replace(sample, "%", "%X", 1), false},
	}, lowerBoundCases(key, "x", minBytes)...)
}

// lowerBoundCases builds the shortest accepted value and one byte less from one repeated byte.
func lowerBoundCases(key, unit string, minBytes int) []redirectValueCase {
	return []redirectValueCase{
		{key + " at lower bound", key, strings.Repeat(unit, minBytes), true},
		{key + " below lower bound", key, strings.Repeat(unit, minBytes-1), false},
	}
}

func readRedirectFixtures(t testing.TB) []redirectFixture {
	t.Helper()

	raw, err := os.ReadFile("testdata/github_redirects.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []redirectFixture
	if decodeErr := json.Unmarshal(raw, &fixtures); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	for _, fixture := range fixtures {
		if fixture.VendorSource == "" || fixture.CaptureProvenance == "" {
			t.Fatalf("%s is missing evidence", fixture.Family)
		}
		if fixture.Family == "run-logs" && fixture.SigningProvenance == "" {
			t.Fatal("run-logs is missing signing provenance")
		}
	}
	return fixtures
}

func redirectProvider(
	t *testing.T, fixtures []redirectFixture, extraTemplate string, exp exposure.Exposure,
) *githubProvider {
	t.Helper()

	const operation = `{"get":{"x-github":{"category":"repos","subcategory":"contents"}}}`
	paths := map[string]json.RawMessage{"/user": json.RawMessage(operation)}
	for _, fixture := range fixtures {
		paths[fixture.Template] = json.RawMessage(operation)
	}
	if extraTemplate != "" {
		paths[extraTemplate] = json.RawMessage(`{"get":{"x-github":{"category":"checks","subcategory":"runs"}}}`)
	}
	raw, err := json.Marshal(paths)
	if err != nil {
		t.Fatal(err)
	}
	const documentPrefix = `{"components":{"parameters":{"ref":{"name":"ref","x-multi-segment":true}}},"paths":`
	document := documentPrefix + string(raw) + "}"
	p, _ := testGithubProvider(t, exp, func(context.Context) ([]byte, error) { return []byte(document), nil })
	return p
}

func authorizeRedirectFixture(
	t *testing.T,
	p *githubProvider,
	fixture redirectFixture,
) (context.Context, authreq.View) {
	t.Helper()

	ctx := WithRedirectCheck(t.Context())
	req := actionView(t, fixture.Method, redirectIssuerURL+fixture.RequestPath)
	if err := AuthorizeAction(ctx, p.Name(), req, []Provider{p}, nil); err != nil {
		t.Fatalf("authorize fixture: %v", err)
	}
	return ctx, req
}

func withRedirectPort(fixture redirectFixture, port string) string {
	authority, rest, _ := strings.Cut(strings.TrimPrefix(fixture.Location, "https://"), "/")
	return "https://" + authority + ":" + port + "/" + rest
}

func testRedirectURLMutations(
	ctx context.Context, t *testing.T, p *githubProvider, req authreq.View, fixture redirectFixture,
) {
	t.Helper()

	suffix := strings.TrimPrefix(fixture.Location, "https://")
	authority, rest, _ := strings.Cut(suffix, "/")
	cases := map[string]string{
		"relative":            "/" + rest,
		"opaque":              "https:" + suffix,
		"scheme":              "http://" + suffix,
		"host":                "https://other.example/" + rest,
		"cross-family host":   "https://fixtureaccount7.blob.core.windows.net/" + rest,
		"legacy host":         "https://objects.githubusercontent.com/" + rest,
		"authority suffix":    "https://" + authority + ".example/" + rest,
		"explicit empty port": withRedirectPort(fixture, ""),
		"wrong port":          withRedirectPort(fixture, "8443"),
		"userinfo":            "https://test@" + suffix,
		"unparseable host":    "https://[broken/" + rest,
		"fragment":            fixture.Location + "#detail",
		"empty fragment":      fixture.Location + "#",
		"non RFC 3986 byte":   fixture.Location + "|",
		"bad percent escape":  fixture.Location + "%R1",
	}
	if strings.Contains(authority, ".blob.core.windows.net") {
		delete(cases, "cross-family host")
		cases["wrong blob path"] = strings.Replace(fixture.Location, "/actions-results/", "/elsewhere/", 1)
		cases["encoded blob prefix"] = strings.Replace(fixture.Location, "/actions-results/", "/%61ctions-results/", 1)
		cases["short blob label"] = "https://ab.blob.core.windows.net/" + rest
		cases["long blob label"] = "https://" + strings.Repeat("a", 25) + ".blob.core.windows.net/" + rest
		cases["nested blob label"] = "https://one.two.blob.core.windows.net/" + rest
		cases["uppercase blob label"] = "https://Upper.blob.core.windows.net/" + rest
		cases["punctuation in blob label"] = "https://abc-abc.blob.core.windows.net/" + rest
	}
	for name, location := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if EligibleRedirect(ctx, p.Name(), []Provider{p}, req, fixture.Status, location) {
				t.Fatal("ineligible destination was accepted")
			}
		})
	}
}

func testRedirectQueryMutations(
	ctx context.Context, t *testing.T, p *githubProvider, req authreq.View, fixture redirectFixture,
) {
	t.Helper()

	prefix, query, _ := strings.Cut(fixture.Location, "?")
	pieces := strings.Split(query, "&")
	cases := map[string]string{
		"absent query":     prefix,
		"empty query":      prefix + "?",
		"empty key":        fixture.Location + "&=value",
		"bare key":         fixture.Location + "&key",
		"empty piece":      fixture.Location + "&",
		"unknown key":      fixture.Location + "&unknown=value",
		"encoded key":      prefix + "?%" + query,
		"repeated key":     fixture.Location + "&" + pieces[0],
		"empty value":      fixture.Location + "&extra=",
		"malformed escape": fixture.Location + "%0",
	}
	if fixture.Family == "job-logs" {
		cases["artifact-only key"] = fixture.Location + "&rscd=attachment%3B+filename%3Dparcel.txt"
	}
	if fixture.Family == "release-asset" {
		cases["blob-only key"] = fixture.Location + "&st=2041-02-02T02%3A02%3A03Z"
	}
	optional := map[string]bool{
		"rscd": true, "rsct": true, "st": true, "response-content-disposition": true, "response-content-type": true,
	}
	for i, piece := range pieces {
		key, value, _ := strings.Cut(piece, "=")
		remaining := strings.Join(append(append([]string{}, pieces[:i]...), pieces[i+1:]...), "&")
		if optional[key] {
			t.Run("optional "+key, func(t *testing.T) {
				t.Parallel()
				if !EligibleRedirect(ctx, p.Name(), []Provider{p}, req, fixture.Status, prefix+"?"+remaining) {
					t.Fatal("missing optional key made the redirect ineligible")
				}
			})
		} else {
			cases["missing "+key] = prefix + "?" + remaining
		}
		cases["wrong value "+key] = strings.Replace(fixture.Location, piece, key+"="+invalidRedirectValue(key), 1)
		cases["empty "+key] = strings.Replace(fixture.Location, piece, key+"=", 1)
		encodedKey := "%" + hex.EncodeToString([]byte{key[0]}) + key[1:]
		cases["encoded key "+key] = strings.Replace(fixture.Location, piece, encodedKey+"="+value, 1)
		cases["overlong value "+key] = strings.Replace(fixture.Location, piece, key+"="+strings.Repeat(value, 3), 1)
	}

	for name, location := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if EligibleRedirect(ctx, p.Name(), []Provider{p}, req, fixture.Status, location) {
				t.Fatal("ineligible signing query was accepted")
			}
		})
	}
}

func invalidRedirectValue(key string) string {
	switch key {
	case "sp":
		return "rw"
	case "sr":
		return "c"
	case "spr":
		return "http"
	case "sv", "skv":
		return "2000-2-3"
	case "sks":
		return "f"
	case "skoid", "sktid":
		return "z2345678-abcd-4def-8123-abcdef012345"
	default:
		return "~"
	}
}

func TestGitHub_SignedRedirectRequestProof(t *testing.T) {
	t.Parallel()

	fixtures := readRedirectFixtures(t)
	fixture := fixtures[0]
	base := githubhardening.BaselineExposure()
	p := redirectProvider(t, fixtures, "", base)
	ctx, req := authorizeRedirectFixture(t, p, fixture)
	providers := []Provider{p, &gitlabProvider{}}
	type proofCase struct {
		ctx      context.Context
		provider string
		req      authreq.View
		status   int
	}
	good := proofCase{ctx, p.Name(), req, fixture.Status}
	tests := map[string]func(*proofCase){
		"wrong issuer":      func(c *proofCase) { c.req.Hostname = "codeload.github.com" },
		"wrong wire method": func(c *proofCase) { c.req.Method = "get" },
		"options":           func(c *proofCase) { c.req.Method = http.MethodOptions },
		"wrong status":      func(c *proofCase) { c.status = http.StatusTemporaryRedirect },
		"wrong request port": func(c *proofCase) {
			c.req.Port = "444"
		},
		"wrong request path": func(c *proofCase) {
			c.req.EscapedPath += "/unrelated"
		},
		"missing check":    func(c *proofCase) { c.ctx = t.Context() },
		"missing approval": func(c *proofCase) { c.ctx = WithRedirectCheck(t.Context()) },
		"unknown provider": func(c *proofCase) { c.provider = "unknown" },
		"GitLab":           func(c *proofCase) { c.provider = "gitlab" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			tc := good
			change(&tc)
			if EligibleRedirect(tc.ctx, tc.provider, providers, tc.req, tc.status, fixture.Location) {
				t.Fatal("redirect was eligible without matching request proof")
			}
		})
	}

	t.Run("different provider instance", func(t *testing.T) {
		t.Parallel()

		other := redirectProvider(t, fixtures, "", base)
		if EligibleRedirect(ctx, other.Name(), []Provider{other}, req, fixture.Status, fixture.Location) {
			t.Fatal("a different GitHub provider accepted the proof")
		}
	})
	t.Run("options authorization", func(t *testing.T) {
		t.Parallel()

		options := fixture
		options.Method = http.MethodOptions
		optionCtx, optionReq := authorizeRedirectFixture(t, p, options)
		if EligibleRedirect(optionCtx, p.Name(), providers, optionReq, fixture.Status, fixture.Location) {
			t.Fatal("OPTIONS was eligible")
		}
		optionReq.Method = http.MethodGet
		if EligibleRedirect(optionCtx, p.Name(), providers, optionReq, fixture.Status, fixture.Location) {
			t.Fatal("OPTIONS authorization was accepted as GET proof")
		}
	})
	t.Run("unlisted operation", func(t *testing.T) {
		t.Parallel()

		other := fixture
		other.RequestPath = "/user"
		otherCtx, otherReq := authorizeRedirectFixture(t, p, other)
		if EligibleRedirect(otherCtx, p.Name(), providers, otherReq, fixture.Status, fixture.Location) {
			t.Fatal("unlisted operation was eligible")
		}
	})
	t.Run("denied pinned operation", func(t *testing.T) {
		t.Parallel()

		exp := exposure.MergeExposure(base, exposure.Exposure{"repos": exposure.LevelNone})
		denied := redirectProvider(t, fixtures, "", exp)
		deniedCtx := WithRedirectCheck(t.Context())
		deniedProviders := []Provider{denied}
		if err := AuthorizeAction(deniedCtx, denied.Name(), req, deniedProviders, nil); err == nil {
			t.Fatal("expected the configured ceiling to deny the request")
		}
		if EligibleRedirect(deniedCtx, denied.Name(), deniedProviders, req, fixture.Status, fixture.Location) {
			t.Fatal("denied request supplied redirect proof")
		}
	})
}

func TestGitHub_SignedRedirectTableSnapshot(t *testing.T) {
	t.Parallel()

	fixtures := readRedirectFixtures(t)
	fixture := fixtures[0]
	base := githubhardening.BaselineExposure()
	p := redirectProvider(t, fixtures, "", base)
	ctx, req := authorizeRedirectFixture(t, p, fixture)
	p.tables = nil // A lookup through the provider after authorization would panic.
	if !EligibleRedirect(ctx, p.Name(), []Provider{p}, req, fixture.Status, fixture.Location) {
		t.Fatal("the authorized table was not retained")
	}
}

func TestGitHub_SignedRedirectTiedRoute(t *testing.T) {
	t.Parallel()

	fixtures := readRedirectFixtures(t)
	fixture := fixtures[0]
	fixture.RequestPath += "/alternate"
	const tiedTemplate = "/repos/{owner}/{repo}/tarball/{tag}"
	for _, ceiling := range []exposure.Level{exposure.LevelNone, exposure.LevelRead} {
		t.Run(exposure.LevelName(ceiling), func(t *testing.T) {
			t.Parallel()

			exp := exposure.MergeExposure(githubhardening.BaselineExposure(), exposure.Exposure{"checks": ceiling})
			p := redirectProvider(t, fixtures, tiedTemplate, exp)
			ctx := WithRedirectCheck(t.Context())
			req := actionView(t, fixture.Method, redirectIssuerURL+fixture.RequestPath)
			providers := []Provider{p}
			err := AuthorizeAction(ctx, p.Name(), req, providers, nil)
			if (err != nil) != (ceiling == exposure.LevelNone) {
				t.Fatalf("authorize tied route at ceiling %s = %v", exposure.LevelName(ceiling), err)
			}
			if EligibleRedirect(ctx, p.Name(), providers, req, fixture.Status, fixture.Location) {
				t.Fatal("a tied route was eligible")
			}
		})
	}
}

func TestGitHub_IsSignedRedirectHost(t *testing.T) {
	t.Parallel()

	cases := map[string]bool{
		"codeload.github.com":                              true,
		"release-assets.githubusercontent.com":             true,
		"results-receiver.actions.githubusercontent.com":   true,
		"abc.blob.core.windows.net":                        true,
		strings.Repeat("c", 24) + ".blob.core.windows.net": true,
		"objects.githubusercontent.com":                    false,
		"api.github.com":                                   false,
		"blob.core.windows.net":                            false,
		"aa.blob.core.windows.net":                         false,
		"aaa.bb.blob.core.windows.net":                     false,
		"Aaa.blob.core.windows.net":                        false,
		"aaa.blob.core.windows.net.evil.test":              false,
		"codeload.github.com:443":                          false,
	}
	for host, want := range cases {
		t.Run(host, func(t *testing.T) {
			t.Parallel()

			if got := IsSignedRedirectHost(host); got != want {
				t.Fatalf("host matched = %v, want %v", got, want)
			}
		})
	}
}

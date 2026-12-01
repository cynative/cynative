package auth

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/cynative/cynative/internal/auth/authreq"
	githubhardening "github.com/cynative/cynative/internal/auth/github"
)

const (
	githubRedirectIssuer      = "api.github.com"
	githubReleaseRedirectHost = "release-assets.githubusercontent.com"
	githubResultsRedirectHost = "results-receiver.actions.githubusercontent.com"
	githubBlobRedirectFamily  = ".blob.core.windows.net"
	githubBlobRedirectPath    = "/actions-results/"
	githubReleaseSASVersion   = "2018-11-09"
	githubActionsSASVersion   = "2025-11-05"
	redirectSASContentType    = "rsct"
)

var _ RedirectDocumenter = (*githubProvider)(nil)

type githubRedirectProof struct {
	provider                        *githubProvider
	table                           *githubhardening.Table
	method, host, port, escapedPath string
}

type githubRedirectEntry struct {
	destination string
	rules       map[string]redirectValueRule
}

type redirectValueRule struct {
	matches  func(string) bool
	optional bool
}

//nolint:gochecknoglobals // Immutable redirect families and compiled signing rules.
var (
	githubBlobRedirectHost = regexp.MustCompile(`^[a-z0-9]{3,24}\.blob\.core\.windows\.net$`)
	// Exclude the raw fragment delimiter and require a two-digit hex escape for each percent byte.
	githubRedirectURL = regexp.MustCompile(`^(?:[A-Za-z0-9:/?\[\]@!$&'()*+,;=._~-]|%[0-9A-Fa-f]{2})+$`)

	githubArchiveRedirect = githubRedirectEntry{
		destination: githubCDNHost,
		rules: map[string]redirectValueRule{
			"token": requiredRedirectValue(`[A-Z0-9]{24,58}`), // 29 bytes observed, up to twice that length.
		},
	}
	githubSignedRedirects = map[string]githubRedirectEntry{
		"/repos/{owner}/{repo}/tarball/{ref}": githubArchiveRedirect,
		"/repos/{owner}/{repo}/zipball/{ref}": githubArchiveRedirect,
		"/repos/{owner}/{repo}/releases/assets/{asset_id}": {
			destination: githubReleaseRedirectHost,
			rules: githubSASRedirectRules(githubReleaseSASVersion, map[string]redirectValueRule{
				"jwt": releaseAssetJWTRule(),
				"rscd": optionalRedirectValue(
					redirectSASResponseValue + "{12,76}",
				), // 38 bytes observed.
				redirectSASContentType: optionalRedirectValue(
					redirectSASResponseValue + "{5,52}",
				), // 26 bytes observed.
				// The raw response overrides were 40 and 26 bytes, respectively.
				"response-content-disposition": optionalRedirectValue(redirectSASResponseValue + "{12,80}"),
				"response-content-type":        optionalRedirectValue(redirectSASResponseValue + "{5,52}"),
			}),
		},
		"/repos/{owner}/{repo}/actions/artifacts/{artifact_id}/{archive_format}": {
			destination: githubBlobRedirectFamily,
			rules: githubSASRedirectRules(githubActionsSASVersion, map[string]redirectValueRule{
				"st": optionalRedirectValue(redirectSASTimestamp),
				"rscd": optionalRedirectValue(
					redirectSASResponseValue + "{12,118}",
				), // 59 bytes observed.
				redirectSASContentType: optionalRedirectValue(
					redirectSASResponseValue + "{5,34}",
				), // 17 bytes observed.
			}),
		},
		"/repos/{owner}/{repo}/actions/runs/{run_id}/logs": {
			destination: githubResultsRedirectHost,
			rules: map[string]redirectValueRule{
				"filename":  requiredRedirectValue(`[a-z0-9._]{14,42}`), // 21 bytes observed.
				"signature": requiredRedirectValue(`[a-z0-9.]{60,150}`), // 75 bytes observed.
			},
		},
		"/repos/{owner}/{repo}/actions/jobs/{job_id}/logs": {
			destination: githubBlobRedirectFamily,
			rules: githubSASRedirectRules(githubActionsSASVersion, map[string]redirectValueRule{
				"st": optionalRedirectValue(redirectSASTimestamp),
				redirectSASContentType: optionalRedirectValue(
					redirectSASResponseValue + "{5,24}",
				), // 12 bytes observed.
			}),
		},
	}
)

// Timestamps carried 24 raw bytes in each capture, including the escaped colons.
const redirectSASTimestamp = `[A-Z0-9%\-]{20,48}`

const redirectSASGUID = `[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}`

// Response overrides admit unreserved RFC 3986 bytes, plus and validated escapes.
// Each bound counts raw bytes and uses twice the observed length as its maximum.
const redirectSASResponseValue = `[A-Za-z0-9._~%+\-]`

// EligibleRedirect checks a GitHub response against the table retained when the
// request passed authorization. The lookup does no I/O.
func (p *githubProvider) EligibleRedirect(ctx context.Context, req authreq.View, status int, location string) bool {
	if req.Hostname != githubRedirectIssuer || req.Method != http.MethodGet || status != http.StatusFound {
		return false
	}
	check, ok := ctx.Value(redirectCheckKey{}).(*redirectCheck)
	if !ok {
		return false
	}
	proof := check.github.Load()
	if proof == nil || proof.provider != p || proof.method != req.Method || proof.host != req.Hostname ||
		proof.port != req.Port || proof.escapedPath != req.EscapedPath {
		return false
	}
	_, templates := proof.table.LookupWithTemplates(req.Method, req.EscapedPath)
	if len(templates) != 1 {
		return false
	}
	entry, ok := githubSignedRedirects[templates[0]]
	return ok && entry.matchesLocation(location)
}

func (p *githubProvider) rememberRedirectTable(ctx context.Context, req authreq.View, table *githubhardening.Table) {
	if check, ok := ctx.Value(redirectCheckKey{}).(*redirectCheck); ok {
		check.github.Store(&githubRedirectProof{
			provider: p, table: table, method: req.Method, host: req.Hostname, port: req.Port,
			escapedPath: req.EscapedPath,
		})
	}
}

func (e githubRedirectEntry) matchesLocation(location string) bool {
	if !githubRedirectURL.MatchString(location) {
		return false
	}
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	if githubRedirectDestination(strings.TrimSuffix(u.Host, ":443")) != e.destination {
		return false
	}
	if e.destination == githubBlobRedirectFamily && !strings.HasPrefix(u.EscapedPath(), githubBlobRedirectPath) {
		return false
	}
	return e.matchesQuery(u.RawQuery)
}

func (e githubRedirectEntry) matchesQuery(query string) bool {
	seen := make(map[string]bool, len(e.rules))
	for piece := range strings.SplitSeq(query, "&") {
		key, value, ok := strings.Cut(piece, "=")
		if !ok || key == "" || value == "" || seen[key] {
			return false
		}
		rule, allowed := e.rules[key]
		if !allowed || !rule.matches(value) {
			return false
		}
		seen[key] = true
	}
	for key, rule := range e.rules {
		if !rule.optional && !seen[key] {
			return false
		}
	}
	return true
}

func githubRedirectDestination(host string) string {
	switch host {
	case githubCDNHost, githubReleaseRedirectHost, githubResultsRedirectHost:
		return host
	default:
		if githubBlobRedirectHost.MatchString(host) {
			return githubBlobRedirectFamily
		}
		return ""
	}
}

func githubSASRedirectRules(version string, extra map[string]redirectValueRule) map[string]redirectValueRule {
	rules := map[string]redirectValueRule{
		"sv":    requiredRedirectValue(regexp.QuoteMeta(version)),
		"sr":    requiredRedirectValue("b"),
		"sp":    requiredRedirectValue("r"),
		"spr":   requiredRedirectValue("https"),
		"sks":   requiredRedirectValue("b"),
		"se":    requiredRedirectValue(redirectSASTimestamp),
		"skt":   requiredRedirectValue(redirectSASTimestamp),
		"ske":   requiredRedirectValue(redirectSASTimestamp),
		"skoid": requiredRedirectValue(redirectSASGUID),
		"sktid": requiredRedirectValue(redirectSASGUID),
		"skv":   requiredRedirectValue(`[0-9]{4}-[0-9]{2}-[0-9]{2}`),
		"sig":   requiredRedirectValue(`[A-Za-z0-9%]{44,96}`), // 46 to 48 bytes observed on GET.
	}
	maps.Copy(rules, extra)
	return rules
}

func requiredRedirectValue(pattern string) redirectValueRule {
	return redirectValueRule{matches: regexp.MustCompile("^(?:" + pattern + ")$").MatchString}
}

func optionalRedirectValue(pattern string) redirectValueRule {
	rule := requiredRedirectValue(pattern)
	rule.optional = true
	return rule
}

func releaseAssetJWTRule() redirectValueRule {
	// The capture used 303 raw bytes. The upper bound leaves room for twice that length.
	const minBytes, maxBytes = 240, 606
	parts := regexp.MustCompile(`^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2}$`)
	return redirectValueRule{matches: func(value string) bool {
		return len(value) >= minBytes && len(value) <= maxBytes && parts.MatchString(value)
	}}
}

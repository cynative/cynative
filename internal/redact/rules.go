package redact

import (
	"regexp"
	"slices"
	"strings"
)

// placeholder renders a type-labeled redaction marker.
func placeholder(label string) string { return "[REDACTED:" + label + "]" }

// A keyword check avoids running each expression over every string leaf.
type rule struct {
	keywords []string
	re       *regexp.Regexp
	repl     string
}

const pemPattern = `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`

//nolint:gochecknoglobals // Immutable compiled token rules.
var tokens = []rule{
	{
		keywords: []string{"PRIVATE KEY"},
		re:       regexp.MustCompile(pemPattern),
		repl:     placeholder("pem-private-key"),
	},
	// Base64-encoded PEM block (kubeconfig client-key-data, k8s secret data, …):
	// "LS0tLS1CRUdJTi" is the base64 of the "-----BEGIN " marker, a stable,
	// low-false-positive prefix, so a base64'd private key is caught whatever
	// the surrounding key name, which the keyword-based field rules cannot see.
	// The trailing group consumes newline-wrapped continuation lines so a base64
	// block split at 64 columns is redacted whole, not just its first line.
	{
		keywords: []string{"LS0tLS1CRUdJTi"},
		// YAML folds a plain scalar's line breaks to spaces. A long
		// continuation is still key data in either representation.
		re:   regexp.MustCompile(`LS0tLS1CRUdJTi[A-Za-z0-9+/=]+(?:[ \t\r\n]+[A-Za-z0-9+/=]{32,})*`),
		repl: placeholder("base64-pem"),
	},
	// JWT: signature segment optional so a payload-truncated token is still redacted.
	{
		keywords: []string{"eyJ"},
		re:       regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?`),
		repl:     placeholder("jwt"),
	},
	{
		keywords: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re:       regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})`),
		repl:     placeholder("github-token"),
	},
	{
		keywords: []string{"glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glagent-", "gloas-"},
		re:       regexp.MustCompile(`gl(?:pat|dt|rt|cbt|ptt|agent|oas)-[A-Za-z0-9_-]{20,}`),
		repl:     placeholder("gitlab-token"),
	},
	{
		keywords: []string{"ABSK"},
		re:       regexp.MustCompile(`ABSK[A-Za-z0-9+/=_-]{32,}`),
		repl:     placeholder("bedrock-api-key"),
	},
	{
		keywords: []string{"xox", "xapp-"},
		re:       regexp.MustCompile(`(?:xox[baprse]-|xapp-)[A-Za-z0-9-]{10,}`),
		repl:     placeholder("slack-token"),
	},
	{
		keywords: []string{"AIza"},
		re:       regexp.MustCompile(`AIza[A-Za-z0-9_-]{35}`),
		repl:     placeholder("google-api-key"),
	},
	{
		keywords: []string{"ya29."},
		re:       regexp.MustCompile(`ya29\.[A-Za-z0-9_-]{20,}`),
		repl:     placeholder("google-oauth-token"),
	},
	{
		keywords: []string{"AKIA", "ASIA", "AROA", "AIDA"},
		re:       regexp.MustCompile(`(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}`),
		repl:     placeholder("aws-access-key-id"),
	},
	// OpenAI / Anthropic API keys echoed in provider error prose (a bare
	// token, not a credential-named field). High precision: \b-anchored so
	// "risk-" is never matched; the distinctive sk-ant-/sk-proj-/sk-svcacct-
	// prefixes allow -/_ in the body, while a bare sk- requires 20+ alphanumerics.
	{
		keywords: []string{"sk-"},
		re: regexp.MustCompile(
			`\bsk-(?:ant-[A-Za-z0-9_-]{20,}|proj-[A-Za-z0-9_-]{20,}|svcacct-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})`,
		),
		repl: placeholder("llm-api-key"),
	},
}

// gated reports whether the rule has a matching keyword or needs no prefilter.
func gated(s string, keywords []string) bool {
	return len(keywords) == 0 || slices.ContainsFunc(keywords, func(k string) bool { return strings.Contains(s, k) })
}

// A token can occur outside string leaves, for example in an XML element
// name or a YAML anchor. Check the rendering once without editing its syntax.
func hasToken(text string) bool {
	return slices.ContainsFunc(tokens, func(r rule) bool {
		return gated(text, r.keywords) && r.re.MatchString(text)
	})
}

// The token suffix is restricted in structured data. NextToken and
// nextPageToken are pagination cursors. A workload flag can be more general.
const (
	suffix     = `auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|secret|password|passwd|passphrase|secret[_-]?access[_-]?key|session[_-]?token|api[_-]?key|private[_-]?key`
	keyEnd     = `[\w.-]*(?:` + suffix + `)|(?:[a-z0-9]+_)+token|token`
	flagArg    = `--[\w-]*(?:token|password|passwd|passphrase|secret|api[-_]?key|secret[-_]?access[-_]?key|private[-_]?key|bearer)`
	fieldMask  = "[REDACTED:credential-field]"
	headerMask = "[REDACTED:header]"
	unparsed   = "[REDACTED:unparsed]"
)

var (
	cursor     = regexp.MustCompile(`(?i)^(?:next|(?:next[-_]?)?(?:continuation|page))[-_]?token$`)
	keyPattern = regexp.MustCompile(`(?i)^(?:` + keyEnd + `)$`)
	flag       = regexp.MustCompile(`(?i)^` + flagArg + `$`)
)

func credential(name string) bool {
	_, header := IsCredentialHeader(strings.TrimSpace(name))
	return header || keyPattern.MatchString(name) && !cursor.MatchString(name)
}

func pairName(key, name string) bool {
	return (strings.EqualFold(key, "name") || strings.EqualFold(key, "key")) && credential(strings.TrimSpace(name))
}

// credentialHeaderNames are the credential headers, in canonical form. The
// request-side reject in internal/auth refuses them and RedactHeader masks them.
//
//nolint:gochecknoglobals // immutable credential-name list.
var credentialHeaderNames = []string{
	"Authorization",
	"Proxy-Authorization",
	"X-Http-Authorization", // Rails authorization fallback (X-HTTP_AUTHORIZATION / X_HTTP_AUTHORIZATION).
	"X-Ms-Authorization-Auxiliary",
	"Private-Token",
	"Job-Token",
	"Deploy-Token",                 // GitLab package/registry deploy-token credential.
	"X-Gitlab-Static-Object-Token", // GitLab private archive/blob static-object credential.
	"Cookie",                       // e.g. GitLab's _gitlab_session, a documented API session credential.
	"Set-Cookie",
	"X-Amz-Security-Token",
}

// CredentialHeaders returns a copy of the credential header names in canonical form.
func CredentialHeaders() []string {
	return slices.Clone(credentialHeaderNames)
}

// IsCredentialHeader returns name's canonical form if it is a credential header, folding case and
// '_' to '-' as Rack-style backends do.
func IsCredentialHeader(name string) (string, bool) {
	name = strings.ReplaceAll(name, "_", "-")
	for _, h := range credentialHeaderNames {
		if strings.EqualFold(name, h) {
			return h, true
		}
	}

	return "", false
}

// Only labels emitted by the detector are safe to preserve. A marker-like
// prefix is not evidence that the rest of the field has been scrubbed.
func knownMask(v string) bool {
	return v == fieldMask || v == headerMask || slices.ContainsFunc(tokens, func(r rule) bool { return v == r.repl })
}

// CredentialParams lists query names that can supply connector credentials.
// The response filter and request-side check share this list.
func CredentialParams() []string {
	return []string{"private_token", "access_token", "job_token", "feed_token", "rss_token"}
}

// IsCredentialParam matches a decoded query key, including a Rack array or
// nested parameter such as private_token[] or access_token[name].
func IsCredentialParam(key string) bool {
	base, _, _ := strings.Cut(key, "[")
	return slices.ContainsFunc(CredentialParams(), func(name string) bool { return strings.EqualFold(base, name) })
}

package redact

import (
	"regexp"
	"slices"
	"strings"
)

// placeholder renders a type-labeled redaction marker.
func placeholder(label string) string { return "[REDACTED:" + label + "]" }

type rule struct {
	prefix string
	re     *regexp.Regexp
	repl   string
}

func token(label, pattern string) rule {
	re := regexp.MustCompile(pattern)
	prefix, _ := re.LiteralPrefix()
	return rule{prefix: prefix, re: re, repl: placeholder(label)}
}

const (
	// A PEM comment can quote an END line.
	pemPattern = `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?i:Comment):[^\r\n]*|.)*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)`
	base64Gap  = `(?:[ \t\r\n]|\\+[rnt])+`
	base64Char = `(?:[A-Za-z0-9+/=]|\\+/)`
)

//nolint:gochecknoglobals // Immutable compiled token rules.
var tokens = []rule{
	token("pem-private-key", pemPattern),
	// Folded lines and literal whitespace escapes can separate base64 chunks.
	// Include short final quanta without consuming ordinary lines like "OK".
	token("base64-pem", `LS0tLS1CRUdJTi`+base64Char+`+(?:`+base64Gap+base64Char+`{8,})*`+
		`(?:`+base64Gap+base64Char+`{3}(?:=|`+base64Char+`\z))?`),
	// Include JWTs truncated before the signature.
	token("jwt", `eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?`),
	token("github-token", `(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})`),
	token("gitlab-token", `gl(?:pat|dt|rt|cbt|ptt|agent|oas)-[A-Za-z0-9_-]{20,}`),
	token("bedrock-api-key", `ABSK[A-Za-z0-9+/=_-]{32,}`),
	token("slack-token", `(?:xox[baprse]-|xapp-)[A-Za-z0-9-]{10,}`),
	token("google-api-key", `AIza[A-Za-z0-9_-]{35}`),
	token("google-oauth-token", `ya29\.[A-Za-z0-9_-]{20,}`),
	token("aws-access-key-id", `(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}`),
	// The boundary keeps words like "risk-" intact, but hides sk- from LiteralPrefix.
	{
		prefix: "sk-",
		re:     regexp.MustCompile(`\bsk-(?:(?:ant-|proj-|svcacct-)[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})`),
		repl:   placeholder("llm-api-key"),
	},
}

// A token can occur outside string leaves, for example in an XML element
// name or a YAML anchor. Check the rendering once without editing its syntax.
func hasToken(text string) bool {
	return slices.ContainsFunc(tokens, func(r rule) bool {
		return strings.Contains(text, r.prefix) && r.re.MatchString(text)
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
	_, header := IsCredentialHeader(name)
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
	name = strings.ReplaceAll(strings.TrimSpace(name), "_", "-")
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

# Credential redaction

Cynative needs to show a model enough of a response to inspect a resource,
follow a page or diagnose an error. A useful test checks what survives as
well as what disappears. For example, a script should be able to use
`nextPageToken` to read page two without seeing a password from page one.

[Architecture](architecture.md#credential-redaction) describes the shared
parser and the limits on work. [Response handling](../mcp.md#reading-redacted-responses)
explains how a caller can recover from an omitted document. The
[original proposal](https://github.com/cynative/cynative/blob/ce4a8488a72a8bb543776b81ca8666d210159f99/docs/project/redaction-design.md)
records the alternatives and historical test matrix for #512.

## Policy and ownership

The Go standard library decodes JSON and XML. The YAML and shell parsers
read syntax without evaluating expressions. Cynative owns the sensitivity
rules and a small set of recognizable token patterns. A token detector
alone cannot tell a low-entropy password from a cursor. The filter runs
locally, without repository configuration, finding logs or remote checks.

| Input | Behavior to preserve |
| --- | --- |
| Credential header | Recognize case variants, surrounding whitespace and underscores. Mask every credential value, including repeated fields. Keep unrelated values such as `Content-Type`. |
| JSON header list | Read request `key` or HAR `name` in either order with `value`. Mask ambiguous entries. |
| Environment, config or workflow | Mask literal credentials. Keep resource identifiers, secret references and workflow permissions. Withhold documents containing YAML aliases or merges. |
| Shell command | Mask the complete sensitive argument, including adjacent quoted and unquoted parts of a curl header. Keep public arguments. An ambiguous command can be withheld. |
| Malformed or cut declared document | Withhold the unit. A missing field can change the meaning of an earlier value. |
| Free text | Check known token shapes, assignments, links and embedded documents. Treat all remaining text as potentially sensitive. |

## URLs and redirects

Userinfo is removed through the last `@` in the authority. This covers
literal URLs, decoded JSON strings and one percent wrapper, including
encoders that leave slashes literal. An inner `%252F` or `%2523` is data
in that wrapper. A port followed by an encoded path and an address can be
indistinguishable from a password containing a delimiter. The filter
withholds ambiguous wrapped authorities and malformed HTTP credentials in
a JSON `url` field. It also masks a literal bracketed address such as
`[//user:password@host/path]` inside a query, even if the field is named
`cursor`. An encoded bracket inside an opaque cursor does not start an
address. The filter cannot infer arbitrary encoders or split strings.

A registered signed host loses its following query or fragment, including
an opaque value with an unfamiliar key. A nested escape scan for older
signed links only helps identify the host or a wrapped query delimiter.
It never sets userinfo boundaries. An ordinary cursor stays readable if the
host name occurs only in a path segment, or the only `?` precedes the name.

A whole URL can contain tabs or line breaks that a URL reader ignores.
In prose the signed-link scan stops at raw ASCII spaces, control bytes,
double quotes and angle brackets. Other rules can still mask later tokens.
A nonbreaking space or U+2028/U+2029 can instead cause the next word to be
masked. These trade-offs apply to model text, script previews and audit
text. Keep URLs in separate fields whenever possible.

The HTTP client never follows redirects automatically. It replaces the
server's reason phrase with the standard status text and discards malformed
MIME fields in error messages. It drops `Location` trailers. A normal
`Location` omits userinfo, query and fragment. Never guess a missing value.

* The CLI can return `cynative-location:<nonce>:<index>:<host>`. The
  hostname omits the port. The newest 64 entries retain the exact URL and
  connector for the run. A follow-up checks the entire handle and applies
  the normal gates, including the port check, to the stored destination.
* MCP markers belong to a single invocation. The client receives up to
  eight eligible URLs in the final **Signed download URLs** section,
  outside the audit record and the script result. Treat these as credentials.
* When Go's HTTP/2 frame tracing is enabled, the guarded request transport
  selects HTTP/1 to keep the original path and response headers out of that
  trace. External clients and SDK debug traces can still contain sensitive data.

## Logging and verification

`requestView` requires the original and sanitized method and destination
to agree. The interactive preview omits bodies and values and withholds
query keys containing an encoded equals sign. A script preview can hide
code near a mask. Trailing whitespace can be invisible. On marked lines
a literal escape can look like a displayed control character.

Run `make check` to exercise the parsers, loopback HTTP, JavaScript,
recording model, MCP replies, CLI approvals and audit files. Include a
public sibling in each new regression. The [threat model](threat-model.md)
covers independent strings, arbitrary prose and reasoning replay.

The connector checker reads raw audit lines, including partial lines, and
decoded JSON strings. It checks supplied fixture values, percent and form
encodings, recognizable tokens and simple fields. It also checks the
authorization, lookup and canary evidence independently. It does not parse
shell commands or YAML. A match withholds the entire upload copy. Raw logs
stay private.

For live fixtures, set `CYNATIVE_E2E_FIXTURE_SECRET` to the synthetic value
planted in the fixture. The checker cannot infer unknown values from an
ambient profile. The local proxy smoke test supplies a known response even
with no named credentials. It checks that public data and the mask reach
the answer and that the original value stays out of the answer, stderr
and audit file. Live provider runs are separate from this local test.

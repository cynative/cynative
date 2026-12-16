# Architecture

A single static Go binary runs the research CLI or a local MCP server over stdio.

## Components

- **CLI** runs interactive research, a single task with `-p`, or the stdio MCP command.
- **MCP server** publishes only `http_request`, `code_execution`, and
  `api_reference`. Each process has one active tool slot. Every admitted script
  gets a fresh sandbox. [MCP operator guide](../mcp.md)
- **Agent loop** - drives the model, bounded by iteration and token limits.
- **Tools** - `http_request`, `code_execution`, `verify_findings`,
  `api_reference`. The last reads public vendor metadata for aws, github,
  gitlab, gcp and azure, and the target cluster's own OpenAPI documents,
  with the connector's credentials, for the Kubernetes connectors; no
  approval prompt, and not reachable from `code_execution`.
- **Action gate** - resolves each call to its required IAM actions and
  authorizes against the configured policy before credentials are attached.
  Fails closed.
- **Network layer** - pins each request host to its mapped service and
  region and, on a direct route (no proxy configured, or a `NO_PROXY`
  match), verifies the resolved IP before connect; when the operator's proxy
  policy selects a proxy, it connects only to that proxy.
- **JS sandbox** - runs model-written scripts with no network, filesystem
  or package access. Only exposed tools are reachable.
- **Connectors** - AWS, GCP, Azure, Kubernetes, GitHub, GitLab. Use the
  credentials already in the shell, no credential store.
- **Audit log** - append-only JSONL, fail-closed.

## Flow

Model decides: answer, or call a tool. Every call crosses the action
gate - denials return an error to the model and the loop continues.
Allowed calls go through the network layer to the provider, get logged,
and the result feeds back in. Repeat until the model answers or a bound
trips (`max_iterations`, `max_total_tokens`, `max_consecutive_failures`).

`code_execution` runs many calls inside one iteration. `verify_findings`
and sub-agents nest their own loops under the same gate and budget.

## Credential redaction

The CLI sanitizes tasks and stdin before adding the piped-input fence. The
transport sanitizes headers before connector diagnostics and reads the body
once for both HTTP output formats. The sandbox sanitizes each console
argument before joining them and counts the original bytes against its
capture limit. API reference answers and errors are sanitized before they
leave the tool. The model and audit boundaries also filter their inputs.

The direct HTTP formatter keeps the decoded body separate from the status
line and headers. It displays sanitized trailers with a `Trailer-` prefix
so HTTP chunk lengths stay out of the document. At the model boundary,
`toolcall.RedactMessage` filters tool output and piped input inside their
respective fences, then escapes the closing delimiters again. This keeps
the model from losing a workflow to an XML parse of the host's wrapper.

`internal/redact` chooses a parser from the media type or the content. GitHub
raw files can contain source or YAML even when the media type ends in
`raw+json`. The transport repairs invalid UTF-8 in plain text and withholds
structured responses that need repair. This keeps a Kubernetes lookup from
using altered metadata under the original document hash.
JSON, XML and YAML use `encoding/json`, `encoding/xml` and
`go.yaml.in/yaml/v3`. The redactor inspects decoded string values, including
up to four levels of embedded documents. It retains JSON member order,
duplicate members and numeric spelling. A credential name can follow its
value. In an object with duplicate names, any sensitive name protects every
string value in that pair. Pagination cursors and secret references remain
usable. In workflow YAML, the reader keeps `permissions.id-token` access
levels and standalone references to secrets and step outputs in `env`,
`with` and `secrets`. A credential field with a literal or a fallback
expression is masked.

The CLI and MCP mask URL credentials through the last `@` in the authority,
including in a URL encoded once. A literal `[//user:password@host/path]`
triggers masking even inside a cursor. An encoded bracket in an opaque
cursor does not start a new address.

For registered signed download hosts, the filter removes the query and
fragment even when the hostname uses a Unicode spelling. A matching path
segment or a hostname after the only `?` leaves the cursor intact. A JSON
string containing a signed URL and escaped whitespace can lose its entire
query and the text following it.

The [CLI redirect handle](../connectors/github.md#host-pinning) omits the
port from its display. A follow-up checks the original destination, including
its port. [MCP download redirects](../mcp.md#download-redirects) expose the
exact signed URLs to the client in the final reply.

In workflow commands, a complete reference such as
`--password='${{ secrets.DB_PASSWORD }}'` stays readable. GitHub evaluates
the reference before shell quoting. A shell variable such as `$PASSWORD`
can also survive on its own or in double quotes. Single quotes make that
shell variable literal. A value that mixes a reference with literal text
is masked as a whole.

Modified strings can have different escaping. Rewritten YAML and XML can
lose comments and formatting. Inputs with YAML aliases or merges are
withheld because the original scalar could disclose the same credential.
Cynative also withholds a document when masking would collapse distinct
YAML keys into one or change an XML namespace URI.
For shell command arguments, `mvdan.cc/sh/v3/syntax` identifies words without
running a shell. An ambiguous command with a credential flag is replaced
with `[REDACTED:opaque-shell-command]`. A changed rendering must be stable on
one verification pass or the redactor withholds it. A final check for
recognizable tokens also covers metadata such as XML names and YAML anchors.

When a guide containing fenced examples fails to parse as a single YAML
or XML document, the text fallback can inspect the examples separately.
A credential label immediately before a Markdown fence masks the whole
example. Subsequent examples are still processed independently.
An explicitly declared document must still parse in its stated format.

For Kubernetes `api_reference` the transport checks every node in the
OpenAPI document, even below `components.schemas` where the Kubernetes
scanner stops counting elements. A redaction refusal ends that lookup
before distillation. It does not trigger the retry for a stale hash.
See [response handling](../mcp.md#reading-redacted-responses) for recovery.

The connector tests check the output independently of the Go parsers.
For a live fixture, set `CYNATIVE_E2E_FIXTURE_SECRET` to the synthetic
value planted in it. The checker cannot infer credentials from an ambient
profile. See the [threat model](threat-model.md#weaknesses-countered) for
the limits of redaction.

## MCP process boundary

The MCP client chooses which calls to send and supplies the arguments. The
server owns connector policy, credential attachment, redaction, and audit.
Every chat using the process shares its connector identities and ceilings,
including custom write ceilings, and can receive connector data and signed
download URLs. Audit attributes calls to the process. The client can use
returned URLs outside the server.

The stdio adapter owns the peer's input and output. It pumps input before
config loading and discovery and queues protocol replies independently of
writes. Application streams and inherited child output go into a drained
diagnostic pipe. Runtime crash output goes to the null device. The supervisor
publishes startup after SDK session binding and drains the active call,
downstream work and audit before closing the session and draining its writer.

Egress uses a process work gate for HTTP, credential adapters and detached
workers. An audit append blocks new send commits until it settles. A failure
closes the gate and cancels the process root. Committed work can still finish
remotely. SDK credential refreshes have independent HTTP deadlines, and
external helpers can run opaque work during their invocation. Native Sobek
work can retain the shared slot after the script timeout. Memory exhaustion
can end the process for every chat.

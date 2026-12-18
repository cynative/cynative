# Cynative over MCP

`cynative mcp` serves three connector tools to a local Model Context Protocol
client over stdin and stdout. It uses the same connector configuration as the
research CLI. The client supplies the model and runs the conversation, so the
server needs no Cynative LLM provider or API key.

## Install and connect

Install the [Cynative binary](../README.md#installation) and put it on the
client's PATH, or replace `cynative` below with its absolute path. Configure
[connector credentials](connectors/) in the environment and files visible to the
server process. The default config is `~/.cynative/config.yaml`. To use a
different file, launch `cynative mcp --config /absolute/path/config.yaml`.

**Your MCP client controls which calls are sent. Cynative enforces connector policy on every request.**

### Claude Code

```sh
claude mcp add --transport stdio --env CYNATIVE_AUDIT_PATH=/absolute/path/claude-audit.log cynative -- cynative mcp
```

Check the connection with `claude mcp get cynative` or `/mcp`. [Claude Code MCP setup](https://code.claude.com/docs/en/mcp)

### Codex CLI

```sh
codex mcp add cynative --env CYNATIVE_AUDIT_PATH=/absolute/path/codex-audit.log -- cynative mcp
```

The entry goes in the Codex MCP configuration. Use `codex mcp list` to view it
and `/mcp` to check the running connection. [Codex MCP setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

### Antigravity

Open MCP Servers, choose Manage MCP Servers, then View raw config. Add the
`cynative` entry to the existing `mcpServers` object in `mcp_config.json`.
Antigravity CLI can also manage the connection through `/mcp`. [Antigravity MCP setup](https://antigravity.google/docs/mcp)

```json
{
  "mcpServers": {
    "cynative": {
      "command": "cynative",
      "args": ["mcp"],
      "env": {
        "CYNATIVE_AUDIT_PATH": "/absolute/path/antigravity-audit.log"
      }
    }
  }
}
```

Each client decides which tool descriptions and server instructions reach its
model, which calls need approval, and how much of a result it shows. If the
client asks you to approve a `code_execution` call, that approval covers the
whole script, including its inner requests. Every inner request still goes
through the connector gate.

## Tools

| Tool | Use |
|---|---|
| `http_request` | Send a guarded HTTPS request through a detected connector. Supply `auth_provider` and omit credential headers and parameters. |
| `code_execution` | Run JavaScript in a fresh sandbox. The script can call `http_request` and return output with `console.log`. |
| `api_reference` | Look up a connector's operation, request shape, or supported versions. Use the returned reference to prepare a separate gated request. |

For example, ask the client to look up GitHub's `repos/get` operation, or use
`http_request` with these arguments for a repository you can read.

```json
{"auth_provider":"github","method":"GET","url":"https://api.github.com/repos/OWNER/REPO"}
```

A `code_execution` call takes a `code` string. A script can read a small set of
repositories and print only the fields needed for the task.

```javascript
const results = await Promise.all(["repo-a", "repo-b"].map(async (repo) => {
  const response = await http_request({
    auth_provider: "github",
    method: "GET",
    url: "https://api.github.com/repos/OWNER/" + repo
  });
  return { repo, status: response.status };
}));
console.log(JSON.stringify(results));
```

Every script starts with fresh state, including `globalThis`. The sandbox only
has the supplied tools and has no independent shell, network, filesystem, or
package access. Native JavaScript engine operations can run past the script
deadline and hold the active call slot. A script can also exhaust process
memory and end the server for every chat that shares it.

Only one tool call can be active per process. If the client gets
`cynative mcp: busy, retry shortly`, it can retry using a fresh request ID after
the active call finishes. Keep request IDs unique for the session. Reusing an
ID while it is active or its reply is queued can close the connection. A
`notifications/cancelled` notification stops the named pending call and
suppresses its reply. An admitted call still gets a result audit record, subject
to audit settlement.

## Credentials and returned data

The server process is the credential boundary. Every chat that uses the same
process shares its connector identities, configured access ceilings, including
any custom write ceilings, and process-wide audit identity. The client can
read the results and use the connector inventory described in server
instructions. Configure separate server processes when chats need different
identities, ceilings, or access to returned data. Use least-privileged
credentials and see each [connector's guide](connectors/) for its default policy.

Discovery runs before initialization is answered. It can use configured
credentials to probe identities and access ceilings. Later requests can
trigger token refreshes, catalog reads, or cluster bootstrap. Public
`api_reference` lookups read vendor metadata. Kubernetes lookups can resolve a
cluster, fetch its configured ClusterRole, and read its OpenAPI and version
metadata through the connector. Pass `--verbose` to include skipped connectors
and a fixed event for each completed outer or child call. The event carries
the tool, outcome, reason code, and HTTP status when available.

MCP refuses AWS profiles that select `credential_process`, including through
a source profile, and Google executable ADC sources. AWS and EKS honor a
custom CA bundle from `AWS_CA_BUNDLE` or the selected profile's `ca_bundle` for
their own control calls, as the research CLI does. MCP reads the bundle once,
caps it at 1 MiB and skips the connector when it cannot be read or parsed. The
bundle does not reach the guarded transport or the container credential
endpoint. MCP can use `gh` and
`glab` for eligible credentials. The `glab` command has a 30-second timeout.
Cynative can stop waiting for the `gh` credential lookup, which runs without
a cancellation context. Azure's developer credential chain can invoke its
configured helpers as well. Cynative accounts for each opaque helper invocation
until it returns. It cannot count or cancel each network action inside a
helper. AWS SDK refreshes can continue beyond the caller's cancellation, under
their own transport deadlines. Work committed before a shutdown or audit
latch can still finish remotely.

### Reading redacted responses

Check `resp.truncated` before parsing `resp.body` in a script. A cut JSON,
XML or YAML response can lose the field that identifies a credential.
Cynative withholds such documents, including documents that outgrow the
limit during redaction. Ordinary text can still return a clipped prefix.

For a repeatable read, use `reason` to decide what to change.

- With `cut`, request a smaller page or raise `max_response_body_size`
  within the [limits](#limits).
- With `parse`, Cynative could not safely process the document. Check
  the format or request a smaller set of fields.

If the complete response object exceeds the sandbox redaction limits,
the promise rejects with `tool already ran. Result withheld during redaction.
Check the outcome before retrying.` The script may have no HTTP status
even though the server received the request. Before repeating a write,
check the corresponding audit record for a status and read the current
resource state to confirm whether the change took effect.

Direct HTTP output reports the same reasons next to its truncation notice.
It displays the decoded body without chunk sizes and labels sanitized
trailers with a `Trailer-` prefix, for example `Trailer-X-Report`.
A complete response can contain redaction markers in individual values.
Preserve those markers when handling the result. See the
[threat model](project/threat-model.md) for the limits of detection.

Kubernetes `api_reference` lookups have an additional constraint. The
redactor inspects the entire OpenAPI document, including the contents of
`components.schemas`, before the reference reader can skip those schemas.
A document under the 10 MiB read limit can still exceed 262,144 nodes.
In that case the lookup reports that the metadata could not be processed
safely and leaves the cache unchanged. Increasing the response byte limit
or selecting another operation from the same group and version still reads
the same document. Use documentation for that cluster version or retry
when the served document changes.

### Download redirects

Eligible signed redirects appear as a
`cynative-location:<nonce>:<index>:<host>` placeholder in tool output. The outer
MCP reply includes the exact URLs under **Signed download URLs**. A script can
follow its placeholder within the same call through `http_request`. That
request still passes every gate and may be denied. For a follow-up using the
placeholder, the `mcp/1` audit records a child `http_request` with scheme
`other`, host `unrecognized`, and an empty path. Its result carries the
outcome and reason, the route if selected, and HTTP status, response size,
and truncation when available.
Verbose output reports the tool, outcome, reason, and status when available.
The client can fetch the exact URL with its own tools outside Cynative's
audit. Treat the exact URLs as sensitive returned data.

Cynative strips query and fragment data from other `Location` values before
returning them. Signed URLs are subject to the operation and destination checks
and the per-call bounds listed below.

## Limits

| Area | Limit |
|---|---|
| MCP revisions | `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`. |
| MCP input | 1 MiB per newline-delimited frame, 16 frames and 4 MiB buffered, 64 pending requests. A malformed frame or exceeded wire buffer limit ends the process. |
| MCP output | 16 frames and 24 MiB queued, including a write in progress. |
| MCP request rate | 16 requests per second, burst of 32. Excess tool requests get busy. Other excess requests get a JSON-RPC rate error. |
| Downstream work | 32 work units per second, burst of 64, and 16 detached worker slots per process. A round trip, extra connection acquisition, or eligible opaque credential invocation costs a unit. A send inside an opaque invocation has its own unit when routed through Cynative. SDK cache hits can avoid work. A worker keeps its detached slot until the worker exits. |
| `http_request` | 20-second default timeout, range 1 to 60 seconds. Response body limit defaults to 32 KiB and can be up to 10 MiB. |
| `code_execution` | 120-second default timeout, range 1 to 600 seconds. The configured `sandbox_max_concurrency` defaults to 16, range 1 to 64. Pending calls are capped at the greater of 64 and that setting. Argument conversion permits 4,096 nodes or enumerated candidates, depth 32, and 64 KiB per argument. Console and host diagnostics each cap output at 32 KiB plus a truncation marker. |
| Signed downloads | At most 8 exact URLs per outer call, each at most 4,096 bytes. |
| AWS refresh | Each HTTP request has a 20-second timeout. A caller waits up to 10 seconds for credential retrieval. Fast IMDS uses a 250 ms dial timeout, a 500 ms header timeout, and a 1-second HTTP timeout. |
| Google ADC | 1 MiB credential file cap. Metadata probe timeout 500 ms, per-request timeout 2 seconds, body cap 64 KiB, refresh deadline 5 seconds, and 30-second early token refresh. The file-backed refresh HTTP client uses 15 seconds for headers and 30 seconds overall. |
| GitLab helper | `glab` has a 30-second command timeout and 5 seconds to settle pending I/O after exit or cancellation. stdout and stderr caps are 64 KiB and 8 KiB. |
| Public metadata | GitHub and GitLab OpenAPI fetches cap reads at 16 MiB. AWS metadata is capped at 256 MiB, with a 32 MiB cap per archive entry. Azure catalogs allow 64 MiB per read. GCP Discovery caps the directory at 8 MiB and 2,048 entries, and catalog documents at 16 MiB each with at most 16 fetches in flight. GCP reference documents and IAM data cap reads at 32 MiB, and tokeninfo at 1 MiB. |
| Azure reference | 120-second lookup deadline, 160 MiB lookup download budget, and at most 8 concurrent downloads. Its Git listing allows 256 MiB, archive inflation 128 MiB, and individual archive entries 1 MiB. |
| Kubernetes metadata | 120-second targeted lookup deadline. OpenAPI directory reads allow 2 MiB and 20 seconds, documents 10 MiB and 60 seconds, and version reads 64 KiB and 10 seconds. ClusterRole bodies allow 1 MiB. Shared cluster bootstrap times out after 35 seconds and lazy cloud initialization after 90 seconds. |
| Caches | Connector metadata uses the shared disk cache with a 24-hour default TTL. Each MCP bootstrap cache keeps up to 128 successful entries. The Kubernetes reference cache holds up to 16 entries and 16 MiB total, with an 8 MiB entry limit. |
| Diagnostics | stderr queues up to 64 fixed event lines and drops overflow. The final stop line has its own slot, so a full queue cannot drop it. The server reserves up to 100 ms to flush diagnostics at exit. stdout carries protocol only. |

## Audit and shutdown

Audit is on by default. Each admitted tool call has attempt and result
records with projected arguments marked `"projection":"mcp/1"`. The actor is `mcp`. Session and run IDs
identify the server process, and Cynative assigns a fresh call ID independent
of the wire ID. `delegated` means that the client sent a guarded call or the
call was inside a delegated script. It carries neither a person's approval
nor a chat identity. `api_reference` uses `ungated` for public metadata and
`unprompted` for targeted metadata. Audited script and targeted lookup
children carry their parent's call ID on both records.

The projection records the tool and outcome, a recognized connector, and the
fixed names of any supplied connector argument blocks. HTTP requests record the
method, scheme, lowercased ASCII host, optional numeric port, path, header
count, and whether a body was supplied. The path goes through the MCP text
redactor and is limited to 512 bytes on a UTF-8 boundary with a truncation flag.
Host-written lookup reads also record the fixed `Accept` header name. An
unparseable request records only the projection version and `malformed: true`.

An `http_request` or `lookup_read` result can include `operations`, the names
matched by the action gate. A policy denial can have matches even when no
request was sent. A classification miss or a refusal before classification
leaves the list absent. Attempts and the research CLI keep their existing
format. The `operation` argument to `api_reference` is never copied into this list.

| Connector | Source and example |
| --- | --- |
| AWS | Smithy model directory and operation, such as `s3:GetObject`. One operation can require several IAM permissions. |
| Azure | Lowercase catalog permission, such as `microsoft.compute/virtualmachines/read`. |
| GCP | Discovery method ID, such as `compute.instances.list`. |
| GitHub and GitLab | Method and route template, such as `GET:/repos/{owner}/{repo}` or `GET:/api/v4/projects/{id}`. HEAD and OPTIONS use the GET route. GitHub download hosts use `download`. |
| Kubernetes, EKS, GKE and AKS | Verb and a literal group and resource from the configured ClusterRole, such as `list:core/pods`, or a fixed discovery pattern such as `get:/openapi*`. Unrecognized targets and wildcard-only matches use `resource` or `nonresource` after the verb. An unknown verb becomes `other`. |

Tied matches appear once each in lexical order. The list retains the first 16
distinct names of up to 256 ASCII bytes each. If a name exceeds these limits,
contains unsupported characters or triggers redaction, `operations_truncated`
is true. If every name was omitted, only that flag appears alongside the
usual result fields.

Each result is a compact JSON object inside the audit record's `result` string.
It carries a reason code and, when there is an HTTP response, the status,
bounded response body byte count before rendering, and truncation flag. HTTP
results carry the egress route when selected. A script result carries its
progress count and whether the script ended before completion. The reason
codes are `ok`, `gate_denied`, `refused`, `http_error`, `transport_error`,
`cancelled`, `script_error`, `script_incomplete`, `audit_error`, and `error`.

The MCP audit and stderr omit URL queries, fragments, and userinfo, request
bodies, header values and caller-supplied header names, script source,
`api_reference` service, model, and operation, and upstream or result text.
A value deliberately placed in a host or path segment can appear in the
audit. The hostname is normalized and the path passes through the MCP
redactor. The connector audit checker can validate projected records and
their parent links. Its read and canary assertions require the research
CLI's evidence.

stderr carries fixed connector, connector warning, lifecycle, audit, and verbose call events.
The server drains SDK, Go logger, and child-process output to discard it,
including with `--verbose`. A config or proxy setting that cannot be loaded
prints `config failed` or `egress failed` without the cause. For connector
and configuration details, run `cynative doctor` with the same `--config`.

Discovery, startup probes, credential refresh, and bootstrap outside a
targeted lookup do not have per-call records. Busy calls, SDK-level errors,
wire breaches, and calls cancelled before admission likewise have no call
records. A failed append can leave results incomplete for work that already
committed. If audit cannot open, the server does not start serving.

Use a distinct `CYNATIVE_AUDIT_PATH` for **every concurrent writer**, including
each MCP process and each research CLI process. The supported audit guarantee
requires this setup. Concurrent rotation can lose records in a file shared
by multiple writers ([#483](https://github.com/cynative/cynative/issues/483)).
The default path is `~/.cynative/audit.log`. The MCP writer keeps up to 10
rotated backups, subject to the configured retention window. To disable
recording, set `audit.enabled: false` in config or
`CYNATIVE_AUDIT_ENABLED=false` in the environment.

Clean stdin EOF or a handled interrupt or termination signal exits with
status 0 after shutdown. Read errors, short or failed stdout writes, audit
failures, wire violations, and shutdown deadline expiry exit with status 1.
The server stops admitting calls, cancels the root context, waits for active
and detached work, closes the audit sink, and gives the session close and
then the stdout writer up to 250 ms each. A session that does not close in
that time exits with status 1. Audit open and each append have 5-second
deadlines. The audit closer waits up to 40 seconds for held records. The 50-second shutdown
deadline starts at the trigger and runs independently of startup, blocked
pipes, and cleanup. If an open audit sink has not finished closing when
the deadline expires, the server attempts to report `audit incomplete` on
stderr. Any other expiry without an earlier failure reports
`shutdown deadline exceeded`. Runtime crash output is discarded so a stalled
diagnostic pipe cannot trap the crashing process.

# Architecture

A single static Go binary runs the research CLI or a local MCP server over stdio.

## Components

- **CLI** runs interactive research, a single task with `-p`, or the stdio MCP command.
- **MCP server** publishes only `http_request`, `code_execution`,
  `api_reference` and `list_connectors`. The last shows what discovery
  found and exists only here. Each process admits two calls, or one if
  `sandbox_max_concurrency` is 1. Every admitted script runs in a fresh
  worker process. [MCP operator guide](../mcp.md)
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

### Credential redaction

The CLI and MCP server use `internal/redact` to mask credentials in HTTP
responses before scripts see them. The same filter checks audit records and
text sent to the model. It preserves fields such as pagination cursors but can
[withhold incomplete documents](../mcp.md#reading-redacted-responses). See the
[threat model](threat-model.md#weaknesses-countered) for detection limits.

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
diagnostic pipe. Runtime crash output goes to the null device. The SDK
session starts before discovery, so the client gets the tool list at once.
Calls wait until discovery supplies the tools that run them. The supervisor
counts discovery as part of startup. It drains startup, active calls,
downstream work and audit before closing the session and draining its writer.

Egress uses a process work gate for HTTP, credential adapters and detached
workers. An audit append blocks new send commits until it settles. A failure
closes the gate and cancels the process root. Committed work can still finish
remotely. SDK credential refreshes have independent HTTP deadlines, and
the credential helper runner limits time, caps stdout and stderr, and reaps
the process group or Windows job before releasing its charge.

Each MCP script uses the same executable in worker mode. The worker starts
before configuration or connector discovery, receives no operator environment
and executes one script. A private length-prefixed protocol carries the
program, available tool names, numbered requests and redacted replies.
Only the server invokes connectors or writes audit records. The parent owns
the hard deadline and cancels outstanding calls if the worker exits. It
waits for call settlement and reaps the process before releasing the slot.
CLI and MCP audit writers lock a persistent sibling of the log around
appends, rotation and retention. Each lock wait has a five-second limit.
Both writers keep up to 10 backup generations on rotation. Backups stay
plain by default. A final dot or space can make the active log and its lock
resolve differently on Windows, so both writers reject those names. Each
log reserves its lock and timestamped backup names, including compression
files. When a directory lists a different spelling, retention verifies
that the configured name resolves to the same file before grouping it
with the other backups.
A lock on a backup name indicates another writer's history and stops
maintenance before rotation. An extensionless log and its `.gz` sibling
would produce overlapping backup names. Both use the same startup lock.
When the uppercase stem has an ASCII equivalent, its lowercase spelling
gives the lock name `<stem>.lock.lock`. Other pairs share the directory's
`.unicode.lock.lock` during startup because case conversion can give
different results for canonically equivalent filenames. Startup checks
the other log and its lock directly as well as scanning for alternate
spellings and backups unique to that log.
A legacy backup with a single `.gz` suffix is ambiguous without a claim
or active records. The two lock waits share one five-second deadline.
After a successful probe, the writer marks the log's own path lock with
one byte while holding both locks. A failed probe can leave an empty
path lock without reserving the backups. Neither lock is unlinked.

MCP checks pending open and append deadlines against the work gate's
clock before starting the claim write and at the writer's other failure
checks. A delayed timer callback cannot extend the deadline. A filesystem
claim write already underway can still finish late and reserve the names
even when startup fails. The research CLI has only the lock acquisition
limit.

Every append probes the final byte of a nonempty log under its path lock.
If an earlier append stopped before the line feed, the writer rotates the
entire file before starting a new record. The backup retains the unfinished
bytes and any complete records. Failure to read the byte or to isolate the
file fails the append.

With `audit.compress` enabled, rotation reserves a `.gz.part` file and an
empty `.gz.job` file. The writer keeps both open with the plain backup
while it compresses outside the lock. A peer pruning that generation
marks the job with one byte under the lock before removing the partial
file, job and plain backup in that order. On Windows a pruned file can
remain visible until the last handle closes. If an alternate spelling
lookup or a later prune gets an access denial, the writer queries the
native status of the exact name listed in the open directory. It ignores
the denial only if deletion is pending or the name has disappeared.
A prune also confirms a missing file this way.

On reacquiring the lock, the compressor reads the mark through its original
handle. The mark survives removal of the name and belongs to that job even
if a clock change lets a later writer reuse the name. The compressor checks
file identities before publishing. A peer may have stopped after removing
the partial file. A missing plain backup with the original partial file
still in place cannot result from pruning and fails the write.

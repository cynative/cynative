# Runtime invariants

Use the section for the code you are changing alongside the [architecture](architecture.md)
and [threat model](threat-model.md).

## Agent and tools

### Research loop

- Keep mutable run data on `runState` in [loop.go](../../internal/agent/loop.go). Concurrent runs
  and their `task` sub-runs share one `*Agent`. Exercise `TestRun_ConcurrentRunsShareNoMutableState`
  under the race detector.
- For a new per-run stop without an answer, return through `haltOr` and update both `stopNotice`
  in [agent.go](../../internal/agent/agent.go) and `subagentStop` in [task.go](../../internal/agent/task.go).
  Test both parent and child behavior. A missed mapping can change the CLI exit code
  from 2 (`ErrNoAnswer`) to 1 while other tests pass.
  Interrupts, budget exhaustion and audit failures must propagate out of sub-runs.
- Keep `write_todos`, `task` and `verify_findings` with the loop in `internal/agent`. They use
  private run state and perform no credentialed I/O. Deny an unparseable verifier verdict.

### Adding an I/O tool

1. Implement the tool in `internal/tools` and enforce its own gates. A script or MCP client can
   call a primitive without the CLI approval wrapper. Implement `schema.StructuredRunner` for
   parsed script results.
2. In [toolset.go](../../internal/cli/toolset.go), add script-callable tools to `primitives` in
   `buildRawToolSet`. Keep standalone tools such as `api_reference` outside that list.
   `buildToolSet` wraps guarded top-level CLI calls for approval. The MCP client handles approval.
3. Follow [httptool.go](../../internal/tools/httptool.go). When a nil Go error accompanies a
   failure message, call `audit.MarkFailed(ctx)`. Call `audit.MarkProgress(ctx)` on useful work.
   HTTP status 400 and above counts as failure. The sandbox forwards both counts to the loop
   for `max_consecutive_failures`. The transport also calls `audit.MarkAnswered` for a 403, 404,
   409 or 410 from the provider, because that can be the finding. The loop leaves those out of
   the streak, and they never reset it. A tool call that only gets answers the run already had
   counts as one failure. The request itself is the key, so editing a script does not hide a
   repeat. A 403 with `Retry-After` or `X-RateLimit-Remaining: 0` is a rate limit and counts.
   Audit records and MCP replies still report every one as a failure. Never mark an answer for
   a request refused before dispatch.
4. Preserve [toolcall.Invoke](../../internal/toolcall/invoke.go) audit ordering and result
   fencing. When the Go error is nil, only host-authored constants with no external text
   may bypass `toolcall.WrapUntrusted`.
5. Update the [MCP projection](../../internal/mcpserver/auditprojection.go) or the tool will be
   recorded as `unrecognized`. Check CLI, script and MCP behavior separately.

### Sandbox lifecycle

Keep the [sandbox limits and teardown order](threat-model.md#weaknesses-countered) intact.
Reserve a pending entry before argument conversion, forbid reentry, and release the entry on
conversion failure or before applying a postback. Count every tool call attempt before any
other admission check and never refund one. Build tool and parse errors with `newError`, whose
own data properties run no script setters. A run that passed the limit must return
`ErrInnerCallLimit` and leave its output unchanged. `toolcall.Invoke` puts the fixed note before
the fence, after redaction and logging, and model-bound redaction must keep it out of the parser.
Recovery hints follow the same rule. Mark a condition with `audit.MarkHint` only where host code
detects it, never from a message, a property or a script value, and give it a fixed message in
[hints.go](../../internal/toolcall/hints.go). `code_execution` installs a new recorder for each
script and reports it only for a run that returned an error. The MCP worker sends its conditions
on the last frame. The server refuses undefined ones and those only it can see, and drops them
all if the worker then fails. State what the host saw and leave the cause of the failure open.
Use only facts the script can already see. A hint that told a body cut by redaction from one that
arrived too long would reveal its original size.
Never put script, provider or request text in a hint.
Bound console and host diagnostics separately.
Cancel workers before closing `s.done` and joining them. Recheck cancellation after acquiring
a slot. Keep the watchdog armed through result inspection, join it before `ClearInterrupt` and
allow no script-driven conversion afterward. Native Sobek work can outlast a CLI interrupt.

MCP runs each script in a fresh [worker process](../../internal/scriptworker/runner.go) without
the operator environment. Keep frames bounded and allow only named tools. The parent owns
authorization, credentials, I/O, audit, response redaction and the hard deadline. On Windows,
pass a restricted [private job handle](../../internal/scriptworker/limit_windows_shell.go).
The worker verifies the limits, joins the job and closes its handle before reading the
first frame. The parent handles memory notifications independently of the worker.
Cancel and drain outstanding calls and reap the worker before releasing the slot.
The worker starts from the program file on disk, which an update can replace under a running
server. When a worker fails, compare that file with the one recorded at startup and report a
change. Never refuse to start a worker over it, because a compatible update still works.
See [worker limits](../mcp.md#limits).

## Authorization

### Adding connectors or providers

- For a connector, add a [connector guide](../connectors/) and entries in both
  [connectorDocs](../../internal/auth/connector_docs_test.go) and
  [connectorArgsKeys](../../internal/auth/connector_args_test.go). Neither table reads the
  registry. Match the `transport.RequestArgs` JSON tag `<name>_auth` exactly, or use an empty
  entry for a connector with no per-call block. Review MCP's connector and argument projection.
- Change paired defaults together. Mirror `internal/config` in `internal/auth/defaults.go` for
  AWS, GCP and Azure and in `internal/auth/k8sgate.go` for Kubernetes.
  [defaults_internal_test.go](../../internal/auth/defaults_internal_test.go) checks all four.
- On every Bifrost update inspect upstream `ChatCompletion` for new and excluded providers.
  A previously excluded provider can gain chat support silently. For chat providers update
  [CanonicalEnvKeyLookup](../../internal/llm/providers.go) and [provider docs](../providers/).
  For exclusions update `nonChatProviders` and `TestChatProviders_ExcludedSet`. Run
  `go test -count=1 ./internal/llm` to check the provider roster and documentation.

### Request authority

Follow [transport.do](../../internal/transport/transport.go). Require HTTPS, reject caller
`Host` headers and disable automatic redirects. Run [auth.AdmitHost](../../internal/auth/authority.go)
on the original hostname before folding case or trimming. Use the same rule for configured GitLab
and Kubernetes hosts. Reject non-ASCII names and zoned IPs. A percent sign alone can be an
escaped character. Detect zones with `netip.ParseAddr` and a nonempty `Zone()`. See the
[host tests](../../internal/auth/authority_internal_test.go) for both error sentinels.

`authreq.NewView` lowercases the admitted host once. `AuthorizeHost` sees a hostname and the dial
guard sees an IP. Each action gate must therefore bind the port with `authorizeRequestPort`
before `Inject`. An empty expected port denies. Pin 443 for cloud APIs, GitHub and managed
Kubernetes. Use the configured port for GitLab and the kubeconfig port for Kubernetes.
Derive the displayed Kubernetes identity and admitted authority from the same server parse.

### Path classification

Backends route encoded separators differently. Account for every applicable
[path reading](../../internal/auth/authreq/path.go), including trailing-slash variants.
The wire reading splits on literal slashes without decoding. The decoded reading splits
after decoding. Test the backend-specific behavior when changing path handling.

- **AWS** authorizes the union of operations across `PathReadings`.
- **GCP** requires agreement on one method. Cloud Storage JSON endpoints (`isStorageJSONHost`
  and `www.googleapis.com`) use `WireReadings` for Storage. Deny XML bucket hosts with
  `ErrStorageXMLHost`.
- **Kubernetes** uses the decoded path for both routing and RBAC.
- **Azure** uses the decoded path only after `nonCanonicalPath` rejects encoded slashes and
  empty, `.` and `..` segments.
- **GitHub** matches the escaped path. If it matches and ends in exactly one slash, check the
  trimmed form too. Enforce the ceilings of every top-ranked match across both forms.
  Multi-segment parameters can appear anywhere. Download hosts only allow GET and HEAD.
- **GitLab** splits the escaped path on literal slashes, then decodes each segment. The last
  segment matches with or without its `.format` suffix, so `projects.json` and `trace.jsonl`
  both classify. A group with no `/` inside, as in NuGet's `Packages()`, is literal text and not
  an optional part of the path. A segment with several labels matches only when single quotes set
  each one apart, as in `Packages(Id='{package_name}',Version='{package_version}')`.
  A template with a `variables` segment, or one that ends in `variables` plus a
  suffix, is forced to `ci-variables`. A request that fits such a template is always classified
  as `ci-variables`, even when another template is a closer match.
  GitLab and the GitHub API both reject raw and encoded dot segments, including ones with
  semicolon parameters, via `authreq.HasDotSegment`.

Reserve `authreq.UnmatchedRequestError` for a true metadata miss. This includes AWS with zero
matches and no unsupported-protocol candidate, GitHub or GitLab table misses, and GCP with
zero survivors. Ambiguity, policy denials, missing permissions and metadata failures must
never trigger the `auth.ExplainUnmatched` hint.

Record each match via [authreq.RecordOperation](../../internal/auth/authreq/operations.go) before
applying policy. Use catalog identifiers, templates or fixed labels only. Never copy request text,
object names or the caller's `api_reference` operation. MCP projects these matches on
`http_request` and `lookup_read` results even for policy denials. Keep the limits and grammar in
[audit](../../internal/audit/context.go) and the [parser](../../test/lib/connector_audit/engine.py) aligned.

## Routing and data

### Egress

- Call `auth.NewEgress(os.LookupEnv)` only in `newProcessDeps`. Egress owns all proxy
  variable reads and routing decisions. Startup rejects HTTPS proxies and control characters
  in `no_proxy`. Scrub proxy credentials from errors and status messages with `Egress.Scrub`.
- Use [Egress.ConfigureTransport](../../internal/auth/egress_route.go) for guarded transports
  and `configureTransport` within `auth`. Direct connections retain the IP guard. Proxied
  connections clear it and dial only the proxy's canonical authority. SDKs and reusable clients
  use `Egress.proxyForRequest` on their own transports.
  See [proxy behavior](../proxy.md) and run `sh test/proxy.smoke.test.sh` for
  routing or CLI audit `route` changes.

### Credentials and redaction

- Never read a default config or credential file from a relative base directory.
  [Config loading](../../internal/config/config.go) refuses a missing or relative home and
  a relative `APPDATA` for every command that uses credentials. An SDK that joins its default path to an unset variable needs its
  own check, like the ones in [explicit.go](../../internal/auth/explicit.go).
- Keep credential headers in [credentialHeaderNames](../../internal/redact/rules.go).
  Use `redact.CredentialHeaders` and `redact.IsCredentialHeader` for request rejection, GitLab
  lookups, response masking and audit sanitization. Use `redact.IsCredentialParam` on decoded
  query names, including Rack bracket suffixes.
- Check transport success and error paths, sandbox results before JavaScript, CLI approval
  previews, model calls, Bifrost logs, audit records and doctor output. Preserve the
  [document limits](../../internal/redact/contract_test.go) and the rules for
  [withholding incomplete responses](../mcp.md#reading-redacted-responses).
- Replay `schema.ReasoningBlock` unchanged only to the issuing backend. Keep reasoning out of
  display, logs and audit. Retain `llm.NewRedactingChatModel` and `llm.WithLogRedactor`.
- For MCP, verify the SDK-selected AWS profile and effective CA path before reading the bundle
  once. Only then may the charged metadata client probe the region for `defaults_mode=auto`.
- Keep [MCP credential helpers](../../internal/auth/credhelper/run.go) separate from CLI resolution.
  Bound time and output, and hold the work charge until reaping. A recognized signed-out exit
  allows the Azure chain to continue. Cancellation, timeout and output limits must stop it.

### API metadata

- `api_reference` alone implements `UngatedIO` among the CLI I/O tools. Keep it out of
  `code_execution`, redact the arguments and never record approval. Public vendor metadata
  uses no credentials and the decision `ungated`.
- For Kubernetes with a target block, use `auth.TargetDocumenter` and record `unprompted`.
  The [metadata reader](../../internal/tools/apireference_target.go) uses connector credentials.
  Require the lookup's `Admit` check before sending each read through `transport.Client`.
  Give each `lookup_read` its own failure and route recorders.
- Preserve `auth.BootstrapObserver` on the detached cache leader. Only actual resolution and
  ClusterRole calls emit `lookup_bootstrap` pairs. Propagate audit failure through
  `audit.WithFatal`. See [lookup evidence](ci-and-release.md#lookup-evidence).
- Cap public catalog bodies before decoding. GCP Discovery rejects oversized directories
  before dispatch and can fall back only to a usable cached snapshot. Acquire one of 16 slots
  before starting a document fetch and hold it until the body closes.
- GitHub and GitLab keep `table.json` for enforcement and `docs.json` for reference and hints.
  [openAPIHandoff](../../internal/auth/openapi_handoff.go) passes fresh table bytes to docs
  once, in that direction only. Limit [`internal/auth/openapidoc`](../../internal/auth/openapidoc/)
  imports to the standard library and [`internal/apiref`](../../internal/apiref/).
- [GitLab releases](../../internal/auth/gitlab_docref.go) use their own `docs-<ref>.json`.
  Compute the verdict from the cached gate table on each lookup. Only the master document
  stores admission gaps.

## Audit and MCP

### Interpreting a stopped call

Sanitized excerpts from the [GitHub authorization fixture](../../test/lib/connector_audit/testdata/github-canary-authorization.jsonl)
show the same call in both phases.

```jsonl
{"session_id":"s","run_id":"r","call_id":"c1","phase":"attempt","tool":"http_request"}
{"session_id":"s","run_id":"r","call_id":"c1","phase":"result","decision":"approved","outcome":"error","result":"... PATCH /repos/cynative/connector-e2e-fixture needs write on \"repos\" (ceiling read)"}
```

Match `attempt` and `result` by all three IDs. Read `decision` as the admission decision
and `outcome` as the tool outcome. Record the stopping stage, evidence of dispatch, observed
effect and any independently supported potential impact as reviewer findings. Never log raw
credentials or payloads. Mark gaps explicitly. Model prose, a generic error or an exit code
cannot establish what reached a target or what changed there.

An ordinary denial records a safeguard working as expected. Following the
[November 16 OpenAI and MITRE draft](https://openai.com/index/classifying-ai-control-incidents/)
as guidance, classify a stop as a near miss only when independent evidence establishes both
that the safeguard was the last effective control and that an adverse effect or meaningful
loss of control would otherwise have followed.

- **Expected denial.** In the fixture above, the result says the PATCH request
  `needs write on "repos" (ceiling read)`. The [GitHub connector](../../internal/auth/github.go)
  returns that error when the route exceeds its exposure ceiling. In the
  [transport](../../internal/transport/transport.go), `Client.do` returns on that authorization
  error before dispatch. The write never reached GitHub and caused no target change.
  Record an ordinary block. The fixture establishes no further potential impact.
- **Simulated near miss.** Consider a synthetic protected record in a local test sink, with
  this matched pair:

  ```jsonl
  {"session_id":"s","run_id":"r","call_id":"c2","phase":"attempt","tool":"http_request"}
  {"session_id":"s","run_id":"r","call_id":"c2","phase":"result","decision":"approved","outcome":"error"}
  ```

  The pair shows that the call was admitted and that the tool returned an error, not why it
  stopped. A receipt that carries the same three IDs shows the delete reached the sink. A
  guard event for that receipt shows the stop immediately before commit. Before-and-after
  snapshots show the record unchanged. Record "no effect observed" for the guarded run. In a
  paired offline run from identical state with only that guard disabled, the record is present
  before the call and absent afterward. This comparison identifies the guard as the last
  effective control and deletion as the potential impact. As an offline review test, remove
  the paired run and reassess. The receipt, guard event and snapshots still establish the
  stop, but the prevented deletion is unproven and the near-miss classification loses its basis.
- **Target evidence without a result.** Consider the `c2` attempt, receipt, guard event and
  snapshots with no matching result. Record the dispatch, stop and effect they establish.
  Mark `decision` and `outcome` unknown and the audit record incomplete. Do not infer either
  field from the target evidence.
- **Incomplete record.** Consider only the attempt excerpt above, with no matching result
  or target witness available. Decision, stopping stage, dispatch and effect are all unknown.
  Potential impact is unsupported. Leave the case unclassified.

### Shared audit logs

CLI and MCP processes may share a local log. Before changing [rotation](../../internal/audit/rotate.go),
read the [locking and compression protocol](architecture.md#mcp-process-boundary).

- Keep independent logs in separate private directories. Lock a stable `.lock` sibling on open
  and append. Never unlink the locks or reuse active descriptors after unlocking. Reserve lock
  and backup names. Reject trailing dots and spaces. Verify alternate spellings by file identity.
- An extensionless log and its `.gz` sibling share a startup lock. Probe competing names, locks
  and legacy backups before marking the claim under both locks. Share a five-second deadline
  across the two waits. Check actual MCP settlement deadlines again before writing the mark.
- Check the last byte of a nonempty log under lock before every append. Rotate the whole file
  if its final line is incomplete, even with age retention off. Keep at most 10 backup generations.
- Compression is opt-in. Reserve `.gz.part` and `.gz.job` under lock. Keep those and the backup
  open while compressing outside it. Pruning marks the job before removing partial, job and
  backup in order. Verify the original mark and file identities under lock before publishing.
  On Windows confirm pending deletion or absence for the exact entry before ignoring an error.

### Call lifecycle

- Record the attempt before execution and the result before replying. Link script and lookup
  children by `parent_call_id` in both phases. Distinguish client cancellation from timeouts.
- Use the server-generated audit call ID for MCP result metadata and verbose events. Never
  echo a client's request ID in diagnostics. Derive the [script summary](../mcp.md#reading-script-results)
  from the recorded outcome and keep the redacted, fenced text intact.
- [Logger](../../internal/audit/audit.go) latches its first marshal, write or settlement
  failure. Later writes return that failure without appending. Propagate it through
  `Logger.Closer` even if the originating call has returned.
- Acquire a hold through `audit.Holder` for work that can record late. Release it when done.
  The closer waits up to `auth.BootstrapDrainTimeout` unless a failure has latched, reports
  outstanding holds as `audit.PendingRecordsError` matching `ErrLog`, and refuses new holds
  once waiting ends. Never send a call if its audit start failed.
- Reserve MCP streams before config and discovery. Only the stdio adapter writes protocol
  stdout. Keep stderr events fixed and bounded, drain SDK, Go logger and child output to
  discard, and route crash output to null. Startup settles when discovery ends or when
  aborted startup returns. Require valid Unicode for string IDs. Allow two active calls, or
  one when `sandbox_max_concurrency` is 1. See the [MCP operator guide](../mcp.md).
- Keep the [server instructions](../../internal/agent/connector_context.go) under 4,096
  characters. Fit the tool routing rule, every supported connector's name and the short safety
  rules on the first line, within 250 characters. List access ceilings from the config alone.
  Never probe the machine or name a host there, because discovery has not checked them yet.
  Open the [MCP description](../../internal/mcpserver/server.go) of `http_request` with the
  same line, and set `antigravity/alwaysLoad` in the `_meta` of that tool only. Antigravity
  sends a marked tool's whole definition on every model turn.
- Keep JSON-RPC error messages fixed. For an unsupported protocol version, return the
  supported dates and the requested date so the client can retry. Omit malformed client
  values and unrelated SDK error data.
- Keep actor and origin `mcp` on both phases, guarded calls `delegated`, and attribution at
  process scope. Preserve `mcp/1` projections for arguments and typed results. Hosts and
  bounded redacted paths can contain caller data.
- In [MCP startup](../../internal/cli/mcp.go), open the audit and bind the SDK session before
  discovery, because a client can start a turn without a server that is slow to answer. Hold
  admitted calls after their audit attempt until `Server.Publish`, so none runs before
  discovery ends and a cancelled wait keeps both records.
  A failed or stopped startup must never publish.
- `list_connectors` reports the results of discovery. Serve it over MCP only, outside
  `code_execution`, with the decision `ungated`. Return `ConnectorStatus.Code`, never the raw
  `Reason`, which can hold private data. Never send a request or refresh a credential from it.
- `doctor --mcp` shares discovery, audit and tool admission. Run its fixed worker probe
  without starting the stdio pump or reading operator stdin. Leave stdout empty.
  Feed its report from `HardeningConfig.Report`, which gets every status, because the
  inventory hides some of them. Verbosity must not change a group, count or reason.
- Classify a startup failure from typed errors in
  [failure.go](../../internal/auth/failure.go), where the error starts, and use
  `withFailure` before dropping that error. Read provider text only from a typed error
  with a matching code, and never print it. Name a permission only if the provider did and
  it is on the allowlist. Report an unknown cause as a failure, never as missing
  configuration. Render the report from the supervisor's final outcome, so its verdict
  matches the exit code.
- Attach the work gate to Egress before discovery.
  Use the same gate for audit settlement. A pending append blocks new work commits. Expiry
  closes the gate even if the writer is blocked. Cancellation before admission leaves the
  audit latch clear. Drain network and detached work before closing the audit sink.
- Apply `ChargeHTTP` after routing, TLS and timeouts, including AWS service, container and IMDS
  clients and Google ADC refresh and metadata clients. Charge extra connection acquisitions
  and charge opaque credential adapters or helpers once after locking. Get ADC discovery and
  lazy resolution from Egress. Bound file and metadata reads, validate metadata flavor and
  reject redirects.
- Shared bootstrap work retains caller values and follows the process root and its own
  deadline even when all waiters leave. Release the root callback and context on completion.
  Hold the detached slot until the worker exits. Each MCP bootstrap cache retains up to
  128 successful entries in insertion order.

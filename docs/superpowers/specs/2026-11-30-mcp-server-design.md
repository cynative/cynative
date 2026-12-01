# `cynative mcp`: the guarded tools over MCP (stage 1 of #393)

Status: draft for review. Issue: #393. Split out: #482 (Skills), #483 (audit log shared by several processes).
Prerequisite: the shared sandbox fixes below ship first as their own change, and MCP `code_execution`
depends on them.

## Intent

Stage 1 exposes Cynative's guarded tools over stdio. The client supplies the model and drives the
loop. Cynative supplies connector authorization, redaction, fencing, the sandbox and audit
(`internal/transport/transport.go:185-301`, `internal/agent/loop.go:552-619`, `:682-746`).

## Goals

- `cynative mcp` starts an MCP server on stdin/stdout that serves `http_request`, `code_execution` and
  `api_reference`, built by the same constructors and gates the research CLI uses.
- Negotiate MCP revision 2026-07-28 and the older revisions listed by the SDK
  (`mcp/shared.go:52-73`).
- Guarded requests use the existing connector policy before credential attachment
  (`internal/transport/transport.go:246-273`). Cluster-targeted `api_reference` keeps its fixed
  discovery paths and the same guarded transport (`internal/auth/kubernetes_reference.go:154-174`,
  `internal/tools/apireference_target.go:119-135`, `:140-150`). See Audit and The work gate for bootstrap and
  credential-provider work.
- When audit is enabled, every admitted tool call gets the same attempt and result records, child records
  and fail-closed latching the CLI writes. Startup discovery, credential refresh and cluster bootstrap keep
  their current coverage (see Audit).
- Results are redacted and fenced at least as strictly as the loop does for its own model.
- Bound cancellation and shutdown as described in the sandbox and lifecycle sections.

## Non-goals

- Elicitation, per-call confirmation by Cynative, and one-time exceptions to read-only (stage 3).
- MCP Tasks for long `code_execution` runs (stage 2).
- MCP Skills or prompts for the agent catalog (#482).
- The orchestration tools (`write_todos`, `task`, `verify_findings`). They drive Cynative's own loop.
- Any HTTP transport. stdio only.
- Running Cynative's LLM in MCP mode. Keep the shared config load (`internal/cli/root.go:40-54`).
- Fixing concurrent writers on one audit file (#483). Stage 1 documents the limit and the safe setup.
- Parallel tool calls within one server process. Stage 1 runs one tool call at a time (see Concurrency).
- Dispatch into the client's own tools from `code_execution`. The client chains top-level calls.
  The SDK's server session exposes sampling, roots, elicitation, logging and ping (SDK
  `mcp/server.go:1881-1979`, `:2067`).

## Anti-goals

These would make the feature a failure even if it worked:

- A second copy of the gate, the fencing or the audit envelope. The MCP server must call the code the loop
  calls.
- Any path where a credentialed request skips the gate because the call came over MCP.
- Anything on stdout other than protocol frames. A stray print breaks every client.
- A Cynative prompt or required flag in MCP mode. The user decided delegation is the default.
- Telling users the client's approvals are Cynative's. The docs say plainly who decides what.

## Constraints

- AGENTS.md gates: exact coverage outside `*_shell.go`, shell complexity 6, no env reads outside the
  composition root and shells, ports and adapters, `t.Parallel()` everywhere, `make check` green.
- Use `github.com/modelcontextprotocol/go-sdk` v1.9.0 for stdio, supported revisions and the in-memory
  test transport (SDK `mcp/shared.go:52-73`, `mcp/transport.go:149`, `:183`). Confirm the
  dependency delta with `go mod tidy` during implementation.
- Source citations use repository paths, Go 1.27.4 paths relative to GOROOT's `src`
  (`go.mod:3`), and module-relative paths for SDK v1.9.0, AWS core v1.48.1, config v1.33.22,
  credentials v1.21.4, IMDS v1.20.10, OAuth2 v0.38.0, metadata v0.10.0 and Sobek
  a66d4790012b (`go.mod:8-15`, `:27`, `:35`, `:121`).
- Security-class change: it adds an entry point into `internal/auth`, `internal/transport` and
  `internal/sandbox`. `docs/project/threat-model.md` is updated in the same PR.

## Approaches

1. **In-process server (chosen).** Extract a common call envelope from the loop and invoke it with
   the shared tool constructors (`internal/agent/loop.go:552-619`, `:682-746`,
   `internal/cli/research.go:646-683`).
2. **A `research` tool.** This would run a second model loop and hide individual calls from the client.
3. **One subprocess per call.** This would repeat discovery and credential resolution and still
   require a new non-interactive single-call entry point.

## Prerequisite: shared sandbox fixes

These are defects in `internal/sandbox` that the research CLI has today. They ship as their own change,
fixed for both surfaces, before MCP `code_execution` is enabled.

- Cancel the inner-tool context before closing the worker channel as soon as VM execution and postbacks
  end. Keep the VM watchdog on the original deadline until the host-owned result handling finishes.
  The current order cancels that watchdog before assembly, which calls both `runErr.Error()` and
  `p.Result().String()` (`internal/sandbox/sandbox.go:172-194`, `:251-265`, `:297-302`). Sobek
  exception formatting calls the thrown value's `String` (Sobek `runtime.go:406-415`). Use a fixed
  script-error message for direct VM exceptions and rejected promises. Keep the console prefix and the
  compiler's own syntax diagnostic (`internal/sandbox/loop.go:27-32`). Inspect only the state of the
  wrapper's known promise, without exporting an arbitrary VM value. Timeout or cancellation takes
  precedence over script errors. `TestRun_VMFailuresAndWorkerCancellation` checks both failure paths,
  proves the conversion hook never runs, and checks that a queued worker cannot call a tool even when
  it wins a slot during teardown (`internal/sandbox/loop.go:94-107`).
- Inner tool calls convert their argument and spawn a worker before anything bounds them: `marshalArg`
  runs at `loop.go:59` and the worker starts at `:68`, before it holds a concurrency slot. Admission comes
  first instead. A call takes its place in the per-script pending bound before its argument is touched,
  in one step with the check, and a call past the bound is rejected at once with an error, with no read
  of its argument and no goroutine. The argument is then converted (next bullet), and a conversion that
  fails gives the place back. A converted call is queued for a worker slot. The VM goroutine never waits
  on a slot, so it cannot stall the postback that frees one. The worker that wins a slot re-reads the run
  context inside the winning arm before it calls the tool (`loop.go:103`). That recheck stays.
- Bounded conversion. `marshalArg` and `formatValue` call `Export` and `json.Marshal` on a value the
  script chose (`sandbox.go:354`, `:372`, `:376`). Both walk and copy the whole value in native code,
  which the watchdog cannot interrupt, before any limit applies. One converter replaces them. It walks the
  value and writes JSON into a host sink that charges three budgets per node: node count, nesting depth
  and output bytes. The first breach stops the walk with a fixed error. Each step is bounded before it is
  taken: a string's length is read before the string is copied, an array's length before its elements,
  and an object's keys are taken one at a time. Nothing calls `Export`, `MarshalJSON` or another
  whole-value serializer.

  Sobek's Go API cannot enumerate an object lazily: `Object.Keys` builds the full key slice and `Export`
  the full value (Sobek `value.go:820`, `:792`). So the walk is a host-owned function compiled into the
  runtime before any script code. It enumerates with `for...in`, which Sobek advances one key per step
  (`vm.go:5232`), so the watchdog can interrupt it between VM operations (`vm.go:635`).
  Charge each enumerated candidate before filtering. A captured
  `Object.prototype.propertyIsEnumerable` call permits value reads only for own enumerable string
  keys, matching ordinary export (Sobek `object.go:959-970`, `:1150-1166`,
  `builtin_object.go:436-450`). Getters and proxy traps run under the watchdog. A throwing check
  fails conversion and a candidate flood hits the visit budget. Capture all built-ins before user
  code runs and keep the budgets in the host sink. A value JSON cannot represent keeps today's
  empty-object result (`internal/sandbox/sandbox.go:349-357`).
  `TestRun_ArgumentOwnEnumerableKeys` compares plain JSON and checks inherited getters, shadowed
  and non-enumerable keys, and the candidate budget.

  Conversions never nest. The host sets a flag for the length of every conversion (a tool argument, a
  console argument, a result), and the VM runs on one goroutine, so the flag needs no lock. While it is
  set, a tool call is rejected with a fixed error before its argument is read, and a console call is
  dropped. So a getter or trap reached by the walk cannot start a second walk, each conversion has one
  budget, and the most the host holds at once is the pending bound times the argument budget, plus the
  console budget.
- Console output is capped only after it is buffered, and `consoleLog` formats every argument first
  (`sandbox.go:335`, `:363`), so one large argument costs its whole conversion before the cap sees it.
  #459 tracks the capture side of this for the CLI, and this change closes it for both surfaces. Each
  console argument goes through the bounded conversion with what is left of the console budget, and keeps
  today's forms (a string raw, an object or array as JSON, anything else in its string form). Once the
  budget is spent, the rest of the run's console output is dropped behind one truncation marker and
  nothing more is formatted.
- `TestRun_InnerAdmission` covers queue overflow, a rejected argument whose getter stays unread,
  and a full queue that drains. `TestRun_BoundedConversion` covers each budget, console clipping,
  and a getter that times out. `TestRun_ConversionReentry` covers nested tool and console calls
  and release of the original pending entry on conversion failure.

What the sandbox timeout bounds, after these fixes: it interrupts script execution (Sobek checks the
interrupt between JavaScript operations), cancels the context of every inner call and of result formatting,
and `Run` returns once the bounded set of workers has observed that cancellation. Host-side conversion
stops at its budgets. Two things stay unbounded:

- Native runtime code. `Runtime.Interrupt` works only "while in JavaScript code" and "does not interrupt
  native Go functions (which includes all built-ins)" (Sobek `runtime.go:1521`). A built-in the script
  calls on a size it chose (a string repeat, a sort, a regular expression) runs to its end. Enumeration is
  runtime code as well: starting a `for...in` can sort and copy the object's key list, and one step can
  pass over a run of deleted or non-enumerable keys (Sobek `object.go:1120`, `:1181`, `:1205`, `:1250`).
  The bounded walk adds no native pass that a script could not already run by itself.
- Memory. A script can allocate enough to end the process.

In MCP mode both limits affect every chat sharing the process. Native work can hold the active slot
past timeout and memory exhaustion can end the server. Document both. A killable, memory-bounded
worker process is a later stage.

## Design

### Command, wiring and lifecycle

- Add `cynative mcp` beside `doctor` and `agents`. Reuse `--config` and `PersistentPreRunE`
  (`internal/cli/root.go:40-54`, `:65-66`, `:85`). Skip `config.ValidateLLM`.
- MCP mode owns its process lifecycle from the start. Today `Execute` builds `newDeps` before cobra
  dispatch, and `newDeps` installs the two-stage interrupt handler that can call `os.Exit`
  (`root.go:123`, `wire_shell.go:188`). The `mcp` path must not install that handler. It installs its own
  SIGINT and SIGTERM handling, and handles SIGPIPE so a closed stdout or stderr returns `EPIPE` instead of
  killing the process. Builder: choose how `Execute` defers or splits `newDeps` for this.
- Stdin is read from process launch by the stdio adapter's pump (see The stdio adapter), which starts
  before `resolveEgress`, connector discovery and the audit sink. EOF on stdin, like a signal, starts
  shutdown during startup, whether or not a frame is waiting for the SDK. Discovery runs under the root
  context, not `context.Background()` (`provider_shell.go:126`), and the context is threaded to the
  startup paths that create their own today: the kubeconfig probe (`registration.go:350`) and the `glab`
  credential helper (`gitlab_glab_shell.go:98` and `:120`). The SDK is connected to the adapter only
  after discovery, so an early `initialize` waits in the adapter.
- It reuses `resolveEgress`, `buildProviders` (connector discovery and inventory) and `newAuditSink`.
  stdout belongs to the protocol.
- Stream ownership. Before discovery or SDK setup, reserve the real stdin and stdout for the adapter.
  Duplicate the peer's stderr for the diagnostic writer. Point Unix descriptor 2 or the Windows
  standard error handle at the null device, then set `os.Stdin` to the null device and `os.Stdout`,
  `os.Stderr` and the standard logger to the diagnostic path. Use a drained pipe for the two file
  variables, including writes inherited by a child. The AWS SDK reads those variables at each launch
  (AWS credentials `processcreds/provider.go:91-110`; Go `os/exec/exec.go:552`, `:601`,
  `log/log.go:87`). Keep the peer's duplicate out of child processes and keep the null handle live.
  Use build-tagged shells for the descriptor operations (x/sys v0.50.0 `unix/syscall_linux.go:1870`,
  `unix/zsyscall_darwin_arm64.go:1167`, `windows/zsyscall_windows.go:2037`, `:3441`).
- Diagnostics. Connector registration, lifecycle errors, audit notices and verbose calls emit fixed
  events with allowlisted typed fields. The queue drops on overflow. The diagnostic pipe for SDK, Go
  logger and child-process output drains to discard, including under `--verbose`. Go freezes other goroutines during
  a fatal panic and writes directly to descriptor 2 or the Windows standard error handle (Go
  `runtime/panic.go:1472-1498`, `:1554`, `runtime/runtime.go:232-240`, `runtime/os_windows.go:562-596`).
  The null device drops that output without waiting on the peer. `debug.SetCrashOutput` would add a
  destination and leave the original write in place (Go `runtime/debug/stack.go:40-49`). If descriptor
  setup fails, exit non-zero before serving. `TestMCP_FatalWithFullStderr` pins fatal exit and absence
  of raw crash output, and `TestMCP_ProcessStreams` pins child stdin, diagnostics and protocol output.
- Keep startup discovery and identity checks, which may use credentials before calls are admitted
  (`internal/auth/registration.go:136-179`, `internal/auth/provider_shell.go:261-264`). Document
  their audit coverage as stated in Audit.
- The tool set is built by the same factories `buildToolSet` uses: `newHTTPRequestTool`,
  `newCodeExecutionTool` (over the same primitives and `cfg.SandboxMaxConcurrency`) and
  `NewAPIReferenceTool`. The approval decorator is not applied in MCP mode. In MCP mode the code-execution
  factory builds a sandbox per admitted call instead of one at registration (see Sandbox). Builder: factor
  `buildToolSet` so the CLI and MCP paths share the primitive construction and differ only in the wrapper
  and the sandbox lifetime.
- Tools are registered with the SDK's low-level `Server.AddTool` (`mcp/server.go:338`), so the client's argument bytes reach the
  tool unchanged, exactly as the loop passes the model's arguments. The tool's own parser is the
  validation, and the bytes it accepted are what the audit records. Builder: make the advertised schema and
  the parser agree, so that omitted arguments, `null`, a missing required field and an unknown field are
  each either rejected by the parser or allowed by the schema; `code_execution` must reject an absent or
  empty script rather than run it. A rejected argument goes through the envelope like any other failed
  call.
- Errors the SDK itself produces (unknown tool, malformed params, a method sent before initialization, an
  unsupported protocol version) carry its own message, which can echo text the client sent. The adapter
  rewrites every JSON-RPC error object on its way out: fixed text chosen by the error code, the code and
  the request ID kept, the supported-version list of a version-mismatch error kept (SDK
  `mcp/server.go:2217`), everything else in the message and data dropped. They get no audit record.
- Server capabilities are set explicitly to tools only, with `ListChanged` false. The SDK would otherwise
  advertise logging and infer `listChanged: true` (SDK `mcp/server.go:693`, `:701`). `KeepAlive` stays
  off (SDK `mcp/server.go:120`), so the server sends no requests of its own.
- The stdio adapter, the shutdown supervisor and the work gate are covered core, tested over in-process
  pipes and fakes. Tool behaviour is tested over the SDK's in-memory transport. The `*_shell.go` files
  hold only the real descriptors, the stream reassignment, the signal handlers and the exit call, with
  build-tagged Unix and Windows siblings where the signals differ.

### The stdio adapter

The SDK's stdio transport does three things the server cannot accept:

- Its reader goroutine decodes one frame and then parks until the session takes it (SDK
  `mcp/transport.go:631`). Until the session runs, and whenever it is busy, nothing reads stdin, so an
  EOF behind a waiting frame goes unseen.
- Every inbound message it accepts goes onto a handler queue that has no bound (SDK
  `internal/jsonrpc2/conn.go:660`).
- Its read goroutine writes some replies itself, synchronously: the error for a request whose ID is
  already in use (`conn.go:612`, written at `:631`) and the error for a request that arrives while the
  connection is closing (`:678`). With stdout stalled, that goroutine blocks in the write and a
  cancellation behind it is never read.

One adapter fixes all three. It is the `Reader` and the `Writer` of the SDK's `IOTransport` (SDK
`mcp/transport.go:149`), so the SDK's own framing, batching and revision handling stay in use. Wrapping
the SDK's connection instead is ruled out: the SDK tells its stdio connection the negotiated revision
through an unexported method (`mcp/transport.go:119`), which a wrapper outside the package cannot
forward, and batch handling depends on that revision.

Two rules carry the design. The pump is the only reader of stdin, and it never writes and never waits on
the SDK or on stdout. The adapter's `Write` never blocks. So neither a stalled stdout nor a busy SDK can
keep a cancellation or an EOF from being read and acted on.

Reading. The pump starts at process launch. It reads one newline-terminated frame at a time, a single
message or a legacy batch array, and enforces the frame-size limit itself; the SDK's `MaxLineLength` is
set no lower, so the adapter's limit is the one that trips. Accepted frames wait in a buffer bounded in
frames and bytes, and the pump keeps reading whatever the SDK is doing. The adapter serves the SDK's
`Read` calls from one frame at a time and starts the next frame only when the SDK reads again, so at most
one frame is ever parked inside the SDK's reader. An `initialize` sent during discovery waits in the
buffer, and the pump still sees an EOF behind it. EOF or a read error starts shutdown at any stage. So
does the SDK closing the connection, which it does after it refuses a batch on a revision that forbids
one (`mcp/transport.go:827`); the adapter's `Close` starts shutdown and leaves the descriptors alone.

Filtering. The pump decodes only the envelope of each message: its top-level members, and
`params.requestId` of a `notifications/cancelled`. What it forwards is a message rebuilt from `jsonrpc`,
`id`, `method` and the raw `params` bytes, so tool arguments reach the SDK byte for byte. Member names
match exactly, and a member the rebuild does not carry is not forwarded. A known member that appears
twice makes the frame invalid, so the adapter and the SDK can never read two different values from one
message. An ID is a JSON string, or an integer literal inside the int64 range with no fraction and no
exponent. The SDK folds any other number onto an integer (`internal/jsonrpc2/messages.go:43`), and two
IDs the adapter tells apart must not become one inside the SDK. Null is not an ID. Each message then gets
one of four treatments:

- A request (it has `method` and `id`) takes a pending entry and is delivered.
- `notifications/cancelled` is handled by the adapter and never delivered.
- `notifications/initialized` is delivered once per connection.
- Every other notification, and every message with no `method`, is dropped. The server serves tools only
  and sends no requests, so it waits for no response, and the SDK's remaining client notifications
  (progress, roots changes, `mcp/server.go:2142`) have nothing to act on.

A legacy batch is filtered member by member, and a batch left empty is not delivered. A frame that is not
JSON, an empty batch, a repeated known member or a bad ID closes the connection.

Pending entries. A table bounded in count holds one entry per accepted request, each batch member
included. The entry is taken when the pump reads the request. It is released when the request's reply
enters the outbound queue or is dropped, and from then on the queue's bounds carry the reply. A request
whose ID already has an entry closes the connection: MCP forbids reusing an ID, and refusing it here
keeps the SDK off its inline duplicate-ID reply. Only requests with an entry, plus one `initialized`, are
ever delivered, so the table bounds the SDK's handler queue too. A batch member's reply, which the SDK
holds back until its batch completes (`mcp/transport.go:752`), keeps its entry until the batch frame
reaches the queue. An entry the SDK never answers stays until the connection closes, and the table's
bound turns that leak into a closed connection, never into growth.

Cancellation. A `notifications/cancelled` that names a pending entry marks it cancelled and cancels the
entry's context. One that names no entry, a finished request or `initialize`, or that cannot be parsed,
is ignored, as MCP asks. A request cancelled while it is still in the pump's buffer is removed and never
delivered. For a request already delivered, the server's receiving middleware (`mcp/server.go:2113`)
finds the entry by the request ID (`mcp/shared.go:709`) and runs the rest of the chain under a context
the entry cancels, already cancelled if the cancel came first. The lookup is an injected port whose
default returns the context unchanged, so tests over the in-memory transport keep the SDK's own
cancellation. A cancel takes no entry and no queue space, so it needs no reserved share of anything.

The adapter drops replies for cancelled entries before queueing, including individual members of
a batch, and writes no empty batch. The SDK normally writes even when its request context is done,
but can drop a write during connection teardown (SDK `internal/jsonrpc2/conn.go:750-782`). Its
transport only drops its own cancelled replies from 2026-07-28 (`mcp/transport.go:722-732`).
Write the call's result record even when the adapter drops its reply.

Writing. The SDK writes each frame with one `Write` call (`mcp/transport.go:936`, a batch reply at
`:912`). `Write` reads the frame's envelope, releases or drops by entry as above, rewrites any JSON-RPC
error object (see Command, wiring and lifecycle; result payloads are left byte for byte), copies the
frame into an outbound queue bounded in frames and bytes, and returns. One writer goroutine drains the
queue to stdout and is the only code that touches stdout. A frame is charged to the queue until its
stdout write returns or shutdown drops it. A frame that is not a reply counts against the queue only.
When the queue is full, `Write` returns an error, which breaks the SDK's connection, and the adapter
starts shutdown. A stdout write that fails or comes back short starts shutdown too: the writer stops,
the queue is emptied and closed, and a later `Write` fails like one on a full queue. Without this, a
client that closed its read end but kept stdin open would leave the server running, its replies failing
unseen. At shutdown the writer gets a fixed grace period to drain and is then abandoned.

Limits. The adapter enforces four: frame size, the pump buffer (frames and bytes), the pending table
(entries) and the outbound queue (frames and bytes). A breach of any, or an invalid frame, closes the
connection: shutdown starts, one fixed diagnostic line names the limit, and the process exits non-zero.
There is no method allowlist. A `subscriptions/listen` request holds one entry like any other request.
The server offers no subscription, so the SDK acknowledges the request and its handler returns
(`mcp/server.go:1444`).

### Tools served

| Tool | Schema and description | Annotations |
| --- | --- | --- |
| `http_request` | The tool's own JSON schema and description | `openWorldHint: true` |
| `code_execution` | From `codeDescription`, with the MCP differences below | `openWorldHint: true` |
| `api_reference` | Same | `openWorldHint: true` |

Set `readOnlyHint: false`. Connector ceilings can admit writes
(`internal/auth/github.go:155-169`, `internal/auth/gitlab.go:544-558`). The populated SDK annotation
struct serializes that boolean and the `openWorldHint` pointer (SDK `mcp/protocol.go:2065-2090`).

Tool descriptions come from the existing tool definitions, so the two surfaces cannot drift. For
`code_execution` the MCP description differs from the CLI's in three places, all derived from one source:
each call starts with an empty sandbox (no persistence sentence; `codeexec.go:45` and `:389`), the client's
approval of one script covers every inner request it makes, and "the only way to execute code here" is
scoped to Cynative. Builder: put those rules before the nested `http_request` schema in the description.

### Client context

Reuse the research prompt's connector inventory and tool rules
(`internal/agent/prompt.go:105-162`). Omit loop controls, budgets and the model-written welcome
(`internal/cli/research.go:431-459`).

Server `instructions` hold:

- An inventory of detected connectors, labelled as advisory data about the environment: each connector's
  name, its fixed description, its identity and its fixed posture label. Identity is included. The user's
  decision.
- The access-ceiling explanation, the scope rule, the ask-for-missing-identifiers rule, the
  `auth_provider` and no-caller-credentials rules, and the untrusted-data clause, reworded where they say
  "you" about Cynative's own agent. "Read-only" is qualified as "under default connector policy", and
  audit claims as "when audit is enabled".

Share the connector-line writer and rule text. Keep the first 512 characters self-contained and
the whole text under 4096 characters.

Validate remote-influenced identities before rendering them. Examples include the STS identity,
GitLab's username and Azure token claims (`internal/auth/provider_shell.go:261-273`,
`internal/auth/gitlab.go:88`, `internal/auth/azure/identity.go:27-52`).

- Each connector defines the shape of its identity (for example an ARN, a service-account email, a login
  matching the host's username rules, a GUID or UPN for Azure, a host and port for kubeconfig). A value
  that fails its connector's check is replaced with `identity unavailable`.
- The value is redacted before it is clipped to the length bound, so clipping can never cut a redaction
  marker and expose part of a secret.
- The shared sanitizer is tightened for both CLI and MCP: it replaces Unicode control, format (bidi
  included) and line/paragraph separator characters, not only ASCII controls, and bounds each value's
  length.


The current protocol offers instructions through discovery (SDK `mcp/server.go:989-1023`).
Keep the untrusted-data and credential rules in tool descriptions as well. Put example questions
in `docs/mcp.md`.

### The call envelope

Today `dispatch` writes the attempt record, `invokeIO` installs `WithDecision`, `WithScope`, `WithFailure`
and `WithRoute`, invokes and fences the tool result, and `dispatch` writes the result record
(`internal/agent/loop.go:552-582`, `:682-746`).

Extract that whole transaction (attempt record, recorders, invoke, decision, outcome, fencing, result
record) into one function (working name `Invoke`, package left to the builder). It takes a context, the
audit sink and scope, the argument-redaction policy, the tool, the raw arguments and a delegated flag, and
returns the model-facing text plus the outcome struct the loop already uses (`decision`, `outcome`,
`result`, `failures`, `progress`, `route`). It keeps the order the loop has today: the attempt record is
written before any I/O, and the result record before the reply. The loop keeps what is loop-only: the
interrupt guard (in its current position after the attempt), `cancelOnInterrupt`, the denied-result
sentinel and `creditedFailures`. If `wrapUntrusted` and `escapeFence` move packages, their other callers
(`WrapPipedInput`, the `verify.go` fences) keep working through the moved function.

### Audit

- New decision `delegated` (`audit.DecisionDelegated`): received from the MCP client. It records that the
  client sent the call. It is not evidence that a person approved it, or of which chat sent it.
- A new flag on the `audit.Decision` recorder, set by the envelope in MCP mode. `decisionLabel` returns
  `delegated` when it is set. `innerResultDecision` in `internal/tools/codeexec.go` returns `delegated` for
  the inner records of a delegated `code_execution`; the CLI keeps `approved` and `approved_session`.
- Inner sandbox records carry `ParentCallID` set to the outer `code_execution` call ID on both the attempt
  and the result record.
- `api_reference` keeps `ungated` and `unprompted`. Its `lookup_read` and `lookup_bootstrap`
  children still carry the parent call ID and the host writes the lookup read's fixed `Accept` header name.
- The shared MCP audit logger projects outer and child records. Arguments contain `"projection":"mcp/1"`
  and selected request fields. Results contain a fixed reason and typed HTTP or script facts.
  Lookup reads omit the response digest. Bootstrap records still settle under a hold. The research CLI
  keeps its existing audit format. Read and canary assertions require CLI audit evidence.
- Session ID: one per server process. Run ID: one per server process. Call ID: a fresh ID per MCP call,
  not the client's JSON-RPC id. Depth 0.
- Set actor `mcp` on the sink (`internal/audit/audit.go:213-219`). One sink per
  process is passed to the envelope and to both child producers (the sandbox's inner records and the
  `api_reference` lookup children), so `audit.Holder` is preserved. The client's self-reported
  `clientInfo` is not used in stage 1, since the client can claim any name.
- Calls that are never admitted (busy, a wire-limit breach, an SDK-level error, a call cancelled before
  admission) get no audit record. A call is admitted when its attempt record is written.
- What the log covers: per-call records for admitted calls, plus the existing `lookup_read` and
  `lookup_bootstrap` children. Startup discovery and probes, credential refresh and other cluster
  bootstrap keep their current coverage, which is none per call. Every record carries the process-wide
  session and run IDs, so attribution is to the server process, not to a chat. The docs say so.
- Add MCP assertions to `test/lib/connector_audit`, including both phases of the parent link.
- Honor `audit.enabled: false` as in the CLI (`internal/cli/wire_shell.go:99-102`).

- Several processes (MCP servers and CLI runs) may write the same audit file at once, and lumberjack's
  rotation can truncate a file another process just created (lumberjack v2.2.1
  `lumberjack.go:195-237`), losing a record without a latch. The user's decision: accept it for stage 1 and fix it in #483. The docs give the safe setup,
  a distinct `CYNATIVE_AUDIT_PATH` for every concurrent writer, the research CLI included, and the audit
  guarantee is stated as holding only under that setup.

### The work gate

The process-wide gate orders downstream work against audit failure and shutdown. It owns a token bucket,
the in-flight count and a fixed pool of detached slots. Use `golang.org/x/time/rate` for the
downstream wire bucket, with `Wait` for admission and `ReserveN` for resend debits
(x/time `rate/rate.go:225-245`). Promotion of the pinned v0.16.0 from indirect to direct is approved
(`go.mod:542`). Audit failure takes precedence over shutdown.

`Begin(ctx)` waits for a rate token and any pending audit append. These waits observe call and root
cancellation. Under the gate lock it then checks the closed reason, the pending append and the caller
context before incrementing the in-flight count. This is the commit point. A pending append makes a
would-be commit wait again outside the lock. Close and append settlement take the same lock. Audit
failure and shutdown each wake waiters. Return the fixed gate reason ahead of client cancellation,
then the tool's own outcome. Once committed, a request may still send or finish remotely after the
gate closes. Shutdown cancels it through the root context and waits for its unit within the deadline.
`TestWorkGate_CommitOrder` pins both sides of the commit, including cancellation after a rate wait.

Order is attempt record, waits, commit, send. The envelope writes the attempt at admission. A script
writes its inner attempt before running the tool (`internal/tools/codeexec.go:209`). A targeted lookup
writes the read's attempt or the bootstrap observer's attempt before starting the work
(`internal/tools/apireference_target.go:119`, `internal/auth/target_reference.go:114-127`).

**HTTP.** Charge each `RoundTrip` at the finished transport, after proxy and TLS configuration. Attach
the process root cancellation while keeping request context values and deadline. Release the unit
and cancellation link on transport error, terminal body read or close, exactly once. A refusal closes the
request body and sends nothing. Use the wrapper in the generic HTTP, OAuth refresh, bootstrap fetch,
GitHub probe, pinned Kubernetes and guarded request clients (`internal/auth/egress_route.go:125-148`,
`internal/auth/gcp_token.go:58-62`, `internal/auth/bootstrap_fetch.go:91`,
`internal/auth/github_probe_shell.go:49`, `internal/auth/k8s_fetch_shell.go:28`,
`internal/transport/transport.go:442-462`). `TestWorkGate_HTTPClientWiring` pins these paths and fails
on an unaccounted client. A caller that abandons a body must close it; the test checks error and
close paths release the charge.

**AWS.** Pass the same bounded `*http.Client` through `WithHTTPClient` and
`WithEndpointCredentialOptions`. Base its transport on the existing Egress-routed AWS settings and
wrap it at `RoundTrip`. Use a positive whole-request `http.Client.Timeout`, including response
body reads (Go `net/http/client.go:90-105`, `:301-306`). Remove `Location` on SDK redirect
responses at the same transport so the client returns the response without following it
(Go `net/http/client.go:654-665`). The options and IMDS accept an HTTP client interface (AWS config
`load_options.go:835`, `resolve.go:249-259`; AWS IMDS `api_client.go:281-295`). The current SDK
client has no default whole-request timeout and its custom redirect policy follows 307 and 308
without Go's default hop limit (AWS core `aws/transport/http/client.go:69-88`, `:99-106`,
`:328-377`; Go `net/http/client.go:505-509`, `:845-851`). This client covers service, retry,
STS, SSO, IMDS and container requests through the existing option wiring
(`internal/auth/egress_sdk.go:29-46`; AWS config `resolve_credentials.go:229-253`, `:337-373`,
`:524-531`, `:581`). Keep cancellable `Retrieve` and give direct MCP credential callers a finite
wait deadline (`internal/auth/aws.go:149`; registration already supplies one at
`internal/auth/registration.go:145-150`). The SDK can refresh after a waiter leaves (AWS core
`aws/credential_cache.go:98-111`, `aws/context.go:8-24`), but refresh HTTP still has its own
deadline, gate and root cancellation. Each SDK retry reaches the transport again. A timeout fails
that attempt, and a redirect can reach the SDK as a response without a second send.
`TestMCP_AWSHTTPBoundary` covers retries, IMDS and container client injection, body stalls in a
detached refresh, and 307/308 with no next request. See the owner decisions for process providers and
custom CA profiles.

**Google ADC and metadata.** In MCP mode use one injected ADC constructor for registration, the
separate startup probe, role validation and identity resolution, including lazy initialization
(`internal/auth/provider_shell.go:198-213`, `:299-307`, `internal/auth/gcp_shell.go:21-47`,
`:96-105`, `internal/auth/gcp/identity_shell.go:68-77`). The stock constructor calls package-level
`OnGCE` and `ProjectID` before returning a source, and the identity prober and stock compute source
use that default client again (OAuth2 `google/default.go:251-283`, `google/google.go:271-285`;
metadata `metadata.go:65-85`, `:125-137`, `:167-173`, `:219-221`). Keep ADC's explicit-file,
well-known-file, metadata precedence (OAuth2 `google/default.go:235-269`, `:426-439`).
Reuse SDK JSON parsing and the repo's file-path rules (`internal/auth/explicit.go:68-92`;
OAuth2 `google/default.go:420-431`). On the metadata branch use `metadata.NewClient` with a
direct, finite-time, gated HTTP client. Use bounded reads of project, email and the existing scoped
token endpoint as needed, and reuse tokens with `oauth2.ReuseTokenSourceWithExpiry`. Use the project
read to detect metadata. Preserve the SDK's direct link-local default and operator override. Refuse
redirects, require `Metadata-Flavor: Google` on metadata responses and cap the body before the
metadata library's read. Skip `OnGCE`, whose client method starts a separate DNS probe (metadata `metadata.go:390-396`, `:431-470`, `:513-546`,
`:567-585`, `:607-614`, `:684-688`; OAuth2 `google/google.go:262-301`). Reuse that metadata
client for identity email and project reads. A retained metadata source sets a fresh timeout under
the root for each token fetch. JSON credentials keep the bounded refresh client. An unreadable or
invalid explicit ADC file fails
discovery. If metadata is absent, invalid or over budget, discovery or the dependent operation
fails without a default-client fallback. `TestMCP_GoogleADCBoundary` checks file precedence, the
metadata-backed startup and lazy identity and token paths, timeout, and a latch before each read
or retry. `TestWorkGate_HTTPClientWiring` also guards default ADC and metadata call sites in MCP.

**Opaque credential helpers.** Charge an acquisition as one unit when it can start a subprocess
through an SDK. Retain the token-source check for file-backed Google ADC and the Azure credential
check for the developer chain (OAuth2 `google/externalaccount/executablecredsource.go:109-127`;
`internal/auth/azure/credential_shell.go:66-72`). Keep its charge until the acquisition returns.
Direct Google callers pass their own context to the check; a library's contextless `Token()` uses
the server root (OAuth2 `oauth2.go:64-71`; `internal/auth/gcp.go:168`,
`internal/auth/gke.go:145`, `internal/auth/gke_shell.go:19`). An HTTP request within that unit
also pays for its own send. Charge `glab` and the startup `gh` lookup once after acquiring their
shared helper lock (`internal/auth/gitlab_glab_shell.go:52-63`, `:98`, `:120`,
`internal/auth/github_probe_shell.go:30-35`). A closed gate stops a new acquisition or helper
before it starts. A committed helper remains opaque, as described under owner decisions.
`TestWorkGate_OpaqueHelpers` checks refusal, accounting until return and helper serialization.

An ordinary AWS cache lookup consumes no token. The Google API client's reuse cache can answer
before the file-backed adapter. An adapter call pays even if the underlying source
answers from another cache. Wire traffic still pays for each actual round trip (AWS core
`aws/credential_cache.go:98-105`; OAuth2 `oauth2.go:308-324`, `:353-395`).
`TestWorkGate_CachedCredentials` exhausts the bucket and checks the AWS and OAuth reuse hits,
the adapter path and the next wire request separately.

**Resends.** The HTTP stack can reuse one commit for more than one attempt. Debit the bucket for each
connection acquisition after the first inside a round trip via `GotConn` and a nonwaiting
reservation. The hook observes a connection, before a write, and cannot veto a retry. HTTP/1 checks
cancellation before retrying. HTTP/2 allows seven retries after the first attempt, and its first
retry has no backoff cancellation check (Go `net/http/transport.go:694-719`, `:844`, `:1622-1633`,
`net/http/internal/http2/transport.go:416-444`, `net/http/httptrace/trace.go:86-93`). A re-acquisition
may spend a token without sending bytes. `TestWorkGate_HTTPResends` pins the debit and single commit.

**Detached work.** Take a slot before launching any shared fetch, GKE
token worker, Azure spec index load or detached startup probe. A joiner takes no slot, the pool
returns busy when full, and a worker releases its slot only when it exits
(`internal/auth/cert_cache.go:67`, `internal/auth/gke.go:86-107`,
`internal/auth/azure/specs_store.go:210-230`, `internal/auth/registration.go:115`, `:526`,
`internal/auth/github_probe_shell.go:30`). `TestWorkGate_DetachedSlots` pins slot exhaustion, joining
and release. The registrar's joined fan-out needs no slot (`internal/auth/inventory.go:60`).

Use a keyed flight map in `syncCache` in place of waiter-side `DoChan` and `Forget`
(`internal/auth/cert_cache.go:19-24`, `:67-99`). Under the cache lock, a flight owns its own
deadline and its done channel. Recheck the caller before starting a flight. The flight's timer or root cancellation retires that exact entry,
records its error and wakes its waiters even if every waiter left. Waiter cancellation only ends
that wait. Completion may remove or publish only if the entry is still that flight and its
context and deadline are live. The old worker stays charged until it exits. If it ignores
cancellation, a new flight can start with a free slot and the old worker's late result is discarded.
`TestBootstrapCache_FlightExpiry` checks all waiters leaving, replacement, late completion and slot
ownership. The Azure store joins a specific load but has no timeout replacement
(`internal/auth/azure/specs_store.go:210-230`).

In MCP mode, limit successful bootstrap entries by count per cache. Evict the oldest insertion on overflow,
following the bounded Kubernetes reference cache's eviction order
(`internal/auth/kubernetes_reference.go:457-465`, `:484-503`). Today the success map has no
eviction and a managed cluster argument selects its key (`internal/auth/cert_cache.go:19-24`,
`:93-99`, `internal/auth/gke.go:156-172`). Eviction makes the next call refetch through the same
gate and observer. `TestBootstrapCache_Retention` checks the bound, surviving hits and an evicted
key's fresh fetch.

Joined fan-out. One place starts goroutines in a loop and joins them: the GCP catalog fetch reads the
Discovery directory with no size limit (`cloudauth/http_shell.go:28`) and starts a goroutine for every
item before any of them takes its semaphore (`gcp/catalog_shell.go:116`, `:120`), so the length of the
directory sets the goroutine count. Three changes bound it, and they apply to the CLI too:

- `GetJSON` and `GetBytes` take a byte limit from the caller, read through `io.LimitReader` and fail on
  a body past the limit, as `azure/specs_store.go:537` does. That bounds their other callers as well
  (`aws/fetch_shell.go:16`, `azure/catalog_shell.go:87`, `:123`, `gcp/iamdataset_shell.go:19`). The
  tokeninfo read gets the same cap (`gcp/identity_shell.go:100`), and so does each entry the AWS
  archive unpacks (`aws/archive.go:114`, `:331`).
- The directory's item count is capped before fan-out. Either the byte or item limit fails the
  refresh. A usable cached catalog can still answer, including a stale disk snapshot when refresh
  fails. With no usable catalog the gate denies (`internal/auth/gcp/catalog_shell.go:45-65`,
  `:95-100`, `internal/cache/cache.go:102-111`). `TestGCPCatalog_OversizeFallback` pins both limits
  with and without the stale snapshot.
- The document fetches start through an `errgroup` with `SetLimit`, already used at
  `azure/docs.go:410`. Its `Go` waits for a free place before it starts the goroutine
  (`errgroup.go:74`, `:78`).

The fan-out is joined before the fetch returns (`gcp/catalog_shell.go:127`) and the cache runs one
fetch at a time (`internal/cache/cache.go:68`), so the catalog adds at most its limit to the in-flight
count. That count needs no cap of its own: work that is not detached runs inside the one active call,
at most `SandboxMaxConcurrency` inner calls wide, each fanning out no wider than a fixed limit (the
catalog's document fetches and the Azure lookup's downloads, `azure/docs.go:411`), and detached work is
capped by its slots.

Detached contexts. Three places build a context that must outlive the caller's cancellation: the
shared fetch (`cert_cache.go:68`), lazy connector initialization (`lazyinit.go:64`), which runs on the
caller's goroutine and keeps it until the initialization ends, and the Azure spec index load
(`azure/specs_store.go:221`). Each uses `context.WithoutCancel(ctx)` today, which keeps the caller's
values. Those values matter. A targeted lookup's `BootstrapObserver` travels in the context,
and `observeBootstrap` reads it inside the fetch (`target_reference.go:117`), so a fetch started from
the server's root context would run with no observer and write neither `lookup_bootstrap` record nor
take the audit hold. One shared helper builds the context for all three: `context.WithoutCancel(ctx)`
for the values, the owner's own timeout where it has one, and `context.AfterFunc(root, cancel)` so the
root context cancels it. The caller's cancellation and deadline are dropped, as today. `root` is a
field on each owner that defaults to `context.Background()`.

The helper returns the context and one cleanup function, and each owner defers the cleanup.
`AfterFunc` keeps its callback registered on the root until the root ends or the returned `stop` is
called (Go `context/context.go:309`), and the root lives as long as the server, so a helper that
dropped `stop` would add one registration, holding one child context, for every fetch. The cleanup
calls `stop` and then cancels the child. `lazyinit.bootstrapContext` already returns a cancel function
that its one caller defers (`lazyinit.go:44`, `:60`), so the shape does not change there.

The gate, its charging round tripper, the spawn helper and the context helper live in one small leaf
package that imports no other internal package. `auth`, `transport` and `tools` receive them through
constructor-injected fields whose defaults do nothing. `audit` receives the optional settlement port
below. The research CLI can adopt the gate separately.

### Fatal audit failure

Give the logger an optional append settlement port. Under the existing logger mutex, mark an append
pending at the work gate before marshaling or writing and arm its deadline there
(`internal/audit/audit.go:205-243`). Completion and the injected timer settle the same operation once
under the gate lock. A timely, full append clears pending and wakes waiters. A marshal error, failed
or short write, or deadline closes the gate as audit failure before releasing pending. Completion
checks the clock under that lock, so a delayed timer callback cannot turn a late write into success
(Go `time/sleep.go:66-75`). If expiry wins, the logger returns and stores a sticky audit error when
it can resume, even after a successful write. The timer can publish failure and signal shutdown
without acquiring the logger mutex. Lock order is logger then gate. The gate never logs. Shutdown waits for settlement or
its own deadline before choosing an exit status. `TestMCP_AuditAppendSettlement` checks both winners,
a short write, a competing commit, a delayed callback and EOF racing a late successful write.

Use the same settlement rule with a startup open timeout, charged from before calling `audit.Open`.
Opening does synchronous filesystem work before it returns a writer (`internal/cli/wire_shell.go:104-112`,
`internal/audit/audit_shell.go:35-54`, `:71-78`). No call is admitted until open success is
published before expiry and while the gate is open. Failed or expired open signals audit failure.
Close a writer that arrives after expiry or shutdown without publishing it. The supervisor's process deadline backstops
an open or late close that never returns. `TestMCP_AuditOpenTimeout` keeps both protocol pipes open,
buffers initialization and checks the independent non-zero exit and no reply.

An audit latch stops admission and cancels the root, including when a late bootstrap result fails
after its parent's reply. A handler that can still reply sends only a fixed JSON-RPC audit error.
An expired open has no admitted calls. A stalled append may keep the closer from running
(`internal/audit/audit.go:206-207`, `:330-344`), so the shutdown deadline handles incomplete audit.
Work committed before the latch can still finish remotely, and its result record can be missing.

### Results

- A nil-error tool result is returned as one text content block holding the fenced, redacted text.
- Every text the server returns, including error text, denial explanations and the fixed SDK error
  replacements, passes full redaction (`Redact`). The one exception is the signed-URL list below. The
  instructions are validated separately (see Client context). JSON-RPC IDs and error codes keep their
  wire values.
- Signed download URLs are kept, the user's decision, but only when they are eligible, and the exact URL
  goes to the client and nowhere else. Eligibility comes from a fixed table of download operations known
  to answer with a signed redirect. Each entry pins six things:
  - the issuer: the connector and the request host (`api.github.com`);
  - the method as sent. The gate looks HEAD and OPTIONS up as GET (`github/classifier.go:66`), so the
    entry names the method on the wire, not the one the table matched;
  - the route: the path template the gate's table matched (see Route identity);
  - the redirect statuses the operation uses;
  - the destination authority: `https`, no userinfo, port absent or 443, and a host the entry lists, as
    an exact name, or as the vendor's published pattern where the vendor publishes only a pattern;
  - the signing shape: the query keys the entry allows, which of them are required, and a rule for
    each key's value taken from the vendor's signing format, either a literal or a character class with
    a length bound.

  The signing shape is checked on the query as sent, with no decoding. The query is split on `&` and
  each piece at its first `=`. The value is ineligible when a piece has no `=`, an empty key or an
  empty value, when a key appears twice, when a required key is missing, when a key is outside the
  entry's list, or when a value breaks its key's rule. A `#` anywhere in the value makes it ineligible
  too, since no listed operation signs a fragment.

  The value must also consist only of characters RFC 3986 allows in a URL, and every `%` in it must
  start a two-digit hex escape. The fence escapes nothing in such a value
  (`internal/agent/framing.go:16`), so the client decodes the same bytes the vendor sent.

  Builder: fill the table from vendor documentation for GitHub (repository archives, release assets,
  Actions artifacts and logs), cite the source per entry, and add an entry only when every field can be
  pinned from that source. Self-managed GitLab is not in it.

  Route identity. The GitHub classifier returns category routes, which do not name an operation
  (`Access.Routes`, `github/classifier.go:26`). The path template is in the gate's table (`Templ`,
  `github/table.go:19`), but `Lookup` returns only the routes of the templates it picked (`table.go:194`,
  `:220`). So the table also returns those templates, an addition to shared code that changes nothing
  for the CLI. `Lookup` keeps the templates with the most literal segments and adds the reading without
  one trailing slash, so one request can match more than one template. A request is on an entry's route
  only when every template either reading kept is that entry's. A connector whose gate cannot name the
  matched operation has no entries.

  How the transport learns it. `auth.AuthorizeAction` returns only an error (`transport.go:266`). So
  eligibility is an optional provider interface, in the style of `auth.TargetDocumenter`
  (`target_reference.go:28`), that `github` alone implements. The round tripper described next hands
  the connector the request view, the status and the `Location` value and gets back eligible or not.
  The connector runs the table lookup again, which is pure. Builder: the interface's name and shape.

  Delivery. Select signed URLs only from parsed response headers, before the HTTP client handles
  redirects. `http.Client`
  parses `Location` on a redirect status before it calls `CheckRedirect`, and when the parse fails it
  returns an error that quotes the raw value (Go `net/http/client.go:662`, `:665`), which the transport
  passes on in its own error (`transport.go:293`). So in MCP mode the per-request transport is wrapped
  in a round tripper where `configureTransport` installs it (`transport.go:460`). On every response it
  takes the first `Location` value, picks the replacement and removes the header. With no `Location`,
  `http.Client` returns the response and parses nothing (`client.go:655`). `do` puts the replacement
  back when `Do` returns (`transport.go:291`), before the advisory audit hook (`:299`) and before both
  places that redact headers (`:354`, `:500`). Drop extra header values and every `Location` trailer
  before formatting, including trailer declarations in the dump. The structured result already
  returns headers and body only (`internal/transport/transport.go:364-370`). The text dump applies
  ordinary redaction to trailers, which can miss unknown query keys
  (`internal/transport/transport.go:500-512`, `internal/redact/redact.go:165-169`, `:192-194`).

  Go can quote malformed wire fields before returning a response or while reading a chunked trailer
  (Go `net/textproto/reader.go:545-570`, `:619-622`, `net/http/transfer.go:866-878`, `:956-974`).
  At the guarded HTTP boundary map `Do` and body-read errors to fixed text before any audit, verbose,
  diagnostic or reply path. Use the same read-error mapping for text and structured responses.
  The envelope still derives cancellation from the caller and gate. Keep no raw error cause in the
  returned error (`internal/transport/transport.go:291-299`, `:317-342`, `:484-495`).
  `TestMCP_LocationWireFailures` uses real HTTP framing to check malformed fields and trailers and
  verifies that a valid `Location` trailer cannot enter the dump or the signed-URL list.

  The replacement is one of three. An eligible value becomes a placeholder: a fixed marker carrying an
  index and the destination host, and nothing else from the URL. A value that does not parse as a URL
  becomes one fixed marker. Any other value, on any request and whatever its host, is rebuilt from the
  parse as scheme, host, port and path, with one fixed marker in place of any userinfo, query or
  fragment. So a malformed value, an unlisted host and an unknown signing key all end the same way:
  nothing after the path leaves the transport. The cost is that an ordinary redirect loses its query
  in MCP mode and the caller has to add it again.

  The response dump, sandbox, and error text get the replacement. Audit records and diagnostics
  use projected fields and fixed events. The exact URL of an eligible value goes only into per-call state that the envelope
  installs on the call's context, which a script's inner calls inherit (`sandbox.go:137`,
  `loop.go:69`). The state is bounded in entries and in length per URL, and a value past either bound
  is ineligible. After the size clip (`transport.go:515`) and the final redaction pass, the envelope
  appends the call's exact URLs, keyed by index, to the reply, inside the untrusted fence. The clip
  therefore cannot cut one. That list is the only text that skips redaction.

  A script sees only the placeholder. It can print it, and the reply's list carries the URL. It can
  also pass it unchanged as the `url` of an inner `http_request` in the same call. The host resolves it
  before the gate classifies the request. The inner attempt's projection uses the tool arguments. The
  placeholder is not an `https` URL, so one the host does not recognize fails the transport's scheme
  rule. GitHub's download hosts are authorized `github` hosts for GET and HEAD (`github.go:92`, `:103`),
  so that follow works for them. Any other storage host is not authorized, and its URLs can only be
  fetched by the client, outside Cynative.

  Everything else. MCP replaces both `Location` carve-outs so the replacement is redacted like
  other header values. The MCP text redactor also replaces the query and fragment of URLs on signed
  destination hosts in tool text. The audit projection and fixed stderr events omit URL queries,
  fragments, and userinfo, request bodies, header values and caller-supplied header names, script
  source, `api_reference` service, model, and operation, and upstream or result text. A value the
  caller deliberately puts into a host or path segment can appear in audit. The projection normalizes
  the ASCII hostname and passes the bounded path through the MCP text redactor.

  The tool descriptions tell the caller to follow `Location` (`httptool.go:21`, `codeexec.go:379`). The
  MCP descriptions say instead what the placeholder is, where the URL is delivered and that any other
  `Location` comes back without its query, from the same source as the other MCP differences. The docs
  say a client can fetch such a URL with its own tools, outside Cynative's audit, and make no claim
  about its lifetime or scope. #458 tracks the research CLI's verbose log, where a signed `Location`
  can appear in a response line and in a later inner call's arguments. MCP mode never hands the verbose
  writer the exact URL, so it does not depend on that fix.
- `isError: true` when the outcome is `error` or `denied` and the call made no progress, and also when a
  `code_execution` script ends without completing (timeout, an uncaught throw, cancellation), even after
  useful inner calls. Partial output is kept in the text either way. A script that completes and returns
  partial results is a success. The text still explains a denial, including the `api_reference` hint for
  an unmatched request.
- A Go error becomes a fenced and redacted `isError: true` result using the shared envelope
  (`internal/agent/loop.go:682-720`).
- Overload, shutdown and the fatal audit error each have their own fixed result, described in their
  sections. A call the client cancelled gets no reply.

### Sandbox

Each admitted `code_execution` starts a fresh sandbox. Inner calls retain
`SandboxMaxConcurrency` and the prerequisite's conversion and pending limits. A later call starts
with no script state. See the sandbox prerequisite for native execution and memory limits.

### Concurrency and limits

- One tool call is active per server process. A tool call that arrives while another is active gets an
  immediate busy result (`isError: true`, fixed retry text) and no audit record. Chats on a shared
  process share that slot.
- Limits on the wire. The stdio adapter enforces four (see The stdio adapter): the frame size, the pump
  buffer, the pending table and the outbound queue. A breach of any closes the connection and ends the
  process. A fifth, a request rate with a burst, sits in the server's receiving middleware, where a
  reply can still be written. A tool call over the rate gets the busy result, and any other request
  over it gets a fixed JSON-RPC error. Those replies use the bounded queue and have no audit record.
  `TestMCP_WireRate` checks the two rate failures. Document the constants.
- The downstream bucket charges HTTP round trips, extra connection acquisitions and opaque helper
  invocations. Detached slots bound abandoned workers. These are work units across one process.
  `TestWorkGate_HTTPClientWiring` also verifies that production never reaches uninjected HTTP clients
  (`internal/auth/azure/catalog.go:83`, `internal/auth/gcp/catalog.go:76`,
  `internal/auth/gcp/identity_shell.go:54`). Use `rate.Limiter.Allow` for the nonwaiting
  inbound request check as well (x/time `rate/rate.go:109-118`).
- Cynative's iteration limit, consecutive-failure halt and token budget do not apply. The client drives the
  loop. Per-call limits do apply: sandbox timeout and concurrency, transport timeouts, response size caps.

### Cancellation and shutdown

- Each call runs under the SDK's per-request context, linked to the server's root context and cancelled
  by the call's pending entry in the stdio adapter. A `notifications/cancelled` stops that call and
  leaves the server running. The call gets no reply, and its result record is still written. Shutdown
  stops admission and cancels the root.
- Cancellation stops waits before the gate and I/O that observes the call context. A committed
  transport may finish, and an SDK-managed AWS refresh can continue under its own HTTP deadline.
  Lazy cloud initialization and a shared cluster fetch keep their own deadline and observe root
  cancellation (`internal/auth/lazyinit.go:44-65`, `internal/auth/cert_cache.go:67-72`).
  Shutdown waits for charged units and detached slots within its deadline. The sandbox native-code
  limit and the opaque helper exceptions affect all chats sharing the process.
- Shutdown is triggered by EOF or a read error on stdin, a failed or short write to stdout, SIGINT or
  SIGTERM, audit open or append failure or expiry, a wire limit breach or invalid frame, and the
  SDK closing the connection. One supervisor handles all of them, at any stage including startup, in
  one order: start the deadline timer, stop admitting calls, close the work gate, cancel the root
  context, wait for the handler, the units in flight and the detached slots, then run the audit closer
  (`Logger.Closer`, `audit.go:330`), which waits on holds as today.
  The call that shutdown stops, and any call that arrives before the connection closes, gets a JSON-RPC
  error with a fixed shutdown message, best effort in the same way as the audit error. The adapter's
  writer gets its grace period to drain and is then abandoned. A handler never closes its own session.
- The deadline depends on no step of that order. Its timer starts at the trigger, on its own goroutine,
  and when it fires the process exits non-zero whatever is still running: discovery that has not
  returned (a probe that ignores cancellation holds the joined fan-out open, `inventory.go:60`), the
  SDK's close, a handler stuck in native runtime code or behind a stalled audit write, or the audit
  closer. If audit is enabled, the sink was opened and its closer has not returned by then, either
  because it is still running or because the order never reached it, the server first writes a fixed
  "audit incomplete" line through the diagnostic writer, which gets one short fixed window to flush,
  and exits with the same status as a missing record. With audit enabled no call is admitted before
  the sink is open, so a sink that was never opened has no record to miss, and with audit disabled
  there is none either. The deadline is longer than the closer's own wait on holds
  (`auth.BootstrapDrainTimeout`, `k8s_fetch.go:43`, passed in at `wire_shell.go:115`), so when the
  earlier steps return promptly, a closer that is only waiting on holds finishes first. The supervisor
  is covered core, tested with an injected clock and exit func. The real exit call is in a
  `*_shell.go` file.
- stdout is touched only by the adapter's writer goroutine, so no step of the shutdown order waits on a
  stalled stdout. A closed stdout or stderr returns an error, not SIGPIPE, and on stdout that error is
  a shutdown trigger.

## Docs and wording

- New `docs/mcp.md`: setup for Claude Code, Codex CLI and Antigravity, the tool list, limits, and next to
  the install command: "Your MCP client controls which calls are sent. Cynative enforces connector policy
  on every request." It also covers: startup credential use; that one `code_execution` approval covers the
  script's inner requests; one active call per process and the busy result; the wire limits and the
  downstream limit with their constants, the second stated in units of work and not in client requests;
  that a cancelled call gets no reply; AWS and other helper limits; sandbox native-code stalls and
  memory exhaustion; signed-download placeholders and the exact URL list; client-side fetching
  outside Cynative's audit; removal of queries from other `Location` headers; discarded crash output;
  `audit.enabled: false`; the shared audit file limit (#483)
  and the distinct `CYNATIVE_AUDIT_PATH` setup; and that every chat sharing one server shares its
  connectors, configured ceilings (including any custom write ceiling) and audit identity.
- README: a short MCP section linking `docs/mcp.md`; qualify "read-only by construction" (README.md:24) as
  "under default connector policy"; scope the keystroke-approval text (README.md:260 and the script
  approval and persistence text at :361 to :367) to the research CLI; qualify the audit promise at :373.
  The `agent-about` block is a prompt change; touch it only if a sentence there becomes false.
- AGENTS.md: the new command and package in the map; scope "api_reference is the only I/O tool without the
  approval wrapper" to the research CLI; the `delegated` decision; the stdout-purity rule for MCP mode;
  work-gate wiring for transports, opaque helpers and detached work; the ADC factory and metadata
  transport; bounded fetch reads; stream ownership; and detached context cleanup.
- `docs/project/architecture.md` and `docs/project/threat-model.md`: the MCP client as a new principal,
  what it controls (which calls are sent, the arguments) and what it does not (the gate, the credentials,
  redaction, the audit); the server process as the credential boundary shared by every chat on the
  connection; client-side access to returned data, cached identities and signed URLs; the two sandbox
  residuals and their reach across chats; discarded runtime crash output; SDK refresh and helper
  lifetime; and what work committed before audit failure or shutdown may still do.

## Verification

- Tool behaviour, over the in-memory transport: tool listing, schemas and annotations, capabilities, each
  tool's success, denial and error path, `isError` including a script that times out or throws after a
  useful inner call, fencing, full redaction of error text, argument edge cases (omitted, `null`, missing
  required, unknown field), cancellation through the SDK's own path, the busy result, the request rate
  (a tool call over it gets the busy result, any other request the fixed error), audit records
  including `delegated` and `ParentCallID` on both phases, no outbound request after a failed attempt
  write, the latch signal including a late child latch, and negotiation of 2026-07-28 and at least one
  older revision.
- The stdio adapter, over in-process pipes with the SDK connected to it:
  - `Write` returns while the stdout side is blocked, for a reply and for a frame that is not a reply.
  - With stdout blocked and replies waiting in the queue, a `notifications/cancelled` still cancels the
    active call's context, and an EOF still starts shutdown.
  - A request that reuses an in-flight ID closes the connection. The SDK never receives it, and no
    reply with that ID or with a null ID is written. An ID reused after its reply was queued is accepted.
  - More cancelled calls than the pending table has entries, on 2026-07-28 and on one older revision,
    leave the table empty and write no reply for any of them.
  - In a legacy batch, a completed member keeps its entry until the batch frame is queued, a cancelled
    member is missing from the batch reply, and a batch whose members were all cancelled writes nothing.
  - A flood of notifications and of messages with no `method` is dropped with no growth in the buffer,
    the table or the queue. A cancel for a request still in the pump's buffer removes it undelivered.
  - A frame over the size limit, a full pump buffer, a full pending table and a full outbound queue each
    close the connection with the fixed diagnostic line.
  - A fractional, exponent or out-of-range `id`, a null `id`, a repeated known member, a frame that is
    not JSON and an empty batch are each refused. A member the rebuild does not carry is not forwarded,
    and `params` reaches the SDK byte for byte.
  - Each SDK-level error leaves with fixed text, its code and its ID. A version-mismatch error keeps its
    supported-version list. A result payload leaves byte for byte.
  - A stdout write that fails, and one that comes back short, each start shutdown, and a later `Write`
    returns an error.
- The shutdown supervisor, with an injected clock and exit func:
  - Each trigger runs the order once. A second trigger neither restarts the timer nor repeats a step.
    Audit failure is the exit cause whether a signal or EOF came before it or after.
  - `TestMCP_AuditAppendSettlement`: full timely append, marshal failure, write failure and short
    write, with a worker waiting to commit. The fake clock controls completion and expiry, including
    a successful write returning after expiry before a scheduled callback starts. EOF racing expiry
    still exits for audit failure and the late return stays sticky in the logger. With no signal or
    EOF, a permanently blocked writer closes the gate and ends the process with "audit incomplete".
  - `TestMCP_AuditOpenTimeout`: ordinary open failure, successful open before the deadline, and
    timeout with stdin and stdout kept open and `initialize` buffered. Check that no sink or
    reply is published after expiry, that a late writer is closed, and that exit does not wait
    indefinitely for open or close.
  - With discovery blocked on a probe that ignores cancellation, the deadline exits non-zero.
  - With the sink opened and the closer never started, and again with the closer blocked, the deadline
    writes the "audit incomplete" line and exits non-zero. With the sink never opened, and with audit
    disabled, it exits non-zero without the line.
  - A blocked diagnostic writer delays the exit by no more than its flush window.
  - A closer that is only waiting on holds returns before the deadline.
- The work gate, with fakes:
  - `TestWorkGate_CommitOrder`: park a worker before commit. Audit failure, shutdown or caller
    cancellation wins over that send. A unit that committed first stays counted until it ends.
    A fetch paused after its attempt record refuses to send when another child latches.
  - Outcomes. Client cancellation writes a cancelled result and drops the reply. A concurrent
    audit failure or shutdown takes precedence.
  - `TestWorkGate_HTTPClientWiring`: require the transport wrapper at every production site and
    verify that no MCP ADC or metadata path uses the package defaults. Test release on transport
    error, body EOF, read failure and close, plus cancellation from the root.
  - `TestMCP_AWSHTTPBoundary`: real SDK retries, IMDS and container requests use the same boundary.
    Cancellation and the wait deadline release the waiter during a detached refresh. A peer stalled before
    headers or in the body hits the independent timeout. A redirect on 307 or 308 sends no next
    request, including when the gate closes after the first commit.
  - `TestMCP_GoogleADCBoundary`: explicit and well-known file selection, metadata-backed startup,
    probes, lazy identity and token refresh. Verify the project, email and token requests, root
    and per-request deadlines, the response checks and no send on a closed gate.
  - `TestWorkGate_OpaqueHelpers` and `TestWorkGate_CachedCredentials`: helper calls are refused before
    launch after close. Direct file-backed token adapter calls still pay. Exhaust the bucket and
    check that ordinary AWS and OAuth reuse hits finish while actual HTTP and opaque adapter calls
    wait or fail. Slots and charges last until their respective workers exit.
  - `TestWorkGate_HTTPResends`: use two connection acquisitions to pin one commit and an extra
    debit. Also check a reused connection that closes before a response.
  - `TestWorkGate_DetachedSlots`, `TestBootstrapCache_FlightExpiry` and
    `TestBootstrapCache_Retention`: exercise full slots, joins, expiry with every waiter gone,
    a late completion racing a replacement, and eviction followed by an audited refetch.
  - `TestGCPCatalog_OversizeFallback`: byte and item overflow each deny without a usable snapshot
    and use a stale snapshot when one exists. Hold fetches open to pin the fan-out limit. Check the
    byte cap on the other `GetJSON` and `GetBytes` callers, tokeninfo and an archive entry.
  - Defaults. With the default fields nothing is charged or refused, and the research CLI's suite passes
    unchanged.
- Detached contexts: a targeted lookup whose caller is cancelled leaves the shared fetch running, and
  both of its `lookup_bootstrap` records carry the lookup's call ID as parent; cancelling the root
  context stops the same fetch; and for each of the three owners the helper's context keeps the caller's
  values, ignores the caller's cancellation and deadline, and ends on the root context or the owner's
  timeout. Cleanup: a root that counts its `AfterFunc` registrations (Go `context/context.go:343`) shows
  each one stopped, and the child cancelled, after a fetch completes and after an owner's timeout,
  while the root stays live.
- Signed URLs, on the direct path and the scripted one:
  - A listed operation whose redirect matches every field: the reply's list holds the exact URL, and the
    response text holds the placeholder. Audit and stderr carry the typed outcome.
  - The same response clipped at the size cap still has the whole URL in the list.
  - A listed operation whose redirect has the wrong signing shape is not eligible, and its query is
    replaced by the marker in the reply. Audit omits the query. One case each: a required key missing,
    a key outside the set, a repeated key, an empty key, an empty value, a piece with no `=`, a value
    that breaks its key's rule, a `%` that starts no hex escape, and a fragment. The same holds for a
    status, method, scheme, port, userinfo or destination host the entry does not allow, and for a
    value with a character outside RFC 3986.
  - A request that matches two top-ranked templates, only one of them an entry's, is not eligible.
  - An unrelated redirect on an admitted read, and a `Location` with a listed host on an unlisted
    operation, come back as scheme, host, port and path with the marker.
  - A `Location` that does not parse, on a redirect status: the call returns the response with the
    fixed marker and no error, and the raw value is in no reply, audit record, verbose line, diagnostic
    or error text.
  - A `Location` on a host no entry lists, carrying a signing value under a key the redactor has no
    rule for, comes back as scheme, host, port and path with the marker, and the value is in none of
    those outputs.
  - Of two `Location` values the second is dropped. `TestMCP_LocationWireFailures` checks that
    malformed headers and trailers cannot leak raw error text in either result path, any audit
    record or diagnostics. A valid trailer with an unknown query key on an unlisted host is
    dropped. An eligible response header still reaches the client byte for byte.
  - The projection omits query values even under unknown keys, including when a URL is typed into
    later call arguments or a transport error quotes it. A copy of the same value in a retained path
    segment remains visible.
  - A script prints the placeholder, and the list carries the URL. A script passes the placeholder to
    an inner `http_request`: the request leaves with the exact URL, and the inner attempt is projected
    from the script's tool arguments. A placeholder the host did not issue in this call fails the scheme rule.
  - More eligible URLs than the per-call bound, and one longer than the length bound, are ineligible.
- Tests of the identity validators per connector and of the tightened sanitizer (bidi and separator
  characters, redaction before clipping, the length bound), and of the instructions text, including its
  length limits and its agreement with the CLI prompt's lines.
- Subprocess tests of the built binary with real pipes:
  - Nothing but frames reaches stdout during a session that discovers connectors.
  - SIGTERM, SIGINT and EOF each run the shutdown order and exit with the right status.
  - An unread stdout, an unread stderr, and a peer that closes its read end during an active call each
    still reach the audit closer and exit.
  - A peer that closes its read end of stdout and keeps stdin open: the next reply's failed write starts
    shutdown, the audit closer runs and the process exits.
  - `TestMCP_ProcessStreams`: an inherited child stdin reads EOF. Its stdout and stderr and the
    standard Go logger are drained to discard. The peer receives only the fixed connector event.
  - `TestMCP_FatalWithFullStderr`: fill the peer stderr pipe, trigger a fatal panic, and check
    that the child exits non-zero without exposing the panic text. Run on Unix and Windows.
  - An `initialize` frame followed at once by EOF, sent while a connector probe is held open, stops
    startup: the process exits within the deadline and writes no reply.
  - With stdout unread and replies stalled behind it, a `notifications/cancelled` stops a long script,
    which its result record shows, and the EOF that follows ends the process.
  - With stdout unread, a request that reuses the active call's ID ends the process non-zero and does
    not park it.
  - A stalled audit append exits non-zero and gives the "audit incomplete" line with both
    protocol pipes open. Repeat for a stalled open with buffered initialization and check that it
    exits without admitting a call.
- Run the sandbox prerequisite tests, including `TestRun_VMFailuresAndWorkerCancellation` and
  `TestRun_ArgumentOwnEnumerableKeys`.
- `test/lib/connector_audit`: MCP assertions over `delegated` records and the parent link.
- Live, on the dev VM and not committed: Claude Code, Codex CLI and Antigravity each connect to
  `cynative mcp` with real connectors, list the tools, make an allowed read, get a denial on a write
  against a fixture or a setup verified read-only, run a `code_execution` script, cancel a long script,
  and the audit log shows `delegated`. For each client also record its version, the credential setup,
  its startup and tool timeouts, the negotiated revision, whether the instructions reached the model (a
  harmless marker in them), what the approval dialog shows for an outer script, how it handles a busy
  result, and that two Codex chats on one server do not share script state.

## Left to the builder

- Package name and location for the server core, for the shared envelope and for the work gate's leaf
  package.
- How `buildToolSet` is factored and how `Execute` keeps the CLI's signal handler off the `mcp` path.
- The exact wording of the server `instructions` within the content listed above.
- The constants: the four adapter limits, the request rate and burst, the gate's bucket and slot count,
  the shutdown deadline, the audit write deadline, the writer's grace period, the diagnostic flush
  window and line bound, the fetch body limits, the directory item cap and the catalog fan-out limit,
  the sandbox budgets and the per-call signed-URL bounds. `docs/mcp.md` states each one a user can hit.
- The audit open deadline and successful bootstrap cache capacity. The deadline must allow the
  shutdown supervisor to distinguish a late open from an available sink.
- The shape of the sandbox walk helper.
- The name and shape of the connector's redirect-eligibility interface, the shape of the `Location`
  round tripper, the placeholder's format, and how MCP mode adds its rule to the redactor.
- The signed-download table entries, each with its vendor source.
- The fixtures for the subprocess tests: one that holds a connector probe open, one that stalls an
  audit open or append.
- Test file layout under the AGENTS.md rules.

## Review findings deferred to the plan

Review rounds 2, 3 and 5 raised these as Important or Minor, and round 4 added none. They are not
blockers, so they did not get a spec fix round; the plan addresses each, and any it does not goes to a
follow-up issue.

- Define admission when audit is disabled (the active slot is taken and the audit precondition passes),
  and record MCP origin separately from the `ungated` and `unprompted` dispositions of `api_reference`.
- Carry script completion as an explicit status from `code_execution.Run` to the envelope, since
  `sandbox.ErrScript` becomes text and a nil error today (`codeexec.go:144`).
- Carry the distinction between guarded requests, auxiliary I/O and Cynative's own per-call audit
  into `docs/mcp.md`.
- Bound audit storage for a long-lived server. The current writer sets unlimited backups within
  retention (`internal/audit/audit_shell.go:58-65`; lumberjack v2.2.1 `lumberjack.go:73-78`).
- Clip identity at a redaction-marker boundary, and state that clients decide whether tool descriptions
  reach their model.
- From round 2: reconcile the advertised schema with the parser; document the server process as the
  credential boundary shared by every chat on the connection; fix the remaining README references.
- From round 5, the request rate: charge it before the SDK validates a request. Unknown methods,
  invalid params, unsupported versions and some errors before initialization return ahead of the
  receiving middleware (SDK `mcp/shared.go:207`, `mcp/server.go:2212`), so a peer that reads its
  replies can draw those errors outside the rate. Test that path over stdio.
- From round 5, pending entries: retire unanswered entries on teardown (SDK
  `internal/jsonrpc2/conn.go:782`). Keep IDs reserved until their replies are flushed or dropped and
  document session-wide client ID uniqueness.
- From round 5, `subscriptions/listen`: `ListChanged` false is now in the design. Still to do is a test
  that the SDK acknowledges the request and the handler returns (SDK `mcp/server.go:1435`, `:1444`).
- From round 5, following a placeholder: state that an issued placeholder does not guarantee the follow
  succeeds. The resolved URL still passes the gate's other checks, such as the GraphQL-path denial
  (`github.go:130`) and the query and credential checks (`provider.go:116`). Test a denied follow next
  to a valid one. Make the per-call placeholder state safe for concurrent inner calls, and tie each
  marker to its call, so a stale marker cannot resolve to a later URL with the same index and host.
- From round 5, the signed-download table: GitHub's endpoint documentation gives the routes and the
  redirect statuses, not the destination hosts or the full set of signing keys. Back each entry with
  evidence for both, and test fixtures taken from real redirects of each family with the secrets
  removed.
- Outside this change: the research CLI has the same gap between an attempt record and its send, the
  same detached goroutines with no cap, and the `Location` carve-outs and response clip
  (`transport.go:515`) that MCP mode replaces. Its transport error also quotes a `Location` Go cannot
  parse (Go `net/http/client.go:665`, `transport.go:293`). Each is a candidate follow-up issue. #458
  covers only the verbose log.

Round 6 corrections to the source reading:

- Go's MIME reader invokes validation at `net/textproto/reader.go:553`. It quotes the raw line at
  `:549`, `:561-569` and `:619-622`. This confirms the malformed-field finding. AWS's
  `BuildableClient.Do` comment also says redirects are never followed. The policy actually follows
  307 and 308 (AWS core `aws/transport/http/client.go:83-88`, `:328-377`).
- ADC uses background contexts for its package-level detection and project calls. The identity
  prober passes its context to package-level email and project reads. They still use the default client (metadata `metadata.go:125-137`, `:167-173`,
  `:219-221`; `internal/auth/gcp/identity_shell.go:34-42`). The injected client addresses the
  dispatch gap.
- The round 6 AWS cache timing claim concerns the proposed outer adapter. The pinned cache checks
  its hit before it starts or joins a refresh (AWS core `aws/credential_cache.go:98-111`). The
  transport boundary removes that adapter on ordinary profiles.

Round 7 (0 blockers) raised these; the plan addresses each:

- Keep tool denial and error text in script failures. A single fixed message for direct VM exceptions
  and rejected promises would hide gate denials and the `api_reference` hint (`loop.go:117-134`,
  `sandbox.go:302`), contradicting "Docs and wording" and the pinned tests (`sandbox_test.go:310`, `:512`,
  `:780`). Render the host's own rejection text when the rejection value is an error the host created
  (tracked by identity, nothing exported), and use a fixed fallback for other values. The armed
  watchdog already bounds conversion.
- Keep IMDS fast failure. The pinned IMDS client applies its 250 ms dial and 500 ms header timeouts only
  to a `*awshttp.BuildableClient` (IMDS `api_client.go:281-295`, `egress_sdk.go:16-18`). Give IMDS its own
  charged client with the same short timeouts, for example through `WithEC2RoleCredentialOptions`, and
  correct the citation in the AWS boundary section.
- Keep a GCP fast negative off GCE. Replacing `OnGCE` with a gated project read waits for the client
  timeout plus the metadata retryer (metadata `retry.go:26`, `:94-116`) on networks that blackhole
  link-local, which crosses the 5 s probe bound (`probe.go:15`, `:32-55`). Use a gated DNS check or one
  short attempt without retries.
- Map transport errors to one fixed text per class (dial guard refusal, TLS, timeout, other), chosen
  with `errors.Is` or `errors.As`, never the raw cause.
- Read the project with `GetWithContext("project/project-id")`. `ProjectIDWithContext` holds a package
  mutex across the fetch (metadata `metadata.go:100-115`), which serializes chats.

## Owner decisions on the round 6 residuals

- **Credential helpers are declined in MCP mode.** AWS profiles that resolve to `credential_process`
  (directly or through a source profile) and Google executable ADC cannot be bounded: the SDK waits on
  descendant stdout and its output buffer has no cap (AWS credentials `processcreds/provider.go:231-295`,
  OAuth2 `google/externalaccount/executablecredsource.go:109-127`). MCP registration refuses those
  sources with a fixed startup diagnostic and makes no call through them. The research CLI is unchanged.
  A follow-up issue tracks a bounded helper runner. Test: `TestMCP_DeclinesCredentialHelpers` pins
  selected and nested AWS profiles and executable ADC failing closed with the diagnostic.
- **A custom AWS CA bundle fails closed in MCP mode.** With `AWS_CA_BUNDLE` or a profile `ca_bundle` set,
  the SDK loader requires its own `BuildableClient` (AWS config `resolve.go:42-85`), which the charged
  client is not. AWS and EKS registration fail closed with a fixed startup diagnostic, and no AWS call
  goes through an uncharged client. A follow-up issue covers applying the same CA roots to the charged
  client. `TestMCP_AWSHTTPBoundary` pins both CA settings failing closed.

# Cynative MCP Server Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the shared sandbox fixes first, then serve Cynative's guarded tools over stdio with the MCP client driving the model loop.

**Architecture:** The research CLI and MCP share tool factories, the call envelope and the existing authorization gates. MCP adds a process-wide work gate and supervisor, a bounded adapter around the SDK's stdio framing, and a fresh sandbox for each admitted script.

**Tech Stack:** Go 1.27.4, Cobra, Sobek, MCP Go SDK v1.9.0, `golang.org/x/time/rate`, the existing cloud SDKs and JSONL audit writer.

**Spec:** [2026-11-30-mcp-server-design.md](../specs/2026-11-30-mcp-server-design.md). Read it with this plan. References to spec line numbers below are to that file.

## Global Constraints

- Go 1.27.4 (`go.mod:3`). Build Windows amd64 and arm64 and exercise process behavior on Unix and Windows.
- Use `github.com/modelcontextprotocol/go-sdk` v1.9.0. Promote the pinned `golang.org/x/time` v0.16.0 from indirect to direct (`go.mod:542`). The specified SDK and its required tidy-generated transitive modules are the only additions to the dependency graph.
- Negotiate `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05` through the pinned SDK (`mcp/shared.go:42-73`).
- Serve `http_request`, `code_execution` and `api_reference` over stdio. Advertise tools only, `ListChanged: false`, `openWorldHint: true` and `readOnlyHint: false`. Keep SDK keepalive off.
- MCP uses `--config` and connector discovery. It has no LLM validation, process approval prompt, orchestration tools, Skills, prompts, Tasks, client tool dispatch or HTTP listener.
- The existing gates stay fail closed. Authorize before attaching credentials. Reuse Cynative's Egress and audit sink, including its hold interface. Keep stdout protocol-only from process launch.
- MCP audit uses actor `mcp`, decision `delegated` for guarded tools and script inner calls, and `ungated` or `unprompted` for `api_reference`. Redact every MCP call's arguments. A concurrent writer gets its own `CYNATIVE_AUDIT_PATH`.
- Read `docs/project/threat-model.md` before implementing auth, transport, redaction or sandbox changes. Update it in each PR that changes its guarantees. Update `AGENTS.md` for each changed invariant.
- Follow AGENTS.md and the golangci-lint v2 config. Exact core statement coverage and shell cyclomatic and cognitive complexity at most 6. Inject I/O ports with real defaults, test overrides in `export_test.go`, and moq for multi-method ports. Environment reads belong to the composition root or shells. Use external tests and `t.Parallel()` for every test and subtest except the documented shell and entry-point exceptions. Use `//nolint:<linter> // reason`.
- Run `make generate` before focused Go tests. Expected exit 0 with mocks generated. Run `go tool golangci-lint fmt` on touched Go paths before each gate. Expected exit 0. Do not stage generated mocks.
- Each implementation commit uses the paths in that task's Files block, a Conventional Commit title and no AI attribution. Every commit is preceded by `make check-go`. Expected exit 0 with exact coverage, empty format and tidy diffs, and both Windows builds. Run `make check` before each PR. Expected exit 0 with both Go and script gates. Put the purpose and actual verification output in each PR body.

## Review Focus

- A getter tries to start another conversion. Nested calls stop before reading their arguments and the original pending entry is released (Task 2).
- A stalled audit append returns success after its deadline but before the timer callback runs. The audit latch still wins and prevents the next send (Task 5).
- Every waiter leaves a shared fetch, then its old worker returns after a replacement fetch. Only the replacement can publish, and both workers pay for their own slots (Task 6).
- A valid response carries a `Location` trailer under an unfamiliar query key. Neither result path or the audit log exposes it (Task 11).
- A blocked stdout keeps an accepted ID reserved even after the SDK produced its reply. A reuse before flush closes the session, and cancellation can still reach an active call while stdout is blocked (Task 14).

---

## Part A. Shared sandbox fixes

Ship Tasks 1 and 2 as the first PR. The research CLI keeps its sandbox entry point and working session semantics. Part B starts from the merged Part A.

File map. The sandbox lifecycle stays in `sandbox.go` and `loop.go`. A covered conversion file owns the captured JavaScript walk and Go budgets. The runtime shell installs the helper. Repository and threat-model notes record the new bounds.

### Task 1: VM teardown and host-owned errors

**Files:**

- Modify: `internal/sandbox/sandbox.go:127-215`, `:245-303`; `internal/sandbox/loop.go:22-32`, `:79-138`; `internal/sandbox/sandbox_test.go:306-323`, `:504-515`; `internal/sandbox/loop_internal_test.go:375-418`, `:561-703`; `internal/sandbox/sandbox_shell.go:19-40`.
- Create: `internal/sandbox/export_test.go`; test `internal/sandbox/lifecycle_test.go`.

**Interfaces:**

- Consumes: `Sandbox.Run(ctx context.Context, code string, timeout time.Duration) (string, error)` and `ToolFunc` (`internal/sandbox/sandbox.go:35,127`).
- Produces: `(*Sandbox).Run` with the same signature; `(*Sandbox).installRejectionIdentity() error`; `(*Sandbox).rejectHost(reject func(any) error, message string) error`; `wrapperPromise(value sobek.Value) *sobek.Promise`; `WithRunTimeout(s *Sandbox, f func(context.Context, time.Duration) (context.Context, context.CancelFunc))` (test-only).
- Produces files: `internal/sandbox/sandbox.go`, `internal/sandbox/loop.go`, `internal/sandbox/sandbox_test.go`, `internal/sandbox/loop_internal_test.go`, `internal/sandbox/sandbox_shell.go`, `internal/sandbox/export_test.go`, `internal/sandbox/lifecycle_test.go`.
- Produces tests: `TestRun_VMFailuresAndWorkerCancellation`; updates `TestRun_ScriptError`, `TestRun_ConsoleOutputBeforeError`, `TestRun_ScriptThrowRejects`, `TestRun_ToolErrorRejects` and the existing teardown coverage `TestRunWorker_AcquiredCallIsAbandonedWhenRunEnded` and `TestRun_TopLevelThrowEndsCallsInFlight`. Retains `TestMapConcurrent_FirstFailureStopsNewWorkAndPropagates`.

- [ ] **Step 1: Write the failing lifecycle assertions**

```go
// Direct exception and rejected wrapper promise, each with a conversion hook.
if !errors.Is(err, sandbox.ErrScript) || got != "before\n\n[error] script execution failed" || hookCalls != 0 { t.Fatal(got, err, hookCalls) }
// Known host rejection, also after mutation of the visible Error properties.
if !strings.Contains(got, "consult api_reference") || strings.Contains(got, attackerText) { t.Fatal(got) }
// Deliberately release a slot after the inner context is cancelled and exercise the winning slot arm.
if workerCalls != 0 || !strings.Contains(timedOut, "[execution timed out after ") || !strings.Contains(cancelled, "[execution cancelled]") { t.Fatal(workerCalls, timedOut, cancelled) }
```

Keep the syntax diagnostic and pre-error console assertions. Use the injected timeout and controlled workers so the slot-arm test proves the recheck even when a slot is obtained. Exercise interrupted rebuild, a plain rejected promise retaining CLI state, and a still-pending promise causing rebuild.

- [ ] **Step 2: Run the failing lifecycle test**

Run `make generate && go test ./internal/sandbox -run '^TestRun_VMFailuresAndWorkerCancellation$' -count=1`. Expected non-zero with the unsafe conversion hook observed or untrusted exception text where the fixed message is expected.

- [ ] **Step 3: Separate worker cancellation and VM result handling in the existing Run signature**

In `sandbox.go`, keep the watchdog on the original run deadline and use a distinct child context for workers. Cancel the child immediately after execution and postbacks end, then close the worker channel and join workers. Keep the watchdog armed through result inspection, stop and join it before clearing an interrupt, and let cancellation or timeout outrank a script error at final assembly. Have `wrapperPromise` check the wrapper result's native type with `(*sobek.Object).ExportType` before unwrapping the native promise pointer. Only a native promise can reach pointer extraction and state inspection (Sobek `value.go:792-799`, `builtin_promise.go:145-150`, `proxy.go:1061-1069`). Treat other wrapper results as incomplete and rebuild. Use `Exception.Value` for direct VM exception identity (Sobek `runtime.go:418-420`). Keep the syntax error path and the console prefix. Fulfilled return values are ignored (`internal/sandbox/sandbox.go:239-265`). Preserve `[script did not complete]` for a pending wrapper.

In `loop.go`, keep the in-slot context recheck. Create rejection errors via `rejectHost`, using a runtime-private weak identity association from the host-created error object to the already-redacted text. Capture its operations with `installRejectionIdentity` during runtime setup before user code. Start a fresh association per run using captured built-ins. Look up the identity without property access, coercion or export. Show the host message for that exact error and use `[error] script execution failed` for other VM exceptions or rejection values. Keep error provenance per run and preserve the unmatched-operation hint. Keep the propagated host-error assertion in `TestMapConcurrent_FirstFailureStopsNewWorkAndPropagates` (`internal/sandbox/sandbox_test.go:750-791`).

- [ ] **Step 4: Verify sandbox and CLI integration**

Run `go test -race ./internal/sandbox ./internal/tools ./internal/agent -count=1 && make check-go`. Expected all three packages and the Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/sandbox/sandbox.go internal/sandbox/loop.go internal/sandbox/sandbox_test.go \
  internal/sandbox/loop_internal_test.go internal/sandbox/sandbox_shell.go internal/sandbox/export_test.go \
  internal/sandbox/lifecycle_test.go
git commit -m "fix: keep sandbox teardown and error rendering bounded"
```

Expected one commit with the listed paths.

### Task 2: Pending tool admission and bounded conversion

**Files:**

- Create: `internal/sandbox/conversion.go`; test `internal/sandbox/conversion_test.go`.
- Modify: `internal/sandbox/loop.go:39-74`, `:122-137`; `internal/sandbox/sandbox.go:52-86`, `:305-382`; `internal/sandbox/sandbox_shell.go:19`; `internal/sandbox/export_test.go`; `internal/sandbox/sandbox_internal_test.go`; `internal/sandbox/sandbox_test.go:63-156`, `:184-237`; `AGENTS.md`; `docs/project/threat-model.md`.

**Interfaces:**

- Consumes: Task 1 `(*Sandbox).Run`, `(*Sandbox).rejectHost` and `WithRunTimeout`.
- Produces: `(*Sandbox).installConverter() error`; `(*Sandbox).convert(value sobek.Value, mode conversionMode, maxBytes int) (string, error)`; `conversionMode` with `argumentConversion` and `consoleConversion`; `WithPendingLimit(s *Sandbox, limit int)` (test-only). Defaults `maxPendingTools = 64`, with effective pending bound `max(maxPendingTools, cap(s.sem))`, `maxConversionNodes = 4096`, `maxConversionDepth = 32`, `maxArgumentBytes = 64 * 1024`. Console uses its caller's `maxOutput` (`internal/tools/codeexec.go:26-29,97-101` sets 32 KiB).
- Produces files: `internal/sandbox/conversion.go`, `internal/sandbox/conversion_test.go`, `internal/sandbox/loop.go`, `internal/sandbox/sandbox.go`, `internal/sandbox/sandbox_shell.go`, `internal/sandbox/export_test.go`, `internal/sandbox/sandbox_internal_test.go`, `internal/sandbox/sandbox_test.go`, `AGENTS.md`, `docs/project/threat-model.md`.
- Produces tests: `TestRun_InnerAdmission`, `TestRun_BoundedConversion`, `TestRun_ArgumentOwnEnumerableKeys`, `TestRun_ConversionReentry`. Adjust existing `TestRun_ConsoleLogObjectMarshalFallback` and `TestRun_Truncation` where they exercise conversion or cap changes.

- [ ] **Step 1: Write failing admission and conversion assertions**

```go
// TestRun_InnerAdmission: hold the worker slot and fill the pending entries, then release.
if overflow != "sandbox: too many pending tool calls" || rejectedGetterReads != 0 || workersStarted != admitted || finished != admitted { t.Fatal(overflow, rejectedGetterReads, workersStarted, finished) }
// TestRun_BoundedConversion: table for individual node, depth and byte breaches.
if conversionError != "sandbox: value exceeds conversion limit" || valueReadsAfterBreach != 0 { t.Fatal(conversionError, valueReadsAfterBreach) }
if strings.Count(console, "[output truncated at ") != 1 || skippedConsoleGetterReads != 0 || !strings.Contains(deadlineOutput, "[execution timed out after ") { t.Fatal(console, deadlineOutput) }
// TestRun_ArgumentOwnEnumerableKeys: compare JSON with own enumerable string keys only.
if gotJSON != wantJSON || inheritedGetterReads != 0 || nonEnumerableGetterReads != 0 || !candidateLimitHit { t.Fatal(gotJSON, inheritedGetterReads, nonEnumerableGetterReads, candidateLimitHit) }
// TestRun_ConversionReentry: a getter starts a nested tool and console log, then throws.
if nestedError != "sandbox: conversion already in progress" || nestedReads != 0 || nestedOutput != "" || nextToolCalls != 1 { t.Fatal(nestedError, nestedReads, nestedOutput, nextToolCalls) }
```

Use cases for sparse arrays, circular or JSON-unrepresentable values, Unicode byte accounting, overridden built-ins, a throwing property check and inherited candidate floods. Check that overflow and failed conversion create no worker, including when the second call runs inside the first argument's getter.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/sandbox -run '^TestRun_(InnerAdmission|BoundedConversion|ArgumentOwnEnumerableKeys|ConversionReentry)$' -count=1`. Expected non-zero for pre-admission argument reads, unbounded conversion or reentry.

- [ ] **Step 3: Implement the bounded walk and wire it before user code**

In `conversion.go`, compile a host-owned JavaScript closure and capture its built-ins during runtime setup. Pass private Go sink callbacks to charge enumerated candidates before filtering, depth before descent, and UTF-8 output bytes before appending. Probe lengths before copying strings or visiting array entries. Check own enumerable string keys with the captured `propertyIsEnumerable` and enumerate incrementally with `for...in`. Use bounded scalar escaping and fixed conversion errors. Treat ordinary JSON-unrepresentable arguments as `{}`, as the prior contract does (`internal/sandbox/sandbox.go:347-358`), and distinguish that case from budget failure or exceptions raised by property access. Avoid arbitrary `Export`, `MarshalJSON`, whole-value serialization and unbounded key slices. Keep the single conversion flag around the entire walk, including primitive formatting that can touch VM state. Keep the converter and private sink callbacks unreachable from the script. Return `sandbox: value conversion failed` for a throwing check or getter unless the watchdog interrupted it.

In `loop.go`, reserve one pending entry on the VM goroutine before reading an argument. Refuse overflow or reentry there, release on conversion error, and release a completed entry before its VM postback runs user continuations. Spawn only after conversion succeeds and keep worker-slot acquisition off the VM goroutine. In `sandbox.go`, route console values through the same walk with remaining console bytes, preserve raw strings, JSON objects and arrays, and the other scalar spellings. Drop reentrant console calls and stop formatting arguments when the cap is hit. Emit one `... [output truncated at %d bytes]` marker and retain valid UTF-8. Preserve the watchdog and identity path from Task 1.

- [ ] **Step 4: Document Part A's invariants**

In `AGENTS.md` and `docs/project/threat-model.md`, state the worker cancellation order, pending and conversion budgets, and the residual native work and memory risks from spec lines 143-158. Keep the rule that no script value can trigger host conversion after the watchdog has been removed.

- [ ] **Step 5: Verify and gate Part A**

Run `go test -race ./internal/sandbox ./internal/tools ./internal/agent -count=1 && make check-go`. Expected all packages and the Go gate pass. Run `make check` before opening Part A. Expected exit 0 and all script and Go gates pass.

- [ ] **Step 6: Commit**

```bash
git add -- internal/sandbox/conversion.go internal/sandbox/conversion_test.go internal/sandbox/loop.go \
  internal/sandbox/sandbox.go internal/sandbox/sandbox_shell.go internal/sandbox/export_test.go \
  internal/sandbox/sandbox_internal_test.go internal/sandbox/sandbox_test.go AGENTS.md \
  docs/project/threat-model.md
git commit -m "fix: bound sandbox arguments and console capture"
```

Expected one commit with the listed paths.

## Part B. MCP server and shared integration

Ship Tasks 3 through 16 together after Part A. The final task is a manual verification pass. Keep the CLI operational in every commit. Expose the command only when process wiring can supply the complete MCP boundary.

File map. `internal/toolcall` owns the shared transaction and fences. `internal/workgate` owns work accounting and detached contexts. `internal/audit` owns logger settlement and file rotation. Auth owns SDK clients, cache and connector eligibility, with transport and redaction owning response handling. `internal/mcpserver` owns the SDK session, adapter and process supervision core. `internal/cli` composes the two surfaces and owns real descriptors and signals.

### Task 3: Share the audited invocation and explicit script completion

**Files:**

- Create: `internal/toolcall/invoke.go`, `internal/toolcall/framing.go`; test `internal/toolcall/invoke_test.go`, `internal/tools/mcp_audit_test.go`.
- Modify: `internal/agent/loop.go:526-771`; `internal/agent/framing.go:8-48`; `internal/agent/agent_internal_test.go:1404-1428`, `:1716-1749`; `internal/agent/dispatch_internal_test.go:289-310`; `internal/audit/audit.go:37-97`; `internal/audit/context.go:23-95`; `internal/tools/codeexec.go:134-168`, `:195-255`; `internal/tools/apireference_target.go:107-135`, `:216-251`; `test/lib/connector_audit/engine.py`.

**Interfaces:**

- Consumes: Task 1 `(*Sandbox).Run` and existing `audit.Sink`, `audit.Scope`, `schema.InvokableTool` (`internal/audit/audit.go:103-108`, `internal/audit/context.go:23-30`, `internal/schema/tool.go:21`).
- Produces: `toolcall.Invoke(ctx context.Context, in toolcall.Invocation) (string, toolcall.Outcome, error)`. `Invocation` fields are `Sink audit.Sink`, `Scope audit.Scope`, `Tool schema.InvokableTool`, `Name string`, `Args string`, `RedactArgs bool`, `Delegated bool`, `Redact func(string) string`, `ReplySuffix func() string`, `StopReason func() error`, `Prepare func(context.Context) (context.Context, func(), bool)`, `DeniedResult string` and `ScopedRun func(context.Context, string) (string, error)`. A nil `Tool` and `ScopedRun` mean unknown tool. `Prepare` is optional and runs after attempt.
- Produces: `toolcall.Outcome{Decision, Outcome, Result, Route string; Failures, Progress int; ScriptIncomplete bool}`; `toolcall.WrapUntrusted(toolName, content string) string`; `toolcall.EscapeFence(s, tag string) string`; `audit.DecisionDelegated = "delegated"`; `audit.OutcomeCancelled = "cancelled"`; `(*audit.Decision).Delegated bool`; `audit.Scope.Origin string`; `audit.Record.Origin string` serialized as optional `origin`; `audit.Record.AdmissionContext context.Context` excluded from JSON and set only for a delegated outer attempt; `audit.MarkScriptIncomplete(ctx context.Context)`; `(*audit.Failure).ScriptIncomplete() bool`; `audit.Delegated(ctx context.Context) bool`.
- Produces files: `internal/toolcall/invoke.go`, `internal/toolcall/framing.go`, `internal/toolcall/invoke_test.go`, `internal/tools/mcp_audit_test.go`, `internal/agent/loop.go`, `internal/agent/framing.go`, `internal/agent/agent_internal_test.go`, `internal/agent/dispatch_internal_test.go`, `internal/audit/audit.go`, `internal/audit/context.go`, `internal/tools/codeexec.go`, `internal/tools/apireference_target.go`, `test/lib/connector_audit/engine.py`.
- Produces tests: `TestInvoke_AuditEnvelope`, `TestInvoke_CancelledOutcome`, `TestCodeExecution_MCPAudit`, `TestAPIReference_MCPAudit` (both in `mcp_audit_test.go`), Python `_mcp_audit_selftest() -> None`. Migrate `TestInvokeIO_CancelsRunningToolOnInterrupt`, `TestCreditedFailures` and `TestDecisionLabel_AllStates` to exercise the new envelope or its outcome type.

- [ ] **Step 1: Write failing envelope and record assertions**

```go
// TestInvoke_AuditEnvelope, use an invocation that records progress and then fails.
if phases != "attempt,run,result,reply" || o.Decision != "delegated" || o.Progress != 1 || !fenced || leaked { t.Fatal(phases, o, reply) }
if failedAttemptSends != 0 || !errors.Is(fatal, audit.ErrLog) { t.Fatal(failedAttemptSends, fatal) }
// TestInvoke_CancelledOutcome.
if record.Outcome != "cancelled" || reply != "" || stopPrecedence != wantGateError { t.Fatal(record, reply, stopPrecedence) }
// TestCodeExecution_MCPAudit and TestAPIReference_MCPAudit.
if !o.ScriptIncomplete || o.Progress == 0 || !correctParentsOnBothPhases || !allMCPOrigin || publicDecision != "ungated" || targetedDecision != "unprompted" { t.Fatal(o, records) }
```

```python
# _mcp_audit_selftest, exercising connector_audit's paired audit checks.
assert valid_delegated_pair_passes
assert valid_ungated_and_unprompted_pairs_pass
assert missing_attempt_parent_fails and missing_result_parent_fails
assert wrong_origin_fails and wrong_session_or_run_fails
```

Exercise nil sink, failed result, child latch, ordinary Go error, prompt denial, scoped and unknown tools, and the CLI's existing failure-credit and fencing regressions in `internal/agent`.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/toolcall ./internal/tools -run '^(TestInvoke_(AuditEnvelope|CancelledOutcome)|Test(CodeExecution|APIReference)_MCPAudit)$' -count=1`. Expected non-zero for missing shared invocation/record contracts. Run `python3 -B test/lib/connector-audit-parser.py --selftest`. Expected the added MCP case fails on delegated records.

- [ ] **Step 3: Implement Invoke and switch the research loop to it**

Move attempt, scope/decision/failure/route recorders, invocation, result and fence into `toolcall.Invoke`. Attempt comes first. Retain the CLI's scoped/unknown handling and interrupt guard after the attempt via `Prepare`, its cancellation cleanup, host denial sentinel and `creditedFailures` in the agent. Preserve the agent fencing entry points as thin calls to the shared helpers. Delegated mode fully redacts text and Go errors, saves the audit result before computing `ReplySuffix`, and puts the suffix inside the same fence after redaction. Use the caller context as the delegated outer attempt's `AdmissionContext`. A gate stop beats client cancellation, which beats the tool outcome. If admitted, persist the result on cancellation and drop the reply. Treat a refused attempt with no write as a pre-admission return and propagate its stop reason. Propagate fatal audit errors without output. Use the same logger for child records. Carry origin through scope onto both phases of outer and child records, preserving the lookup dispositions. Record the outer ID on both script child phases and set script-incomplete explicitly in `code_execution.Run` when the sandbox fails, including after partial progress. Keep `ErrLog` fatal and preserve CLI failure counts.

Implement `_mcp_audit_selftest` and the actor/origin, decision, pair and parent checks in `engine.py`. Keep the live CLI audit policy and targeted read policy intact.

- [ ] **Step 4: Verify shared invocation**

Run `go test -race ./internal/toolcall ./internal/tools ./internal/agent ./internal/audit -count=1 && python3 -B test/lib/connector-audit-parser.py --selftest && make check-go`. Expected packages, parser selftest and Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/toolcall/invoke.go internal/toolcall/framing.go internal/toolcall/invoke_test.go \
  internal/tools/mcp_audit_test.go internal/agent/loop.go internal/agent/framing.go \
  internal/agent/agent_internal_test.go internal/agent/dispatch_internal_test.go internal/audit/audit.go \
  internal/audit/context.go internal/tools/codeexec.go internal/tools/apireference_target.go \
  test/lib/connector_audit/engine.py
git commit -m "refactor: share the audited tool call envelope"
```

Expected one commit with the listed paths.

### Task 4: Work admission, HTTP accounting and Egress wiring

**Files:**

- Create: `internal/workgate/gate.go`, `internal/workgate/http.go`, `internal/workgate/export_test.go`; tests `internal/workgate/gate_test.go`, `internal/workgate/http_test.go`, `internal/auth/workgate_wiring_test.go`.
- Modify: `go.mod`, `go.sum` if tidy changes it; `internal/auth/egress.go:53-71`; `internal/auth/egress_route.go:125-148`; `internal/auth/egress_sdk.go:56-71`; `internal/auth/gcp_token.go:46-63`; `internal/auth/bootstrap_fetch.go:91-119`; `internal/auth/github_probe_shell.go:49-63`; `internal/auth/k8s_fetch_shell.go:28-77`; `internal/auth/gitlab.go`; `internal/transport/transport.go:404-463`.

**Interfaces:**

- Consumes: `auth.Egress` and guarded transport customization (`internal/auth/egress_route.go:109-148`, `internal/transport/transport.go:442-462`).
- Produces: `workgate.New(root context.Context, cfg workgate.Config) *workgate.Gate`; `Config{WireRate rate.Limit; WireBurst, DetachedSlots int; OnAuditFailure func()}`; constants `DefaultWireRate = 32` per second, `DefaultWireBurst = 64`, `DefaultDetachedSlots = 16`; `(*Gate).Begin(ctx context.Context) (func(), error)`, `Close(reason error)`, `Reason() error`, `Wait(ctx context.Context) error`, `WrapHTTP(next http.RoundTripper) http.RoundTripper`; `ErrShutdown`, `ErrAuditFailure` and `ErrDetachedBusy` sentinels. Nil gate gives the pass-through behavior.
- Produces: `workgate.Timer` with `Stop() bool`; `workgate.Clock` with `Now() time.Time` and `AfterFunc(time.Duration, func()) workgate.Timer`; `workgate.RealClock() workgate.Clock`; test-only `workgate.WithClock(g *Gate, c Clock)` and `workgate.WithBeforeCommit(g *Gate, f func())`; `(*auth.Egress).WithWorkGate(g *workgate.Gate) *auth.Egress` returns a copy, `(*auth.Egress).WorkGate() *workgate.Gate`, `(*auth.Egress).ChargeHTTP(next http.RoundTripper) http.RoundTripper`.
- Produces files: `go.mod`, conditional `go.sum`, `internal/workgate/gate.go`, `internal/workgate/http.go`, `internal/workgate/export_test.go`, `internal/workgate/gate_test.go`, `internal/workgate/http_test.go`, `internal/auth/workgate_wiring_test.go`, `internal/auth/egress.go`, `internal/auth/egress_route.go`, `internal/auth/egress_sdk.go`, `internal/auth/gcp_token.go`, `internal/auth/bootstrap_fetch.go`, `internal/auth/github_probe_shell.go`, `internal/auth/k8s_fetch_shell.go`, `internal/auth/gitlab.go`, `internal/transport/transport.go`.
- Produces tests: `TestWorkGate_CommitOrder`, `TestWorkGate_HTTPResends`, `TestWorkGate_HTTPBodyLifetime`, `TestWorkGate_HTTPClientWiring`.

- [ ] **Step 1: Write failing work-boundary assertions**

```go
// TestWorkGate_CommitOrder: park the caller before commit after token wait.
if sent != 0 || !errors.Is(err, winningReason) || committedFirstStillCounted != 1 { t.Fatal(sent, err, committedFirstStillCounted) }
// TestWorkGate_HTTPResends: two GotConn events on one RoundTrip, then a real reused connection dropped before response.
if commits != 1 || debits != 2 || reusedConnRetryDebits != 2 { t.Fatal(commits, debits, reusedConnRetryDebits) }
// TestWorkGate_HTTPBodyLifetime and TestWorkGate_HTTPClientWiring.
if released != 1 || !linkedRootCancelled || !requestValuesAndDeadlineKept || unwrappedProductionClients != 0 || refusedBodyCloses != 1 { t.Fatal(probe) }
```

Run the order test for client cancellation, shutdown and audit failure, including audit reason upgrade after shutdown. In the body test independently force transport error, EOF, terminal read error, early close and repeated close. Keep the production wiring cases extensible for Tasks 8 and 9.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/workgate ./internal/auth -run '^TestWorkGate_(CommitOrder|HTTPResends|HTTPBodyLifetime|HTTPClientWiring)$' -count=1`. Expected non-zero for absent gate/wrapper or a send after closure.

- [ ] **Step 3: Implement the work gate and transport wrapper**

Implement the listed gate signatures in `gate.go`. Wait for a token outside the gate lock, with caller and root cancellation, then check reason and caller context at the commit under the lock. Close wakes waiters and audit wins over shutdown. Release committed work exactly once. `Wait` observes committed work and, after Task 6, detached workers. Keep the clock and precommit hook injected. Use fixed reasons `cynative mcp: shutting down`, `cynative mcp: audit failed` and `cynative mcp: detached work is busy`.

Implement `WrapHTTP` in `http.go`. Link root cancellation without dropping request values or deadlines and preserve existing trace callbacks. Call `Begin` before sending, close the request body on refusal, and hold until the body terminates or closes. Count each `GotConn` after the first using a nonwaiting `ReserveN` debit with no extra commit. The debit accounts for acquisition and cannot veto a resend. Preserve the finished transport's cleanup.

- [ ] **Step 4: Route production clients through ChargeHTTP**

Keep Egress responsible for proxy selection and wrap the finished transport after TLS, dial guard and routing. Cover generic/public catalogs and SDK clients, OAuth refresh and API clients, Azure SDK transport, GitHub and GitLab probes, bootstrap spec clients, pinned Kubernetes clients and the guarded per-request transport. Leave existing default behavior when Egress has no work gate. Audit settlement extends the lock in Task 5.

- [ ] **Step 5: Tidy and verify**

Run `go mod tidy && make mod-tidy-check && go test -race ./internal/workgate ./internal/auth ./internal/transport -count=1 && make check-go`. Expected only the approved rate promotion, tidy check exit 0, tests green and Go gate green.

- [ ] **Step 6: Commit**

```bash
git add -- go.mod go.sum internal/workgate/gate.go internal/workgate/http.go internal/workgate/export_test.go \
  internal/workgate/gate_test.go internal/workgate/http_test.go internal/auth/workgate_wiring_test.go \
  internal/auth/egress.go internal/auth/egress_route.go internal/auth/egress_sdk.go \
  internal/auth/gcp_token.go internal/auth/bootstrap_fetch.go internal/auth/github_probe_shell.go \
  internal/auth/k8s_fetch_shell.go internal/auth/gitlab.go internal/transport/transport.go
git commit -m "feat: account for guarded downstream work"
```

Expected one commit with the listed paths.

### Task 5: Audit append settlement and rotation bound

**Files:**

- Create: `internal/workgate/settlement.go`; tests `internal/workgate/settlement_test.go`, `internal/audit/mcp_settlement_test.go`.
- Modify: `internal/workgate/gate.go`, `internal/workgate/gate_test.go`; `internal/audit/audit.go:122-153`, `:186-244`; `internal/audit/audit_shell.go:17-69`; `internal/audit/export_test.go`.

**Interfaces:**

- Consumes: Task 4 `Gate`, `Clock`, `Timer`, `Begin`, `Close`, `Reason`, `Wait` and `ErrAuditFailure`.
- Produces: `(*workgate.Gate).StartAppend(admission context.Context, timeout time.Duration) (func(error) error, error)`; `(*workgate.Gate).StartOpen(timeout time.Duration) (func(error) error, error)`; `audit.AppendSettlement func(context.Context, time.Duration) (func(error) error, error)`; `audit.WithAppendSettlement(start AppendSettlement, timeout time.Duration) audit.Option`; `audit.WithTextRedactor(redact func(string) string) audit.Option`; `audit.FileConfig.MaxBackups int`; `audit.WithMarshal(l *Logger, marshal func(any) ([]byte, error))` (test-only).
- Produces files: `internal/workgate/settlement.go`, `internal/workgate/settlement_test.go`, `internal/workgate/gate.go`, `internal/workgate/gate_test.go`, `internal/audit/mcp_settlement_test.go`, `internal/audit/audit.go`, `internal/audit/audit_shell.go`, `internal/audit/export_test.go`.
- Produces tests: `TestWorkGate_AppendSettlement`, `TestWorkGate_OpenSettlement`, `TestAudit_MCPAppendSettlement`, `TestAudit_MCPBackupCap`; extends Task 4 `TestWorkGate_CommitOrder`.

- [ ] **Step 1: Write failing settlement and rotation assertions**

```go
// TestWorkGate_AppendSettlement and TestAudit_MCPAppendSettlement.
if committedDuringAppend != 0 || !errors.Is(lateSuccess, audit.ErrLog) || !errors.Is(sticky, audit.ErrLog) { t.Fatal(committedDuringAppend, lateSuccess, sticky) }
if timelyErr != nil || failureCallbacks != 1 || shortWriteWasSuccess || sentAfterSiblingLatch != 0 { t.Fatal(observation) }
// TestWorkGate_OpenSettlement and TestAudit_MCPBackupCap.
if expiredOpenWasPublished || upgradeReason != workgate.ErrAuditFailure || retainedBackups != 10 { t.Fatal(expiredOpenWasPublished, upgradeReason, retainedBackups) }
```

Cover timely full append, marshal failure, write failure, short write, timer winning while the writer is blocked, and late completion winning the scheduling race over the timer callback. In the rotation test drive the writer with small test thresholds and wait for cleanup before counting files.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/workgate ./internal/audit -run '^Test(WorkGate_(AppendSettlement|OpenSettlement)|Audit_MCP(AppendSettlement|BackupCap))$' -count=1`. Expected non-zero for absent settlement or a late/short write incorrectly succeeding.

- [ ] **Step 3: Implement settlement and logger integration**

In `settlement.go`, validate the optional outer-attempt admission context, mark the append pending and arm a clock-backed ticket under the gate lock. Reject a cancelled or stopped outer attempt before writing any bytes, without latching a client cancellation. A cancellation after the append starts settles the attempt and is recorded on its result. Allow already-admitted result appends during orderly shutdown, while audit failure stays sticky. `Wait` includes pending settlement, so ordinary shutdown cannot choose its exit status until that state resolves or the hard deadline wins. A commit observing pending waits outside the lock and retries without taking a second token. The completion and timer paths settle the same ticket once. Both check expiry and close for audit failure before waking waiters. Call the failure signal without holding the gate lock and never log from the gate. Use the same deadline arbitration for open; a timely success is usable only while the gate is open. The supervisor owns actual sink publication in Task 15.

In `audit.go`, enter the optional settlement port under the logger mutex before marshal or append, passing the record's admission context. Treat short writes as failures, latch the settlement error on resume even after a successful write, and retain `errors.Is(err, audit.ErrLog)`. Keep logger then gate as the lock order and preserve holds on the logger. Pass `MaxBackups` through to lumberjack. Task 16 selects 10 for MCP alongside the existing configurable size, retention and compression. CLI keeps the zero-value backup setting (`internal/audit/audit_shell.go:58-65`).

- [ ] **Step 4: Verify settlement**

Run `go test -race ./internal/workgate ./internal/audit ./internal/toolcall -count=1 && make check-go`. Expected package tests and the Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/workgate/settlement.go internal/workgate/settlement_test.go internal/workgate/gate.go \
  internal/workgate/gate_test.go internal/audit/mcp_settlement_test.go internal/audit/audit.go \
  internal/audit/audit_shell.go internal/audit/export_test.go
git commit -m "feat: settle audit appends before downstream commits"
```

Expected one commit with the listed paths.

### Task 6: Detached lifetimes and bounded bootstrap flights

**Files:**

- Create: `internal/workgate/detached.go`, `internal/auth/export_test.go`; tests `internal/workgate/detached_test.go`, `internal/auth/bootstrap_cache_test.go`.
- Modify: `internal/workgate/gate.go`; `internal/auth/cert_cache.go:19-102`; `internal/auth/lazyinit.go:25-65`; `internal/auth/azure/specs_store.go:59-137`, `:191-265`; `internal/auth/{aks,aws,azure,eks,gcp,gke,k8sgate,kubernetes}.go` at their provider and gate constructors; `internal/auth/registration.go:27-72`, `:110-127`, `:339-368`, `:484-532`; `internal/auth/registration_internal_test.go:419-558`; `internal/auth/provider_shell.go:124-248`; `internal/auth/github_probe_shell.go:23-41`; `internal/auth/hardening.go:6`; `internal/tools/apireference_bootstrap_test.go`.

**Interfaces:**

- Consumes: Task 4 `(*Egress).WorkGate`, `(*Gate).Begin`, `Wait`, `Clock`, `ErrDetachedBusy`; existing `auth.BootstrapObserver` (`internal/auth/target_reference.go:91-125`).
- Produces: `workgate.DetachedContext(caller, root context.Context, timeout time.Duration) (context.Context, context.CancelFunc)`; `(*Gate).Spawn(caller context.Context, work func()) error`; `(*Gate).Root() context.Context`; `auth.GetProvidersContext(ctx context.Context, cfg HardeningConfig, verbose bool, onStatus func(ConnectorStatus)) []Provider`; `HardeningConfig.Diagnostics io.Writer`; `(*registrationDeps).registerKube(ctx context.Context, verbose bool) connectorOutcome`; `resolveGithubToken(ctx context.Context, gate *workgate.Gate) (string, bool, error)`; `azure.SpecStoreConfig.Root context.Context` and `WorkGate *workgate.Gate`.
- Produces: `(*syncCache[T]).get(ctx context.Context, key string, fetch func(context.Context) (T, error)) (T, error)` with injected `root context.Context`, `gate *workgate.Gate`, `clock workgate.Clock`, `capacity int`; `mcpBootstrapCapacity = 128` successes per cache; `WithBootstrapClock[T any](c *TestBootstrapCache[T], clock workgate.Clock)` and `NewTestBootstrapCache[T any](root context.Context, gate *workgate.Gate, timeout time.Duration, capacity int) *TestBootstrapCache[T]` (test-only; `TestBootstrapCache[T]` exposes `Get` with the `get` signature).
- Produces files: `internal/workgate/detached.go`, `internal/workgate/detached_test.go`, `internal/auth/bootstrap_cache_test.go`, `internal/workgate/gate.go`, `internal/auth/cert_cache.go`, `internal/auth/lazyinit.go`, `internal/auth/azure/specs_store.go`, `internal/auth/aks.go`, `internal/auth/aws.go`, `internal/auth/azure.go`, `internal/auth/eks.go`, `internal/auth/gcp.go`, `internal/auth/gke.go`, `internal/auth/k8sgate.go`, `internal/auth/kubernetes.go`, `internal/auth/registration.go`, `internal/auth/registration_internal_test.go`, `internal/auth/provider_shell.go`, `internal/auth/github_probe_shell.go`, `internal/auth/hardening.go`, `internal/auth/export_test.go`, `internal/tools/apireference_bootstrap_test.go`.
- Produces tests: `TestWorkGate_DetachedSlots`, `TestWorkGate_DetachedContext`, `TestBootstrapCache_FlightExpiry`, `TestBootstrapCache_Retention`, `TestAPIReference_DetachedBootstrapParent`. Adapt `TestRegisterKube_Outcome` and `TestRegisterKube_Eager` to the context parameter.

- [ ] **Step 1: Write failing lifetime assertions**

```go
// TestWorkGate_DetachedSlots and TestBootstrapCache_FlightExpiry.
if !errors.Is(full, workgate.ErrDetachedBusy) || joinedSlotDelta != 0 || slotsBeforeOldExit != 2 || winner != "replacement" || cached != winner { t.Fatal(observation) }
// TestBootstrapCache_Retention: exercise the production eviction order with a capacity of two.
if fetches != 4 || survivingHits != 2 || refetchAttemptParent != "new-call" || refetchResultParent != "new-call" { t.Fatal(observation) }
// TestWorkGate_DetachedContext and TestAPIReference_DetachedBootstrapParent.
if value != want || callerCancelledWorker || callerDeadlineInherited || !rootCancelledWorker || !timeoutCancelledWorker || remainingRootCallbacks != 0 { t.Fatal(observation) }
if bootstrapAttemptParent != lookupID || bootstrapResultParent != lookupID { t.Fatal(records) }
```

Use a counting root to exercise cleanup after completion and timeout for all three context owners. Drive expiry with all waiters gone and gate closure while a worker still owns its slot. Verify stale completion cannot delete a replacement flight or insert a cache value, and a deadline crossed ahead of callback also discards its result.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/workgate ./internal/auth ./internal/tools -run '^Test(WorkGate_Detached(Slots|Context)|BootstrapCache_(FlightExpiry|Retention)|APIReference_DetachedBootstrapParent)$' -count=1`. Expected non-zero for absent slots or a stale publication and lost parent.

- [ ] **Step 3: Implement detached accounting and cache flights**

`Spawn` reserves before launch, checks caller and close, returns busy without starting on exhaustion, and releases only on worker exit. Joiners skip it. In `DetachedContext`, strip caller deadline and cancellation with `context.WithoutCancel`, derive the owner's deadline if any, and register root cancellation with `context.AfterFunc`. Cleanup stops the registration and cancels the child. A root already cancelled must be visible immediately.

In `syncCache.get`, create and publish one keyed flight under the cache lock after rechecking the caller and acquiring its slot. A root or deadline callback retires that exact flight, records its error and closes its done signal regardless of waiter count. Completion publishes only if the same flight is current and still live by context and clock. Waiters leave independently. Failed and retired flights never enter the success map. In MCP mode use FIFO insertion eviction at capacity 128 for all managed resolution, token and ClusterRole caches. The CLI default has no count cap. Eviction leads to a fresh fetch under its new observer.

- [ ] **Step 4: Wire the remaining owners and startup context**

Thread root, slots and cleanup into shared cache sites, the GKE contextless token worker, caller-goroutine lazy init, Azure's coalesced index loader, GitHub's startup token resolution, the detached identity/metadata startup probes and any equivalent detached callers. Azure keeps one specified load without timeout replacement. Preserve the initial caller's observer and hold. Joined registration fan-out remains joined. Start provider discovery from the supplied context, use that context for kubeconfig probing and inject the diagnostics writer. Keep the public CLI discovery wrapper using a background default. Task 8 threads the same root through the helper paths.

- [ ] **Step 5: Verify ownership**

Run `go test -race ./internal/workgate ./internal/auth/... ./internal/tools -count=1 && make check-go`. Expected lifetime, cache, parent-link, default CLI and Go gate tests pass.

- [ ] **Step 6: Commit**

```bash
git add -- internal/workgate/detached.go internal/workgate/detached_test.go \
  internal/auth/bootstrap_cache_test.go internal/workgate/gate.go internal/auth/cert_cache.go \
  internal/auth/lazyinit.go internal/auth/azure/specs_store.go internal/auth/aks.go internal/auth/aws.go \
  internal/auth/azure.go internal/auth/eks.go internal/auth/gcp.go internal/auth/gke.go \
  internal/auth/k8sgate.go internal/auth/kubernetes.go internal/auth/registration.go \
  internal/auth/registration_internal_test.go internal/auth/provider_shell.go \
  internal/auth/github_probe_shell.go internal/auth/hardening.go internal/auth/export_test.go \
  internal/tools/apireference_bootstrap_test.go
git commit -m "fix: bound detached bootstrap work and cache flights"
```

Expected one commit with the listed paths.

### Task 7: Bound public catalog downloads and GCP fan-out

**Files:**

- Create: `internal/auth/cloudauth/http.go`, `internal/auth/gcp/export_test.go`; tests `internal/auth/cloudauth/http_test.go`, `internal/auth/gcp/catalog_limits_test.go`.
- Modify: `internal/auth/cloudauth/http_shell.go:14-61`; `internal/auth/gcp/catalog_shell.go:45-129`; `internal/auth/gcp/catalog.go:71-84`, `:311-342`; `internal/auth/gcp/iamdataset_shell.go:19`; `internal/auth/gcp/identity_shell.go:81-104`; `internal/auth/azure/catalog_shell.go:85-130`; `internal/auth/aws/fetch_shell.go:15-21`; `internal/auth/aws/archive.go:86-131`, `:312-339`; `internal/auth/aws/archive_internal_test.go`.

**Interfaces:**

- Consumes: Task 4 Egress HTTP boundary and the cache's stale-on-fetch-error behavior (`internal/cache/cache.go:96-112`).
- Produces: `cloudauth.ReadBounded(r io.Reader, maxBytes int64) ([]byte, error)`, `cloudauth.ErrBodyTooLarge`; `GetJSON[T any](ctx context.Context, client *http.Client, url string, maxBytes int64) (T, int, error)`; `GetBytes(ctx context.Context, client *http.Client, url, bearer string, maxBytes int64) ([]byte, error)`. Caps are `discoveryDirectoryBytes = 8 << 20`, `discoveryDocumentBytes = 16 << 20`, `discoveryDirectoryItems = 2048`, `maxConcurrentDocFetches = 16`, `tokeninfoBytes = 1 << 20`, `gcpIAMDatasetBytes = 32 << 20`, `azureCatalogBytes = 64 << 20`, `awsMetadataBytes = 256 << 20`, `awsArchiveEntryBytes = 32 << 20`. Use those caller-specific constants on each listed call site.
- Produces: `gcp.WithCatalogLimits(cfg CatalogConfig, directoryBytes, documentBytes int64, items, fanout int) CatalogConfig` (test-only).
- Produces files: `internal/auth/cloudauth/http.go`, `internal/auth/cloudauth/http_test.go`, `internal/auth/cloudauth/http_shell.go`, `internal/auth/gcp/catalog_limits_test.go`, `internal/auth/gcp/catalog_shell.go`, `internal/auth/gcp/catalog.go`, `internal/auth/gcp/iamdataset_shell.go`, `internal/auth/gcp/identity_shell.go`, `internal/auth/azure/catalog_shell.go`, `internal/auth/aws/fetch_shell.go`, `internal/auth/aws/archive.go`, `internal/auth/aws/archive_internal_test.go`, `internal/auth/gcp/export_test.go`.
- Produces tests: `TestHTTP_BoundedBody`, `TestGCPCatalog_OversizeFallback`, `TestAWSArchive_OversizeEntry`, `TestGCPIdentity_OversizeTokeninfo`.

- [ ] **Step 1: Write failing bounded-fetch assertions**

```go
// TestGCPCatalog_OversizeFallback: separately breach byte and item bounds.
if coldGateErr == nil || staleGateErr != nil || staleReads != 1 || overflowDocSends != 0 || peakOpenFetches != 16 { t.Fatal(observation) }
// TestHTTP_BoundedBody, TestAWSArchive_OversizeEntry and TestGCPIdentity_OversizeTokeninfo.
if exactErr != nil || !errors.Is(extraByteErr, cloudauth.ErrBodyTooLarge) || !archiveRejectedIndexAndExtract || !tokeninfoRejected { t.Fatal(observation) }
```

Use a barrier to hold document fetches at 16. Cover inflated content, clean EOF at cap, a read error, a document overflow, and both stale and absent cache paths. Use the tokeninfo assertion in `catalog_limits_test.go`.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/auth/{cloudauth,gcp,aws} -run '^Test(HTTP_BoundedBody|GCPCatalog_OversizeFallback|AWSArchive_OversizeEntry|GCPIdentity_OversizeTokeninfo)$' -count=1`. Expected non-zero for absent byte, item or goroutine bounds.

- [ ] **Step 3: Implement shared fetch and fan-out bounds**

Read at most cap plus one before decoding and fail on excess. Add limits for every `GetJSON` and `GetBytes` call including the GCP IAM dataset at 32 MiB, tokeninfo, and AWS archive index and direct extraction. Reject a directory beyond its byte or item cap before dispatch. Keep stale snapshot fallback; with no usable snapshot propagate the failure to the classifier. Move joined scheduling into covered core with `errgroup.Group.SetLimit`, reserve before starting each goroutine, and hold the document's slot through body read. Preserve cancellation and per-document assembly behavior. Apply these limits to both surfaces.

- [ ] **Step 4: Verify bounded catalogs**

Run `go test -race ./internal/auth/... ./internal/cache -count=1 && make check-go`. Expected stale fallback, denial, byte caps, fan-out and Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/auth/cloudauth/http.go internal/auth/cloudauth/http_test.go \
  internal/auth/cloudauth/http_shell.go internal/auth/gcp/catalog_limits_test.go \
  internal/auth/gcp/catalog_shell.go internal/auth/gcp/catalog.go internal/auth/gcp/iamdataset_shell.go \
  internal/auth/gcp/identity_shell.go internal/auth/azure/catalog_shell.go internal/auth/aws/fetch_shell.go \
  internal/auth/aws/archive.go internal/auth/aws/archive_internal_test.go internal/auth/gcp/export_test.go
git commit -m "fix: bound connector catalog downloads and fan-out"
```

Expected one commit with the listed paths.

### Task 8: Charge AWS clients and opaque credential calls

**Files:**

- Create: `internal/auth/mcp_aws.go`, `internal/auth/mcp_aws_shell.go`, `internal/auth/credential_work.go`; tests `internal/auth/mcp_aws_test.go`, `internal/auth/credential_work_test.go`.
- Modify: `internal/auth/egress_sdk.go:19-54`; `internal/auth/provider_shell.go:142-255`; `internal/auth/registration.go:27-72`, `:134-201`, `:436-499`; `internal/auth/registration_internal_test.go:58-68`, `:658-889`; `internal/auth/aws.go:126-160`; `internal/auth/gitlab_glab.go:225-277`; `internal/auth/gitlab_glab_shell.go:46-62`, `:88-122`; `internal/auth/gitlab_shell.go`; `internal/auth/github_probe_shell.go:23-41`; `internal/auth/azure/credential.go`; `internal/auth/azure/credential_shell.go:41-89`; `internal/auth/workgate_wiring_test.go`; `internal/auth/export_test.go`.

**Interfaces:**

- Consumes: Tasks 4 and 6 `Egress.ChargeHTTP`, `Egress.WorkGate`, `Gate.Begin`, `Gate.Root`, `Gate.Spawn` and `GetProvidersContext`.
- Produces: `(*Egress).mcpAWSOptions() []func(*awsconfig.LoadOptions) error`; `(*Egress).awsChargedClient(dial, headers, overall time.Duration) *http.Client`; `validateAWSProfile(env awsconfig.EnvConfig, profile *awsconfig.SharedConfig) error`; `ErrMCPCredentialHelper` with `cynative mcp: executable credential helpers are unavailable`; `ErrMCPAWSCA` with `cynative mcp: custom AWS CA bundles are unavailable`.
- Produces: `beginCredentialWork(ctx context.Context, gate *workgate.Gate) (func(), error)`; `discoverGitLabCred(ctx context.Context, loginHost, apiHost string, gate *workgate.Gate) (glabCredential, error)`; `glabFetch(cred glabCredential, gate *workgate.Gate) func() (*oauth2.Token, error)`; `azure.NewCredentialChainWithWorkGate(clientOpts azcore.ClientOptions, gate *workgate.Gate) (azcore.TokenCredential, error)`; `WithAWSConfigSources(e *Egress, env func() (awsconfig.EnvConfig, error), profile func(context.Context, awsconfig.EnvConfig) (*awsconfig.SharedConfig, error)) *Egress` (test-only).
- Produces constants: `mcpAWSHTTPTimeout = 20*time.Second`, `mcpAWSRetrieveTimeout = 10*time.Second`, `mcpIMDSDialTimeout = 250*time.Millisecond`, `mcpIMDSHeaderTimeout = 500*time.Millisecond`, `mcpIMDSHTTPTimeout = 1*time.Second`.
- Produces files: `internal/auth/mcp_aws.go`, `internal/auth/mcp_aws_shell.go`, `internal/auth/credential_work.go`, `internal/auth/mcp_aws_test.go`, `internal/auth/credential_work_test.go`, `internal/auth/egress_sdk.go`, `internal/auth/provider_shell.go`, `internal/auth/registration.go`, `internal/auth/registration_internal_test.go`, `internal/auth/aws.go`, `internal/auth/gitlab_glab.go`, `internal/auth/gitlab_glab_shell.go`, `internal/auth/gitlab_shell.go`, `internal/auth/github_probe_shell.go`, `internal/auth/azure/credential.go`, `internal/auth/azure/credential_shell.go`, `internal/auth/workgate_wiring_test.go`, `internal/auth/export_test.go`.
- Produces tests: `TestMCP_AWSHTTPBoundary`, `TestMCP_DeclinesCredentialHelpers`, `TestWorkGate_OpaqueHelpers`, `TestWorkGate_CachedCredentials`; extends `TestWorkGate_HTTPClientWiring` and adapts `TestGitlabOutcome`, `TestGitlabOutcome_Skips`, `TestGitlabOutcome_HostAdmissionPrecedesDiscovery` and `TestGitlabOutcome_AdmittedHostStillDiscovers`.

- [ ] **Step 1: Write failing SDK and helper assertions**

```go
// TestMCP_AWSHTTPBoundary: real SDK service retry, container and fast IMDS variants.
if sdkSends != chargedSends || redirectNextSends != 0 || !waiterReleased || !bodyAndHeaderStallsBounded || !imdsShortTimeoutsPinned { t.Fatal(observation) }
if awsRegisteredWithEnvCA || eksRegisteredWithProfileCA || caDiagnostic != "cynative mcp: custom AWS CA bundles are unavailable" { t.Fatal(observation) }
// TestMCP_DeclinesCredentialHelpers and TestWorkGate_OpaqueHelpers.
if helperLaunches != 0 || helperDiagnostic != "cynative mcp: executable credential helpers are unavailable" || afterCloseLaunches != 0 || activeHelperReleasedEarly || maxSerializedHelpers != 1 { t.Fatal(observation) }
// TestWorkGate_CachedCredentials.
if cachedAWSRetrieveErr != nil || cachedAWSCharges != 0 || nextWireSends != 0 { t.Fatal(observation) }
```

Cover a selected and nested process profile, both AWS CA sources, an unselected process profile, CLI defaults, STS and SSO wiring, and 307 and 308 with the gate closed after the first send. Drive waiter expiry and root closure while the SDK refresh still owns the body. Add the Google cases in Task 9.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/auth -run '^Test(MCP_(AWSHTTPBoundary|DeclinesCredentialHelpers)|WorkGate_(OpaqueHelpers|CachedCredentials|HTTPClientWiring))$' -count=1`. Expected non-zero for absent charged clients or a helper/CA source incorrectly admitted.

- [ ] **Step 3: Implement AWS MCP client options and source refusal**

Reuse SDK selection and parsing for the effective profile, shared paths and source-profile chain using injected loaders and the same selection for validation and final load. Inspect before any retrieve, preserving ambient sources with no shared profile. Refuse effective `credential_process` and custom CA settings before registering AWS or EKS. Use a per-load `WithProcessCredentialOptions` callback to confirm selection during SDK load and refuse the returned config before any retrieve if it ran, including a profile change between preflight and load (AWS config `resolve_credentials.go:139-184,262-279`). Never print settings, paths or helper arguments in the fixed diagnostics. Use the same Egress-routed bounded client for general AWS and endpoint credentials, with a distinct IMDS client supplied via `WithEC2RoleCredentialOptions`. Preserve 250 ms dial and 500 ms header bounds explicitly because the IMDS defaults apply to `BuildableClient` only (IMDS `api_client.go:281-295`, AWS config `resolve_credentials.go:409-427`). Supply that same IMDS client to defaults-mode auto discovery through `DefaultsModeOptions`, preserving mode selection (AWS config `resolve.go:374-403`). Strip `Location` at the charged SDK transport on redirect statuses so both 307 and 308 yield one send. Add finite direct `Retrieve` waits without charging cached credentials, and let detached refresh HTTP keep its independent deadline, commit and root link. Preserve CLI SDK settings.

- [ ] **Step 4: Charge opaque helpers after serialization**

Hold one work unit around each Azure developer-source acquisition, startup `gh` lookup and actual `glab` launch, from just before invocation to worker return. Serialize `glab` acquisition and refresh with one cancellable lock per registrar/source family and take the charge only after the lock. The contextless refresh uses the process root and keeps the existing helper timeout and output limits (`internal/auth/gitlab_glab_shell.go:16-23,46-62`). Startup `glab` uses its caller's context. Preserve static credentials and cache hits. Keep command execution and OS reads in injected shell ports.

- [ ] **Step 5: Verify charged AWS and opaque work**

Run `go test -race ./internal/auth/... -count=1 && make check-go`. Expected all boundary and cached-hit tests pass, with both AWS/EKS refusal cases having zero uncharged sends.

- [ ] **Step 6: Commit**

```bash
git add -- internal/auth/mcp_aws.go internal/auth/mcp_aws_shell.go internal/auth/credential_work.go \
  internal/auth/mcp_aws_test.go internal/auth/credential_work_test.go internal/auth/egress_sdk.go \
  internal/auth/provider_shell.go internal/auth/registration.go internal/auth/registration_internal_test.go \
  internal/auth/aws.go internal/auth/gitlab_glab.go internal/auth/gitlab_glab_shell.go \
  internal/auth/gitlab_shell.go internal/auth/github_probe_shell.go internal/auth/azure/credential.go \
  internal/auth/azure/credential_shell.go internal/auth/workgate_wiring_test.go internal/auth/export_test.go
git commit -m "feat: bound AWS SDK and opaque credential work for MCP"
```

Expected one commit with the listed paths.

### Task 9: Inject charged Google ADC and metadata

**Files:**

- Create: `internal/auth/mcp_adc.go`, `internal/auth/mcp_adc_shell.go`; test `internal/auth/mcp_adc_test.go`.
- Modify: `internal/auth/explicit.go:68-92`; `internal/auth/provider_shell.go:198-213`, `:299-317`; `internal/auth/gcp_shell.go:21-47`, `:57-111`; `internal/auth/gcp/identity_shell.go:24-77`; `internal/auth/gcp/identity.go`; `internal/auth/gcp.go:164-174`; `internal/auth/gke.go:86-107`, `:144-153`; `internal/auth/gke_shell.go:17-30`; `internal/auth/workgate_wiring_test.go`; `internal/auth/mcp_aws_test.go`; `internal/auth/credential_work_test.go`; `internal/auth/export_test.go`.

**Interfaces:**

- Consumes: Tasks 4, 6, 7 and 8 `Egress.ChargeHTTP`, `Gate.Begin`, `Gate.Root`, `Gate.Spawn`, `cloudauth.ReadBounded`, `ErrMCPCredentialHelper` and `beginCredentialWork`.
- Produces: `type ADCFinder func(context.Context, ...string) (*google.Credentials, error)`; `(*Egress).adcFinder() ADCFinder`; `(*Egress).googleMetadataClient() *metadata.Client`; `tokenForContext(ctx context.Context, ts oauth2.TokenSource) (*oauth2.Token, error)`; `gcp.IdentityConfig.FindCredentials func(context.Context, ...string) (*google.Credentials, error)` and `MetadataClient *metadata.Client`; `WithADCInputs(e *Egress, lookup func(string) (string, bool), readFile func(string) ([]byte, error), homeDir string, transport http.RoundTripper) *Egress` (test-only).
- Produces constants: `mcpMetadataProbeTimeout = 500*time.Millisecond` for one attempt, `mcpMetadataRequestTimeout = 2*time.Second`, `mcpMetadataBodyBytes = 64 << 10`, `mcpMetadataRefreshTimeout = 5*time.Second`, and `mcpMetadataReuseExpiry = 30*time.Second`.
- Produces files: `internal/auth/mcp_adc.go`, `internal/auth/mcp_adc_shell.go`, `internal/auth/mcp_adc_test.go`, `internal/auth/explicit.go`, `internal/auth/provider_shell.go`, `internal/auth/gcp_shell.go`, `internal/auth/gcp/identity_shell.go`, `internal/auth/gcp/identity.go`, `internal/auth/gcp.go`, `internal/auth/gke.go`, `internal/auth/gke_shell.go`, `internal/auth/workgate_wiring_test.go`, `internal/auth/mcp_aws_test.go`, `internal/auth/credential_work_test.go`, `internal/auth/export_test.go`.
- Produces tests: `TestMCP_GoogleADCBoundary`; extends `TestMCP_DeclinesCredentialHelpers`, `TestWorkGate_HTTPClientWiring`, `TestWorkGate_CachedCredentials`, `TestWorkGate_OpaqueHelpers`.

- [ ] **Step 1: Write failing ADC boundary assertions**

```go
// TestMCP_GoogleADCBoundary: explicit file outranks well-known, which outranks metadata.
if !explicitWon || !wellKnownWon || badExplicitFellBack || blackholeSends != 1 || !fastNegative { t.Fatal(observation) }
if projectPath != "/computeMetadata/v1/project/project-id" || !emailAndScopedTokenSeen || !flavorChecked || !bodyCapped || redirectSends != 0 || postLatchSends != 0 || usedDefaultClient { t.Fatal(observation) }
// Extend TestMCP_DeclinesCredentialHelpers and TestWorkGate_CachedCredentials.
if executableLaunches != 0 || diagnostic != "cynative mcp: executable credential helpers are unavailable" || oauthReuseCharges != 0 || directAdapterCharges != 1 { t.Fatal(observation) }
```

Exercise registration, separate startup probe, role validation, lazy identity, each metadata operation and refresh independently. Verify caller/root cancellation, per-request and fresh refresh deadlines, late latch before a retry, Windows well-known path, and selection with missing versus unreadable files.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/auth -run '^Test(MCP_(GoogleADCBoundary|DeclinesCredentialHelpers)|WorkGate_(HTTPClientWiring|CachedCredentials|OpaqueHelpers))$' -count=1`. Expected non-zero for unaccounted ADC access, nondeterministic fallback, helper execution or a slow negative.

- [ ] **Step 3: Implement the injected ADC factory and metadata transport**

Use one factory across registration, the separate probe, role validation and lazy identity construction. Select `GOOGLE_APPLICATION_CREDENTIALS`, then the SDK well-known file under the existing platform rules, then metadata. Fail for unreadable/invalid explicit ADC. Inspect executable external-account JSON, including nested sources that can invoke it, before SDK parsing. Reuse SDK JSON parsing with the bounded refresh client. Direct file-backed adapter calls take a work unit even on adapter cache hits. Context-aware call sites pass the caller's context to the check. Contextless calls use the root. Put ordinary OAuth reuse ahead of the adapter and charge real HTTP independently. Preserve the CLI constructor path with default fields.

Use `metadata.NewClient` with a direct charged client and the SDK's link-local authority or operator `GCE_METADATA_HOST` override. Wrap responses to refuse redirects, require `Metadata-Flavor: Google` and reject excess before the library reads an unbounded body. Make detection a single charged 500 ms project request, using an attempt-once transport for that probe which refuses subsequent retry sends and cancels the probe context on the first terminal failure. Use `GetWithContext("project/project-id")` to avoid the package cache mutex (`metadata.go:100-115`). Reuse that client for email and the scoped access token endpoint. Do not use `OnGCE` or the default metadata client. Build retained metadata tokens under a fresh root-linked operation deadline and `oauth2.ReuseTokenSourceWithExpiry`. No fallback after a metadata error.

- [ ] **Step 4: Verify the ADC boundary**

Run `go test -race ./internal/auth/... -count=1 && make check-go`. Expected every production path charged, a fast off-GCE negative, nil-gate CLI tests passing, and the Go gate green.

- [ ] **Step 5: Commit**

```bash
git add -- internal/auth/mcp_adc.go internal/auth/mcp_adc_shell.go internal/auth/mcp_adc_test.go \
  internal/auth/explicit.go internal/auth/provider_shell.go internal/auth/gcp_shell.go \
  internal/auth/gcp/identity_shell.go internal/auth/gcp/identity.go internal/auth/gcp.go internal/auth/gke.go \
  internal/auth/gke_shell.go internal/auth/workgate_wiring_test.go internal/auth/mcp_aws_test.go \
  internal/auth/credential_work_test.go internal/auth/export_test.go
git commit -m "feat: route Google ADC and metadata through charged clients"
```

Expected one commit with the listed paths.

### Task 10: Identify eligible GitHub signed redirects

**Files:**

- Create: `internal/auth/redirect.go`, `internal/auth/github_redirect.go`, `internal/auth/testdata/github_redirects.json`; test `internal/auth/github_redirect_test.go`.
- Modify: `internal/auth/github.go:92-169`; `internal/auth/github/table.go:194-230`; `internal/auth/github/classifier.go:25-90`; `internal/auth/github/classifier_internal_test.go`.

**Interfaces:**

- Consumes: existing `authreq.View` and `github.ClassifyRequest` (`internal/auth/authreq/authreq.go:49`, `internal/auth/github/classifier.go:50`).
- Produces: `(*github.Table).LookupWithTemplates(method, path string) (routes []Route, templates []string)`; `github.Access.Templates []string`; `auth.WithRedirectCheck(ctx context.Context) context.Context`; `auth.RedirectDocumenter` with `EligibleRedirect(ctx context.Context, req authreq.View, status int, location string) bool`; `auth.EligibleRedirect(ctx context.Context, providerName string, providers []Provider, req authreq.View, status int, location string) bool`; `auth.IsSignedRedirectHost(host string) bool`.
- Produces files: `internal/auth/redirect.go`, `internal/auth/github_redirect.go`, `internal/auth/testdata/github_redirects.json`, `internal/auth/github_redirect_test.go`, `internal/auth/github.go`, `internal/auth/github/table.go`, `internal/auth/github/classifier.go`, `internal/auth/github/classifier_internal_test.go`.
- Produces tests: `TestGitHub_SignedRedirectEligibility`, `TestGitHub_RouteTemplates`.

- [ ] **Step 1: Write the failing eligibility matrix**

```go
// TestGitHub_RouteTemplates: tie plus the single-trailing-slash reading.
if !slices.Equal(templates, wantAllTopRankedTemplates) || !slices.Equal(routes, legacyRoutes) { t.Fatal(templates, routes) }
// TestGitHub_SignedRedirectEligibility: capture-derived cases plus mutations.
if !fixtureEligible || mutationsEligible != 0 || tiedRouteEligible || gitLabEligible || headEligible || optionsEligible { t.Fatal(observation) }
```

Use table cases for wrong issuer, wire method/status/route/scheme/host/port, userinfo, fragment, non-RFC 3986 bytes, bad percent escapes, a missing/repeated/unknown/empty key, omitted `=`, empty value and each value-rule mismatch. Pin the literal matched route including any path with tied variants.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/auth ./internal/auth/github -run '^TestGitHub_(SignedRedirectEligibility|RouteTemplates)$' -count=1`. Expected non-zero for missing route proof and eligibility.

- [ ] **Step 3: Pin the signed-download entries and implement pure eligibility**

In `github_redirects.json` use sanitized captures from real redirects in each candidate family: repository tarball and zipball, release asset, Actions artifact, run logs and job logs. Obtain the first response without following it on operator-owned fixtures. Pass the header to the sanitizer in memory and persist only the sanitized fixture. Keep only response status, destination authority, path shape and key names, then replace every sensitive value with fabricated strings that preserve the tested format. Record vendor source and capture provenance per admitted row. GitHub's endpoints establish GET routes and 302 behavior. GitHub's runner networking references supply candidate authorities. Confirm each authority and the full allowed/required key set and literal or bounded value rules against the first-party signing format and the sanitized fixture. Use exact authorities absent a vendor-published pattern. Treat unsigned redirects and any family whose complete entry cannot be supported as ineligible. Do not broaden GitHub's admitted download hosts or admit GitLab. [Repository archives](https://docs.github.com/en/rest/repos/contents#download-a-repository-archive-tar), [Release assets](https://docs.github.com/en/rest/releases/assets#get-a-release-asset), [Actions artifacts](https://docs.github.com/en/rest/actions/artifacts#download-an-artifact), [Run logs](https://docs.github.com/en/rest/actions/workflow-runs#download-workflow-run-logs), [Job logs](https://docs.github.com/en/rest/actions/workflow-jobs#download-job-logs-for-a-workflow-run), [GitHub host evidence](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [Azure SAS signing](https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas), [AWS presigning](https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html).

Make `LookupWithTemplates` return every top-ranked template per existing path reading and leave authorization on the existing union of ceilings. `EligibleRedirect` is implemented only by GitHub, requires all retained templates to name the same entry, and checks the wire method as sent. Use `WithRedirectCheck` before authorization to retain the immutable table that authorized this MCP call. The optional connector check looks it up again without refetching or consulting a replacement table, and checks raw query pieces before decoding. It never follows a redirect. Keep the same destination rules for `IsSignedRedirectHost` so redaction covers the exact registered destination set.

- [ ] **Step 4: Verify eligibility**

Run `go test -race ./internal/auth ./internal/auth/github -count=1 && make check-go`. Expected every admitted row has a passing sanitized fixture, malformed and ambiguous variants fail eligibility, and existing gate tests and Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/auth/redirect.go internal/auth/github_redirect.go \
  internal/auth/testdata/github_redirects.json internal/auth/github_redirect_test.go internal/auth/github.go \
  internal/auth/github/table.go internal/auth/github/classifier.go \
  internal/auth/github/classifier_internal_test.go
git commit -m "feat: identify signed redirects from classified GitHub reads"
```

Expected one commit with the listed paths.

### Task 11: Sanitize Location and isolate exact signed URLs

**Files:**

- Create: `internal/transport/location.go`, `internal/redact/mcp.go`; tests `internal/transport/location_test.go`, `internal/redact/mcp_test.go`.
- Modify: `internal/transport/transport.go:78-115`, `:185-370`, `:404-463`, `:484-523`; `internal/transport/export_test.go`; `internal/redact/redact.go:30-47`, `:85-109`, `:161-194`.

**Interfaces:**

- Consumes: Task 3 `Invocation.ReplySuffix`, Task 4 `Egress.ChargeHTTP`, Task 10 `auth.WithRedirectCheck`, `auth.EligibleRedirect` and `auth.IsSignedRedirectHost`.
- Produces: `redact.NewMCP(isSignedHost func(string) bool) *redact.Redactor`; `transport.WithMCPResponses(r *redact.Redactor) transport.Option`; `transport.WithRedirects(ctx context.Context, nonce string) (context.Context, func() string)`; `(*redirectState).add(host, exactURL string) (string, bool)`; `(*redirectState).resolve(marker string) (string, bool)`; `(*redirectState).replySuffix() string`. Result heading `Signed download URLs` followed by index and exact URL per line.
- Produces: `maxSignedURLs = 8`, `maxSignedURLBytes = 4096`; marker `cynative-location:<call-nonce>:<index>:<host>` with one-based index and opaque host-generated nonce; malformed marker `[invalid Location]`; removed suffix marker `[redacted Location data]`; `WithResponseTransport(wrap func(http.RoundTripper) http.RoundTripper) transport.Option` (test-only).
- Produces files: `internal/transport/location.go`, `internal/redact/mcp.go`, `internal/transport/location_test.go`, `internal/redact/mcp_test.go`, `internal/transport/transport.go`, `internal/transport/export_test.go`, `internal/redact/redact.go`.
- Produces tests: `TestMCP_LocationWireFailures`, `TestMCP_LocationReplies`, `TestMCP_LocationFollow`, `TestMCP_SignedHostRedaction`.

- [ ] **Step 1: Write failing leak and follow assertions**

Call `transport.Client` directly with `transport.WithMCPResponses` and a context from `transport.WithRedirects`. Exercise both `Execute` and `ExecuteStructured`.

```go
// internal/transport/location_test.go
// TestMCP_LocationWireFailures: real wire for invalid Location, malformed field and malformed trailer.
if malformedParsedHeaderErr != nil || invalidHeaderValue != "[invalid Location]" || unknownTrailerKeyVisible || malformedWireEchoed { t.Fatal(observation) }
// TestMCP_LocationReplies: markers in transport output and exact URLs in the suffix builder, including text clip and extra header values.
if gotExactURL != fixtureURL || !markerInOutput || exactURLInOutputOrAudit || ninthEligible || tooLongEligible || extraLocationSurvived { t.Fatal(observation) }
// TestMCP_LocationFollow: direct guarded transport calls on one redirect state.
if followWireURL != fixtureURL || followAuditURL != marker || forgedSends != 0 || staleSends != 0 || deniedFollowSends != 0 { t.Fatal(observation) }
// internal/redact/mcp_test.go
// TestMCP_SignedHostRedaction: encoded arguments, later untrusted transport output and URL-bearing errors.
if strings.Contains(outputOrLog, unknownSigningValue) || strings.Contains(outputOrLog, fragment) { t.Fatal(outputOrLog) }
```

Run malformed-wire cases through both transport output paths and inspect audit and diagnostics. Exercise ordinary redirects with and without sensitive suffixes, signed shapes rejected by Task 10, trailers and trailer declarations, and four error classes. Use concurrent transport calls to insert and follow markers on one redirect state, and test a valid follow beside a gate denial such as the GraphQL-path check. Use the same MCP redactor to check an unknown signing key in a later call's arguments.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/{transport,redact} -run '^TestMCP_(LocationWireFailures|LocationReplies|LocationFollow|SignedHostRedaction)$' -count=1`. Expected non-zero for absence of per-call delivery or exposure of raw wire text.

- [ ] **Step 3: Implement MCP Location policy at the guarded boundary**

Keep per-call redirect state under a mutex, keyed by complete issued marker. Resolve before the existing scheme, host, action, query, credential and dial checks, keeping the original arguments for logging and the provider blocks. An unissued or stale marker reaches the ordinary scheme denial. Use `auth.WithRedirectCheck` before authorizing, then pass the authorized request view and context to the per-request wrapper. Use the first parsed header from each response, remove all `Location` header values before `http.Client` sees the response, and restore just the safe replacement before the advisory audit and formatting. Use `[invalid Location]` on parse failure. For ineligible parsed values preserve scheme, host, explicit port and path, with `[redacted Location data]` for a stripped userinfo, query or fragment. Drop all `Location` trailers and declarations after the read, including on a clipped response. Preserve the CLI response path by default.

Map MCP `Do` and body-read errors without retaining raw causes. Match typed causes with `errors.Is` or `errors.As`, using `http request blocked by dial guard` for address/proxy dial refusals, `http request TLS failed` for TLS and certificate classes, `http request timed out` for timeout, and `http request failed` for everything else. Use that mapping in both output paths. Cancellation classification stays with the envelope.

- [ ] **Step 4: Implement the full redaction mode**

MCP redacts `Location` as any other header and uses full `Redact` for the sandbox. Add target-host URL query and fragment scrubbing to every redaction pass, including encoded JSON/prose and audit. Use the same host predicate as eligibility. The audit and verbose paths never format the exact download list. `WithRedirects` returns a suffix builder whose exact URLs are appended only by `Invoke` after clipping and final redaction, within the untrusted fence. The RFC 3986 character check keeps the fence escape from changing those bytes.

- [ ] **Step 5: Verify Location handling**

Run `go test -race ./internal/{transport,redact,toolcall} -count=1 && make check-go`. Expected leak, exact delivery, follow, legacy behavior and Go gate tests pass.

- [ ] **Step 6: Commit**

```bash
git add -- internal/transport/location.go internal/redact/mcp.go internal/transport/location_test.go \
  internal/redact/mcp_test.go internal/transport/transport.go \
  internal/transport/export_test.go internal/redact/redact.go
git commit -m "feat: isolate signed Location URLs in MCP results"
```

Expected one commit with the listed paths.

### Task 12: Share tool construction, argument contracts and connector context

**Files:**

- Create: `internal/schema/arguments.go`, `internal/agent/connector_context.go`, `internal/cli/toolset.go`; tests `internal/schema/arguments_test.go`, `internal/agent/connector_context_test.go`, `internal/tools/mcp_contract_test.go`, `internal/tools/mcp_location_test.go`, `internal/cli/toolset_internal_test.go`.
- Modify: `internal/agent/prompt.go:10-95`, `:105-167`; `internal/agent/prompt_internal_test.go`; `internal/cli/research.go:158-173`, `:646-683`; `internal/cli/wire_shell.go:217-219`; `internal/tools/httptool.go:21-55`; `internal/tools/codeexec.go:44-123`, `:131-168`, `:330-391`; `internal/tools/apireference.go:53-87`, `:118-200`; `internal/transport/transport.go:185-213`.

**Interfaces:**

- Consumes: Task 1 `Sandbox.Run`, Task 3 `audit.Delegated`, `toolcall.Invoke` and `Invocation.ReplySuffix`, Task 11 `transport.WithRedirects`, `transport.WithMCPResponses` and `redact.NewMCP`; existing `agent.ConnectorMeta` (`internal/agent/agent.go:61-64`).
- Produces: `schema.ValidateArguments(raw string, s *jsonschema.Schema) error`; `tools.Surface uint8` with `tools.SurfaceCLI` and `tools.SurfaceMCP`; `tools.NewHTTPRequestToolFor(providers []auth.Provider, egress *auth.Egress, surface tools.Surface, r *redact.Redactor) schema.InvokableTool`; `tools.NewAPIReferenceToolFor(providers []auth.Provider, egress *auth.Egress, sink audit.Sink, surface tools.Surface, r *redact.Redactor) schema.InvokableTool`; `tools.NewCodeExecutionToolFor(inner []schema.InvokableTool, verbose io.Writer, maxConcurrency int, sink audit.Sink, surface tools.Surface, r *redact.Redactor) (schema.InvokableTool, error)`. Existing constructors remain CLI wrappers.
- Produces: `(*deps).buildRawToolSet(providers []auth.Provider, egress *auth.Egress, cfg config.Config, verbose io.Writer, sink audit.Sink, surface tools.Surface, r *redact.Redactor) ([]schema.InvokableTool, error)`; `agent.ConnectorInstructions(providers []auth.Provider, meta map[string]agent.ConnectorMeta, redact func(string) string) string`; `agent.SanitizeMetadata(value string, maxBytes int, redact func(string) string) string`; `agent.ConnectorIdentity(name, value string) string`; `identityUnavailable = "identity unavailable"`, `metadataValueBytes = 256`, `instructionLeadChars = 512`, `instructionMaxChars = 4095`.
- Produces files: `internal/schema/arguments.go`, `internal/schema/arguments_test.go`, `internal/agent/connector_context.go`, `internal/agent/connector_context_test.go`, `internal/agent/prompt.go`, `internal/agent/prompt_internal_test.go`, `internal/cli/toolset.go`, `internal/cli/toolset_internal_test.go`, `internal/cli/research.go`, `internal/cli/wire_shell.go`, `internal/tools/httptool.go`, `internal/tools/codeexec.go`, `internal/tools/apireference.go`, `internal/tools/mcp_contract_test.go`, `internal/tools/mcp_location_test.go`, `internal/transport/transport.go`.
- Produces tests: `TestValidateArguments_MCPContract`, `TestConnectorInstructions_IdentityAndBounds`, `TestMCP_ToolArgumentContract`, `TestMCP_FreshSandbox`, `TestMCP_ToolLocationEndToEnd`, `TestToolSet_SharedFactories`. Extend `TestSanitizeMeta_ControlCharsReplacedWithSpaces` and retain existing CLI prompt and tool wiring tests.

- [ ] **Step 1: Write failing argument, context, factory and Location assertions**

```go
// TestValidateArguments_MCPContract and TestMCP_ToolArgumentContract.
if omittedAccepted || nullAccepted || missingRequiredAccepted || unknownFieldAccepted || emptyScriptRan || parserAndSchemaDisagree { t.Fatal(observation) }
// TestConnectorInstructions_IdentityAndBounds: test all connector families and hostile identity input.
if invalid != "identity unavailable" || !leadSelfContained || utf8.RuneCountInString(instructions) >= 4096 || markerWasSplit || bidiOrSeparatorsRemain || !sameInventoryRules { t.Fatal(observation) }
// TestMCP_FreshSandbox and TestToolSet_SharedFactories.
if secondGotState || cliLostState || sandboxBuiltAtMCPRegistration || mcpApprovalCalls != 0 || !samePrimitives || nestedAPIReferenceExposed { t.Fatal(observation) }
// TestMCP_ToolLocationEndToEnd: direct HTTP and scripted calls through the MCP tool factories.
if gotExactURL != fixtureURL || !strings.Contains(fencedReply, marker) || exactURLOutsideReplyList || followWireURL != fixtureURL || followAuditURL != marker || forgedSends != 0 || staleSends != 0 || deniedFollowSends != 0 { t.Fatal(observation) }
```

Check required and conditional fields, extra keys, nested auth blocks, case-variant JSON names, nullable fields, HTTP method enum, whitespace-only script, bytes surviving to parser/audit, scope/credential/untrusted rules, and absent or overlong inventory. Assert MCP description variants occur ahead of the nested schema.

In `internal/tools/mcp_location_test.go`, invoke MCP `http_request` and `code_execution` through `toolcall.Invoke` with a fresh redirect state and its reply suffix builder per call. Exercise direct text output and scripted inner `http_request` in both structured and text execution. For the scripted text path, expose only `schema.InvokableTool` on the same HTTP tool. Assert that the exact signed URL appears only in the reply list inside the fence, with a marker in the tool output and no exact URL in the audit, verbose output or diagnostics. Follow an issued marker through actual guarded inner calls on the same state and count zero sends for forged, stale and gate-denied follows.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/{schema,agent,tools,cli} -run '^Test(ValidateArguments_MCPContract|ConnectorInstructions_IdentityAndBounds|MCP_(ToolArgumentContract|FreshSandbox|ToolLocationEndToEnd)|ToolSet_SharedFactories)$' -count=1`. Expected non-zero for missing MCP contracts, session state isolation and Location handling at the tool boundary.

- [ ] **Step 3: Implement the argument contracts and tool factories**

Build the MCP schema variants from existing reflected tool definitions. Validate at the tool parser using the same properties, required fields and primitive, enum, object and array constraints the schema advertises. Preserve raw arguments for the tool and audit. Reject omitted, null, unknown or case-variant members, duplicate keys and missing required fields in MCP. Require non-blank code; advertise its pattern as well. Match nullable and intentionally ignored fields separately. Keep messages fixed for structural failures and let tool-specific authorization failures retain their reasons and hints. In particular, keep irrelevant `api_reference` connector blocks opaque in the parser and make those schema branches unconstrained when irrelevant, while the selected block and required selector follow the connector's existing checks (`internal/tools/apireference.go:173-200`). Apply strict validation to script inner MCP HTTP as well. Retain CLI parsing and schema behavior.

Use the shared factory path for CLI and MCP. Apply only CLI approvals and keep CLI's persistent sandbox. In MCP build the sandbox lazily after admitted, valid script arguments and use full redaction for sandbox input/output and verbose arguments. Pass the same redactor into both HTTP result paths and targeted reads. A common description source covers data fencing and no caller-provided credentials, plus the MCP instructions for fresh state, one approval covering every inner request, execution within Cynative, placeholders and stripped ordinary queries.

- [ ] **Step 4: Implement shared connector instructions and identity checks**

Share prompt rule text and connector line rendering. Emit fixed safety and scope rules first so the first 512 characters stand alone, and append only complete inventory lines that fit under 4096 characters. Include detected connector name, fixed description and posture plus a validated identity. Use the primary connector grammar for managed aliases EKS, GKE and AKS. Validate AWS account plus STS/IAM ARN, GCP project plus principal email (including valid single-field variants), GitHub login, GitLab login and optional served ASCII authority or authority alone, Azure GUID or UPN, and kubeconfig host and optional port. Use the existing emitted identity shapes (`internal/auth/provider_shell.go:261-271,299-329`, `internal/auth/inventory.go:128-143`, `internal/auth/gitlab.go:136-145`, `internal/auth/registration.go:335-365,421-424`). Replace control, format, line and paragraph separator runes in shared metadata. Redact before clipping, honor UTF-8 and whole redaction markers, and use `identity unavailable` on validation failure. Flag inventory as advisory. Include default-policy and audit-enabled qualifiers, missing identifier and access ceiling rules, no-caller-credential instructions, and untrusted data treatment. Omit orchestration, budgets and welcome text.

- [ ] **Step 5: Verify contracts and shared construction**

Run `go test -race ./internal/{schema,agent,tools,cli} -count=1 && make check-go`. Expected MCP contracts and CLI defaults pass alongside the Go gate.

- [ ] **Step 6: Commit**

```bash
git add -- internal/schema/arguments.go internal/schema/arguments_test.go internal/agent/connector_context.go \
  internal/agent/connector_context_test.go internal/agent/prompt.go internal/agent/prompt_internal_test.go \
  internal/cli/toolset.go internal/cli/toolset_internal_test.go internal/cli/research.go \
  internal/cli/wire_shell.go internal/tools/httptool.go internal/tools/codeexec.go \
  internal/tools/apireference.go internal/tools/mcp_contract_test.go internal/tools/mcp_location_test.go \
  internal/transport/transport.go
git commit -m "refactor: share tool factories and connector instructions"
```

Expected one commit with the listed paths.

### Task 13: SDK server, tool admission and reply contract

**Files:**

- Create: `internal/mcpserver/server.go`, `internal/mcpserver/reply.go`; tests `internal/mcpserver/server_test.go`, `internal/mcpserver/reply_test.go`.
- Modify: `go.mod`, `go.sum`.

**Interfaces:**

- Consumes: Task 3 `toolcall.Invoke`, `toolcall.Invocation`, `toolcall.Outcome`; Task 4 gate reasons; Task 11 `transport.WithRedirects`; Task 12 raw tools and instructions.
- Produces: `mcpserver.New(cfg mcpserver.ServerConfig) *mcpserver.Server`; `(*Server).Run(ctx context.Context, transport mcp.Transport) error`; `(*Server).StopAdmission()`; `(*Server).Wait(ctx context.Context) error`; `ServerConfig{Root context.Context; Tools []schema.InvokableTool; Instructions string; Sink audit.Sink; SessionID, RunID string; NewID func() string; Redact func(string) string; StopReason func() error; RequestContext func(context.Context, jsonrpc.ID) (context.Context, func()); AllowRequest func() bool}`. A nil request-context port preserves SDK cancellation. A nil rate port indicates the adapter already checked.
- Produces: `BusyText = "cynative mcp: busy, retry shortly"`, `ShutdownText = "cynative mcp: shutting down"`, `AuditErrorText = "cynative mcp: audit failed"`, `WireRateText = "cynative mcp: request rate exceeded"`; `CodeWireRate = -32001`, `CodeShutdown = -32002`, `CodeAuditFailure = -32003`; `DefaultRequestRate = 16` per second, `DefaultRequestBurst = 32`; `busyResult(redact func(string) string) *mcp.CallToolResult`; `fixedRPCMessage(code int64) string`.
- Produces files: `internal/mcpserver/server.go`, `internal/mcpserver/reply.go`, `internal/mcpserver/server_test.go`, `internal/mcpserver/reply_test.go`, `go.mod`, `go.sum`.
- Produces tests: `TestMCP_ToolsAndRevisions`, `TestMCP_ToolResults`, `TestMCP_Admission`, `TestMCP_SDKCancellation`, `TestMCP_SubscriptionsListen`, `TestMCP_FixedRPCMessages`.

- [ ] **Step 1: Write failing in-memory SDK assertions**

```go
// TestMCP_ToolsAndRevisions and TestMCP_ToolResults.
if !slices.Equal(sortedNames, []string{"api_reference", "code_execution", "http_request"}) || !toolsOnly || listChanged || !openWorld || readOnly || !latestAndLegacy || !rawArgsEqual { t.Fatal(observation) }
if !fenced || leaked || completedPartialIsError || !throwPartialIsError || !timeoutPartialIsError || !noProgressDenialIsError { t.Fatal(observation) }
// TestMCP_Admission and TestMCP_SDKCancellation.
if busyText != "cynative mcp: busy, retry shortly" || busyAudits != 0 || !disabledAuditAdmitted || failedAttemptSends != 0 || cancelOutcome != "cancelled" || cancelledReplyDelivered { t.Fatal(observation) }
// TestMCP_SubscriptionsListen and TestMCP_FixedRPCMessages.
if !ackWithEmptySubscriptions || !listenReturned || unknownSDKCodeText != "internal error" { t.Fatal(observation) }
```

Use `mcp.NewInMemoryTransports` for tools/list, legacy negotiation, sessionless 2026-07-28, all three success/denial/error paths, SDK cancellation, rate replies through the injected limiter, audit outcomes and a late child latch. Drive the actual low-level handler with omitted, null, missing and unknown arguments. Assert one content block and a result record before any reply.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/mcpserver -run '^TestMCP_(ToolsAndRevisions|ToolResults|Admission|SDKCancellation|SubscriptionsListen|FixedRPCMessages)$' -count=1`. Expected non-zero for absent server or SDK module.

- [ ] **Step 3: Add the SDK and implement the server and reply helpers**

Pin v1.9.0. `go mod tidy` may add the SDK's unavoidable `github.com/segmentio/encoding` v0.5.4 and `github.com/segmentio/asm` v1.1.3 (SDK `go.mod:8,16`, `internal/json/json.go:14`). Register the raw schemas and exact bytes with `(*mcp.Server).AddTool` (`mcp/server.go:338`, `mcp/protocol.go:312-321`). Set the tools-only capabilities explicitly and no keepalive. Keep `Server.Run` on a session lifecycle context distinct from the caller root used by tool handlers, so stopping admission can still return a fixed best-effort reply. Set instructions during construction. Use the injected receiving middleware to correlate the SDK request ID with cancellation and check the in-memory rate port only when provided. Treat rate-limited `tools/call` as busy and any other rate-limited request as the fixed JSON-RPC error. Permit the SDK to acknowledge a subscription request and return.

Take the one active slot without waiting. Refuse shutdown, audit latch, busy or already cancelled requests before attempting admission, and release the slot after the result settles. With auditing enabled, admission is the successful attempt write. With auditing disabled, admission is taking the slot with the audit precondition satisfied. Preserve SDK context values, link process cancellation, and give each admitted call one fresh host ID and redirect state. Set origin and actor contract to `mcp`, fixed session/run IDs, depth 0 and delegated mode. Never use the caller's JSON-RPC ID or self-reported client name for audit identity. Audit failure beats shutdown, then caller cancellation, then tool outcome. Cancellation drops reply while keeping the result record. Convert ordinary Go errors into one fully redacted fenced text block with `isError: true`. For nil Go error, set `isError` for incomplete scripts and for an error or denial with no progress. Preserve partial output.

Use fixed text by code: `parse error`, `invalid request`, `method not found`, `invalid params`, `unsupported protocol version`, the three fixed server error constants, and `internal error` for all other codes. Apply full redaction to fixed text and tool text except the per-call URL list. The adapter applies the code mapping to SDK-level errors in Task 14.

- [ ] **Step 4: Tidy and verify**

Run `go mod tidy && make mod-tidy-check && go test -race ./internal/mcpserver ./internal/toolcall -count=1 && make check-go`. Expected only the pinned SDK and its required transitives/checksums added, tidy has no diff, and focused tests and Go gate pass.

- [ ] **Step 5: Commit**

```bash
git add -- internal/mcpserver/server.go internal/mcpserver/reply.go internal/mcpserver/server_test.go \
  internal/mcpserver/reply_test.go go.mod go.sum
git commit -m "feat: serve guarded tools through the MCP SDK"
```

Expected one commit with the listed paths.

### Task 14: Bounded stdio frames, cancellation and request rate

**Files:**

- Create: `internal/mcpserver/stdio.go`, `internal/mcpserver/wire.go`; tests `internal/mcpserver/stdio_test.go`, `internal/mcpserver/wire_fuzz_test.go`; test seams `internal/mcpserver/export_test.go`.

**Interfaces:**

- Consumes: Task 13 `Server.Run`, request context port, `busyResult`, `fixedRPCMessage`, `CodeWireRate`, `WireRateText` and default request rate/burst.
- Produces: `mcpserver.NewStdio(in io.Reader, out io.Writer, cfg mcpserver.StdioConfig) *mcpserver.Stdio`; `StdioConfig{Limits mcpserver.StdioLimits; AllowRequest func() bool; OnStop func(error); Redact func(string) string}`; `StdioLimits{FrameBytes, InFrames, InBytes, Pending, OutFrames, OutBytes int}`; `DefaultStdioLimits() StdioLimits` with 1 MiB frame, 16 inbound frames / 4 MiB, 64 pending requests, and 16 outbound frames / 24 MiB.
- Produces: `(*Stdio).Start()`, `Read(p []byte) (int, error)`, `Write(p []byte) (int, error)`, `Close() error`, `Transport() *mcp.IOTransport`, `RequestContext(ctx context.Context, id jsonrpc.ID) (context.Context, func())`, `Drain(ctx context.Context) error`; `decodeWireFrame(frame []byte) (wireFrame, error)`; `wireFrame` with ordered message envelopes and batch flag; `PendingCount(s *Stdio) int` and `ReservedCount(s *Stdio) int` (test-only).
- Produces fixed diagnostics: `cynative mcp: invalid stdio frame`, `cynative mcp: duplicate request ID`, `cynative mcp: stdio frame limit exceeded`, `cynative mcp: stdio inbound buffer limit exceeded`, `cynative mcp: stdio pending request limit exceeded`, `cynative mcp: stdio outbound queue limit exceeded`, `cynative mcp: stdin read failed`, `cynative mcp: stdout write failed`.
- Produces files: `internal/mcpserver/stdio.go`, `internal/mcpserver/wire.go`, `internal/mcpserver/stdio_test.go`, `internal/mcpserver/wire_fuzz_test.go`, `internal/mcpserver/export_test.go`.
- Produces tests: `TestMCP_StdioPump`, `TestMCP_StdioPending`, `TestMCP_StdioLegacyBatch`, `TestMCP_StdioLimits`, `TestMCP_StdioEnvelope`, `TestMCP_StdioWrite`, `TestMCP_WireRate`, `FuzzStdioEnvelope`.

- [ ] **Step 1: Write failing pipe and SDK assertions**

```go
// TestMCP_StdioPump, TestMCP_StdioPending and TestMCP_StdioLegacyBatch.
if writeBlocked || !cancelReachedHandler || !eofTriggered || bufferedCancelledDelivered || pendingAfterCancelBursts != 0 || afterFlushReuseRefused || !beforeFlushReuseClosed { t.Fatal(observation) }
if batchEntryReleasedEarly || batchCancelledMemberReplied || allCancelledBatchWrote || mixedRateBatchSplit || modernBatchAccepted { t.Fatal(observation) }
// TestMCP_StdioLimits, TestMCP_StdioEnvelope, TestMCP_StdioWrite and TestMCP_WireRate.
if breachesWithoutFixedDiagnostic != 0 || invalidIDsAccepted != 0 || !rawParamsEqual || !rawResultEqual || sdkErrorEchoed || !supportedVersionsKept || !shortWriteStops || !writeErrorStops { t.Fatal(observation) }
if rateToolText != "cynative mcp: busy, retry shortly" || rateOtherCode != -32001 || invalidRequestsEscapedRate || rejectedAudits != 0 { t.Fatal(observation) }
```

With stdout held, write a reply and non-reply, cancel, then EOF. Test over 64 cancelled calls one by one with no replies on both protocol generations. Check duplicate active and queued IDs never reach the SDK or emit an inline duplicate/null-ID error. Replace test writers with barrier and error writers. Cover four limits including frame/byte variants where relevant, every known duplicate member, bad ID and malformed-frame branch, floods of dropped notifications and responses, unsupported version data and teardown of unanswered entries. Include seeds for every parser branch. Rate-test raw unknown methods, malformed params, an unsupported version, and pre-initialization errors with a peer draining replies. Assert rate is charged once before SDK validation even in mixed legacy batches.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/mcpserver -run '^(TestMCP_(Stdio(Pump|Pending|LegacyBatch|Limits|Envelope|Write)|WireRate)|FuzzStdioEnvelope)$' -count=1`. Expected non-zero for missing adapter and rate checks.

- [ ] **Step 3: Implement the pump, pending state and outbound queue**

Use `IOTransport{Reader: adapter, Writer: adapter, MaxLineLength: generousLimit}` with the SDK cap above the bounded rebuild's maximum (`mcp/transport.go:149-161`). The pump owns stdin and reads complete newline-terminated frames under the cap, even before SDK startup. `Read` hands out one frame at a time. Token-decode only exact envelope members and cancellation `params.requestId`; reject duplicate known members and invalid IDs before any dispatch. Accept string or exact int64 literal IDs with no fraction/exponent, preserve ID type and use the raw `params` span when rebuilding. Reject invalid JSON and empty batches. Drop client responses, unrelated notifications and repeat initialized notifications. Cancel immediately without a slot or outbound space. Ignore missing, finished, malformed and initialize cancellation; remove a still-buffered request, or cancel its delivered context. Keep all state under bounded queues and maps, with no pump waits on SDK or peer.

Debit the nonwaiting limiter at the pump for every recognized request before SDK validation. Prepare fixed local overload replies without forwarding the over-rate member. For mixed legacy batches, keep local replies indexed with that bounded batch until the SDK's reply frame arrives, merge surviving members in request order and omit cancelled members. A batch with only rate-refused requests uses one local batch frame and an all-filtered batch with no replies writes nothing. Preserve array framing and the SDK's negotiated batch rejection on forwarded frames. For a local-only batch with replies, use the SDK's last negotiated revision as observed on initialization replies, or the SDK's per-request revision where present, so the local overload path cannot acknowledge a batch the selected revision forbids. Carry local replies in the same bounded queue accounting, never write the real stdout from the pump, and stop on any storage overflow.

On enqueue, move each completed ID from pending to a reservation owned by the queued frame. Release on flush or final drop. A cancelled delivered request stays reserved until its reply is discarded or teardown retires it. Teardown retires all unanswered entries, cancels contexts and drops frames as appropriate, preserving only flush-owned reservations until drain/drop. A duplicate reserved ID closes with a fixed diagnostic. `Write` does bounded local work only, drops cancelled replies and empty batches, and rewrites JSON-RPC error messages/data by code, keeping the ID, code and only the version-mismatch supported list (`mcp/server.go:2217-2227`). Preserve result payload spans. The writer alone touches stdout and holds each frame's charge through the write. On error or short write, trigger stop and reject later writes. SDK `Close`, EOF and read errors signal stop without closing descriptors. Let the supervisor bound writer drain.

- [ ] **Step 4: Verify adapter behavior and parser seeds**

Run `go test -race ./internal/mcpserver -count=1 && make check-go`. Expected adapter and SDK tests and all seed cases pass. Expected Go gate exit 0.

- [ ] **Step 5: Commit**

```bash
git add -- internal/mcpserver/stdio.go internal/mcpserver/wire.go internal/mcpserver/stdio_test.go \
  internal/mcpserver/wire_fuzz_test.go internal/mcpserver/export_test.go
git commit -m "feat: bound MCP stdio framing and request handling"
```

Expected one commit with the listed paths.

### Task 15: Supervise startup, audit open and shutdown

**Files:**

- Create: `internal/mcpserver/supervisor.go`, `internal/mcpserver/diagnostics.go`; tests `internal/mcpserver/supervisor_test.go`, `internal/mcpserver/diagnostics_test.go`.
- Modify: `internal/workgate/settlement.go`; `internal/mcpserver/export_test.go`.

**Interfaces:**

- Consumes: Tasks 4 and 5 `Gate.Close`, `Gate.Wait`, `Gate.StartOpen`, `Gate.Reason`, `workgate.Clock`, `audit.ErrLog`; Task 13 `Server.StopAdmission`, `Server.Wait`; Task 14 `Stdio.Start`, `Stdio.Drain`.
- Produces: `mcpserver.NewSupervisor(cfg mcpserver.SupervisorConfig) *mcpserver.Supervisor`; `SupervisorConfig{CancelRoot context.CancelFunc; Gate *workgate.Gate; Clock workgate.Clock; Exit func(int); Diagnostics *mcpserver.Diagnostics; StartupDone <-chan struct{}; CloseSession, DrainWriter func(context.Context) error}`; `(*Supervisor).Stop(reason error)`, `(*Supervisor).ConfigureAudit(enabled bool) bool`, `(*Supervisor).AttachServer(server *Server) bool`, `(*Supervisor).OpenAudit(root context.Context, open func() (audit.Sink, func() error, error)) (audit.Sink, error)`, `(*Supervisor).Wait(ctx context.Context) error`. Open success publication and stop share an ordering point.
- Produces: `mcpserver.NewDiagnostics(peer io.Writer, redact func(string) string) *mcpserver.Diagnostics`; `(*Diagnostics).Write(p []byte) (int, error)`, `Flush(ctx context.Context) error`; `WithSupervisorTimeouts(s *Supervisor, shutdown, open, grace, diagnostics time.Duration)` (test-only).
- Produces constants: `ShutdownTimeout = 50*time.Second`, `AuditOpenTimeout = 5*time.Second`, `AuditAppendTimeout = 5*time.Second`, `WriterGrace = 250*time.Millisecond`, `DiagnosticFlush = 100*time.Millisecond`, `DiagnosticLineBytes = 4096`, `DiagnosticLines = 64`, `AuditIncomplete = "audit incomplete"`, and process exit 1 for incomplete audit or a shutdown deadline.
- Produces files: `internal/mcpserver/supervisor.go`, `internal/mcpserver/diagnostics.go`, `internal/mcpserver/supervisor_test.go`, `internal/mcpserver/diagnostics_test.go`, `internal/workgate/settlement.go`, `internal/mcpserver/export_test.go`.
- Produces tests: `TestMCP_ShutdownOrder`, `TestMCP_ShutdownDeadline`, `TestMCP_AuditAppendSettlement`, `TestMCP_AuditOpenTimeout`, `TestMCP_Diagnostics`.

- [ ] **Step 1: Write failing supervisor and diagnostic assertions**

```go
// TestMCP_ShutdownOrder and TestMCP_ShutdownDeadline.
if order != "timer,stop admission,close gate,cancel root,wait handler,wait work,close audit,drain" || starts != 1 || exitCode != 1 || incompleteLine != "audit incomplete" { t.Fatal(observation) }
if unopenedOrDisabledLine != "" || diagnosticFlushExceededWindow || closeHoldAloneTimedOut { t.Fatal(observation) }
// TestMCP_AuditAppendSettlement and TestMCP_AuditOpenTimeout.
if expiredOpenPublished || lateWriterCloses != 1 || bufferedInitializeReplied || !lateAppendSticky || wireSendAfterFailure != 0 || deadlineNeededPeerEOF { t.Fatal(observation) }
// TestMCP_Diagnostics.
if !nonblocking || !validBoundedLines || secretOrControlVisible || rawOverlongPrefixVisible { t.Fatal(output) }
```

Trigger EOF, I/O errors, SDK close, invalid/over-limit frame, signal and audit failure through the same supervisor. Drive stuck startup/discovery, SDK close, handler, detached work, append, audit open, unopened late close and opened closer. Test EOF on either side of audit expiry, completion after deadline ahead of scheduled callback, and a permanently stalled writer with both protocol pipes live. Exercise ordinary open failure and timely success as separate cases.

- [ ] **Step 2: Run the failing tests**

Run `go test ./internal/mcpserver -run '^TestMCP_(ShutdownOrder|ShutdownDeadline|AuditAppendSettlement|AuditOpenTimeout|Diagnostics)$' -count=1`. Expected non-zero for absent supervisor, missed deadline or unsafe diagnostics.

- [ ] **Step 3: Implement the independent supervisor and audit open**

Set the deadline timer at the first trigger, independent of joined startup or teardown. Stop attaching a new server and close admission, close gate, cancel root, then wait for startup, the active handler, committed units and detached slots. Keep session shutdown and drain under the independent deadline. Run the audit closer with its existing hold wait and give the SDK session and stdout their fixed drain grace. A handler never closes its own session. Preserve audit priority through teardown, including an append that settles after EOF. Report ordinary EOF and completed signal shutdown as exit 0. Use exit 1 for failure triggers, audit errors or deadline. The real exit function is injected by Task 16. The 50 s deadline exceeds the existing 40 s audit hold drain (`internal/auth/k8s_fetch.go:39-43`).

Arm open settlement before calling the opener off the shutdown path. Publish a timely sink only while open and only under the same ordering used by stop. Discard and close a late result, with the process deadline covering an open/close that stalls. Track opener and late-close completion for orderly teardown. With audit disabled, skip the open and treat the precondition as satisfied. A hard deadline independently inspects published sink and closer-returned state. `ConfigureAudit` returns false after stop so an early EOF cannot enable a sink later. For an opened sink with an unfinished closer, queue `audit incomplete` with a bounded flush, then exit 1. With no opened sink or audit off, exit 1 without that line.

- [ ] **Step 4: Implement bounded diagnostics**

Route lines through a bounded assembler, full redaction, control and separator replacement, and a bounded queue. Drop entire raw lines that overflow the staging bound before redaction. Enqueue safe complete lines without waiting on the peer. Use at most 4096 bytes per line and 64 queued lines, with one fixed slot for the deadline notice. Make flush observe its supplied deadline even if the peer writer is stuck. Keep the peer writer separate from the protocol writer.

- [ ] **Step 5: Verify lifecycle core**

Run `go test -race ./internal/mcpserver ./internal/workgate ./internal/audit -count=1 && make check-go`. Expected all trigger, race, deadline and gate tests pass.

- [ ] **Step 6: Commit**

```bash
git add -- internal/mcpserver/supervisor.go internal/mcpserver/diagnostics.go \
  internal/mcpserver/supervisor_test.go internal/mcpserver/diagnostics_test.go \
  internal/workgate/settlement.go internal/mcpserver/export_test.go
git commit -m "feat: supervise MCP startup and bounded shutdown"
```

Expected one commit with the listed paths.

### Task 16: Wire the command, own process streams and publish the operator docs

**Files:**

- Create: `internal/cli/mcp.go`, `internal/cli/mcp_shell.go`, `internal/cli/mcp_unix_shell.go`, `internal/cli/mcp_windows_shell.go`, `internal/cli/mcp_other_shell.go`; tests `internal/cli/mcp_internal_test.go`, `internal/cli/mcp_process_shell_test.go`, `internal/cli/mcp_unix_shell_test.go`, `internal/cli/mcp_windows_shell_test.go`; `docs/mcp.md`.
- Modify: `internal/cli/root.go:15-85`, `:123-132`; `internal/cli/research.go:158-173`, `:561-636`; `internal/cli/wire_shell.go:99-131`, `:184-235`; `internal/auth/provider_shell.go:153-160`; `README.md:13-25`, `:126-135`, `:260`, `:361-385`; `AGENTS.md`; `docs/project/architecture.md`; `docs/project/threat-model.md`.

**Interfaces:**

- Consumes: Tasks 4, 5, 6, 11 through 15 `Egress.WithWorkGate`, `audit.WithAppendSettlement`, `audit.WithTextRedactor`, `auth.GetProvidersContext`, `HardeningConfig.Diagnostics`, `redact.NewMCP`, `buildRawToolSet`, `agent.ConnectorInstructions`, `mcpserver.New`, `NewStdio`, `NewSupervisor`, `NewDiagnostics` and their configs.
- Produces: `newMCPCmd(d *deps) *cobra.Command`; `(*deps).startMCP(ctx context.Context) (*mcpProcess, error)`; `(*mcpProcess).run(cfg config.Config) error`; `(*deps).getProvidersContext func(context.Context, auth.HardeningConfig, bool, func(auth.ConnectorStatus)) []auth.Provider`; `openMCPStreams() (mcpStreams, error)`; `mcpStreams{In io.Reader; Out, PeerDiag io.Writer; RouteDiagnostics func(io.Writer) error; Close func() error}`; `mcpSignals(stop func()) func()`; `exitMCP(code int)`; `auditSinkOptions{actor string; diagnostics io.Writer; maxBackups int; options []audit.Option}`; `openAuditSinkShell(cfg config.Config, prov *audit.AgentProvenance, opts auditSinkOptions) (audit.Sink, func() error, error)`; `mcpAuditBackups = 10`.
- Produces files: `internal/cli/mcp.go`, `internal/cli/mcp_shell.go`, `internal/cli/mcp_unix_shell.go`, `internal/cli/mcp_windows_shell.go`, `internal/cli/mcp_other_shell.go`, `internal/cli/mcp_internal_test.go`, `internal/cli/mcp_process_shell_test.go`, `internal/cli/mcp_unix_shell_test.go`, `internal/cli/mcp_windows_shell_test.go`, `internal/cli/root.go`, `internal/cli/research.go`, `internal/cli/wire_shell.go`, `internal/auth/provider_shell.go`, `README.md`, `AGENTS.md`, `docs/mcp.md`, `docs/project/architecture.md`, `docs/project/threat-model.md`.
- Produces tests: `TestMCP_CommandWiring`, `TestMCP_ProcessStreams`, `TestMCP_FatalWithFullStderr`, `TestMCP_ProcessShutdown`, `TestMCP_ProcessStartupEOF`, `TestMCP_ProcessBlockedPeer`, `TestMCP_ProcessAuditStalls`.

- [ ] **Step 1: Write failing command and subprocess assertions**

```go
// TestMCP_CommandWiring and TestMCP_ProcessStreams.
if !reusedConfig || !startupPumpFirst || cliSignalHandlerInstalled || llmValidated || prompts != 0 || !childStdinEOF || !pureStdout || !diagnosticsRedacted { t.Fatal(observation) }
// TestMCP_FatalWithFullStderr and TestMCP_ProcessBlockedPeer.
if fatalExit == 0 || rawPanicVisible || !cancelRecorded || !duplicateExited || !brokenStdoutClosedAudit { t.Fatal(observation) }
// TestMCP_ProcessShutdown, TestMCP_ProcessStartupEOF and TestMCP_ProcessAuditStalls.
if startupReply || !normalCloserRan || !signalAndEOFOrdered || auditStallExit != 1 || !strings.Contains(stalledAppendDiagnostics, "audit incomplete") { t.Fatal(observation) }
```

Run a built binary for protocol stdout during discovery and regular signal/EOF cases. Use test-binary subprocess fixtures with real process descriptors and injected discovery/audit ports for blocked probe, append and open cases. Use child processes for inherited stdin/stdout/stderr and logger paths. Trigger a real runtime fatal path on Unix and Windows with a full peer stderr pipe and show non-zero exit with the crash text absent. Test unread stdout, unread stderr, closed stdout with stdin still open, cancellation then EOF with replies stalled, and reuse of the active ID with unread stdout. Keep fixture injection in tests and put platform-specific signal cases in their tagged test files.

- [ ] **Step 2: Run the failing command and subprocess tests**

Run `go test ./internal/cli -run '^TestMCP_(CommandWiring|ProcessStreams|FatalWithFullStderr|ProcessShutdown|ProcessStartupEOF|ProcessBlockedPeer|ProcessAuditStalls)$' -count=1`. Expected non-zero for missing composition or process entry point.

- [ ] **Step 3: Wire MCP at the command entry point**

Split production dependency construction so Cobra selects MCP using its command resolution and that path never installs the CLI TTY/signal handler (`internal/cli/root.go:123-130`, `internal/cli/wire_shell.go:188-208`). Keep the existing CLI behavior, including help, version, completion, doctor and config skips. Start MCP stream ownership, signal handling and the pump before shared config loading, Egress resolution, provider discovery or audit open. Construct the supervisor before the pump, set the audit-enabled precondition when config is available, and track startup to completion. Early EOF or a signal starts shutdown even when discovery has not returned. Connect the SDK after discovery and audit precondition, leaving a queued initialize available only if startup succeeds. Start only the MCP runtime under the MCP subcommand. Use shared config and skip LLM validation. Use shared connector config and inventory with the root-aware discovery path and diagnostics writer. Pass one redactor, gate and logger to every owner, including child producers. Build the logger with actor `mcp`, the append deadline, existing hold timeout and 10 backups. Carry startup warnings, connector inventory, verbose and Cobra errors through the same diagnostics output. Pass explicit IDs and inject process ports. Keep test constructors independent of actual global stream mutation.

- [ ] **Step 4: Implement the process shell**

Save the real stdin/stdout exclusively for the adapter. Duplicate peer stderr with inheritance disabled. Before discovery or SDK setup, send Unix descriptor 2 or the Windows standard error handle to a live null device. Set `os.Stdin` to null and set `os.Stdout` and `os.Stderr` to a drained diagnostic pipe. Route the standard logger there and make child file variables inherit the same safe destinations. The drain feeds bounded diagnostics. Use Unix/Windows tagged descriptor operations and a fail-closed unsupported-platform sibling. Unix handles SIGINT and SIGTERM and ignores SIGPIPE so peer write failure returns an error. Windows maps supported interrupt/termination notifications to the same trigger. Descriptor failures exit non-zero before serving. The SDK never owns raw descriptors. Keep platform ops and exit in small shells and the ordering in covered core.

- [ ] **Step 5: Write operator-facing documentation**

Use the exact install-side copy in `docs/mcp.md`, “Your MCP client controls which calls are sent. Cynative enforces connector policy on every request.” Include local stdio setup for Claude Code, Codex CLI and Antigravity, three tool names, examples, fresh scripts, the scope of one script approval, and that clients decide whether descriptions and instructions reach their model. State wire, downstream, sandbox, credential, fetch, cache, signed URL, audit, diagnostic and shutdown constants from Tasks 2 and 4 through 15, with downstream budgets expressed as work units. Explain no reply on cancellation, one active call and busy retry, session-wide client ID uniqueness, and the signed URL placeholder/list and ordinary query stripping. A placeholder follow still passes every gate and may be denied. The client can fetch an exact URL outside Cynative's audit. Make no claim about URL lifetime or scope.

Explain startup credential use, guarded requests, auxiliary I/O and which audit records exist. Distinguish process-wide actor, run and session from chat attribution and approval. State the limit on concurrent audit-file writers from #483, distinct `CYNATIVE_AUDIT_PATH` for every writer including CLI, the 10-backup cap, and `audit.enabled: false`. Describe helper and AWS CA refusal, SDK refresh deadlines, native and memory residuals, discarded crash output, and remote work committed before a latch. Treat the server process as the credential boundary shared by all chats, covering identities, selected ceilings including custom write ceilings, returned data and signed URLs. Add the same principal and boundary to architecture and threat-model notes. Update AGENTS.md for the new packages, audit, stdout purity, stream ownership, work-gate wiring, ADC, bounded reads and detached contexts.

Add a short README MCP entry and scope research approval, sandbox persistence and audit wording, including the comparison table (`README.md:128-133,260,361-373`). Qualify read-only as `under default connector policy` and edit the embedded about block only where the statement becomes false. Retain `Cynative runs frontier models` (`README.md:13-25`).

- [ ] **Step 6: Verify the command and gate Part B**

Run `go test -race ./internal/cli ./internal/mcpserver ./internal/sandbox ./internal/tools -count=1 && python3 -B test/lib/connector-audit-parser.py --selftest && make check-go`. Expected tests and Go gate pass, including Windows amd64/arm64 cross-build. On native Windows run `go test -race ./internal/cli -run '^TestMCP_(FatalWithFullStderr|ProcessStreams|ProcessShutdown)$' -count=1`. Expected process tests pass. Run `make check` before opening Part B. Expected exit 0 for both Go and script gates, including the audit parser selftest.

- [ ] **Step 7: Commit**

```bash
git add -- internal/cli/mcp.go internal/cli/mcp_shell.go internal/cli/mcp_unix_shell.go \
  internal/cli/mcp_windows_shell.go internal/cli/mcp_other_shell.go internal/cli/mcp_internal_test.go \
  internal/cli/mcp_process_shell_test.go internal/cli/mcp_unix_shell_test.go \
  internal/cli/mcp_windows_shell_test.go internal/cli/root.go internal/cli/research.go \
  internal/cli/wire_shell.go internal/auth/provider_shell.go README.md AGENTS.md docs/mcp.md \
  docs/project/architecture.md docs/project/threat-model.md
git commit -m "feat: ship cynative mcp over stdio"
```

Expected one commit with the listed paths.

### Task 17: Manual live client smoke, not committed

**Files:**

- Test: no repository files. Use a private dev-VM temporary directory for build, local client registrations, transcripts and separate audit paths.

**Interfaces:**

- Consumes: Task 16 `cynative mcp`, `--config` and `docs/mcp.md`; Task 13 tool and reply contracts; Task 3 audit origin, decisions and parent links.
- Produces: no repository files, code identifiers, committed tests or commits. Record private observations for each CLI version.

- [ ] **Step 1: Build and configure isolated client runs**

Run `smoke_dir=$(mktemp -d)`, `go build -o "$smoke_dir/cynative" ./cmd/cynative` and `claude --version`, `codex --version` and `agy --version`. Expect a working binary and three version strings. Set `smoke_cfg` to the absolute path of a private config with a real read-capable connector, an operator-owned disposable fixture, default read-only ceiling and provider-side read-only credentials. Confirm the credential source and ceiling before attempting the denied operation. Save the following as `$smoke_dir/launch` and run `chmod 700 "$smoke_dir/launch"`. Expect each child to get its own private run directory and audit path. Keep credential values out of config snippets and logs. For revision and cancellation observation use private client debug logs or a temporary stdio relay that records method/ID, revision and disposition only. Build the harmless instruction marker `CYNATIVE-MCP-SMOKE` with `go build -overlay "$smoke_dir/overlay.json" -o "$smoke_dir/cynative" ./cmd/cynative`. Put a copy of `internal/agent/connector_context.go` with the marker in the private directory. The overlay JSON's `Replace` entry maps the original absolute path to the private copy. Expected build exit 0 and the marker in negotiated instructions.

```sh
#!/bin/sh
set -eu
smoke_root=$(CDPATH= cd -- "${0%/*}" && pwd)
smoke_run=$(mktemp -d "$smoke_root/run.XXXXXX")
printf '%s\n' "$$" > "$smoke_run/pid"
export CYNATIVE_AUDIT_PATH="$smoke_run/audit.log"
exec "$smoke_root/cynative" "$@"
```

- [ ] **Step 2: Register and inspect the endpoint with Claude Code**

Run `claude mcp add --scope local --transport stdio cynative-smoke -- "$smoke_dir/launch" mcp --config "$smoke_cfg"`, then `claude mcp list` and open `claude` with `/mcp`. Expect the server connected and the three tools discoverable. Record `MCP_TIMEOUT` and the effective tool timeout from the server setting or `MCP_TOOL_TIMEOUT`. Use the client's approval prompt for the script and record what it shows before approving. [Claude Code MCP setup](https://code.claude.com/docs/en/mcp)

- [ ] **Step 3: Register and inspect the endpoint with Codex CLI**

Run `codex mcp add cynative-smoke -- "$smoke_dir/launch" mcp --config "$smoke_cfg"`, then `codex mcp list` and open `codex` with `/mcp verbose`. Expect the server and three tools discoverable. Record effective `startup_timeout_sec` and `tool_timeout_sec`. Set `default_tools_approval_mode = "prompt"` for the local smoke server. For the isolation step, use one running Codex session with `features.mcp_connection_sharing = true`. [Codex MCP setup](https://learn.chatgpt.com/docs/extend/mcp?surface=cli), [Codex connection sharing](https://github.com/openai/codex/blob/main/codex-rs/features/src/lib.rs), [Codex slash commands](https://learn.chatgpt.com/docs/developer-commands?surface=cli)

- [ ] **Step 4: Register and inspect the endpoint with agy**

In a disposable dev-VM workspace, add `mcpServers.cynative-smoke` to `.agents/mcp_config.json` with `command` set to the absolute smoke launcher and `args` equal to `["mcp","--config","<absolute smoke config>"]`. Run `agy mcp list`, open `agy` and inspect `/mcp`. Expect the connected server and three tools. Record the actual startup and tool timeouts, including `timeoutSeconds` when configured. [Antigravity CLI MCP setup](https://antigravity.google/docs/mcp?tab=cli)

- [ ] **Step 5: Exercise tools, busy and cancellation in each client**

Ask each client to call `http_request` for a single allowed GET on the fixture using its connector. Expect a fenced successful result. With GitHub, use `GET https://api.github.com/repos/<fixture-owner>/<fixture-repo>` and `auth_provider: github`. Attempt `PATCH` on that same fixture with body `{}` and the verified read-only setup. Expect the client to send the call only after its own approval if required and Cynative to deny, with no remote write. Run `api_reference` for `repos/get` on GitHub; expect its public result and `ungated` disposition. Run `code_execution` with `const response = await http_request({method: "GET", url: "https://api.github.com/repos/<fixture-owner>/<fixture-repo>", auth_provider: "github"}); console.log("smoke", 2 + 2, response.status);` for the GitHub fixture. Expect one outer approval and fenced output containing `smoke 4 200`. Ask whether the instruction marker appeared to the model, without including the marker's value in the question.

Run `code_execution` with `console.log("cancel smoke"); while (true) {}` and `timeout_seconds: 30`. During that call send a second request for a known tool concurrently through the same connection, using the client's parallel tool path. Expect immediate fixed busy text and no record for the refused call. Then cancel the long call before its timeout with Escape in the active client. Expect the server to stay connected, no reply for the cancelled ID and an audit result `cancelled`. If a client serializes calls or only kills its subprocess, record the observed behavior separately from the server guarantee. Use the protocol observation to distinguish cancellation from EOF or timeout. Record negotiated revision, timeouts, outer approval display, whether the instructions influenced the model and how the peer surfaced busy.

- [ ] **Step 6: Verify two Codex chats use one process, then inspect audit**

In the first Codex chat run `globalThis.smoke = 42; console.log(smoke)`. Use `/new cynative-smoke-second` in the same CLI session, and run `console.log(typeof globalThis.smoke)`. Expect `42` then `undefined` and the same process PID, audit path, session ID and run ID. If the build starts another server, use a sharing-capable Codex release and repeat, verifying reuse before claiming a pass. For each client set `smoke_audit` to the recorded private process's `audit.log` and run `jq -c '{actor, origin, phase, decision, outcome, session_id, run_id, call_id, parent_call_id}' "$smoke_audit"` on its private log. Expect `mcp`, `delegated` results for guarded calls, both script child parent links, unchanged lookup disposition, and no busy or pre-admission entries. Run `claude mcp remove cynative-smoke --scope local` and `codex mcp remove cynative-smoke`, and remove the `cynative-smoke` entry from the disposable agy workspace. Expect the entries absent from each client's MCP list. Remove the disposable files after recording the observations. This task is not committed.

## Review finding coverage

- Spec lines 1036-1039 map to Task 3 Steps 1 and 3 and Task 13 Steps 1 and 3 for audit-disabled admission, origin and script completion.
- Spec lines 1040-1047 map to Task 5 Steps 1 and 3, Task 12 Steps 1, 3 and 4, and Task 16 Step 5 for storage, schema, identity, client wording and the README.
- Spec lines 1048-1056 map to Task 14 Steps 1 and 3 and Task 13 Steps 1 and 3 for rate before validation, pending retirement, reply flush and subscription completion.
- Spec lines 1057-1065 map to Task 10 Steps 1 and 3, Task 11 Steps 1, 3 and 4, Task 12 Step 1 and Task 16 Step 5 for source-backed entries, sanitized fixtures, per-call markers and guarded follow.
- Spec lines 1066-1070 map to the four research CLI follow-ups. Round 6 source corrections at lines 1072-1084 map to Tasks 8, 9 and 11.
- Round 7 lines 1088-1105 map to Task 1 Steps 1 and 3, Task 8 Steps 1 and 3, Task 9 Steps 1 and 3 and Task 11 Steps 1 and 3.
- Owner decisions at lines 1109-1120 map to Task 8 Steps 1 and 3, Task 9 Steps 1 and 3 and Task 16 Step 5. The two future remedies appear below.

## Follow-up issues

- **Close the research CLI attempt-to-send gap** (spec lines 1066-1070). “the research CLI has the same gap between an attempt record and its send”.
- **Cap detached work in the research CLI** (spec lines 1066-1070). “the same detached goroutines with no cap”.
- **Replace the CLI Location carve-outs and response clipping** (spec lines 1066-1070). “the Location carve-outs and response clip (transport.go:515) that MCP mode replaces”.
- **Stop raw Location errors in the research CLI** (spec lines 1068-1070). “Its transport error also quotes a Location Go cannot parse”.
- **Add a bounded executable credential helper runner** (spec lines 1109-1115). “A follow-up issue tracks a bounded helper runner.”
- **Apply custom AWS CA roots to the charged client** (spec lines 1116-1120). “A follow-up issue covers applying the same CA roots to the charged client.”
- **Make audit rotation safe across processes (#483)** (spec lines 424-428). “accept it for stage 1 and fix it in #483”.
- **Scrub signed Location values from CLI verbose output (#458)** (spec lines 750-756). “a signed Location can appear in a response line and in a later inner call's arguments”.

## Plan review findings for implementers

The plan review gate passed in round 2 with no blockers. The non-blocking findings below were not fixed in the plan. Each implementer applies the ones on their task.

- Task 4: name the wiring test `internal/auth/workgate_wiring_internal_test.go`, since `internal/auth/export_test.go` only appears in Task 6 and `testpackage` rejects an in-package `_test.go`.
- Task 4: state where the charged wrapper sits. `Egress.Transport()` returns `*http.Transport`, so wrap in a `RoundTripper` returned beside it or in `HTTPClient(timeout)`, and list the callers that keep the concrete type.
- Task 10: capturing the GitHub signed-redirect fixtures is an operator step before Task 10. Commit only sanitized fixtures with placeholder identifiers. Task 10 waits on the capture; a missing fixture does not silently make a family ineligible.
- Task 11: the transport does not write audit records. Route the malformed-wire, reply and follow cases through `toolcall.Invoke` with a capturing sink and a `ScopedRun` that calls `Client.Execute` or `ExecuteStructured`, and use a fake `ResponseAuditor` for the advisory headers.
- Task 1: put the slot-arm recheck case in an `_internal_test.go`, or export a semaphore seam, because external tests cannot reach the semaphore.
- Task 12: `schema.ValidateArguments` takes invopop's `*jsonschema.Schema` and is hand-written. Importing any other schema or validator library fails `schema-pure-leaf`.
- Task 12: add Task 10 `auth.RedirectDocumenter` to Consumes. `TestMCP_ToolLocationEndToEnd` uses a loopback TLS server with `authtest.LoopbackProvider` and a fake documenter that decides eligibility, never `transport.WithResponseTransport`. Add one clipped response to it.
- Task 15: either name the change to `internal/workgate/settlement.go` or drop it from the Files block.
- Task 16: list each spec item at lines 849-858 as its own edit: scope the "api_reference is the only I/O tool without the approval wrapper" rule to the research CLI, add the `delegated` decision label, add the `cynative mcp` command entry and the package map rows, and the architecture.md and threat-model.md changes. Also apply the citation correction from spec line 1097 and reconcile the SDK `mcp/shared.go` range with the spec.
- Task 16: record the manual Windows run (command, exit code, output) as PR evidence. A Windows CI leg is a follow-up and needs the owner's OK, since it changes `.github/workflows/`.
- Global: AGENTS.md stays under 200 lines (170 today), so new rules may need merging with existing ones.

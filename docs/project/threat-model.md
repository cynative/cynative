# Threat Model

## Design intent

Cynative is read-only under default connector policy. Each guarded request
must satisfy the configured ceiling before the connector attaches credentials.
Operators can configure ceilings that permit writes.

## Adversary

The model and the MCP client are untrusted. Prompts, tool arguments, tool
results and API responses are all attacker-influenceable. The adversary's goals: induce a write, reach a
host outside the target infrastructure, exfiltrate credentials, escape
the sandbox.

Out of scope: a malicious operator, a compromised host, and the
credentials the operator supplies.

## Trust boundaries

1. **Model to agent** - every tool call crosses the action gate.
2. **Sandbox to host** - scripts get the exposed tools only. No network,
   filesystem or packages.
3. **Agent to provider.** The host and action gates authorize the request
   before the connector attaches credentials. On a direct route, the dial
   guard checks the resolved IP when the transport connects, after credentials
   attach and before the request is sent. When the operator configures a
   proxy for the destination, Cynative connects only to that proxy and the
   proxy handles destination address verification. See [docs/proxy.md](../proxy.md).
4. **MCP client to server.** The client chooses which calls to send and
   supplies arguments. The server owns the policy, credentials, redaction,
   and audit. The process is the credential boundary for all chats using it.
   Every chat shares the connector identities and ceilings, including any
   configured write ceilings, and can receive returned data and signed URLs.
   The client can use those URLs outside Cynative's audit.

## Controls

- **Least privilege** - SecurityAudit, roles/viewer, Reader, live view
  RBAC. For AWS assumed-role identities, credentials are re-vended
  through STS scoped to a managed policy, so IAM enforces the boundary
  independently. Always provide the least-privileged credentials needed;
  the action gate is not a substitute for them. A connector's ceiling can
  be configured by the operator.
- **Fail closed** - anything unclassified, unresolvable, or not allowed
  by the configured policy is denied.
- **Complete mediation** - authorization is per request, not per session.
- **Defense in depth** - action gate, host pinning, provider-side IAM.

## Weaknesses countered

- **Command injection** - model output never reaches a shell or the host
  process; scripts run in the JS sandbox.
- **Sandbox resource use** - each run reserves a pending entry before reading
  a tool argument, up to the larger of 64 or the configured tool concurrency.
  Each script gets 256 tool call attempts. Failed and refused attempts count,
  and later ones are refused before their arguments are read.
  Errors for refused calls, failed tools and failed parsing are built without
  assigning through a prototype the script controls.
  Conversion refuses reentry and visits up to 4,096 nodes or enumerated
  candidates at depth up to 32 for tool arguments and console values. Tool
  argument JSON is limited to 64 KiB. JMESPath queries allow 64 KiB of text
  and 10 MiB of JSON data with up to 65,536 nodes at the same depth. Console
  capture counts bytes before redaction. Console and host diagnostics are
  also clipped separately after redaction (32 KiB each for `code_execution`)
  plus at most one truncation marker per section. Later redaction of the
  whole reply can change its size. Once console capture reaches its cap,
  subsequent console values are ignored.
  Teardown cancels the child worker context before closing the stop channel
  and waiting for workers. A worker checks that context again after taking a
  slot. The watchdog remains armed through result inspection and is joined
  before its interrupt is cleared. No script value can trigger host conversion
  after the watchdog is removed.
- **Forged recovery hints** - a failed script's reply can carry `[hint]`
  lines above the fence. The host picks them from a closed set of fixed
  messages, based on conditions its own code recorded during that run. It
  never reads an error's text or properties to choose one. A script can cause
  a condition, such as a truncated read, but cannot add text to a hint. A
  compromised MCP worker can select the wrong fixed messages, except the ones
  for truncated responses and refused arguments. Only the server records those.
  `[gap]` lines follow the same rule. The server records them for requests it
  handled itself, so a script or a worker can cause one but cannot write one or
  remove it, except by repeating the request successfully. Besides fixed text they
  hold only catalog operation names and allowlisted permission names. The
  permission comes from GitHub's response header, so an intercepting proxy can
  choose which allowlisted name appears.
- **Residual sandbox resource risks** - Sobek observes interrupts between
  JavaScript operations. Native Go code inside built-ins such as string repeat,
  sorting and regular expressions can outlast the deadline. Enumeration can
  sort and copy a key list or skip many deleted or hidden keys in one step.
  The research CLI runs scripts in process and can run out of memory.
  MCP puts each script in its own worker and kills it on cancellation or
  deadline. Linux and macOS bound additional address space and sample
  peak resident memory. Sampling can lag a rapid allocation. Windows bounds
  committed memory even if the job notification is delayed or lost. The parent
  owns the job and closes it to terminate the worker. The Go heap target
  is soft. Allow room for two workers plus parent-side HTTP buffers,
  connector caches and audit activity. The host can still run out of memory.
  [Worker limits](../mcp.md#limits)
- **MCP script isolation** - workers use private pipes and a fresh runtime,
  with no operator environment or open connector files. The server validates
  each tool request and owns network I/O and credentials. Sobek exposes no
  direct network or file APIs. A worker runs under the operator's OS identity.
  This does not contain a native runtime compromise. The worker can still
  receive sensitive data in script text or in a permitted response.
- **Request redirection** - hosts pinned, ports bound, and the resolved IP
  verified before connect. A proxied connection (operator-configured through
  the standard proxy variables, never through a tool argument) dials only the
  proxy's own address; destination resolution and address enforcement are
  then the proxy's, and an intercepting proxy can read credentials and
  rewrite responses, including the authorization data the gate is built from.
  A non-ASCII request host is refused, which
  removes the spellings that change on the way to the wire: case folding and
  the IDNA conversions can each turn one name into a different one, and
  only one of the results would be the name the gate authorized. An address
  literal carrying a zone identifier is refused for the same reason: the
  zone names a local interface, Go resolves that name to an interface index
  with a case-sensitive lookup before it connects, and the gates compare a
  lower-cased host, so the two would not always pick the same interface.
  Spellings that name the same host are still admitted, so ASCII case
  varies freely and the cloud host gates also admit a trailing dot.
- **Unprompted metadata reads** - `api_reference` runs without an approval prompt. For the Kubernetes
  connectors it reads the target cluster's metadata with the connector's credentials: `GET /version`,
  `GET /openapi/v3` and `GET /openapi/v3/<group-version>`, at paths cynative builds from validated names,
  never at a URL the model wrote, through the same host pinning, read-only gate, dial guard and redaction as
  `http_request`. Before its first read of an `eks`, `gke` or `aks` cluster the connector resolves the cluster
  with its own credentials (`DescribeCluster`, `clusters.get`, or `ListClusterUserCredentials`, a POST action
  that returns cluster credentials to the process and appears in the Activity Log as the operator's) and the
  gate fetches the configured ClusterRole. Every value that names the cluster must match the vendor's
  identifier grammar before any of these calls, so the model picks a cluster, never a control-plane URL. A
  cluster that does not resolve is not cached, so each lookup naming it repeats the call. The lookup is audited
  with the decision `unprompted`, and each read, resolution call and ClusterRole fetch it triggers as a record
  carrying the lookup's call ID; credential retrieval is not audited (GCP and Entra ID token refreshes, AWS
  credential-provider calls such as STS). So without a prompt the model can make
  cynative contact any cluster the operator's credentials can name, and learn its endpoint, server version and
  API schema, CRDs included. The documents are cluster-controlled text: the result is validated, bounded and
  fenced, and nothing in it feeds an authorization decision.
- **Repository-supplied prompts** - agents are read only from
  `~/.cynative/agents/` and the binary, never from the working directory.
  Selection is always explicit by name and the model never chooses an
  agent. Every audited tool call records the agent's name, source and file
  digest.
- **Repository-supplied config and credentials** - the default config file and
  the default credential files of the connectors and the model provider are
  read only from an absolute base directory. Startup stops before any of those
  files is opened when the home directory is relative or cannot be found, or
  when `APPDATA` is relative on Windows, because an AWS config file can name a
  command to run. A default kubeconfig, `gh` config directory or Google ADC
  file that would still resolve to a relative path is treated as absent, and
  client-go does not copy an old kubeconfig from a relative path to the default
  one. A Vertex model whose sign-in would look for that ADC file is refused. A
  path the operator names, such as `--config`, `KUBECONFIG` or
  `AZURE_CONFIG_DIR`, can still be relative. So can `GH_CONFIG_DIR` in the
  research CLI. MCP reads no token file from a relative one.
- **Credential leakage** - no credential store; secrets are redacted from
  tool results, the audit log (readable only by the running user) and every
  line the LLM SDK logs. Reasoning a model returns goes back unredacted to the
  backend that produced it on later turns of the same session, because replay
  formats can require it byte for byte. cynative never displays, audits or
  logs it itself. An SDK warning or upstream error message that echoes it is
  redacted for secrets like any other line, but its ordinary text can still
  print.
  [Credential redaction](architecture.md#credential-redaction) covers known
  token shapes, credential fields, headers, URL credentials and command
  arguments. It cannot identify every arbitrary secret. In particular,
  prose, embedded snippets and malformed data without a declared format
  use heuristics. Independent strings are never joined to infer a secret,
  so an opening XML tag in one string cannot protect text in another.
  Treat returned data as sensitive even after filtering.
  When scanning prose in model text, script previews and audit records,
  the signed URL rule stops at ASCII spaces, control bytes, double quotes
  and angle brackets.
  Other rules can still mask later tokens. A nonbreaking space, U+2028 or
  U+2029 can cause the next word to be masked too. Keep URLs in separate fields.
  When HTTP/2 frame tracing is enabled, guarded requests use HTTP/1 to keep
  paths and headers out of the trace. SDK debug logs can still contain secrets.
  The CLI's `requestView` checks that masking preserved the method and
  destination. A script preview can omit code near a masked value.
  The document walk is limited to depth 128 and 262,144 nodes per scan.
  YAML inputs are capped at 1 MiB before decoding. A failed limit, an
  invalid declared document or a cut structured response can withhold the
  whole input. A partial object may omit the key that identifies a secret.
- **MCP stop and audit.** Discovery can use credentials before any call
  runs. The server instructions name every supported connector and list the
  configured access ceilings that fit before discovery ends. They hold no
  host or connected account, but the name of a custom policy or role can
  include an account or project ID. For each active connector,
  `list_connectors` returns the ceiling, usage notes and any known account,
  host or cluster address to the client. For the others it returns a fixed
  code. `cynative doctor --mcp` prints fixed text, HTTP status codes and
  allowlisted permission names, and never an identity or a provider's error
  text. Per-call audit covers admitted calls and their recorded children
  and attributes them to the server process. Startup probes, credential
  refresh, and other bootstrap have no per-call records. CLI and MCP writers
  on one machine serialize appends and rotation under a sibling file lock.
  This relies on a private directory, one path per file, a local filesystem
  with working advisory locks, and cooperating writers. Reserve a private
  directory per independent history. An active log cannot use a lock or
  timestamped backup name. Retention skips stand-alone partial and job
  files. Optional compression runs outside the lock. The writer checks the
  backup, partial copy and job file under the lock before publication.
  Retention marks an active job before removing the partial copy and
  backup. The mark records a pruning decision within that private
  directory. Anyone able to modify
  the files there can interfere with audit or retention. Older releases
  ignore partial copies and job files, so operators must account for them
  before downgrading.
  Compression and retention failures propagate through the audit failure
  latch. Writers recheck the latch during lock waits and before committing
  changes. Filesystem calls already in progress can still complete.
  A shutdown or audit latch stops new work commits. Work already committed
  can still finish remotely. SDK refresh can continue through its independent
  HTTP deadline. Credential helpers run under time and output limits.
  They can make their own network requests. A helper that deliberately
  detaches from a Unix process group can outlive group cancellation. MCP
  emits bounded, fixed stderr events and discards SDK, Go logger,
  child-process, and runtime crash output. Its audit projection and
  stderr omit URL queries, fragments, and userinfo, request bodies, header
  values and caller-supplied header names, script source, `api_reference`
  service, model, and operation, and upstream or result text. The optional
  operation list on HTTP results uses bounded catalog identifiers and fixed
  classifications. It excludes request parameters and object names. A caller
  can deliberately place a value in a retained hostname or path segment. The audit
  normalizes the ASCII hostname and passes the bounded path through the MCP
  redactor. [MCP operator guide](../mcp.md)
- **Memory and concurrency bugs** - pure Go, no cgo; the full test suite
  runs under Go's race detector.
- **Untested paths** - 100% statement coverage enforced in CI.
- **Dependency compromise** - versions pinned in go.mod, Dependabot
  updates, CodeQL and gosec on every PR.
- **Artifact tampering** - releases carry checksums signed with cosign
  keyless and GitHub build attestations, verified by install.sh.

---

This describes design intent and implemented controls, not a warranty.
See [LICENSE](https://github.com/cynative/cynative/blob/main/LICENSE).

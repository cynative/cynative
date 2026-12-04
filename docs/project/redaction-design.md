# Redaction design (#512)

Repository commit: `de8dfde`.

**Goal:** Once every work item has landed, the implementation is simple and robust. Fewer moving parts beat preserving incidental behavior.

## Core decisions (V1 to V8)

- **V1.** Use no external detector; use curated pure-Go rules (D1).
- **V2.** Use run-scoped opaque redirect handles (D10).
- **V3.** Use a monotonic, never-reused redirect handle index with at most 64 live handles, expiring the oldest first (D10).
- **V4.** Always sanitize CLI audit arguments while keeping the audit record shape (D12).
- **V5.** Raise the default `max_response_body_size` cap from 32 KiB to 256 KiB in item 8 (D8).
- **V6.** Document #428 (split-string XML inside valid JSON) as an accepted limitation (Accepted limits, limit 6).
- **V7.** Parse YAML directly with `go.yaml.in/yaml/v3` and delete the hand-written YAML pass (D6).
- **V8.** Return a placeholder for cut structured bodies (D3 step 2, D8).

## Scope bar (B1)

The bar is cynative's real paths, not parity with today's heuristic redactor. Layer A parsing covers every spelling a real serializer emits. A spelling no real path produces is a documented limit, not a design rule.

For layer B, a text-layer shape is in scope only if cynative's own code or a shipped agent produces it on a layer B path, or a closed redaction issue reported it from such a path, or a tracked fixture pins it and its issue reported that path. Everything else is an accepted limit, listed by class under Accepted limits. A later shape that meets the bar is a bug fix with one new corpus row.

The layer B paths in scope are:

- `code_execution` console text, including decoded user data and lifecycle scripts (`agents/aws-hardcoded-secrets.md:7`).
- `http_request` text bodies (GitHub raw files, mostly workflow YAML, `agents/github-workflow-trust.md`).
- Bodies and console output cut at the cap before redaction (`transport.go:388`, `sandbox.go:217`).
- Operator stdin, task, and REPL text.
- Error text.
- The model boundary.

Pod logs and job traces have no shipped agent and are out of scope. The sobek console prints its own clip marker (`sandbox.go:327`), never Node's suffix, and cynative makes no klog request-body call; both shapes are out of scope.

## Design

### D1. Detector

No external detector is used (V1). Detection uses a curated pure-Go rule table built on stdlib `regexp` with a keyword pre-gate, extended with missing prefixes (GitLab `gldt-`, `glrt-`, and similar tokens; Bedrock `ABSK`; and URL userinfo).

### D2. Two layers, one policy table, no rounds

The redactor has two layers sharing one policy table, with no multi-round loop.

- **Layer A** sanitizes typed units by parsing, applying policy, and re-serializing.
- **Layer B** is a single-pass text sanitizer for prose, logs, console lines, model text, headers, and errors. Rules match on the input, overlapping spans merge, replaced spans are not rescanned, and no rule matches a redaction marker, so output is idempotent without rounds. `[REDACTED:unstable]` is removed. The threat model states that text gets a weaker, heuristic policy.

Layer B applies the following rules:

1. **Curated tokens, prefixes, and PEM blocks.** Applies the curated pure-Go token and prefix table (D1), plus PEM and base64 PEM rules.
2. **URL sanitizer.** Strips WHATWG tab, CR, and LF characters; performs percent decoding and UTS46 normalization via `golang.org/x/net/idna`; scrubs URL userinfo for any scheme; and scrubs signed-redirect hosts via `IsSignedRedirectHost`. This closes the #492 redaction items.
3. **Flat key-value rule and delimited P1 shapes.** Masks flat line-start `key: v` (bare mid-line `key: v` is not added), `.env` assignments, `export KEY=v`, `KEY=v` after a blank or line start (excluding `==`), `docker -e KEY=v`, single-quoted pairs, `--flag v`, `--flag=v`, `"--flag","v"`, `\"--flag\",\"v\"`, and `-H` or `--header` carrying a credential header or auth scheme. (See Open ambiguities on delimited P1 forms.)
4. **Escaped-quote scanner.** Uses a small Go scanner that counts preceding backslashes so RE2 limitations do not apply, restricted to escape depth 0 and 1 only (`"key":"v"` and `\"key\":\"v\"`, #420).
5. **XML rule (a).** Matches a credential opener using the literal tag test (`rules.go:173`), followed by one or more characters other than `<`, `"`, `\`, and line breaks, followed by its matching closing tag on the same line. There is no CDATA handling (unmasked today too) and no JSON-string state. Cut or failed XML units, declared or starting with `<`, are handled by D3 steps 2 to 4 (`redact_test.go:266,291,296,551,565`). (See Open ambiguities on layer B credential-named XML attributes.)
6. **Embedded JSON scan (D3 step 4, pass 1).** Runs strict JSON object and array decoding at `{` and `[` openers on units that reach layer B.

Layer B has no YAML block pairing (no multi-line `name:`/`value:` line rule), no deeper-indented multi-line value rule under a credential key, no one-line `name`/`value` pairing, and no shared YAML key reader.

### D3. Content selection

#### Where

Layer A runs once, at the source of each unit, inside the code that produces it:

- Every `Agent.Run` input: positional task, piped stdin before `WrapPipedInput`, and each REPL line.
- Transport response bodies, and retained response header values as string leaves, before JavaScript or the model sees them.
- The `api_reference` result, answers and rejections alike, through its shared `capped` path (`apireference.go:269,276,291`, CLI and MCP).
- `code_execution` console output: each `console.*` argument is a layer A unit before joining at `sandbox.go:352` (an object argument is sanitized as typed JSON, and a cut last console argument is a cut unit), and the joined console text then goes through layer B and step 4 pass 1 at `sandbox.go:217`, before its truncation marker (scripts decode data themselves, `agents/aws-hardcoded-secrets.md:7`).
- Sandbox inner results of tools other than `http_request` at `loop.go:159`.
- Audit arguments.

Nothing else runs layer A, so no result is parsed twice. `toolcall.runRedacted`, the `task` result (fenced sub-run text), and the model boundary (`redactmodel.go:83-89`) apply layer B only.

#### How

For a body or a string leaf, selection runs in four steps:

1. **Format dispatch.**
   - First non-space byte `{`, `[`, or `"`: try JSON (a `"` root is a JSON string, decoded and recursed). On failure, try YAML if declared or admitted by the D6 gate. On failure, go to layer B.
   - First non-space byte `<`: try XML. On failure, go to layer B.
   - Anything else: try YAML if declared or admitted by the D6 gate; otherwise go to layer B.
2. **Cut units.**
   - A cut unit with a declared JSON, YAML, or XML type gets the placeholder (V8); no parse is attempted. GitHub raw media types (`application/vnd.github.raw`, `.raw+json`) count as undeclared.
   - A cut undeclared unit starting with `{`, `[`, or `"` (JSON) or `<` (XML) gets the placeholder if the token stream reaches the cut without a syntax error, tracking depth (an open container or string at the cut counts as reaching it); otherwise it falls through as step 1 says.
   - A cut undeclared unit that reaches YAML only through the D6 gate is parsed once over all its retained bytes:
     - If parsing succeeds and the tree holds any mapping or alias node at any depth, it gets the placeholder.
     - If parsing succeeds and the tree is scalar-only or empty (Markdown lists included), it is text and goes to layer B.
     - **Cut-before-name guard:** if parsing with `yaml/v3` fails, the cut unit is withheld (placeholder for a transport body, `[REDACTED:unparsed]` otherwise) when any line starts, after indentation and `- `, with `value:` or a credential key. Flow and quoted forms are dropped. This applies to stdin, `text/plain`, and console units alike; a cut last console argument is a cut unit. (See Open ambiguities on `value:` case-insensitivity, transport placeholder `reason`, and non-transport cut placeholders.)
   - Layer B output of a cut unit carries its truncation marker.
3. **Parse failure.**
   - No decision uses a line number a parser reports.
   - A unit with a declared structured type whose parser fails gets the placeholder (`reason=parse`). GitHub raw media types (`application/vnd.github.raw`, `.raw+json`) count as undeclared.
   - An undeclared unit that selected XML and failed is withheld whole if a credential-named tag or attribute occurs anywhere in it (`redact_test.go:281,291`, `rules.go:205`; see also `redact_test.go:266,291,296,551,565`).
   - An uncut undeclared unit that selected YAML and failed takes the flat path (layer B).
   - Withheld means `[REDACTED:unparsed]` for the whole unit; a transport body gets the placeholder with `reason=parse` instead. Everything else goes to layer B.
4. **Embedded JSON (pass 1).**
   - A unit that reaches layer B at an entry point is scanned for embedded JSON using one shared decoder byte budget of twice the unit's byte cap. Units reached by D3 recursion are scanned too, against the entry unit's budget.
   - Pass 1 tries `{` and `[` at every position not already inside a masked span. Pass 2 (`"` scanning) and the pass 1 in-string error rule do not exist.
   - Each attempt reads from memory and is charged `max(InputOffset, SyntaxError.Offset, 1)`, or the whole remaining suffix on `io.EOF` or `io.ErrUnexpectedEOF` while a container or string is open.
   - At each `{` or `[` opener, the D4 decoder reads one value (trailing text is allowed, with the value's end taken from `InputOffset`). A value that decodes is sanitized through D4 (with string leaves recursing through D3 to depth 4) and spliced back only if something was masked; the scan resumes after it. A syntax error means no fragment at that opener.
   - A valid pass 1 prefix running to the end of the unit, after at least one complete object member name or array element, is replaced from its opener to the end by `[REDACTED:incomplete-json]`.
   - When the budget trips, the whole unit is withheld. The budget exhaustion test row is pinned at 32 KiB.
   - This replaces escape reconstruction for #403 and #420 rows.

### D4. Typed JSON

Typed JSON uses an `encoding/json` token stream with `UseNumber` and `SetEscapeHTML(false)`. Key order and duplicate keys are kept, NDJSON is allowed, and trailing garbage fails. Exact whitespace and escape spelling are not preserved.

Policy:

- A credential-named key masks a string value or the string elements of an array; booleans, numbers, and `null` are kept; an object under a credential key is recursed (`secretKeyRef` survives).
- Credential names are matched by the curated name rule as written today, plus the shared credential header list (D12) matched case-folded with `_` read as `-` (that folding applies to the header lookup only).
- **Name/value pairs:** in an object, string members named `value` are held until the object closes; they are masked if any `name` or `key` member in that object names a credential, duplicates included, in any order. Arrays and objects under `value` are streamed and never held (Azure `{"value":[...]}`, OpenAPI). Holding is bounded; when the bound trips, held and later `value` strings of that object are masked.
- Command argv patterns `--flag value` and `--flag=value` are masked.
- String leaves go through D3 (to depth 4), then layer B.
- Pagination cursors, references, and resource metadata are preserved.
- Caps bound held bytes, node count, depth, and cumulative nested-leaf work.

### D5. Typed XML

Typed XML uses `xml.NewDecoder` with `Strict: true`, no `Entity` map, and `RawToken` with a tag-match stack (unclosed or mismatched tags fail).

- A unit is re-emitted only if something was masked; otherwise its bytes pass to layer B unchanged.
- Re-emission writes names as written (`prefix:local`) and escapes only `&`, `<`, and `>` in text and those plus `"` in attribute values; it never uses `xml.Encoder` and never uses `InputOffset` spans.
- Credential-named elements suppress their whole content, descendants and CDATA included; credential-named attributes are masked; other text and attribute values go through layer B.
- Comments, processing instructions, and directives are dropped on re-emission.
- Typed XML applies inside a single JSON string too.
- A unit that selects XML and fails to parse follows D3 step 3: it is withheld whole if a credential-named tag or attribute occurs anywhere (`redact_test.go:281,291` stay redacted).
- Pin `mxj.NewMapXml` leaf strings on AWS XML (`IsTruncated == "false"`).
- The disclosure spec decides whether `ParameterKey`/`ParameterValue` get the name/value rule.

### D6. Typed YAML

Typed YAML parses directly with `go.yaml.in/yaml/v3` `yaml.Node` (V7).

- **Gate (for units without a declared YAML type):** admits units under a byte cap that are multi-line, or start with a flow indicator (after JSON failed), or have a quoted root (after JSON failed), or are a single line containing `: ` (covering #440's `x: {source: &pw hunter2, password: *pw}`). There is no credential-name prefilter and no shape gate.
- Decoding loops with `Decoder` to EOF. A byte cap applies before decoding; node and depth caps apply after decoding.
- A unit whose document roots are all scalars is text: layer B runs on its original bytes.
- A document containing an alias or merge key is omitted.
- Tags stay on the node and do not change policy (policy is by position).
- Otherwise credential positions are redacted by the D4 policy, every scalar goes through D3 recursion and layer B, and the unit is re-emitted (comments dropped) if anything changed. An unchanged unit is returned through layer B, which also covers its comments.
- A unit that fails to parse follows D3 step 2 (if cut) or D3 step 3 (if uncut).
- The hand-written YAML pass is deleted in item 8. The three `gopkg.in/yaml.v3` importers move in a separate change.

### D7. Shell

Flat flags and environment variable assignments are scrubbed. A `sh -c` string with expansions, unbalanced quotes, or nested shells is omitted as `[REDACTED:opaque-shell-command]`.

### D8. Transport

- Keep `LimitReader(resp.Body, maxBytes+1)`; the Kubernetes lookup caps and the in-flight memory bound do not change.
- `Execute` and `ExecuteStructured` share one body path (read, D3, placeholder, UTF-8 handling); `Execute` is a formatter over its result.
- The formatter writes the status line, then sanitized headers (`Content-Length` rewritten to the delivered body) within a header budget, then the body.
- The status line and `ExecuteStructured`'s `statusText` are built from the numeric code and `http.StatusText`; the server's reason phrase is dropped (`transport.go:413`, `location.go:153`).
- For the body: a typed body is delivered only if it fits whole in the space left, otherwise the placeholder is delivered (status, safe headers, original `Content-Length`, `truncated=true`, `reason=cut|parse`); a layer B body is cut to the space left, with its truncation marker.
- Every placeholder, and every omission that cannot fit even the placeholder, ends with the `[Response truncated at ...]` suffix that `engine.py:304-314` reads.
- `audit.MarkHTTP` and the `truncated` fact are recorded after the formatter's final decision.
- A 0-byte body stays empty with `truncated=false` (`kubernetes_reference.go:322`).
- The default `max_response_body_size` changes from 32 KiB to 256 KiB in item 8 (V5).

### D9. Advisory header

The CLI path applies `RedactHeader` before `AuditResponse` (`transport.go:322`). The advisory warning is a fixed string, and `github/audit.go:27` stops interpolating the raw header value.

### D10. Redirects

- The CLI adopts the transport `Location` mechanism MCP uses (`location.go`, `WithRedirects`). `RedactPreservingLocation`, its sentinels, `exemptLocation`, and the separate `RedactTrailer` are deleted, and the `c.mcpResponses` forks (`transport.go:254`, `location.go:127`) merge.
- **Handles (V2, V3):**
  - The handle table hangs off one `Agent.Run` and is shared with its sub-runs.
  - Indices are monotonic and never reused.
  - At most 64 handles are live at once; the oldest expires.
  - A handle resolves only for the minting connector (case-folded `AuthProvider`).
  - Redirect proof stays per HTTP request (`auth/redirect.go:22`).
  - Handle URLs have a 4,096-byte limit.
  - An expired or unknown handle returns a fixed error.
- CLI follow errors (`*url.Error`, `scrubRequestError`) are scrubbed of the resolved URL.
- Exact-URL reply suffixes stay MCP-only.
- Tests cover a permitted follow and an expected denial for destinations `github_redirect.go` recognizes but the host gate denies.

### D11. Logging and previews (item 1a)

- CLI verbose output (`sandbox/loop.go:77-83,167-173`, `agent/render.go:22`) and the sub-run writer (`task.go:144`) become fixed diagnostic events with no raw arguments, bodies, or signed URLs, including for rejected calls.
- Calls approved without a person deciding (`--auto-approve`, `ui.go:433`, and session grants) print a fixed event: tool, method, and host for `http_request`, and the tool name otherwise.
- Interactive approval prompts (`ui.go:316-453`) show:
  - `http_request` as tool, method, host, path, query keys, and header names, with values passed through the D12 sanitizer.
  - `code_execution` as the script passed through the D12 sanitizer.
  - Other tools as their sanitized arguments.
- Error text is redacted before clipping.
- A credential the model writes into a script literal (for example a new password for a permitted write) is shown to the person approving it; the corpus records that row as an accepted limitation, since that person must read the script to decide.
- The `code_execution` description tells scripts to print whole values, not slices of JSON text.

### D12. Audit arguments (item 1b)

- `RedactArgs: !approvalShown` is dropped. Every CLI audit record is sanitized (V4, keeping the record shape) by `redact.NewMCP(auth.IsSignedRedirectHost)`, which also scrubs `codeload.github.com?token=`.
- URL userinfo is removed and recorded as a non-secret marker that still fails an exact URL comparison and contains no `[` or `]` (`engine.py:343` parses it with `urlparse`).
- Header entries keep their names, multiplicity, and non-credential values (`Content-Type` survives for `specs/github.py:133,143` and `specs/aws.py:148`); credential-header values are masked.
- The credential header list moves into `internal/redact` (a leaf package) as the union of `auth/provider.go:137-147` and `redact/rules.go:226-238`, 11 names pinned by count. Both `credentialHeaders` and `denylistedHeaders` read it, ending the hand sync described in `AGENTS.md`.
- In item 1b the existing redactor applies the header rule; item 4 implements it in the JSON name/value matcher, item 5 wires it, and item 8 keeps it.

### D13. Model boundary

- Every `Agent.Run` input is sanitized by D3 as a unit before framing (`WrapPipedInput`, `joinTask`), carrying stdin's truncation flag.
- The model boundary then applies layer B only.
- Provider-facing tool-call history (`redactmodel.go:75`) stays unredacted because the model authored it; the contract states this with a test.

### D14. Contract and corpus

- A disclosure spec defines what each layer preserves, omits, and bounds.
- A Go corpus holds planted secrets and must-survive values, with columns for the new sanitizer and deployed composition at the current wiring step. (See Open ambiguities on the frozen legacy column and on corpus scope.)
- Every row records its expected outcome per column: pass, accepted limitation, or the item that fixes it. From its fixing item onward a row must pass, and no row may regress in the composition column.
- Assertions check secret absence over output and its decoded views, parseability, idempotence, and line structure for text rows.
- Fuzz properties are pinned as `f.Add` seeds.
- Accepted limitations are listed in the spec, each with its failure scenario (see Accepted limits below).

### D15. Python mirror retired last

Retire the Python grammar mirror in item 9 while keeping exact-value scans in all spellings, raw partial-line scans (`engine.py:2410`), token shapes, authorization, canary, and lookup checks. Fix the empty ambient live-secret list (`connector-e2e.sh:186`) and `testdata/*.names.txt`.

### Scope note on separate issues

Issue #238 stays separate. (See Open ambiguities on #307, #401, #437, and #439.)

## Corpus (42 rows)

- **JSON via `http_request` (11):** Lambda env; ECS and K8s name/value pairs in both orders; GitLab tokens; argv; `sh -c` and an opaque value; depth-4 encoded (#403); ConfigMap YAML leaf; cut body; malformed body; cursors and `secretKeyRef` kept; Azure `{"value":[...]}`.
- **XML via `http_request` (4):** AWS `restXml` element, attribute and CDATA (layer A); cut response; malformed credential XML; benign XML kept.
- **YAML via raw files and stdin (7):** workflow with shell; manifest and kubeconfig; #440 alias and `<<:`; #441 bracket; #443 `value: |`; multi-line scalar; line-start cut before `name`.
- **Text layer (11):** tokens, PEM and base64 PEM; `.env`, `export`, `key: v`; decoded user data and workflow shell with the P1 forms (`--flag`, `-H`, `docker -e`, userinfo); console label plus compact JSON with `DB_HOST` kept, and an argument clipped at the console cap (`sandbox.go:352`); prefixed JSON; EOF-cut JSON and budget exhaustion; depth-1 `\"key\":\"v\"` with `C:\Users` kept; same-line XML (`redact_shapes_test.go:137`); `return "{"`, braces and `Bearer <token>` prose kept; Markdown, README, `Makefile`, INI kept; Go `Token:`, `AccessDenied` kept.
- **Boundaries (9):** #490 userinfo and audit; #492 and #504 signed hosts; D10 handles; D11 verbose output, previews and the script literal; D12 headers, `Content-Type` and MCP path; a structured header value (D3) and the advisory header warning (D9); stdin; model blocks; `api_reference` and SDK `sk-`.

The budget exhaustion row is pinned at 32 KiB.

## Accepted limits

These six accepted limits require project owner approval and are listed in the disclosure spec. Limits 1 to 5 apply only to text layer A did not parse. "Today" is `redact.New()` at `de8dfde`.

1. **Names not spelled plainly:** escaped twice or more, `\u`-spelled where pass 1 did not decode the object or argv, split across lines, anchored or tagged. Pass 1 still masks a `\u` name in complete JSON (#420, `redact_prose_test.go:29,34`). **Today masks all of these.**
2. **Pairs pass 1 cannot decode:** broken or wrapped JSON, Go `%q`, Python repr and `pprint`, `NaN`/`Infinity` objects, argv broken across lines or with a bad escape, logfmt. **Today masks** multi-line broken JSON, `%q`-wrapped pairs, `NaN`/`Infinity`, unprefixed `pprint`, and broken or badly escaped argv. **Unmasked today too:** bare logfmt (`name=DB_PASSWORD value=v`) and prefixed repr.
3. **Unparsed YAML structure:** a `name:` and `value:` pair in failed or embedded YAML (including a manifest heredoc inside a shell script), a value continued on deeper lines, quoted values continued at the same or a shallower indent, explicit `?` keys, cut flow or quoted prefixes. **Today masks most of these.** **Unmasked today too:** `key:`/`value:` pairs, #440 aliases and merges, cut flow or quoted prefixes before `name`.
4. **XML outside rule (a):** multi-line content, values holding `"`, `\` or a line break, unclosed or mismatched tags, CDATA, prefixed or attributed tags. **Today masks the first three.**
5. **Command shapes outside P1:** `curl -u user:v`, `--from-literal=password=v`, bare mid-line `key: v`. **Unmasked today too.**
6. **Any unit:** #428 split XML strings, the interactive script literal (D11), a scalar `value` under a credential key (`{"adminPassword":{"value":"v"}}`). **Released today too.**

## Work plan

### Pre-merge gate

Every item that changes audit bytes or response bodies (1b, 5, 6, 7a, 7b, 8) requires, before merge:

- `make check`.
- A live run of the affected connector suites and `agent-e2e` dispatched from the branch with the Python mirror active.
- For any row that moves from redacted to kept, the corresponding mirror rule moved in the same PR with "Ask first" approval.

### Items and size gates

| # | Title and scope | Acceptance | Depends | Production +/- | Tests +/- |
|---|---|---|---|---|---|
| 1b | `fix(audit): always sanitize CLI tool arguments` (#490, D12) | Planted userinfo, credential-header values and `codeload` tokens absent; `Content-Type` kept; header list single-sourced (11 names); GitHub canary predicate fails on the positive fixture and passes on the negative through the production sanitizer; live suites green. | none | +80/-30 | +150/-25 |
| 1a | `fix(cli): fixed diagnostics and sanitized previews` (D11, D9) | Captured writers for approved, rejected, failed, auto-approved and session-granted calls hold no secret planted in a tool result, signed URL or raw body; auto-approved and session-granted calls print only the fixed event, including the `mcp_verbose_test.go:19` script; interactive previews per D11. | 1b | +120/-80 | +200/-50 |
| 2 | `docs+test(redact): disclosure contract and corpus` (D14) | Spec reviewed; 42-row corpus with per-row expectations runs in `make check` (see Open ambiguities on the frozen legacy column); latency and RSS baseline at 1, 16, 64 concurrent calls at 32 KiB and 256 KiB. | none | 0/0 | +600/0 |
| 3 | `feat(redact): single-pass text and URL sanitizer` (unwired; D2, #492; flat key-value rule, XML rule (a), depth 0 to 1 scanner; no line rules and no one-line pairing) | Layer B rows pass; idempotence fuzz; escaped-quote scanner rows at depth 0 and 1 (`"key":"v"`, `\"key\":\"v\"`). | 2 | +350/0 | +500/0 |
| 4 | `feat(redact): content selection, typed JSON and strict pass 1 with D3 steps 2 to 4` (unwired; D3, D4) | JSON, selection, parse-failure and embedded rows pass (encoded strings, quote before an object, trailing text, whole-unit budget exhaustion, `return "{"` unchanged; see Open ambiguities); fuzz properties; second-page request succeeds with a returned cursor. | 2, 3 | +450/0 | +650/0 |
| 6 | `refactor(transport,cli): run-scoped redirect handles; delete RedactPreservingLocation and the Location forks` (#458 rest, D10) | Scope, binding, expiry, error-scrub tests; permitted and denied follow. | 1a | +120/-150 | +300/-150 |
| 5 | `refactor(transport,redact): shared body path, formatter, placeholder, typed JSON at every source` in front of the old redactor (D3 where, D8, D13) | Composition column green, status text from the code, console, header-value and `api_reference` rows included; lookup caps unchanged; every placeholder has `truncated=true`, `reason` and the suffix; `truncated` recorded after formatting; 0-byte bodies empty; model boundary output byte-identical for fenced JSON; latency at 32 KiB no worse than 1.2x baseline. | 4, 6 | +200/-100 | +300/-60 |
| 7a | `feat(redact): typed XML` (#441 #443 XML parts, D5) | XML rows; `mxj` leaf pins; attribute, CDATA, malformed-leaf and malformed multi-line XML rows. | 5 | +150/0 | +250/0 |
| 7b | `feat(redact): typed YAML` (#440, #441 #443 YAML parts, D6; failed-YAML rows dropped) | YAML rows: multi-document, trailing content, flow, single-line `key: {}`, quoted and escaped keys, tags, INI, prose and `.env` line structure, alias, merge, cut gated YAML over all retained bytes, cut sequence of mappings, cut with no newline, cut prefix of only comments or `---`, block scalar under a credential key, line-start cut before `name`, INI and bracket-log units, provider guides, prose, frontmatter agent files, commit messages and AWS denial text that mention a credential (kept); latency no worse than 1.2x baseline (see Open ambiguities). | 5 | +250/0 | +350/0 |
| 8 | `refactor(redact): delete structural passes, escape reconstruction, rounds and the hand YAML pass; one redactor for CLI and MCP; default cap 256 KiB` (#504) | All corpus rows green; concurrent latency and RSS no worse than baseline (see Open ambiguities); release witnesses green on a branch run. | 3, 5, 6, 7a, 7b | +50/-2,500 | +100/-2,300 |
| 9 | `test(audit): retire the Python grammar mirror` (D15) | As D15. | 8 | +150/-1,075 | Python selftests +100/-250 |

A PR more than 2x over either budget figure stops and asks before continuing. Expected result when all
items land (estimates at de8dfde): Go production about -1,100 (added 1,770, removed 2,860), the Python
mirror and its selftests about -1,075, Go tests about +800 (added 3,400, removed 2,585), about -1,350 in
total. `internal/redact` production drops from 2,958 to about 1,800 lines.

### Parallelism

Items 1b and 2 can run in parallel. Item 1a follows 1b. Item 6 follows 1a.

## Open ambiguities

The following contradictions and unresolved changes remain across `draft-v10.md` through `draft-v18.md`. They are recorded here without resolution.

1. **Frozen legacy corpus column and fate of legacy redact tests.**
   - `draft-v10.md:16-17` lists "frozen legacy corpus column". `draft-v10.md:257-259` specifies "three columns: legacy (recorded once in item 2 as frozen expected outputs, so item 8 can delete the old code), new sanitizer, and deployed composition at the current wiring step." `draft-v10.md:285` states item 2 acceptance as "corpus with frozen legacy column and per-row expectations runs in `make check`".
   - `draft-v11.md:23` states "Today's legacy redact tests are not a frozen column; tests that pin a real-path shape move into the corpus, structure and encoded fixtures that parse stay as absence-only seeds, the rest are dropped with the code they pinned." `draft-v11.md:52-53` states "Item 2's corpus is the 50 rows above, with no frozen legacy column;".
   - `draft-v18.md:3-4` defers to `draft-v16.md` through `draft-v10.md` "for layer A, D4 to D14 and the work plan", and `draft-v18.md:86-88` titles its section `Work plan changes (replace v11's)` and writes only "Item 2's corpus is the 42 rows above." Because v18 replaces v11's work plan changes without repeating "with no frozen legacy column" while deferring to v10 for D14, it is unsettled whether the frozen legacy column is dropped (per v11) or retained (per v10 D14 and item 2), and whether v11's legacy-test migration rule still governs.

2. **D14 extra corpus rows and issue list versus v18's 42-row corpus.**
   - `draft-v10.md:257` requires "one row per closed and open redaction issue". `draft-v10.md:264-266` states "Rows also cover non-HTTP sandbox results, rejected promises, reasoning replay, framed and bare stdin, a CI file with `<<: *defaults`, CloudFormation tags, #492/#504 caller text (query tails, tab/CR/LF, fullwidth dots), every `redact_prose_test.go` fixture, and the D3 rows above." `draft-v10.md:272` states "#307 #401 #403 #437 #439 become corpus rows."
   - `draft-v18.md:3-4` defers to v10 for "D4 to D14" while stating "This draft replaces v16's text-layer rules, corpus and limits." `draft-v18.md:39-55` lists 42 rows, and `draft-v18.md:88` states "Item 2's corpus is the 42 rows above."
   - The 42-row list omits non-HTTP sandbox results, rejected promises, reasoning replay, CloudFormation tags, `#307`, `#401`, `#437`, `#439`, and several `redact_prose_test.go` fixtures (v18 accepted limit 1 excludes `\u`-spelled names when pass 1 did not decode the object, and v18 cites only `redact_prose_test.go:29,34`). It is unsettled whether the non-conflicting v10 D14 rows are dropped, folded into the 42 rows, or kept as separate unit tests.

3. **Full v12 P1 shape list versus v18's text-layer replacement and P1 summary.**
   - `draft-v11.md:21` defines: Flat key-value rule of its own: `key: v`, `key=v`, `export KEY=v`, quoted pairs, `--flag v`, `--flag=v`, `"--flag","v"`.
   - `draft-v12.md:19` defines P1 shapes (delimited only): `--flag v`, `--flag=v`, `"--flag","v"` and `\"--flag\",\"v\"`; `-H`/`--header` with a credential header or auth scheme; URL userinfo for any scheme; single-quoted pairs; `KEY=v` after a blank or line start (no `==`); `docker -e KEY=v`. Bare mid-line `key: v` is not added.
   - `draft-v18.md:4` states "This draft replaces v16's text-layer rules, corpus and limits." `draft-v18.md:30` states "Flat `key: v`, `.env`, `export` and PEM rules stay." `draft-v18.md:48-49` names "the P1 forms (`--flag`, `-H`, `docker -e`, userinfo)". `draft-v18.md:81` states "Command shapes outside P1: `curl -u user:v`, `--from-literal=password=v`, bare mid-line `key: v`." `draft-v18.md:88-89` states "Item 3 gains the flat key-value rule, XML rule (a), and the depth 0 to 1 scanner".
   - It is unsettled whether v12's additional delimited P1 forms that v18 does not repeat (single-quoted pairs, `\"--flag\",\"v\"`, and blank-preceded mid-line `KEY=v` outside `docker -e`) remain part of the flat key-value rule.

4. **Layer B credential-named XML attributes.**
   - `draft-v12.md:17` states "XML tag rule in layer B: an element whose tag name is a credential name has its text content masked to the closing tag on the same line; a credential-named attribute value is masked. Reuses today's tag test (`rules.go:170`)."
   - `draft-v16.md:17` states "XML tag rule, replaced. A credential opener (the literal tag test, `rules.go:173`) masks in exactly two cases." and omits attribute masking.
   - `draft-v18.md:32` simplifies XML (a) to "a credential opener, then one or more characters other than `<`, `"`, `\` and line breaks, then its closing tag on the same line. No CDATA (unmasked today too), no JSON-string state." `draft-v18.md:79-80` lists "XML outside rule (a): multi-line content, values holding `"`, `\` or a line break, unclosed or mismatched tags, CDATA, prefixed or attributed tags."
   - Neither v18's XML rule (a) nor accepted limit 4 mentions credential-named attributes on a non-credential element in unparsed text. It is unsettled whether they remain masked (either by an XML attribute rule or by blank-preceded `KEY=v`) or are an unlisted limit.

5. **Case-insensitivity of `value:` in the D3 step 2 cut-before-name guard.**
   - `draft-v12.md:13` states "if any line begins, after indentation and `- `, with `value:` or a credential key."
   - `draft-v13.md:15` adds "Cut rule also matches `value:` or a credential key right after `{` or `,` (whitespace allowed), case-insensitive."
   - `draft-v18.md:34` states "a cut unit that failed to parse as YAML is withheld when a line starts (after indentation and `- `) with `value:` or a credential key. Flow and quoted forms are dropped."
   - It is unsettled whether `value:` matching at line start remains case-insensitive (as added in v13) after v18 drops flow and quoted forms.

6. **Cut failed YAML transport placeholder `reason` and non-transport cut placeholders.**
   - `draft-v10.md:86-93` routes cut declared units, cut undeclared JSON or XML units whose token stream reaches the cut, and cut gated YAML units holding a mapping or alias node to "the placeholder", and routes a cut gated YAML parse failure "to step 3, where a cut unit is also withheld if it holds a `value` key or a credential key." `draft-v10.md:114-115` defines "Withheld means `[REDACTED:unparsed]` for the whole unit; a transport body gets the placeholder with `reason=parse` instead." `draft-v10.md:205-206` defines the transport placeholder with `reason=cut|parse`.
   - `draft-v12.md:13` moves the cut failed-YAML rule into D3 step 2 as "withheld (placeholder for a transport body, `[REDACTED:unparsed]` otherwise)" and adds "Applies to stdin, `text/plain` and console units alike. A cut last console argument is a cut unit."
   - It is unsettled whether a cut failed-YAML transport body emits `reason=cut` (step 2) or `reason=parse` (v10 step 3), and what placeholder a non-transport cut unit (stdin or a cut console argument) emits when step 2 specifies "the placeholder" for cut undeclared JSON, XML, or valid gated YAML containing a mapping or alias node.

7. **Item 8 acceptance: concurrent latency and RSS gate.**
   - `draft-v10.md:285` requires item 2 to record "latency and RSS baseline at 1, 16, 64 concurrent calls at 32 KiB and 256 KiB", and `draft-v10.md:292` states item 8 acceptance as "All rows green; concurrent latency and RSS no worse than baseline; release witnesses green on a branch run".
   - `draft-v11.md:53-54` states item 8's acceptance is `"all corpus rows green" plus the release witnesses.`
   - `draft-v18.md:86` and `draft-v18.md:90-91` replace v11's work plan changes and state "Item 8's acceptance is all corpus rows green plus the release witnesses."
   - It is unsettled whether v18 retains v10's concurrent latency and RSS gate in item 8 (matching the baseline item 2 records) or drops it from item 8's acceptance.

8. **Item 4 and item 7b detailed acceptance lists and item 4 size.**
   - `draft-v10.md:287` gives item 4 size `L` and acceptance: JSON, selection, parse-failure and embedded rows pass (encoded strings, quote before an object, failed encoded strings in every spelling, benign failed strings kept, trailing text, whole-unit budget exhaustion, no budget trip on a long `\"` run, `return "{"` unchanged); fuzz properties; second-page request succeeds with a returned cursor. `draft-v11.md:16-17` deletes pass 2 and the pass 1 in-string error rule, `draft-v11.md:51` states "Item 4 shrinks to typed JSON, content selection and strict pass 1", and `draft-v18.md:89-90` states "Item 4 is typed JSON, content selection and strict pass 1 with D3 steps 2 to 4" without revising item 4's parenthetical acceptance list or size `L`.
   - `draft-v10.md:291` lists detailed valid-YAML and cut-YAML acceptance rows for item 7b (including `cut flow pair on the last line` and `cut inside a multi-line flow collection or quoted scalar`, plus `multi-document`, `trailing content`, `flow`, `single-line key: {}`, `quoted and escaped keys`, `tags`, `cut sequence of mappings`, `cut with no newline`, `cut prefix of only comments or ---`, and `latency no worse than 1.2x baseline`). `draft-v18.md:34` drops flow and quoted cut-YAML forms, `draft-v18.md:46-47` lists 7 YAML corpus rows, and `draft-v18.md:90` states only "Item 7b drops the failed-YAML rows." It is unsettled which non-corpus valid-YAML rows from v10 item 7b remain required as item 7b acceptance tests beyond the 7 YAML corpus rows.

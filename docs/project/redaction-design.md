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

For layer B, a text-layer shape is in scope only if cynative's own code or a shipped agent produces it on a layer B path, or a closed redaction issue reported it from such a path, or a tracked fixture pins it and its issue reported that path. A fixture that came from a review round does not count by itself. Everything else is an accepted limit, listed by class under Accepted limits; a review raises no blocker about it. A later shape that meets the bar is a bug fix with one new corpus row.

The layer B paths in scope are:

- `code_execution` console text, including decoded user data and lifecycle scripts (`agents/aws-hardcoded-secrets.md:7`).
- `http_request` text bodies (GitHub raw files, mostly workflow YAML, `agents/github-workflow-trust.md`).
- Bodies and console output cut at the cap before redaction (`transport.go:388`, `sandbox.go:217`).
- Operator stdin, task, and REPL text.
- Error text.
- The model boundary.

Pod logs and job traces have no shipped agent, so they are out of scope until one does. The sobek console prints its own clip marker (`sandbox.go:327`), never Node's suffix, and cynative makes no klog request-body call; both shapes are out of scope.

## Design

### D1. Detector

No external detector is used (V1). Detection uses a curated pure-Go rule table built on stdlib `regexp` with a keyword pre-gate, extended with missing prefixes (GitLab `gldt-`, `glrt-`, and similar tokens; Bedrock `ABSK`; and URL userinfo).

### D2. Two layers, one policy table, no rounds

The redactor has two layers sharing one policy table, with no multi-round loop.

- **Layer A** sanitizes typed units by parsing, applying policy, and re-serializing.
- **Layer B** is a single-pass text sanitizer for prose, logs, console lines, model text, headers, and errors. Rules match on the input, overlapping spans merge, replaced spans are not rescanned, and no rule matches a redaction marker, so output is idempotent without rounds. `[REDACTED:unstable]` is removed. The threat model states that text gets a weaker, heuristic policy.

Layer B applies the following rules:

1. **Curated tokens, prefixes, and PEM blocks.** Applies the curated pure-Go token and prefix table (D1), plus PEM and base64 PEM rules.
2. **URL sanitizer.** Strips WHATWG tab, CR, and LF characters; performs percent decoding and UTS46 normalization via `golang.org/x/net/idna`; scrubs URL userinfo for any scheme, using D12's bracket-free marker; masks the values of the `X-Amz-Signature`, `X-Goog-Signature`, `Signature`, `sig` and `X-Amz-Security-Token` query parameters (case-insensitive, wherever they appear after `?` or `&`, as `rules.go:198-203` does today for #410); and scrubs signed-redirect hosts via `IsSignedRedirectHost`. #492's redaction items close when item 8 wires layer B.
3. **Flat key-value rule and delimited P1 shapes.** Masks flat line-start `key: v` (bare mid-line `key: v` is not added), `.env` assignments, `export KEY=v`, `KEY=v` after a blank or line start (excluding `==`; this also covers `docker -e KEY=v`), `--flag v`, `--flag=v`, `"--flag","v"`, and `-H` or `--header` carrying a credential header or auth scheme. Single-quoted pairs and `\"--flag\",\"v\"` are limit 5.
4. **Escaped-quote scanner.** Uses a small Go scanner that counts preceding backslashes so RE2 limitations do not apply, restricted to escape depth 0 and 1 only (`"key":"v"` and `\"key\":\"v\"`, #420).
5. **XML rule (a).** Matches a credential opener using the literal tag test (`rules.go:173`), followed by one or more characters other than `<`, `"`, `\`, and line breaks, followed by its matching closing tag on the same line. There is no CDATA handling (unmasked today too) and no JSON-string state. Cut or failed XML units, declared or starting with `<`, are handled by D3 steps 2 and 3. A credential-named attribute in unparsed text is limit 4.
Pass 1 (D3 step 4) is not a layer B rule. It runs only at the D3 entry points, before layer B, on units that reach layer B there.

Layer B has no YAML block pairing (no multi-line `name:`/`value:` line rule), no deeper-indented multi-line value rule under a credential key, no one-line `name`/`value` pairing, and no shared YAML key reader.

### D3. Content selection

#### Where

Layer A runs once, at the source of each unit, inside the code that produces it:

- Every `Agent.Run` input: positional task, piped stdin before `WrapPipedInput`, and each REPL line.
- Transport response bodies, and retained response header values as string leaves, before JavaScript or the model sees them.
- The `api_reference` result, answers and rejections alike, through its shared `capped` path (`apireference.go:269,276,291`, CLI and MCP).
- `code_execution` console output: each `console.*` argument is a layer A unit before joining at `sandbox.go:352` (an object argument is sanitized as typed JSON, and a cut last console argument is a cut unit), the console byte cap counts each argument's bytes as captured, before sanitization, as `sandbox.go:363` does today, so one run's console input totals at most `maxOutput` bytes however short its sanitized output is, each argument also gets step 4 pass 1 charged against one budget of twice `maxOutput` that every console argument in a `code_execution` run shares (when it trips, that argument and every later console argument in the run are withheld whole as `[REDACTED:unparsed]`), and the joined console text then goes through layer B only at `sandbox.go:217`, before its truncation marker (scripts decode data themselves, `agents/aws-hardcoded-secrets.md:7`).
- Sandbox inner results of tools other than `http_request` at `sandbox/loop.go:159`.
- Audit arguments.

Nothing else runs layer A or pass 1, so no result is parsed twice. `toolcall.runRedacted`, the `task` result (fenced sub-run text), error text, and the model boundary (`redactmodel.go:83-89`) apply layer B only.

Declared types: JSON is `application/json` or any `+json` suffix; XML is `application/xml`, `text/xml` or any `+xml` suffix; YAML is `application/yaml`, `application/x-yaml`, `text/yaml` or any `+yaml` suffix. `application/vnd.github.raw` and `application/vnd.github.raw+json` are undeclared despite the suffix: the shipped GitHub agents request them for raw files (`agents/github-workflow-trust.md:36`). Everything else, including `text/plain` and `text/html`, is undeclared. A declared type selects its parser directly; step 1's first-byte dispatch applies to undeclared units.

#### How

For a body or a string leaf, selection runs in four steps:

1. **Format dispatch.** A unit with a declared type selects that type's parser, whatever its first byte; step 2 covers a cut one and step 3 a failed parse. Undeclared units dispatch on their first non-space byte. A failed parse below reaches layer B only when steps 2 and 3 do not decide the unit first:
   - `{`, `[`, or `"`: try JSON (a `"` root is a JSON string, decoded and recursed). On failure, try YAML if admitted by the D6 gate. On failure, go to layer B.
   - `<`: try XML. On failure, go to layer B.
   - Anything else: try YAML if admitted by the D6 gate; otherwise go to layer B.
2. **Cut units.**
   - A cut unit with a declared JSON, YAML, or XML type gets the placeholder (V8); no parse is attempted.
   - A cut undeclared unit starting with `{`, `[`, or `"` (JSON) or `<` (XML) gets the placeholder if the token stream reaches the cut without a syntax error, tracking depth (an open container or string at the cut counts as reaching it); otherwise it falls through as step 1 says.
   - A cut undeclared unit that reaches YAML only through the D6 gate is parsed once over all its retained bytes:
     - If parsing succeeds and the tree holds any mapping or alias node at any depth, it gets the placeholder.
     - If parsing succeeds and the tree is scalar-only or empty (Markdown lists included), it is text and goes to layer B.
     - **Cut-before-name guard:** if parsing with `yaml/v3` fails, the cut unit is withheld (placeholder for a transport body, `[REDACTED:unparsed]` otherwise) when any line starts, after indentation and `- `, with `value:` or a credential key, matched case-insensitively. Flow and quoted forms are dropped. This applies to stdin, `text/plain`, and console units alike; a cut last console argument is a cut unit.
   - Every placeholder for a cut unit on a transport body has `reason=cut`. A cut unit off the transport (stdin, a cut console argument) that step 2 withholds becomes `[REDACTED:unparsed]` and keeps its own truncation marker.
   - Layer B output of a cut unit carries its truncation marker.
3. **Parse failure.**
   - No decision uses a line number a parser reports.
   - A unit with a declared structured type whose parser fails gets the placeholder (`reason=parse`).
   - An undeclared unit that selected XML and failed is withheld whole if a credential-named tag or attribute occurs anywhere in it (`redact_test.go:291` stays redacted).
   - An uncut undeclared unit that selected YAML and failed takes the flat path (layer B).
   - Withheld means `[REDACTED:unparsed]` for the whole unit; a transport body gets the placeholder with `reason=parse` instead. Everything else goes to layer B.
4. **Embedded JSON (pass 1).**
   - A unit that reaches layer B at an entry point is scanned for embedded JSON using one shared decoder byte budget of twice the unit's byte cap. Units reached by D3 recursion are scanned too, against the entry unit's budget. Console arguments are the exception: they share one budget per `code_execution` run (D3 where).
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
- Caps bound held bytes, node count, depth, and cumulative nested-leaf work. A node, depth or work cap that trips withholds the whole unit (`[REDACTED:unparsed]`, or the placeholder with `reason=parse` for a transport body).
- The member names `name`, `key` and `value` match case-insensitively.

### D5. Typed XML

Typed XML uses `xml.NewDecoder` with `Strict: true`, no `Entity` map, and `RawToken` with a tag-match stack (unclosed or mismatched tags fail).

- A unit is re-emitted only if something was masked; otherwise its bytes pass to layer B unchanged.
- Re-emission writes names as written (`prefix:local`) and escapes only `&`, `<`, and `>` in text and those plus `"` in attribute values; it never uses `xml.Encoder` and never uses `InputOffset` spans.
- Credential-named elements suppress their whole content, descendants and CDATA included; credential-named attributes are masked; other text and attribute values go through D3 recursion and layer B, as JSON string leaves do.
- Comments, processing instructions, and directives are dropped on re-emission.
- Typed XML applies inside a single JSON string too.
- A unit that selects XML and fails to parse follows D3 step 3: it is withheld whole if a credential-named tag or attribute occurs anywhere (`redact_test.go:291` stays redacted).
- Pin `mxj.NewMapXml` leaf strings on AWS XML (`IsTruncated == "false"`).
- The disclosure spec decides whether `ParameterKey`/`ParameterValue` get the name/value rule.

### D6. Typed YAML

Typed YAML parses directly with `go.yaml.in/yaml/v3` `yaml.Node` (V7).

- **Gate (for units without a declared YAML type):** admits units under a byte cap that are multi-line, or start with a flow indicator (after JSON failed), or have a quoted root (after JSON failed), or are a single line containing `: ` (covering #440's `x: {source: &pw hunter2, password: *pw}`). There is no credential-name prefilter and no shape gate.
- Decoding loops with `Decoder` to EOF. A byte cap applies before decoding; node and depth caps apply after decoding. A cap that trips withholds the unit as D4 does.
- A unit whose document roots are all scalars is text: layer B runs on its original bytes.
- A document containing an alias or merge key is omitted.
- Tags stay on the node and do not change policy (policy is by position).
- Otherwise credential positions are redacted by the D4 policy, every scalar goes through D3 recursion and layer B, and the unit is re-emitted (comments dropped) if anything changed. An unchanged unit is returned through layer B, which also covers its comments.
- A unit that fails to parse follows D3 step 2 (if cut) or D3 step 3 (if uncut).
- The hand-written YAML pass is deleted in item 8. The three `gopkg.in/yaml.v3` importers move in a separate change.

### D7. Shell

Flat flags and environment variable assignments are scrubbed. In a typed argv (a JSON array), the string after `sh -c` or `bash -c` with expansions, unbalanced quotes, or nested shells is omitted as `[REDACTED:opaque-shell-command]`, a new marker (today `structure_json.go:254-292` masks words inside that string, in the loops at `:276-289`). Shell text anywhere else (YAML `run:` scalars, console lines) gets only the layer B flat rules, so `${{ }}` and `$VAR` survive for `agents/github-workflow-trust.md`. Item 3 owns the layer B part, item 4 the argv part.

### D8. Transport

- Keep `LimitReader(resp.Body, maxBytes+1)`; the Kubernetes lookup caps and the in-flight memory bound do not change.
- `Execute` and `ExecuteStructured` share one body path (read, D3, placeholder, UTF-8 handling); `Execute` is a formatter over its result.
- The formatter writes the status line, then sanitized headers (`Content-Length` rewritten to the delivered body's length) within a header budget, then the body. Headers past the budget are dropped and counted in one fixed line. Trailers go through the same header sanitizer, except that `Location` trailers and their `Trailer` declarations are still dropped after the body is read (`location.go:192-223`, pinned by `location_test.go:148-208`, `:334-349` and `:442-466`).
- The status line and `ExecuteStructured`'s `statusText` are built from the numeric code and `http.StatusText`; the server's reason phrase is dropped (`transport.go:413`, `location.go:153`).
- For the body: a typed body is delivered only if it fits whole in the space left, otherwise the placeholder is delivered (status, safe headers, the original length as its own field, `truncated=true`, `reason=cut|parse`; a typed body that grew past the space during redaction is `reason=cut`). `ExecuteStructured`'s result carries the same fields, `reason` included; a layer B body is cut to the space left, with its truncation marker.
- Every placeholder, and every omission that cannot fit even the placeholder, ends with the `[Response truncated at ...]` suffix that `engine.py:304-314` reads.
- `audit.MarkHTTP` and the `truncated` fact are recorded after the formatter's final decision.
- A 0-byte body stays empty with `truncated=false` (`kubernetes_reference.go:322`).
- The default `max_response_body_size` changes from 32 KiB to 256 KiB in item 8 (V5).

### D9. Advisory header

The CLI path applies `RedactHeader` before `AuditResponse` (`transport.go:322`). The advisory warning is a fixed string, and `github/audit.go:27` stops interpolating the raw header value.

### D10. Redirects

- The CLI adopts the transport `Location` mechanism MCP uses (`location.go`; `WithRunRedirects` on the CLI, `WithRedirects` on MCP). `RedactPreservingLocation`, its sentinels, `exemptLocation`, and the separate `RedactTrailer` are deleted, and the `c.mcpResponses` forks (`transport.go:254`, `location.go:127`) merge.
- **Handles (V2, V3):**
  - The handle table hangs off one `Agent.Run` and is shared with its sub-runs.
  - Indices are monotonic and never reused.
  - At most 64 handles are live at once; the oldest expires.
  - A handle resolves only for the minting connector (case-folded `AuthProvider`).
  - Redirect proof stays per HTTP request (`auth/redirect.go:22`).
  - Handle URLs have a 4,096-byte limit.
  - An expired, unknown or other-connector handle returns a fixed error.
  - Handles are CLI-only. MCP state is per call (`mcpserver/server.go:220`), so MCP mints no handles and keeps its per-call exact-URL reply suffix. Item 6's tests pin the handle syntax and the error strings (grep `test/lib/connector_audit` before choosing them).
- CLI follow errors (`*url.Error`, `scrubRequestError`) are scrubbed of the resolved URL.
- Exact-URL reply suffixes stay MCP-only.
- Tests cover a permitted follow and an expected denial for destinations `github_redirect.go` recognizes but the host gate denies.

### D11. Logging and previews (item 1a)

- CLI verbose output (`sandbox/loop.go:77-83,167-173`, `agent/render.go:22`) and the sub-run writer (`task.go:144`) become fixed diagnostic events with no raw arguments, bodies, or signed URLs, including for rejected calls.
- Calls approved without a person deciding (`--auto-approve`, `ui.go:433`, and session grants) print a fixed event: tool, method, and host for `http_request`, and the tool name otherwise.
- Interactive approval prompts (`ui.go:316-464`) show:
  - `http_request` as tool, method, host, path, query keys, and header names; no header values, query values or body. All of it comes from the arguments after the D12 sanitizer.
  - `code_execution` as the script passed through the D12 sanitizer.
  - Other tools as their sanitized arguments.
- For a redirect handle, the interactive approval preview shows the method, the host from the handle marked as not verified, and the sanitized header names, with path and query keys withheld; the unattended event shows the method and that host with the same mark (item 6).
- Error text is redacted before clipping.
- A credential the model writes into a script literal (for example a new password for a permitted write) is shown to the person approving it; the corpus records that row as an accepted limitation, since that person must read the script to decide.
- The `code_execution` description tells scripts to print whole values, not slices of JSON text.

### D12. Audit arguments (item 1b)

- `RedactArgs: !approvalShown` is dropped. Every CLI audit record is sanitized (V4, keeping the record shape) by `redact.NewMCP(auth.IsSignedRedirectHost)`, which also scrubs `codeload.github.com?token=`.
- URL userinfo is removed and recorded as a non-secret marker that still fails an exact URL comparison and contains no `[` or `]` (`engine.py:343` parses it with `urlparse`).
- Header entries keep their names, multiplicity, and non-credential values (`Content-Type` survives for `specs/github.py:142-143` and `specs/aws.py:148`); credential-header values are masked.
- The credential header list moves into `internal/redact` (a leaf package) as the union of `auth/provider.go:137-147` and `redact/rules.go:226-238`, 11 names pinned by count. Both `credentialHeaders` and `denylistedHeaders` read it, ending the hand sync described in `AGENTS.md` (item 1b updates that line). The request-side reject therefore also refuses model-supplied `Set-Cookie` and `X-Amz-Security-Token`, which is intended.
- In item 1b the existing redactor applies the header rule; item 4 implements it in the JSON name/value matcher, item 5 wires it, and item 8 keeps it.
- CLI audit results (item 1a) go through `redact.NewAuditText(auth.IsSignedRedirectHost)`. It runs `redact.New()` and then `redact.NewSignedText` over the whole result, and keeps that output only when it equals `redact.New()` applied after the signed cuts alone. If the two differ, the default pass hid a signed URL from the signed scan or the two passes overlap, and the whole result is recorded as `[REDACTED:audit-result]`. Two known cases: the default JWT rule breaks a `\u` escape in front of an escaped signed host, and a signed URL is followed by a JSON object with an escaped credential key. The signed pass is `NewMCP` without its JSON-string step: it finds a signed URL by scanning, and the URL ends at the first whitespace, control character, `"`, `<` or `>`, so text after it survives. This pass applies to the audit copy. Body text reaching the model gets the default rules, not the signed-host cut. D10 governs the `Location` value returned to the model. A signed host anywhere in a run of text cuts that run's query, so `https://example.com/codeload.github.com/items?page=2` loses `?page=2` in the audit copy.

### D13. Model boundary

- Every `Agent.Run` input is sanitized by D3 as a unit before framing (`WrapPipedInput`, `joinTask`), carrying stdin's truncation flag.
- The model boundary then applies layer B only.
- Provider-facing tool-call history (`redactmodel.go:75`) stays unredacted because the model authored it, and a `schema.ReasoningBlock` passes through byte-identical; the contract states both with tests.

### D14. Contract and corpus

- A disclosure spec defines what each layer preserves, omits, and bounds.
- A Go corpus of the 43 rows below holds planted secrets and must-survive values, with two columns: the new sanitizer, and the deployed composition at the current wiring step. There is no frozen legacy column. Today's legacy redact tests that pin a real-path shape move into the corpus, structure and encoded fixtures that parse stay as absence-only seeds, and the rest are deleted with the code they pin.
- Other cases that meet B1 (non-HTTP sandbox results, rejected promises, reasoning replay, #492 and #504 caller-text variants) are plain unit tests in the item that owns the code, not corpus rows. Cases outside B1 are dropped.
- Every row records its expected outcome per column: pass, accepted limitation, the item that fixes it, or not applicable (a boundary row that tests only wiring has no new-sanitizer cell). The table below gives each row one owner per column. From its owning item onward a cell must match its recorded outcome (pass, or its accepted limitation), and no row may regress in the composition column.
- Assertions check secret absence over output and its decoded views, parseability, idempotence, and line structure for text rows.
- Fuzz properties are pinned as `f.Add` seeds.
- Accepted limitations are listed in the spec, each with its failure scenario (see Accepted limits below).

| Corpus rows | New sanitizer | Composition |
|---|---|---|
| JSON via `http_request`, except the ConfigMap YAML leaf (10) | 4 | 5 |
| ConfigMap YAML leaf (its fixture is a `name`/`value` pair, which in the new sanitizer only typed YAML masks; today's redactor already masks it in the composition, so it must not regress) | 7b | 5 |
| XML via `http_request` (4) | 7a | 7a |
| YAML via raw files and stdin (7) | 7b | 7b |
| Text: tokens, PEM and the presigned URL; `.env`, `export`, `key: v`; decoded user data and workflow shell; depth-1 escaped quotes; same-line XML; Markdown, README, `Makefile`, INI kept; Go `Token:`, `AccessDenied` kept (7) | 3 | 8 |
| Text: prefixed JSON; EOF-cut JSON and budget exhaustion; `return "{"`, braces and `Bearer <token>` prose kept (3), each through a D3 entry point | 4 | 5 |
| Text: console label, compact JSON, the clipped argument, arguments that sanitize to short markers still stopping at the console cap, and arguments that exhaust the shared pass 1 budget | 4 | 5 |
| #490 userinfo and audit | 3 | 1b |
| #492 and #504 signed hosts | 3 | 8 |
| D10 handles | not applicable | 6 |
| D11 verbose output, previews and the script literal (the literal pins limit 6) | not applicable | 1a |
| D12 headers, `Content-Type` and MCP path | 4 | 1b |
| Structured header value (D3) | 4 | 5 |
| Advisory header warning (D9) | not applicable | 1a |
| Stdin | 4 | 5 |
| Model blocks | not applicable | 5 |
| `api_reference` and SDK `sk-` (today's redactor already masks the SDK log line, so it must not regress) | 3 | 5 |

#### Disclosure contract (item 2)

The corpus lives in `internal/redact/corpustest`. `Rows()` holds the 43 rows with both cells, and each row lists scenarios. A scenario names its runner, the item that first runs it and its composition outcome: `Pass`, `Limit` with an accepted limit number, or `Pending` with the item that flips it. The row's composition cell is derived from its scenarios: `Pending` if any scenario is, else `Limit` if any is, else `Pass`. `rows_test.go` pins the row, scenario, runner and first-item tuples by hash, and refuses a `Pending` scenario owned by a landed item (0, 1b, 1a, 6). The #490 encoded userinfo follow-up is owner `1b-490`, separate from 1b.

Per layer, at the composition this item records:

- **Transport (`http_request`, both result modes):** delivers the body with credential values masked. Keys, structure and must-survive values stay at their typed location (JSON is walked with a duplicate-preserving token reader). The dump and structured caps are enforced on the redacted output, so a body that fits before redaction can come back `Truncated` after it.
- **Sandbox (`code_execution`):** the script receives what transport delivered, and console output is redacted again and clipped at the console cap. A cut inside a credential value can swallow the truncation marker today (pending on 5).
- **Redirects:** the CLI reply holds a handle and no signed query; the MCP reply holds the signed URL once, in its suffix.
- **Audit:** CLI and MCP records hold no planted credential header, userinfo or `api_reference` secret, except the encoded userinfo pending on `1b-490`. MCP keeps a header count, not header names.
- **Diagnostics:** verbose events and the advisory warning are fixed strings. The interactive preview shows a script literal (limit 6).
- **Model boundary:** text and tool results pass through the redactor; tool calls and reasoning blocks are sent byte-identical, the only places a plant may survive under `Pass`.
- **SDK log:** the key value is masked and the key ID kept.

Each runner checks delivery (the boundary ran and consumed the plant), preservation, disclosure per decoded view and per source field (a percent-encoded sibling copy counts), and a second pass where the boundary can take its own output. Replacing a runner's real redactor with identity fails at least one of its scenarios; the item 2 PR records that mutation per runner.

Recorded today and owned by later items (25 of 108 scenarios): a plain `Bearer <opaque>` line in model text, tool results and the `api_reference` answer (5); `sh -c` export and the clipped and shared-budget console cases (5); `Bearer <token>` prose, which today loses the words after `<token>` (5); XML attribute and CDATA (7a); workflow `export` and #440 alias YAML (7b); the P1 command forms, depth-1 escaped quotes and #492/#504 signed hosts in text (8); encoded userinfo in the CLI and MCP audit (`1b-490`). A pending kept scenario pins today's exact over-redacted text.

Amendments to the rules above:

- Composition scenarios run from item 2 even where the sanitizer cell names a later owner. A pending scenario pins the exact surviving copies per view, so a pending mismatch can disclose nothing new.
- Legacy redact tests stay until their owning item migrates them; fuzz seeds move with that item.
- Deferred scenarios (`b-stdin/reader`, `reader-over-cap`, the seven YAML stdin scenarios and `b-api-reference-sdk/direct-run`) first run in item 5, which runs them on its parent before changing input handling. An earlier diff that touches one of their paths runs them in its own PR.
- `make check` does not notice a deleted runner, because the table cannot name tests in other packages. Each item's PR reconciles an uncached `go test -json -run TestCorpus` against the table: every scenario first run in item 2 or earlier passes once (`b-d9-advisory` once per package), and every deferred one skips with its item.

Latency baseline: `BenchmarkFormatResponse32KiB` (`internal/transport/redact_benchmark_test.go`, outside `make check`) formats exact 32 KiB bodies with `redact.New()` and a 1 MiB cap. Median of `-count=10` on go1.27.4 linux/amd64, Intel Xeon @ 2.20GHz, test-only changes over ce4a848: JSON 82.1 ms and 36,277 allocs/op; YAML 115.4 ms and 28,411; text 17.5 ms and 124.

### D15. Python mirror retired last

Retire the Python grammar mirror in item 9 while keeping exact-value scans in all spellings, raw partial-line scans (`engine.py:2410`), token shapes, authorization, canary, and lookup checks. Fix the empty ambient live-secret list (`connector-e2e.sh:186`, written by `e2e_write_live_secrets` at `:384`) so a planted live secret is proven absent, and `testdata/*.names.txt`. Artifact scrubbing (`_e2e_scrub_file`, `connector-e2e.sh:201`, called at `:361`) scrubs exact values instead of using the grammar.

### Scope note on separate issues

Issue #238 stays separate. #307, #401, #437 and #439 are closed and need no row of their own; their B1 shapes are in the 43 rows. The no-child-process premise applies to the redactor; the existing GitLab credential helper (`gitlab_glab_shell.go:53`) is out of scope.

## Corpus (43 rows)

- **JSON via `http_request` (11):** Lambda env; ECS and K8s name/value pairs in both orders; GitLab tokens; argv; `sh -c` and an opaque value; depth-4 encoded (#403); ConfigMap YAML leaf; cut body; malformed body; cursors and `secretKeyRef` kept; Azure `{"value":[...]}`.
- **XML via `http_request` (4):** AWS `restXml` element, attribute and CDATA (layer A); cut response; malformed credential XML; benign XML kept.
- **YAML via raw files and stdin (7):** workflow with shell; manifest and kubeconfig; #440 alias and `<<:`; #441 bracket; #443 `value: |`; multi-line scalar; line-start cut before `name`.
- **Text layer (11):** tokens, PEM and base64 PEM, and a presigned S3 URL's signature and session token; `.env`, `export`, `key: v`; decoded user data and workflow shell with the P1 forms (`--flag`, `-H`, `docker -e`, userinfo); console label plus compact JSON with `DB_HOST` kept, an argument clipped at the console cap (`sandbox.go:352`), many arguments that sanitize to short markers still stopping at that cap, and many arguments that together exhaust the run's shared pass 1 budget; prefixed JSON; EOF-cut JSON and budget exhaustion; depth-1 `\"key\":\"v\"` with `C:\Users` kept; same-line XML (`redact_shapes_test.go:137`); `return "{"`, braces and `Bearer <token>` prose kept; Markdown, README, `Makefile`, INI kept; Go `Token:`, `AccessDenied` kept.
- **Boundaries (10):** #490 userinfo and audit; #492 and #504 signed hosts; D10 handles; D11 verbose output, previews and the script literal; D12 headers, `Content-Type` and MCP path; a structured header value (D3); the advisory header warning (D9); stdin; model blocks; `api_reference` and SDK `sk-`.

The budget exhaustion row is pinned at 32 KiB.

## Accepted limits

These twelve accepted limits require project owner approval and are listed in the disclosure spec. Limits 1 to 5 apply only to text layer A did not parse. "Today" is `redact.New()` at `de8dfde`.

1. **Names not spelled plainly:** escaped twice or more, `\u`-spelled where pass 1 did not decode the object or argv, split across lines, anchored or tagged. Pass 1 still masks a `\u` name in complete JSON (#420, `redact_prose_test.go:29,34`). **Today masks all of these.**
2. **Pairs pass 1 cannot decode:** broken or wrapped JSON, Go `%q`, Python repr and `pprint`, `NaN`/`Infinity` objects, argv broken across lines or with a bad escape, logfmt. **Today masks** multi-line broken JSON, `%q`-wrapped pairs, `NaN`/`Infinity`, unprefixed `pprint`, and broken or badly escaped argv. **Unmasked today too:** bare logfmt (`name=DB_PASSWORD value=v`) and prefixed repr.
3. **Unparsed YAML structure:** a `name:` and `value:` pair in failed or embedded YAML (including a manifest heredoc inside a shell script), a value continued on deeper lines, quoted values continued at the same or a shallower indent, explicit `?` keys, cut flow or quoted prefixes. **Today masks most of these.** **Unmasked today too:** `key:`/`value:` pairs, #440 aliases and merges, cut flow or quoted prefixes before `name`.
4. **XML outside rule (a):** multi-line content, values holding `"`, `\` or a line break, unclosed or mismatched tags, CDATA, prefixed or attributed tags, credential-named attributes. **Today masks the first three.**
5. **Command shapes outside P1:** `curl -u user:v`, `--from-literal=password=v`, bare mid-line `key: v`, single-quoted pairs (`{'password': 'v'}`), escaped argv pairs (`\"--password\",\"v\"`). **Today masks** single-quoted pairs and escaped argv pairs. **Unmasked today too:** the first three.
6. **Any unit:** #428 split XML strings, the interactive script literal (D11), a scalar `value` under a credential key (`{"adminPassword":{"value":"v"}}`). **Released today too.**

Limits 7 to 9 apply only to CLI audit results (D12, item 1a). The project owner approved them on 2026-12-11.

7. **A signed URL holding a raw space, line break, `"`, `<` or `>`** stays readable from that character on in audit text. D10 sanitizes the HTTP `Location` header before the audit pass. The signed hosts are three GitHub hosts and a family of GitHub's Azure Blob hosts. GitHub percent-encodes these URLs, and none of the seven captured redirects in `internal/auth/testdata/github_redirects.json` holds one of those characters. That does not cover every host in the Blob family. A real capture with the shape reopens this limit. **Released today too.**
8. **In JSON, a signed URL without a query, then an escaped newline, then a word holding `?`:** `<URL>\narchive?label=kept` loses `?label=kept`. **Kept today.**
9. **A signed URL followed by U+00A0** loses the next word. **Kept today.**

Limits 10 to 12 apply only to interactive approval prompts (D11, item 1a). The project owner approved them on 2026-12-11. Only the person approving sees the prompt, and the connector gates still check every request the script sends.

10. **A signed URL in a script with a raw space in its query** shows the rest of the query after the space, with the masking note. **Today the whole script is shown raw.**
11. **A trailing space in a script** is not visible, and a script can behave differently because of it. **Same today.**
12. **On a marked line, CR and CRLF look the same**, and so do a real character and its spelled-out escape on a line that holds both. **Today CR is printed raw.**

## Work plan

### Pre-merge gate

Every item that changes audit bytes or response bodies (1a, 1b, 5, 6, 7a, 7b, 8) requires, before merge:

- `make check`.
- A live run of the affected connector suites and `agent-e2e` dispatched from the branch with the Python mirror active.
- For any row that moves from redacted to kept, the corresponding mirror rule moved in the same PR with "Ask first" approval.

### Items and size gates

| # | Title and scope | Acceptance | Depends | Production +/- | Tests +/- |
|---|---|---|---|---|---|
| 0 | `docs(redact): redaction design` (this file) | Reviewed and merged. | none | 0/0 | 0/0 |
| 1b | `fix(audit): always sanitize CLI tool arguments` (#490, D12) | Planted userinfo, credential-header values and `codeload` tokens absent; `Content-Type` kept; header list single-sourced (11 names); GitHub canary predicate fails on the positive fixture and passes on the negative through the production sanitizer; live suites green. | 0 | +80/-30 | +150/-25 |
| 1a | `fix(cli): fixed diagnostics and sanitized previews` (D11, D9) | Captured writers for approved, rejected, failed, auto-approved and session-granted calls hold no secret planted in a tool result, signed URL or raw body; auto-approved and session-granted calls print only the fixed event, including the `mcp_verbose_test.go:19` script; interactive previews per D11; the D9 advisory warning is a fixed string carrying no header value (`github/audit.go:27`). | 1b | +120/-80 | +200/-50 |
| 2 | `docs+test(redact): disclosure contract and corpus` (D14) | Spec reviewed; 43-row corpus with per-row expectations runs in `make check`, with the two D14 columns; latency baseline at 32 KiB. Landed as `internal/redact/corpustest`, its runners and `BenchmarkFormatResponse32KiB` (see Disclosure contract); the owner raised the test cap to 2,000 lines on 2026-12-15. | 0 | 0/0 | +1,900/0 |
| 3 | `feat(redact): single-pass text and URL sanitizer` (unwired; D1, D2, D7 flat flags; flat key-value rule, XML rule (a), depth 0 to 1 scanner; no line rules and no one-line pairing) | Corpus rows that need layer B alone pass in the new-sanitizer column (embedded JSON rows and the console row are item 4's); D1 detector and D7 flat flag rows; idempotence fuzz; escaped-quote scanner rows at depth 0 and 1 (`"key":"v"`, `\"key\":\"v\"`). | 2 | +350/0 | +500/0 |
| 4 | `feat(redact): content selection, typed JSON and strict pass 1 with D3 steps 2 to 4` (unwired; D3, D4) | JSON, selection, parse-failure and embedded rows pass (encoded strings, quote before an object, trailing text, whole-unit budget exhaustion, `return "{"` unchanged); D3 selection for JSON (the XML and YAML branches land with 7a and 7b); D7 `sh -c` argv rows; fuzz properties; a pagination cursor survives sanitizer output byte for byte; every other new-sanitizer cell D14 gives item 4 passes. | 2, 3 | +450/0 | +650/0 |
| 6 | `refactor(transport,cli): run-scoped redirect handles; delete RedactPreservingLocation and the Location forks` (#458 rest, D10) | Scope, binding, expiry, error-scrub tests; permitted and denied follow. | 1a | +120/-150 | +300/-150 |
| 5 | `refactor(transport,redact): shared body path, formatter, placeholder, typed JSON at every source` in front of the old redactor (D3 where, D8, D13) | Every composition cell D14 gives items 1b, 1a, 6 and 5 matches its recorded outcome; status text from the code; a second-page request succeeds with the cursor the delivered body returned; lookup caps unchanged; every placeholder has `truncated=true`, `reason` and the suffix; `truncated` recorded after formatting; 0-byte bodies empty; model boundary output byte-identical for fenced JSON; latency at 32 KiB no worse than 1.2x baseline. | 4, 6 | +200/-100 | +300/-60 |
| 7a | `feat(redact): typed XML` (#441 #443 XML parts, D5, D3 XML branches) | XML rows; `mxj` leaf pins; attribute, CDATA, malformed-leaf and malformed multi-line XML rows. | 5 | +150/0 | +250/0 |
| 7b | `feat(redact): typed YAML` (#440, #441 #443 YAML parts, D6, D3 YAML branches and step 2 guard; failed-YAML rows dropped) | YAML rows: the ConfigMap YAML leaf row; multi-document, trailing content, flow, single-line `key: {}`, quoted and escaped keys, compact, tab-separated and anchored keys, tags, INI, prose and `.env` line structure, alias, merge, cut gated YAML over all retained bytes, cut sequence of mappings, cut with no newline, cut prefix of only comments or `---`, block scalar under a credential key, line-start cut before `name`, bracket-log units, provider guides, prose, frontmatter agent files, commit messages and AWS denial text that mention a credential (kept); latency no worse than 1.2x baseline. | 5 | +250/0 | +350/0 |
| 8 | `refactor(redact): delete structural passes, escape reconstruction, rounds and the hand YAML pass; one redactor for CLI and MCP; default cap 256 KiB` (#492, #504; D2 wiring, D6 hand pass deleted, D8 cap) | Item 3's layer B replaces the old redactor at every text site: `toolcall.runRedacted`, the `task` result, error text, the model boundary, audit results and MCP (audit arguments keep D12's layer A path); the old redactor is deleted. Every applicable corpus cell in both columns passes or matches its recorded accepted limitation; release witnesses green on a branch run. | 3, 5, 6, 7a, 7b | +50/-2,500 | +100/-2,300 |
| 9 | `test(audit): retire the Python grammar mirror` (D15) | As D15. | 8 | +150/-1,075 | Python selftests +100/-250 |

A PR more than 2x over either budget figure stops and asks before continuing; a zero budget allows 50 lines. Expected result when all
items land (estimates at de8dfde): Go production about -1,100 (added 1,770, removed 2,860), the Python
mirror and its selftests about -1,075, Go tests about +800 (added 3,400, removed 2,585), about -1,350 in
total. `internal/redact` production drops from 2,958 to about 1,800 lines.

### Parallelism

Item 0 lands first. Items 1b and 2 can then run in parallel. Item 1a follows 1b. Item 6 follows 1a.

## Review and closing

Each child issue points at its row in the Items table and the sections the row names, and copies nothing else. Where an issue and this file differ, this file wins.

**Review rule.** A finding on a child PR blocks only when all three hold:

1. it cites evidence that meets B1;
2. it shows a released secret or broken behavior that this file requires to work;
3. it falls outside every accepted limit.

Anything else is recorded on the PR as an accepted limit (with its number) or filed as a request to widen B1, which needs owner approval.

**Implementation details.** Formats, field names, error strings, marker text and numeric constants that this file does not fix are decided in item 2's spec or the owning item's tests and pinned there. A finding about them is not a design blocker unless it shows a B1 secret released. `api_reference` output is sanitized first, then clipped.

**Gaps.** A child PR that finds this file wrong or silent on a B1 case changes this file in the same PR, and the review covers that change. A released B1 shape outside every accepted limit, found after its item merged, is a bug: its fix adds one corpus row and the smallest change that turns it green.

**Release witnesses** are the connector e2e suites, `agent-e2e` and `llm-smoke`, dispatched from the branch.

**Closing.** Each issue closes when the item that names it merges, or as an accepted limit with its number: #490 at the 1b follow-up that masks percent-encoded userinfo, #458 at 6, #441 and #443 at 7a and 7b (the later of the two), #440 at 7b, #492 and #504 at 8, #428 as limit 6. #512 closes when item 9 merges.

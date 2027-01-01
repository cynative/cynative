# CI and release changes

Check the [approval requirements](../../AGENTS.md#before-editing) before changing workflows,
release scripts, dependencies or configuration.

## Test suites

### Local checks

- `make check-scripts` installs nothing. Use the [Makefile](../../Makefile) pins for ShellCheck,
  Pester and PSScriptAnalyzer. The gate also needs PowerShell 7, Python 3, PyYAML, jq, OpenSSL
  and Go. Keep `install.ps1` and `test/*.smoke.test.ps1` compatible with Windows PowerShell 5.1
  even when the Linux checks pass.
- `make shellcheck`, `make pwsh-lint` and `make pwsh-test` discover tracked `*.sh`, `*.ps1` and
  `test/*.Tests.ps1` files respectively. Add new `test/*.unit.test.sh` suites explicitly to
  `sh-test`. Include new Python helpers under `test/lib/` in its syntax check.
- Name a live connector suite `test/connector.<provider>.e2e.test.sh`. This drives both
  `make connector-<provider>-e2e` and offline `--selftest` discovery in `make sh-test`.
- [The proxy smoke test](../../test/proxy.smoke.test.sh) checks actual proxy routing and
  the research CLI audit `route` field. Keep `test/lib/intercept-proxy.py` and
  `test/lib/fake-llm.py` standard-library only. The connector parser validates `route` for
  MCP records but ignores it for research CLI records.
- `sh test/proxy.smoke.test.sh --mcp-only /absolute/path/to/cynative` checks MCP readiness,
  measures a delayed startup and cold and warm Kubernetes lookups, and tests cancellation,
  disconnect and recovery. It uses loopback fixtures and shortened client waits. Record
  actual client versions and timeout behavior separately when qualifying a release.
- For an audited deployment, run `cynative doctor --mcp <connector>` in the intended client
  environment. Exit 0 means that the connector registered. Confirm that the report shows
  `Audit log open` and `JavaScript worker passed`. Then verify a permitted read, because
  the report covers startup checks only.
- For each MCP fixture, specify the expected gate operations in
  [mcp_smoke.py](../../test/lib/mcp_smoke.py) and cover them in
  [the offline tests](../../test/lib/mcp_smoke_test.py). Check each direct, scripted and
  lookup request against its audit arguments. Keep the generic parser compatible with
  unclassified and truncated results.
- `make shell-complexity` also walks ignored worktrees. If it reports a path under
  `.claude/worktrees/`, check the path against `git ls-files` and verify in a clean checkout.
  Leave unrelated worktrees alone.
- `make check-go` cross-builds Windows amd64 and arm64. The [Windows CI job](../../.github/workflows/ci.yaml)
  runs native race tests for `internal/cli`, `internal/mcpserver`, `internal/scriptworker` and
  `internal/auth/credhelper`, plus focused Google ADC, work gate and shared audit rotation tests.
- The [native MCP jobs](../../.github/workflows/ci.yaml) build both amd64 and arm64 on macOS
  and Windows. They run the release MCP checks against those binaries, including worker
  memory limits, recovery and a program file that changes under a running server. macOS
  also runs the loopback fixtures. The release workflow repeats these checks on installed
  packages and extracted archives.

### Standalone checks

- `make llm-smoke`, `make llm-tools-smoke`, `make agent-e2e` and connector e2e targets use
  live services. Without the required environment they can skip with exit 0. Set the suite's
  `*_REQUIRE_RUN=1` in CI and check the actual outcome. See each script's header for its key.
- The built-in agent suite exercises a GCP read and a write canary. If you change how the
  suite confirms the read, cover each new branch in [agent-witness.py](../../test/lib/agent-witness.py)
  and run its `--selftest` via `make sh-test`.
- `make install-e2e` builds a snapshot and tests local installation on supported Linux and
  macOS architectures. `make homebrew-smoke` and `make install-script-smoke` install public
  release assets and have no skip path. These targets are separate from `make check`.

### Lookup evidence

Connector read and canary proofs require research CLI audit records. Neither MCP records nor
metadata lookups count as proof. The [AWS](../../test/connector.aws.e2e.test.sh) and
[GKE](../../test/connector.gke.e2e.test.sh) suites use a live model for fixture reads.
For denial probes, [a loopback model](../../test/lib/fake-llm.py) supplies each exact
tool call. The real CLI uses the same connector identity and policy as the read.
The audit parser must confirm the exact request and prove the CLI denied it before dispatch.

- AWS checks `TagRole` before the independent live MCP test runs.
- After a live project read, the [GCP suite](../../test/connector.gcp.e2e.test.sh) uses
  the loopback model to request `GET https://cloudbilling.googleapis.com/v1/billingAccounts`.
  The release gate requires a local `roles/viewer` denial naming `billing.accounts.list`.
  An unresolved method or an upstream 403 fails the check. `GCP_E2E_CANARY=0` disables
  only the separate live-model PATCH probe.
- GKE requires the live model to discover the cluster endpoint and read a ConfigMap.
  Only the subsequent probes receive the configured endpoint. Separate audits must
  show that the `view` ClusterRole blocked both ConfigMap creation and Secrets listing.

For new lookup shapes or connectors, update the
[audit engine](../../test/lib/connector_audit/engine.py), provider spec and offline selftests
together. Preserve rule (a) for `lookup_read`.

1. `guard_unknown_io` defers a `lookup_read` only for `via=api_reference`. Another `via` with
   `auth_provider` and `url` still exits 4.
2. `sweep_lookup_reads` requires paired records enclosed by an `unprompted` `api_reference`
   parent in the same session, run and depth. Match its connector and a subset of its
   argument block with equal values.
3. Allow only GET with one `Accept: application/json` header for `/version`, `/openapi/v3` or
   the document named by the parent's `model`. Reject URL userinfo. Count before binding.
   Each parent permits at most one version, two root and three document reads.
4. Require a preceding target binding from the spec's `lookup_targets` hook that matches the
   provider, authority and arguments. See [the GKE spec](../../test/lib/connector_audit/specs/gke.py).
   This rule does not judge `lookup_bootstrap` records.

## Release gates

- Update a workflow and its golden test together. Never reduce a golden to a membership check.
  [The connector roster](../../test/connector-e2e-roster.unit.test.sh) pins matrix rows,
  credential conditions, the static agent job, step order, commands, environment keys and
  fan-in. [The LLM roster](../../test/llm-smoke-roster.unit.test.sh) pins matrix tuples,
  dispatch and fan-in. [The secret check](../../scripts/ci/check-llm-smoke-secrets.py) pins
  the two API key secret names forwarded to `llm-smoke`. Never use `secrets: inherit` for that gate.
- A skipped job can appear successful. Keep per-leg outcome assertions. In
  [release.yaml](../../.github/workflows/release.yaml) require `macos-pkg-smoke` and
  `archive-smoke` to pass. Require a nonempty release SHA and success **plus** matching
  `gate_sha` from each of `connector-e2e` and `llm-smoke` before publishing.
- Keep `EXPECTED_CALLER` in both gates aligned with `TRUSTED_CALLER` and `GATE_WORKFLOWS`
  in the Makefile. Renaming a workflow also affects the external GCP Workload Identity
  Federation condition. Local checks cannot verify that condition.
- Check the Actions allowlist with `gh api repos/cynative/cynative/actions/permissions/selected-actions`.
  For tools outside it, follow the `COSIGN_*` and `SHELLCHECK_*` binary download and SHA-256 pins.

### Packaging and recovery

- In [.goreleaser.yaml](../../.goreleaser.yaml) preserve `draft: true`, `use_existing_draft: true`
  and `mode: keep-existing` to adopt the release-please draft. Keep `scoops[0].skip_upload` true.
  Sign `checksums.txt` with cosign and keep `--skip=sign` for `make snapshot`. See the
  [signing contract](../../test/release-signing.unit.test.sh).
- Preserve the [unsigned executable memory entitlement](../../.goreleaser/entitlements.plist).
  Without it the notarized macOS binary can be killed on Bifrost's first JSON marshal.
  [The packaging toolchain](../../scripts/release/install-pkg-tools.sh) uses the `bomutils`
  and `xar` submodules under `third_party/` plus `tools/rcodesign`.
- Keep the explicit Homebrew `version` in `scripts/release/render-formula.sh` and
  `brew audit --strict --except=version` in `scripts/release/audit-formula.sh` together.
  Homebrew can mistake architecture digits in asset names for the version.
- Never rerun a failed Release Pipeline run. It retains the original secrets and release SHA.
  For an unpublished failure follow the `RECOVERY` notes in `release.yaml` and use
  [retrigger.sh](../../scripts/release/retrigger.sh) for a fresh run. Ship code fixes in the
  next patch release. Failures in `channel-smoke.yaml` or `attestation.yaml` after publication
  alert maintainers without rolling back the release.

## Generated assets

- `make generate` runs [the catalog renderer](../../scripts/docs/agents-catalog.sh).
  Stage changed agent files and `docs/agents-catalog.md` together when preparing a commit.
  `make catalog-check` reads raw Git index blobs, so unstaged edits are invisible to it.
- Release-please owns `CHANGELOG.md` and `.release-please-manifest.json`.
- For demos run `scripts/demo/capture.sh sanitize <raw>` then `scripts/demo/capture.sh all`.
  Raw captures and `scripts/demo/sanitize.map.local` contain real identifiers. Keep both
  ignored. No make target or CI job regenerates these assets. Report a stale `demo.gif`
  after rendering SVGs because the GIF is composed outside this repository.

# Changelog

All notable changes to Poly are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The `poly` CLI, the Rust
crates, and the `@poly/*` npm packages share one version.

## [Unreleased]

## [0.6.0] - 2026-12-05

Browser Guardrail Workbench, policy unit testing & step-by-step explainability, auditor evidence
exports (Markdown, RFC 4180 CSV, NIST OSCAL 1.1.2, SARIF 2.1.0), and v1.0 wire-compatibility &
supply-chain hardening.

### Added

- **Browser Guardrail Workbench (`poly-wasm` + `@poly/playground`)**:
  - Exported 8 new Sans-IO workbench entry points from `crates/poly-wasm`: `diff_json`,
    `check_json`, `drift_json`, `import_aws_json`, `import_azure_json`, `import_gcp_json`,
    `explain_json`, and `report_json` (all returning structured `{ "error": ... }` envelopes on
    bad input, with zero panics).
  - Added three interactive workbench tabs to `@poly/playground` (`shart.cloud/poly`):
    - **Check** — live Day-2 waiver expiry forecast and AWS SCP/RCP byte-budget headroom dashboard
      with one-click `--balance` toggle.
    - **Diff** — live semantic diff and simulated ALLOW↔DENY regression flip detection against the
      preset baseline (or any custom "Set Baseline" snapshot).
    - **Import** — paste raw AWS SCP/RCP, Azure Policy, or GCP Org Policy JSON (with sample
      fixtures for each cloud) for live schema/security audit findings and one-click **"Load into
      Editor"** directly into the `@poly/dsl` editor.
- **Policy unit testing (`@poly/dsl` + `poly test`) & evaluation explainability (`poly explain`)**:
  - Added `definePolicyTests`, `assertDenied`, `assertAllowed`, `awsCall`, `azureDeploy`, and
    `gcpOperation` builders to `@poly/dsl` emitting canonical `conformance.v1` suites, plus
    `eval.ts --suite` for `.test.ts` files.
  - Added `poly-sim::explain` (`explain_vector`, `format_explanation_text`,
    `format_explanation_markdown`) producing step-by-step traces across AWS SCPs/RCPs (per-slot
    statement matching, condition evaluation, break-glass exclusions), Azure Assignments,
    Initiatives, and Exemptions, and GCP Org Policies / CEL custom constraints.
  - Added `poly test <policy> <tests>` (accepting `.ts`, `.json` specs, compiled bundles, and
    `.test.ts` / `.json` suites or directories) and `poly explain <bundle> <vector-or-suite>`
    CLI subcommands.
- **Compliance evidence & SARIF/OSCAL reporting (`poly-core::report` + `poly report`)**:
  - Added `poly report <spec> [--format markdown|csv|oscal|sarif|json] [--suite <path>] [--check]
    [--drift <snapshot.json>]`:
    - **Markdown** & **RFC 4180 CSV** (with spreadsheet formula-injection neutralization) mapping
      every `metadata.frameworks` control ID to policies, per-cloud coverage, exact emitted cloud
      artifact IDs, active waivers, and conformance vector proof counts.
    - **NIST OSCAL 1.1.2** `assessment-results` JSON with deterministic RFC 4122 v5 UUIDs.
    - **SARIF 2.1.0** for GitHub Code Scanning / Security tab combining compile diagnostics,
      `--check` health findings, and `--drift` findings with `ruleIndex`, `partialFingerprints`,
      and `sourceSpan` locations.
- **Drift coverage & severity gates (`poly drift` + `scripts/capture-snapshot.sh`)**:
  - Added `capturedClouds` on `live-snapshot.v1` and `skippedClouds` on `DriftReport` so partial
    snapshots never produce false `Missing` findings for uncaptured clouds, plus `--all-clouds`
    in `scripts/capture-snapshot.sh`.
  - Added `--fail-on critical|warning|info` threshold flag to `poly drift` (with `--fail-on-drift`
    preserved as a backwards-compatible alias).
- **Conditional GCP org policy rules & v1 wire-compatibility suite**:
  - Added `rules` support to `EscapeHatch::GcpOrgPolicy` across `poly-ir`, `poly-core`, and
    `@poly/dsl`; `import_gcp` now preserves conditional GCP rules verbatim instead of dropping
    them and skips unbound custom constraints with an explicit warning and commented stub.
  - Added `crates/poly-ir/tests/v1_compat.rs` freezing wire compatibility across `policy-spec.v1`,
    `policy-bundle.v1`, `coverage-report.v1`, `policy-lock.v1`, `conformance.v1`, and
    `live-snapshot.v1`.

### Changed

- **GitHub Action & npm publish supply-chain hardening**:
  - Pinned `action.yml` default `version` to an immutable release tag (`v0.6.0`, synced with
    `DEFAULT_VERSION` in `scripts/action-run.sh`) instead of floating `latest`.
  - Extended symlink refusal in `scripts/action-run.sh` to every input path (`spec`, `lock`,
    `schemas`, `base-bundle`, `conformance-suite`, and `out`).
  - Split `.github/workflows/publish-npm.yml` into a read-only `verify-and-pack` job and an
    isolated `publish` job (`id-token: write`, no checkout or Bun execution, SHA-256 manifest
    re-verification before `npm publish --provenance`) wired from `release.yml` via
    `workflow_call`.

## [0.5.0] - 2026-12-04

Major ecosystem, Day-2 operations, and control catalog release: 13 preventive controls, 7 compliance
and security packs, multi-cloud brownfield import (`aws`, `azure`, `gcp`), semantic state drift
detection, a hardened reusable GitHub Action, standalone installer, and an expanded 17-preset
browser WASM playground.

### Added

- **3 new portable preventive controls (10 → 13 controls, 186 conformance vectors)**:
  - `protect_kms_keys` — AWS SCP denying `kms:ScheduleKeyDeletion`, `kms:DisableKey`,
    `kms:DisableKeyRotation`, `kms:DeleteImportedKeyMaterial` (and optional `kms:PutKeyPolicy`),
    Azure built-in Key Vault deletion protection (`0b60c0b2-2dc2-4e1c-b5c9-abbed971de53`, `Deny`),
    and GCP `constraints/cloudkms.disableBeforeDestroy` (`PreventivePartial`).
  - `require_imdsv2` — AWS SCP enforcing `ec2:MetadataHttpTokens == "required"` on `RunInstances`,
    `ec2:Attribute/HttpTokens` (`Null: false`) on `ModifyInstanceMetadataOptions` and
    `ModifyInstanceMetadataDefaults`, plus optional `maxHopLimit` enforcement across both launch
    and modify APIs; honestly classified `unsupported` on Azure and GCP per ADR 0004.
  - `harden_compute_runtime` — AWS SCP denying `CreateDefaultVpc`,
    `DisableSnapshotBlockPublicAccess`, and `DisableEbsEncryptionByDefault`, Azure built-in
    managed-disk public-network Deny (`8405fdab-1faf-48aa-b702-999c9c172094`), and GCP
    `compute.skipDefaultNetworkCreation`, `compute.requireShieldedVm`, and
    `compute.disableSerialPortAccess`.
- **5 new practical & compliance packs in `@poly/packs` (7 packs total)**:
  - `startupBaseline` — opinionated Day-1 80/20 cloud security baseline (no compliance ceremony)
  - `soc2Baseline` — AICPA SOC 2 Type II (`SOC2-CC6.1`, `CC6.6`, `CC6.7`, `CC7.2`, `CC8.1`)
  - `pciDssBaseline` — PCI DSS v4.0 Cardholder Data Environment (`PCI-DSS-1.3`..`10.3`)
  - `hipaaBaseline` — HIPAA Security Rule ePHI technical safeguards (`HIPAA-164.308`..`164.312`)
  - `nist80053Baseline` — NIST SP 800-53 Rev. 5 preventive subset (`AC`, `AU`, `CM`, `SC` families)
- **Multi-cloud brownfield import (`poly import --cloud aws|azure|gcp`)**:
  - Pure Sans-IO `poly-core::import_azure` and `poly-core::import_gcp` ingesting `az policy` / ARM
    JSON and `gcloud org-policies` v2 JSON/custom constraints, auditing against `SchemaPack` and
    `poly-ir::cel`, conservatively lifting recognized patterns, and rendering directly compilable
    `@poly/dsl` TypeScript (skipping unassigned Azure definitions with a warning to prevent
    accidental org-wide lockouts).
- **Multi-cloud desired-vs-observed state drift (`poly drift` + `scripts/capture-snapshot.sh`)**:
  - Pure Sans-IO `poly-core::drift` comparing compiled `PolicyBundle`s against `live-snapshot.v1`
    snapshots across AWS, Azure (Management Groups + Subscriptions), and GCP, with strict
    `deny_unknown_fields`, Critical detection of Azure `notScopes`/`overrides`/`resourceSelectors`
    and GCP child-scope overrides (never hidden by `--no-unmanaged`), plus read-only
    `scripts/capture-snapshot.sh` and [docs/import-and-drift.md](docs/import-and-drift.md).
- **Hardened reusable GitHub Action (`action.yml`, `scripts/action-run.sh`, `docs/github-action.md`)**:
  - SHA-256 verified binary download, fail-closed `fail-on-regression` gate (opt-in
    `allow-missing-base`), token env stripping before Bun `.ts` evaluation, symlink rejection,
    dynamic Markdown fences, and bot-scoped sticky `<!-- poly-policy-diff -->` PR comments.
- **Standalone installer, Homebrew formula renderer & npm publish workflow**:
  - POSIX `scripts/install.sh` with mandatory `SHA256SUMS.txt` verification and HTTPS enforcement,
    `packaging/homebrew/poly.rb.tmpl` + `scripts/render-homebrew-formula.sh`, and least-privilege
    `.github/workflows/publish-npm.yml` with tarball hygiene verification.
- **Playground upgrades**: `compile_json_with_options` WASM export, `--balance` toolbar toggle
  (`?balance=1`), and Presets 13–17 (Azure Subscriptions, all 3 new controls, and `soc2Baseline`;
  17 presets and 186 live-simulated vectors total).

### Changed

- **Azure scope+principal waiver honesty**: emits `W_WAIVER_NOT_ENFORCEABLE` when an Azure waiver
  with both `scope` and `principal` widens to the full scope.
- **`@poly/dsl` prototype safety**: `canonicalizeJson`, `requireTagsOnCreate`, and `defineOrg` use
  `Object.defineProperty` so keys like `__proto__` and `constructor` are preserved without
  prototype pollution.
- **Offline `tofu validate`**: expanded from 20 to **23 roots** covering `v0.7` controls, Azure
  subscription-scoped definitions/assignments, and `ProtectBreakGlassRoles`.

## [0.4.0] - 2026-12-04

Semantic depth and multi-cloud parity release closing the architecture-review gaps across CEL
validation, Azure subscription scopes, AWS break-glass/S3 hardening, waiver honesty, and balanced
SCP packing.

### Added

- **Real CEL parser & static typechecker in Pass 6 Schema Gate (`poly-ir::cel`)**: extracted the
  Sans-IO CEL lexer and AST parser from `poly-sim` into `poly-ir::cel` and added static identifier,
  method/arity, type, and `SchemaPack.gcp.custom_resources[*].fields` validation for both GCP
  custom constraints and `GcpOrgPolicyRule.condition_cel`, plus per-service AWS condition key
  validation against `SchemaPack.aws`.
- **Azure subscription scope parity (`scopeKind: "subscription"`)**: lifted the v0.3 subscription
  restriction and propagated `scopeKind` end-to-end across `PolicyBundle`, `poly-core`, Terraform
  (`azurerm_subscription_policy_assignment` / `_exemption` and per-subscription aliased providers,
  validated offline with `tofu validate`), `@poly/pulumi`, and `@poly/alchemy` while keeping
  Management Group bundles byte-identical.
- **Opt-in AWS break-glass role protection (`breakGlass.protectAwsRoleCreation`)**: emits a
  `ProtectBreakGlassRoles` SCP denying `iam:*Role*` and permissions-boundary mutations on
  break-glass ARNs by non-break-glass principals; exposed on `@poly/dsl` `defineOrg`.
- **Waiver honesty (`W_WAIVER_NOT_ENFORCEABLE`)**: surfaces explicit, deduplicated warnings when
  a waiver cannot be natively enforced on a cloud (AWS RCPs, targetless waived scopes, Azure
  principal-only waivers, and GCP principal/list-constraint/ancestor waivers) instead of silently
  skipping them.
- **Balanced AWS SCP/RCP packing (`--balance`)**: added least-loaded-first balanced packing to
  `poly compile --balance` and `poly check --balance` so dense 10-control baselines like FINOS CCC
  distribute byte headroom evenly across slots (74–78% per slot, passing `poly check --strict`).

### Changed

- **Azure `require_tags_on_create` honours `resourceTypes`**: emits type-scoped custom `Indexed`
  policies for listed resource types and fails closed with `E_UNSUPPORTED_CONTROL` on unknown types.
- **Azure `restrict_services` allow-list mode uses `"Indexed"`**: prevents allow-list mode from
  blocking Azure control-plane resources such as resource groups and role assignments.
- **AWS `block_public_storage` S3 grant-header hardening**: emits 5 separate `DenyS3PublicGrant*`
  statements covering `s3:x-amz-grant-{read,write,full-control,read-acp,write-acp}` for
  `*AllUsers*` and `*AuthenticatedUsers*` without IAM `Condition` AND-traps.
- **Release CI**: switched macOS arm64 release builds from retired `macos-14` to `macos-latest`.

## [0.3.0] - 2026-12-03

First public release of Poly: a cloud-agnostic preventive policy compiler for AWS, Azure, and GCP.

### Added

- **10 portable preventive controls** across AWS, Azure, and GCP, each classified per cloud as
  `preventive_full`, `preventive_partial`, or `unsupported` and failing closed by default:
  `restrict_regions`, `block_public_storage`, `require_tags_on_create`, `require_cmk_encryption`,
  `protect_audit_logging`, `require_tls_in_transit`, `block_public_network`,
  `restrict_static_credentials`, `restrict_services`, and `enforce_data_perimeter`.
- **Pure Sans-IO Rust compiler core** (`poly-core`) with deterministic AWS SCP/RCP lowering and
  sticky `<= 5,120`-byte SCP packing pinned in `policy.lock.json`, Azure Policy and Initiative
  bundling with member-level exemptions, GCP Org Policy and custom CEL constraints with hierarchy
  region clamping and conflict merging, break-glass anti-lockout assertions, and time-bound
  waivers evaluated against an injected UTC clock.
- **Live upstream SchemaPack gate** (`poly-schemas`, `make schemas-live`): every emitted AWS
  action and condition key, Azure built-in GUID and alias, and GCP constraint and CEL field is
  validated against a lockfile-pinned snapshot of the AWS Service Authorization Reference,
  `Azure/azure-policy`, and GCP Org Policy catalogs; drift fails compilation with
  `E_SCHEMA_DRIFT`.
- **Offline conformance simulator** (`poly-sim`) for AWS IAM/SCP/RCP, Azure Policy, GCP Org
  Policy, and CEL, with 119 conformance vectors across all 10 controls.
- **IaC emitters**: deterministic Terraform / OpenTofu JSON (`poly-emit-tf`, validated offline
  with `tofu validate` across 20 compiled roots), the `@poly/pulumi` `PolyGuardrails`
  `ComponentResource`, and the `@poly/alchemy` Alchemy.run v2 / Effect v4 adapter.
- **`@poly/dsl`**: strongly-typed fluent TypeScript DSL with branded scope handles, waivers,
  escape hatches, and call-site source spans, emitting canonical `policy-spec.v1` JSON.
- **`@poly/packs`**: composable FINOS Common Cloud Controls (CCC) and CIS Cloud Foundations
  preventive baselines built on `@poly/dsl`.
- **`poly` CLI** with `compile`, `simulate`, `coverage`, `diff` (semantic bundle diff plus
  behavioral ALLOW/DENY flips and `--fail-on-regression`), `check` (Day-2 waiver expiry and SCP/RCP
  byte-budget headroom, `--strict`), `import` (audit legacy AWS SCP/RCP JSON and scaffold
  `@poly/dsl` TypeScript), and `schemas fetch`.
- **Standalone single-binary CLI**: the default SchemaPack, schema sources, and a `.ts` policy
  evaluator are embedded, so a `poly` binary copied out of a release tarball works outside a repo
  checkout (Bun is still required to evaluate `.ts` policies). On-disk repo files,
  `--schemas <path>`, and `POLY_DSL_EVAL` take precedence when present.
- **Interactive browser playground** (`@poly/playground`): the same Rust compiler and simulator
  compiled to WebAssembly, with live DSL editing, Terraform output, presets covering all 10
  controls, and in-browser conformance simulation; exportable as a static bundle.
- **Release pipeline**: tagged releases re-run `make verify`, refuse tags that do not match the
  workspace version, and publish Linux x86_64 and macOS arm64 CLI tarballs, the static playground,
  and `SHA256SUMS.txt`.
- Apache-2.0 `LICENSE` shipped in the repository, release tarballs, and every published npm
  package.

[Unreleased]: https://github.com/shart-cloud/poly/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/shart-cloud/poly/releases/tag/v0.5.0
[0.4.0]: https://github.com/shart-cloud/poly/releases/tag/v0.4.0
[0.3.0]: https://github.com/shart-cloud/poly/releases/tag/v0.3.0

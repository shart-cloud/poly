# Changelog

All notable changes to Poly are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The `poly` CLI, the Rust
crates, and the `@poly/*` npm packages share one version.

## [Unreleased]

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

[Unreleased]: https://github.com/shart-cloud/poly/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/shart-cloud/poly/releases/tag/v0.4.0
[0.3.0]: https://github.com/shart-cloud/poly/releases/tag/v0.3.0

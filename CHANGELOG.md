# Changelog

All notable changes to Poly are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The `poly` CLI, the Rust
crates, and the `@poly/*` npm packages share one version.

## [Unreleased]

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

[Unreleased]: https://github.com/shart-cloud/poly/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/shart-cloud/poly/releases/tag/v0.3.0

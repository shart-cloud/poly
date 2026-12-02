# Ticket 07: Sans-IO Core Pipeline, Honesty Pass & Live-Schema Gate

Status: done
Wave: 2
Label: compiler
Depends on: 02, 03
Owns: `crates/polyscript-core/src/lib.rs`, `crates/polyscript-core/src/time.rs`, `crates/polyscript-core/src/validate.rs`, `crates/polyscript-core/src/waivers.rs`, `crates/polyscript-core/src/capability.rs`, `crates/polyscript-core/src/schema_gate.rs`, `crates/polyscript-core/src/lowering/**`

## Objective

Build the pure, Sans-IO compilation pipeline spine in `crates/polyscript-core`:
`compile(spec, schema_pack, lockfile, now_utc, opts) -> CompileOutput`.

## Contract Details

- **Pass 1 (`validate.rs`):** Validate `PolicySpec` (unique policy IDs, valid scope references, acyclic `OrgGraph`, valid break-glass config, valid RFC3339 timestamps). Return structured `Diagnostic`s—never panic on bad input.
- **Pass 2 (`waivers.rs`):** Evaluate waiver expiry strictly against injected `now_utc`. Active waivers flow into cloud lowering; expired waivers emit `E_WAIVER_EXPIRED`.
- **Pass 3 (`capability.rs`):** Implement the static capability table (ADR 0004):
  - Reject `mode = "audit"` with `E_PREVENTIVE_ONLY`.
  - Handle `Fidelity::Unsupported` (fail closed with `E_UNSUPPORTED_CONTROL` unless `onUnsupported = "skip"`).
  - Handle `Fidelity::PreventivePartial` (`W_PARTIAL_ENFORCEMENT` or error if `onPartial = "error"`).
  - Construct the complete `CoverageReport` accounting for every `(policy_id, cloud, scope)`.
- **Pass 6 (`schema_gate.rs`):** Pure validator checking every lowered cloud artifact in `PolicyBundle` against `SchemaPack` (AWS actions/condition keys, Azure built-in GUIDs/aliases, GCP constraints/CEL syntax & resource types) emitting `E_SCHEMA_DRIFT` on any mismatch.
- Define clean `lowering::{aws, azure, gcp}` module traits/entrypoints for tickets `08`, `09`, and `10`.

## Acceptance Criteria

- [x] `polyscript-core` compiles cleanly for native and `wasm32-unknown-unknown` and passes all ADR 0001 guardrails.
- [x] Unit tests cover cycle detection, dangling scopes, waiver expiry before/after `now_utc`, fail-closed honesty rules, and `E_SCHEMA_DRIFT` rejections.
- [x] Every compile produces a deterministic `CoverageReport` with zero dropped entries.

## Verify

```bash
cargo test -p polyscript-core && make verify
```

## Comments

- 2026-12-02: Implemented complete Sans-IO `polyscript-core` pipeline (`time.rs`, `validate.rs`, `waivers.rs`, `capability.rs`, `schema_gate.rs`, `lowering/{mod,aws,azure,gcp}.rs`, `lib.rs`). Verified zero Clippy warnings, 4/4 `core_pipeline.rs` tests passing, and `wasm32-unknown-unknown` compilation in 0.45s.

# Ticket 14: CLI Shell, Live-Schema Wiring & WASM Playground Bridge

Status: ready
Wave: 3
Label: adapter
Depends on: 03, 05, 08, 09, 10, 11
Owns: `crates/polyscript-cli/src/**`, `crates/polyscript-wasm/**`

## Objective

Wire the full end-to-end native CLI (`polyscript`) and WebAssembly bridge (`polyscript-wasm`) connecting the TypeScript fluent DSL, live schema fetching, Sans-IO Rust core, offline simulators, and Terraform emitter.

## Contract Details

- **`crates/polyscript-cli` subcommands:**
  - `polyscript compile <policies.ts> [--out dist/] [--lock policy.lock.json] [--repack] [--live-schemas] [--emit tf|bundle] [--now <rfc3339>]`:
    - Runs Bun to evaluate `<policies.ts>` → `PolicySpec` JSON.
    - Loads cached `SchemaPack` (or fetches live upstream if `--live-schemas`).
    - Calls `polyscript_core::compile(...)`.
    - Emits `policy-bundle.v1.json`, `coverage.json`, updated `policy.lock.json`, and optional Terraform `*.tf.json`.
    - Exits non-zero with formatted, machine-readable diagnostics on any error (`E_SCHEMA_DRIFT`, `E_UNSUPPORTED_CONTROL`, etc.).
  - `polyscript simulate <bundle.json> <conformance-dir>`: Runs `polyscript-sim` and prints structured pass/fail traces.
  - `polyscript schemas fetch [--out schemas/snapshots/]`: Refreshes live upstream `SchemaPack` + `schemas.lock.json`.
- **`crates/polyscript-wasm` (`wasm-bindgen`):**
  - Export `compile_json(spec_json, schema_pack_json, lockfile_json, now_utc) -> String` and `simulate_json(bundle_json, vectors_json, now_utc) -> String` for the future browser playground.

## Acceptance Criteria

- [ ] End-to-end CLI integration tests run `polyscript compile` on a real `.ts` policy file and produce valid `PolicyBundle`, `coverage.json`, and Terraform `*.tf.json`.
- [ ] `polyscript simulate` passes all Golden 5 conformance suites.
- [ ] `cargo check -p polyscript-wasm --target wasm32-unknown-unknown` succeeds with exported `wasm-bindgen` bindings.
- [ ] `make verify` passes end-to-end in < 10s offline.

## Verify

```bash
cargo test --workspace && make verify
```

## Comments

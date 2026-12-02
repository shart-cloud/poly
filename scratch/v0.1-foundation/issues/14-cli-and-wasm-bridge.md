# Ticket 14: CLI Shell, Live-Schema Wiring & WASM Playground Bridge

Status: done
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

- [x] End-to-end CLI integration tests run `polyscript compile` on a real `.ts` policy file and produce valid `PolicyBundle`, `coverage.json`, and Terraform `*.tf.json`.
- [x] `polyscript simulate` passes all Golden 5 conformance suites.
- [x] `cargo check -p polyscript-wasm --target wasm32-unknown-unknown` succeeds with exported `wasm-bindgen` bindings.
- [x] `make verify` passes end-to-end in < 10s offline.

## Verify

```bash
cargo test --workspace && make verify
```

## Comments

- **2026-12-02 (ticket 14, done):**
  - **CLI (`crates/polyscript-cli`, binary `polyscript-cli`)**: dependency-free arg parser (`src/cli.rs`), imperative shell (`src/commands.rs`), renderers (`src/format.rs`). Subcommands: `compile` (`.ts` via `bun packages/dsl/src/eval.ts` — overridable with `POLYSCRIPT_DSL_EVAL` / `POLYSCRIPT_BUN` — or `.json` PolicySpec; `--out` default `dist`, `--lock` default `<out>/policy.lock.json` read-if-present, `--schemas`/`--live-schemas`/`--sources`, `--repack`, `--emit bundle|tf|all`, `--now` normalized to `YYYY-MM-DDTHH:MM:SSZ`, `--format text|json`), `simulate` (file or dir of suites; exits 1 on any failed vector), `schemas fetch`, `coverage` (bundle or coverage.json; `text|markdown|json`), `--help`/`--version`. `coverage.json` is written on every compile, including failures; bundle/lockfile/Terraform only on success. Exit codes: 0 ok, 1 compile errors / failed vectors / operating errors, 2 usage. Repo-relative defaults are found via cwd ancestors → exe ancestors → build-time workspace.
  - **WASM (`crates/polyscript-wasm`)**: `#[wasm_bindgen]` `compile_json`, `simulate_json`, `validate_bundle_json`, `versions_json`. All total: malformed input returns `{"error":{"kind":"invalid_json","argument":...,"message":...}}`, never panics. Sans-IO; `cargo check --target wasm32-unknown-unknown` is clean under workspace `forbid(unsafe_code)`.
  - **Tests**: `tests/cli_e2e.rs` (6): real `.ts` policy importing `@polyscript/dsl` (3 controls × 3 clouds → bundle, coverage, lockfile, `tf/{aws,azure,gcp}/main.tf.json`, deterministic recompile); `E_PREVENTIVE_ONLY` / `E_AWS_SCP_BUDGET_EXCEEDED` fail-closed in text and JSON modes; Golden 02 16/16 and all Golden 5 suites 62/62 via `compile` + `simulate`; failing-suite exit 1 with traces; markdown/text/json coverage tables; usage vs operating exit codes. `tests/wasm_bridge.rs` (6): bridge output byte-identical to native `polyscript_core::compile`, fail-closed diagnostics, 16/16 simulation, `E_SCHEMA_DRIFT` via `validate_bundle_json`, malformed-JSON envelopes for every argument, versions. `tests/arch_guardrails.rs` untouched.
  - **Follow-up (outside this ticket's ownership, `polyscript-ir`)**: `DiagnosticCode` carries `#[serde(rename_all = "SCREAMING_SNAKE_CASE")]` on already-screaming variants, so codes go over the wire as `E__P_R_E_V_E_N_T_I_V_E__O_N_L_Y` (also baked into `schemas/generated/compile-output.v1.schema.json`). CLI text output uses the canonical `Debug` name (`error[E_PREVENTIVE_ONLY]`), and the tests compare typed `DiagnosticCode` values, so they hold after the fix. Fix: drop the `rename_all` attribute in `crates/polyscript-ir/src/diagnostic.rs` and rerun `make codegen`.
  - **Golden oracles**: `tests/golden/*/expected-bundle.json` are hand-authored and differ from compiled output in Azure names, so the bridge tests assert parity with native core rather than oracle equality. No snapshots changed.
  - `make verify`: PASS, 6.1s warm, zero warnings.

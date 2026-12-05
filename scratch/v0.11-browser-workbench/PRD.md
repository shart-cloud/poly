# PRD: Poly Wave 3 (v0.11) — Browser Guardrail Workbench (`poly-wasm` + `@poly/playground`)

Status: **Done**
Milestone: `v0.11-browser-workbench`

## Goal

Turn `@poly/playground` (`shart.cloud/poly`) from a compile+simulate sandbox into a full **zero-backend Browser Guardrail Workbench** powered 100% by the real Sans-IO Rust compiler via `poly-wasm`:

1. **`v0.11-01` — Full Workbench Exports in `crates/poly-wasm`:**
   - Export `diff_json`, `check_json`, `drift_json`, `import_aws_json`, `import_azure_json`, `import_gcp_json`, `report_json`, and `explain_json` alongside `compile_json`, `compile_json_with_options`, `simulate_json`, `validate_bundle_json`, `emit_terraform_json`, and `versions_json`.
   - Full integration coverage in `crates/poly-wasm/tests/wasm_bridge.rs`.
2. **`v0.11-02` — Interactive Workbench Tabs in `@poly/playground`:**
   - **Import tab:** paste raw AWS SCP/RCP, Azure Policy, or GCP Org Policy JSON (with built-in cloud selector & sample buttons!) → live audit findings + one-click **"Load into Editor"** directly into the live `@poly/dsl` TypeScript editor!
   - **Diff tab:** live semantic diff + behavioral ALLOW↔DENY regression flips comparing your current live edits against the preset's compiled baseline!
   - **Check tab:** live Day-2 waiver expiry & AWS SCP/RCP byte-budget headroom dashboard (showing live `--balance` before/after impact!).
   - Clean UI integration in `engine.ts`, `types.ts`, `render.ts`, `app.ts`, `index.html`, `styles.css`, and automated tests in `dsl-runner.test.ts` + `render.test.ts`.
3. **`v0.11-03` — Rebuild WASM, Pass `make verify`, Cut `v0.6.0`, Sync `shart.cloud/poly`:**
   - Full `make wasm-build && make playground-build && make verify` + all 3 shell suites, cut **`v0.6.0`**, push tag, and open a `shart.cloud/poly` sync PR shipping the Browser Guardrail Workbench.

## Tickets
- [x] `v0.11-01`: `crates/poly-wasm` exports (`diff`, `check`, `drift`, `import_{aws,azure,gcp}`, `report`, `explain`) + tests
- [x] `v0.11-02`: `@poly/playground` Import / Diff / Check workbench tabs + tests
- [x] `v0.11-03`: Rebuild WASM, verify all suites, cut `v0.6.0`, sync `shart.cloud/poly`

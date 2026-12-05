# PRD: Poly Wave 1 (v0.9) — v1.0 Hardening & Supply-Chain Polish

Status: **Done**
Milestone: `v0.9-v10-hardening`

## Goal

Close all remaining high-value P1/P2 findings from the pre-`v0.5.0` review and establish `v1` IR stability tests before adding the Wave 2 (`poly test`/`report`/`explain`) and Wave 3 (Browser Workbench) features:

1. **`v0.9-01` — Drift Declared Coverage (`capturedClouds`) & Severity Threshold (`--fail-on`):**
   - Add optional `captured_clouds: Option<Vec<Cloud>>` to `LiveOrgSnapshot` so single-cloud snapshots skip uncaptured clouds cleanly instead of reporting false `MissingInCloud`, and populate `capturedClouds` automatically in `scripts/capture-snapshot.sh`.
   - Add severity-threshold helpers (`DriftReport::exceeds_severity`) and wire `--fail-on critical|warning|info` into `poly drift`.
2. **`v0.9-02` — `import_gcp` Unbound Safety, Conditional Escape-Hatch Rules & `v1` IR Compat Suite:**
   - Extend `EscapeHatch::GcpOrgPolicy` with optional `rules: Vec<GcpOrgPolicyRule>` so conditional GCP org policies are preserved faithfully instead of dropped.
   - Skip unbound GCP custom constraints in `import_gcp` (Warning + commented stub, matching `import_azure` P0-4 safety).
   - Add `crates/poly-ir/tests/v1_compat.rs` pinning canonical `v1` wire fixtures against accidental breaking changes.
3. **`v0.9-03` — Action & Supply-Chain Hardening:**
   - Pin `action.yml` default `version` to `"v0.5.0"` (immutable per release, keeping `"latest"` opt-in) and refuse symlinks on `spec`, `conformance-suite`, `schemas`, and `base-bundle` in `scripts/action-run.sh`.
   - Split `.github/workflows/publish-npm.yml` into read-only `verify-and-pack` and `publish` (`id-token: write`) jobs, add `workflow_call`, and invoke it from `.github/workflows/release.yml`.

## Tickets
- [x] `v0.9-01`: `drift.rs` `capturedClouds` + severity threshold + `capture-snapshot.sh`
- [x] `v0.9-02`: `import_gcp` safety + `EscapeHatch::GcpOrgPolicy.rules` + `v1_compat.rs`
- [x] `v0.9-03`: `action.yml`, `action-run.sh`, `publish-npm.yml`, `release.yml` hardening

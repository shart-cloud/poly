# PRD: Poly v0.5.0 Release & Production Readiness (`v0.8`)

Status: **Done**
Milestone: `v0.8-release-v050`

## Goal

Finalize production readiness across all `v0.5`–`v0.7` work and cut the **`v0.5.0`** release cleanly:

1. **`v0.8-01` — `v0.7` Offline `tofu validate` Coverage & CI Wiring:**
   - Add `tests/v07-controls/spec-soc2-and-v07.json` exercising `protect_kms_keys`, `require_imdsv2`, `harden_compute_runtime`, Azure `Subscription` targets, and `protectAwsRoleCreation`, and add it to `scripts/verify-tf.sh` (expanding offline `tofu validate` from 20 to 23 roots).
   - Wire `./tests/test-action.sh` and `./tests/test-packaging.sh` into `.github/workflows/ci.yml`.
2. **`v0.8-02` — Cloud Snapshot Capture Helper (`scripts/capture-snapshot.sh`) & Operator Docs:**
   - Ship read-only `scripts/capture-snapshot.sh` converting real `aws organizations`, `az policy`, and `gcloud org-policies` CLI exports into `live-snapshot.v1` JSON for `poly drift`, verified end-to-end by `tests/test-capture-snapshot.sh`, plus `docs/import-and-drift.md`.
3. **`v0.8-review` — Independent Pre-`v0.5.0` Security & Architecture Review:**
   - Audit all new `v0.5`–`v0.7` code (`import_azure`, `import_gcp`, `drift`, `action-run.sh`, `install.sh`, new controls & packs) for correctness, fail-closed guarantees, security issues, or subtle edge cases before tagging `v0.5.0`.
4. **`v0.5.0` Release Cut & `shart.cloud/poly` Sync:**
   - Remediate any review findings, bump workspace & npm packages to `0.5.0` (refreshing `Cargo.lock` and `bun.lock`), update `CHANGELOG.md` and `README.md`, rebuild WASM, pass `make verify` + all shell test suites, commit, tag `v0.5.0`, push, and open a `shart.cloud/poly` sync PR with the 17-preset / 182-vector WASM playground.

## Tickets
- [x] `v0.8-01`: `tests/v07-controls/spec-soc2-and-v07.json`, `scripts/verify-tf.sh`, `.github/workflows/ci.yml`
- [x] `v0.8-02`: `scripts/capture-snapshot.sh`, `tests/test-capture-snapshot.sh`, `docs/import-and-drift.md`
- [x] `v0.8-review`: Independent pre-`v0.5.0` code & security review (`claude-fable-5-2`)
- [x] `v0.8-release`: Remediate findings, bump `0.5.0`, `make verify`, tag `v0.5.0`, sync `shart.cloud/poly`

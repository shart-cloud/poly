# PRD: Poly v0.3 — Day-2 Governance Ops & Public Release

Status: **Done** (all 4 tickets shipped: `v0.3-01`..`04`)
Milestone: `v0.3-ops-and-release`

## Goal

Make Poly ready for day-to-day PR workflows and public open-source adoption:
1. **`v0.3-01` — `poly diff`:** Semantic diff between two `PolicyBundle`s (AWS SCP/RCP statements & byte-budget deltas, Azure Initiatives/assignments/exemptions, GCP org policies & custom constraints) plus behavioral conformance decision flips (`ALLOW <-> DENY`) in `text`, `markdown`, and `json`.
2. **`v0.3-02` — `poly check`:** Proactive Day-2 health check surfacing waivers expiring within `--warn-expiring-days` (`W_WAIVER_EXPIRING_SOON`), AWS SCP/RCP slots exceeding `--warn-budget-pct` (`W_SCP_BUDGET_HIGH`), and strict failure (`--strict`) for scheduled CI runs.
3. **`v0.3-03` — Open-Source Packaging & Release Pipeline:** Apache-2.0 `LICENSE`, CI badge + live `https://shart.cloud/poly` playground link in `README.md`, publish-ready package metadata & READMEs for `@poly/{dsl,packs,pulumi,alchemy}`, and `.github/workflows/release.yml` building cross-platform `poly` binaries + standalone playground tarball on `v*` tags.

## Tickets
- [x] `v0.3-01`: Pure `poly-core::diff` + `poly diff` CLI (`text`/`markdown`/`json` + `--suite` behavioral flip detection)
- [x] `v0.3-02`: Pure `poly-core::check` + `poly check` CLI (`--warn-expiring-days`, `--warn-budget-pct`, `--strict`)
- [x] `v0.3-03`: Apache-2.0 `LICENSE`, `@poly/*` packaging/READMEs, root `README.md` badges/link, `.github/workflows/release.yml`
- [x] `v0.3-04`: `poly import` legacy AWS SCP/RCP auditor & `@poly/dsl` scaffolder (pure `poly-core::import` + CLI + compile round-trip E2E test)

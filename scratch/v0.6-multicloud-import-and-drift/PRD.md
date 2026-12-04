# PRD: Poly v0.6 — Multi-Cloud Brownfield Import & Drift Detection

Status: **Done**
Milestone: `v0.6-multicloud-import-and-drift`

## Goal

Extend Poly's brownfield adoption and Day-2 operational visibility across all three clouds while preserving 100% Sans-IO determinism (`ADR 0001`):

1. **`v0.6-01` — Azure Policy Brownfield Importer (`poly-core::import_azure`):**
   - Ingest exported Azure Policy assignments/definitions JSON (`az policy assignment list` / ARM JSON), audit against `SchemaPack.azure` (built-in GUIDs, field aliases, `DoNotEnforce` / `audit`-only non-preventive findings), lift recognized patterns into portable `controls.*`, preserve custom deny rules verbatim via `escapeHatch.azureCustomPolicy`, and render compilable `@poly/dsl` TypeScript + text/Markdown/JSON reports.
2. **`v0.6-02` — GCP Org Policy Brownfield Importer (`poly-core::import_gcp`):**
   - Ingest exported GCP Org Policy v2 policies and custom constraints JSON (`gcloud org-policies list --format=json`), audit against `SchemaPack.gcp` and `poly_ir::cel` (catching `dryRunSpec`, schema drift, and CEL errors), lift recognized constraints into portable `controls.*`, preserve others via `escapeHatch.gcpOrgPolicy` / `escapeHatch.gcpCustomConstraint`, and render compilable `@poly/dsl` TypeScript + text/Markdown/JSON reports.
3. **`v0.6-03` — Multi-Cloud State Drift Detector (`poly-core::drift`):**
   - Compare a compiled `PolicyBundle` against an observed `LiveOrgSnapshot` (AWS Organizations policies/attachments, Azure Policy definitions/assignments/exemptions, GCP Org Policies/custom constraints), detecting `MissingInCloud`, `ContentDrifted` (semantic JSON/rule comparison ignoring harmless formatting), `AttachmentDrifted`, `ExemptionDrifted`, and `UnmanagedInCloud` shadow policies, with text/Markdown/JSON reports.
4. **`v0.6-04` — CLI Integration (`poly import --cloud aws|azure|gcp` & `poly drift`):**
   - Wire `--cloud aws|azure|gcp` into `poly import` and add the `poly drift` subcommand (`--format text|markdown|json`, `--fail-on-drift`, `--include-unmanaged`) with full end-to-end tests including `import -> compile` round trips across all 3 clouds.

## Tickets
- [x] `v0.6-01`: `poly-core::import_azure` + `tests/azure_import.rs`
- [x] `v0.6-02`: `poly-core::import_gcp` + `tests/gcp_import.rs`
- [x] `v0.6-03`: `poly-core::drift` + `tests/bundle_drift.rs`
- [x] `v0.6-04`: `poly-cli` wiring for `poly import --cloud` & `poly drift` + E2E tests

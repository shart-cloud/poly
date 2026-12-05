# PRD: Poly Wave 2 (v0.10) — Policy Testing, Auditor Evidence & Explainability

Status: **Done**
Milestone: `v0.10-test-report-explain`

## Goal

Give engineering teams and compliance auditors first-class testing, evidence export, and evaluation explainability — all 100% Sans-IO (`ADR 0001`):

1. **`v0.10-01` — Compliance Evidence, SARIF 2.1.0 & OSCAL Reporter (`poly-core::report`):**
   - `build_evidence_report(spec, compile, suites)` mapping every `metadata.frameworks` control ID to policies, per-cloud coverage, exact emitted cloud artifact IDs, active waivers, and conformance vector proof counts.
   - Formatters: `format_evidence_markdown`, `format_evidence_csv` (RFC 4180), `format_evidence_oscal_json` (OSCAL-aligned `assessment-results` JSON), and `format_sarif_json` (SARIF 2.1.0 with `sourceSpan` locations for GitHub Code Scanning / Security tab).
2. **`v0.10-02` — Step-by-Step Evaluation Explainer (`poly-sim::explain`) & `@poly/dsl` Policy Unit-Test Builders:**
   - `poly_sim::explain::explain_vector(bundle, vector)` producing structured step-by-step evaluation traces across AWS SCPs/RCPs, Azure Assignments/Initiatives/Exemptions, and GCP Org Policies/CEL Custom Constraints, with `format_explanation_text` & `format_explanation_markdown`.
   - `@poly/dsl` `definePolicyTests`, `assertDenied`, `assertAllowed`, `awsCall`, `azureDeploy`, `gcpOperation` builders emitting canonical `conformance.v1` JSON, plus `.test.ts` support in `packages/dsl/src/eval.ts`.
3. **`v0.10-03` — CLI Subcommands (`poly test`, `poly report`, `poly explain`) + E2E Tests:**
   - `poly test <policy.ts|spec.json|bundle.json> <tests.ts|suite.json|dir> [--now <rfc3339>] [--format text|markdown|json]`
   - `poly report <spec.ts|spec.json> [--format markdown|csv|oscal|sarif|json] [--suite <path>] [--check] [--drift <snapshot.json>] [--now <rfc3339>]`
   - `poly explain <bundle.json> <vector.json|suite.json> [--vector <id>] [--format text|markdown|json]`

## Tickets
- [x] `v0.10-01`: `poly-core::report` (SARIF 2.1.0, CSV, Markdown, OSCAL) + `tests/compliance_report.rs`
- [x] `v0.10-02`: `poly-sim::explain` + `@poly/dsl` `testing.ts` (`definePolicyTests`/`assertDenied`/`assertAllowed`)
- [x] `v0.10-03`: `poly-cli` `test`, `report`, `explain` subcommands + E2E tests

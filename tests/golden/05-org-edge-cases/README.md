# Golden 05: Org Edge Cases & `protect_audit_logging`

## Scenario
Consolidates compiler safety invariants, operating-error diagnostics, break-glass anti-lockout guarantees, and active vs. expired waiver handling.

## Files & Expected Outcomes (Reference Clock `2026-12-02T00:00:00Z`)

| Fixture | Expected Outcome |
|---|---|
| `spec-audit-rejected.json` | Compile error `E_PREVENTIVE_ONLY` — `mode: "audit"` is rejected in preventive-only v0.1 (ADR 0004). |
| `spec-expired-waiver.json` | Compile error `E_WAIVER_EXPIRED` — waiver `wv-expired-demo` expired at `2026-06-01T00:00:00Z` (before `2026-12-02T00:00:00Z`). |
| `spec-gcp-conflict.json` | Compile error `E_GCP_CONSTRAINT_CONFLICT` — `gcp-us-only` (`us-east-1`, `us-west-2`) and `gcp-eu-only` (`eu-west-1`, `ap-southeast-1`) produce an empty intersection on `folders/987654321`. |
| `spec-scp-overflow.json` | Compile error `E_AWS_SCP_BUDGET_EXCEEDED` — 48 non-coalesceable AWS SCP escape-hatch statements using verified SAR actions exceed the 4 × 5,120 = 20,480-byte per-target budget (reserving 1 slot for `FullAWSAccess`). |
| `spec-break-glass-and-waivers.json` + `expected-bundle.json` | Compiles cleanly for `protect_audit_logging` across AWS (`cloudtrail:*` + `organizations:LeaveOrganization`), Azure (custom `Deny` on `Microsoft.Insights/diagnosticSettings/logs[*].enabled`), and GCP (Custom Org Policy CEL on `logging.googleapis.com/LogSink`), with `ArnNotLike` break-glass exclusion and active waiver `wv-sandbox-audit-test` expiring `2027-03-01T00:00:00Z`. |

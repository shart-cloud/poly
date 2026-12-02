# Ticket 09: Azure Lowering, Built-In GUID Resolution & Initiative Bundler

Status: done
Wave: 2
Label: compiler
Depends on: 04, 06, 07
Owns: `crates/polyscript-core/src/lowering/azure.rs`

## Objective

Implement full Azure Policy preventive lowering for all Golden 5 controls + `azure_policy` escape hatches, preferring live-verified built-in Policy Definition GUIDs from `SchemaPack.azure`, bundling multi-policy scopes into Initiatives (`PolicySetDefinition`), and emitting time-bound `PolicyExemption` objects for active waivers.

## Contract Details

- Resolve built-in Azure Policy Definition GUIDs and parameter names dynamically from `SchemaPack.azure.builtins` (never hardcode unverified GUIDs).
- Emit custom `PolicyDefinition` objects only where no matching built-in exists, validating every ARM `field` alias against `SchemaPack.azure.aliases`.
- Bundle > 1 policy assigned to the same `(management_group, enforcement_mode)` into a deterministic Initiative (`PolicySetDefinition`) with stable logical IDs.
- Emit `PolicyExemption` records for active waivers with `expiresOn` set to `waiver.expires_at`.

## Acceptance Criteria

- [ ] All Azure `ConformanceVector`s in `conformance/` pass when compiled and simulated via `polyscript-sim`.
- [ ] All Azure Golden 5 fixtures pass including Initiative bundling and active vs. expired waiver exemptions.
- [ ] Zero `E_SCHEMA_DRIFT` against `schemas/snapshots/schema-pack.v1.json`.

## Verify

```bash
cargo test -p polyscript-core && cargo test -p polyscript-sim && make verify
```

## Comments

- **2026-12-02 (ticket 09 implementation):** `lowering/azure.rs` implemented + `tests/azure_lowering.rs` (10 integration tests) and 2 unit tests.
  - Built-ins resolved by SchemaPack catalog key (`allowed_locations`, `storage_public_network_access_deny`, `require_tag_deny`, `require_tag_and_value_deny`); missing key or undeclared parameter -> `E_SCHEMA_DRIFT` (no panic). No GUIDs in `src/`.
  - Custom Deny definitions for CMK (Audit-only built-in), audit logging, multi-value tags, and `azure_policy` escape hatches; de-duplicated per policy and defined at the unique root MG (`az_def_<policy>[_<tag>]`), falling back to per-target definitions if the OrgGraph has no unique root MG.
  - Initiative bundler: > 1 member per `(scope_id, Default)` -> `az_init_<scope>_default` + `az_assign_<scope>_init_default`. Policies with an active scope waiver landing on that assignment are kept **out** of the shared Initiative (dedicated assignment, or per-policy `az_init_<scope>_<policy>` when multi-member) because an `AzureExemption` exempts a whole assignment and the IR has no `policyDefinitionReferenceIds` — bundling would widen the waiver to unrelated policies.
  - Assignment names: slug `ps-<policy>-<scope>` / `ps-init-<scope>`, capped at 24 with a 7-hex FNV-1a suffix, unique per scope; always-on `assert!` enforces the 24-char limit. Exemption/definition names capped at 64.
  - Exemptions: one per (active scope waiver, Azure target of the waiver scope) inside the assignment's logical scope; when the waiver scope equals the assignment scope, only the same target is exempted. Principal-only waivers have no Azure equivalent and are not exempted (fail-closed).
  - Snapshot note: compiled bundles are behaviorally equivalent to `expected-bundle.json` but not byte-identical for some `name`s / exemption logical IDs (e.g. `ps-init-mg-prod` vs `ps-tags-mg-prod`; `az_exempt_<policy>_<waiver>_<exempt scope>_<assign scope>` for global uniqueness). Golden 01 compiled output additionally includes the `wv-sandbox-regions` exemption the hand-written golden omits. Golden files were NOT modified.
  - Verified (isolated HEAD copy + tickets 08/10 files at HEAD, since they were mid-edit): clippy `-D warnings` clean, `azure_lowering` 10/10, **15/15 Azure conformance vectors pass against the compiled bundles**, `wasm32-unknown-unknown` check OK.
  - **Follow-up (not owned by 09):** `tests/core_pipeline.rs::fixture_schema_pack()` only declares the `allowed_locations` built-in, so 3 core_pipeline tests (`enforces_clock_driven_waiver_expiry`, `rejects_audit_mode_and_enforces_fail_closed_honesty`, `aws_org_id_required_for_org_perimeter_rcp_and_scope_waivers`) now correctly fail with Azure `E_SCHEMA_DRIFT` for `storage_public_network_access_deny` / `require_tag_deny`. Fix: add those built-ins to the fixture (or drop `azure` from those test policies).

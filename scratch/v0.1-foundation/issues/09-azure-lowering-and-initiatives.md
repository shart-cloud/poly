# Ticket 09: Azure Lowering, Built-In GUID Resolution & Initiative Bundler

Status: ready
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

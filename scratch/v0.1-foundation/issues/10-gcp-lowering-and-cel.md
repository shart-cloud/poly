# Ticket 10: GCP Lowering, Managed Constraint Conflict Merger & Custom CEL

Status: done
Wave: 2
Label: compiler
Depends on: 04, 06, 07
Owns: `crates/polyscript-core/src/lowering/gcp.rs`

## Objective

Implement full GCP Organization Policy preventive lowering for all Golden 5 controls + `gcp_org_policy`/`gcp_cel` escape hatches, including managed constraint conflict merging and Custom Org Policy CEL generation & compile-time CEL validation.

## Contract Details

- Lower managed controls (`restrict_regions` → `constraints/gcp.resourceLocations`, `block_public_storage` → `constraints/storage.publicAccessPrevention`, etc.) verified against `SchemaPack.gcp.managed_constraints`.
- Lower `require_cmk_encryption` (and `gcp_cel` escape hatches) to `CustomConstraint` objects with valid CEL expressions parsed and validated against `SchemaPack.gcp.custom_resources` at compile time.
- **Conflict Merger:** When multiple policies target the same managed constraint on the same Org/Folder/Project:
  - Intersect `allowed_values` deterministically; if intersection is empty or boolean rules contradict, emit `E_GCP_CONSTRAINT_CONFLICT`.
- Report `Fidelity::Unsupported` honestly where GCP lacks preventive support for requested resource types (e.g., `require_tags_on_create` on unsupported types).

## Acceptance Criteria

- [ ] All GCP `ConformanceVector`s in `conformance/` pass when compiled and simulated via `polyscript-sim`.
- [ ] Conflicting region allowlists either deterministically intersect or emit `E_GCP_CONSTRAINT_CONFLICT`.
- [ ] Invalid CEL syntax or unsupported GCP resource types fail compilation with `E_SCHEMA_DRIFT`.

## Verify

```bash
cargo test -p polyscript-core && cargo test -p polyscript-sim && make verify
```

## Comments

- 2026-12-02 (ticket 10 agent): Implemented `lowering/gcp.rs` + `tests/gcp_lowering.rs` (14 tests).
  - Lowers `restrict_regions` → `constraints/gcp.resourceLocations`, `block_public_storage` (object) → `constraints/storage.publicAccessPrevention`, `require_cmk_encryption` (object_storage → `custom.requireCmkStorageBucket`, database → `custom.requireCmkSqlInstance`), `protect_audit_logging` (`audit_log_sink` → `custom.protectAuditLogSink`), plus `gcp_org_policy` / `gcp_cel` escape hatches (`custom.<lowerCamel(policyId)>`). Custom constraints are parented on the `organizations/<id>` found by walking the scope's ancestors.
  - Intents that end up with nothing GCP can enforce (for example CMK on `block_storage` only, or audit logging without `audit_log_sink`) fail closed with `E_UNSUPPORTED_CONTROL` instead of being dropped silently.
  - Conflict merger keyed on `(parent_target, constraint)`: allowlists intersect, deny lists union, and an empty intersection or contradictory booleans give `E_GCP_CONSTRAINT_CONFLICT`. The result does not depend on policy order (tested). A waiver survives a merge only if every contributing policy is waived; the earliest expiry wins.
  - Scope waivers on boolean/custom constraints emit a conditional override on the waived descendant's targets (`enforce:false` while `request.time < timestamp(...)`, then `enforce:true`).
  - The GCP section of every Golden 5 bundle and its GCP coverage attribution match `expected-bundle.json` byte for byte. 14/14 GCP conformance vectors pass against the compiled bundles. The `protect_audit_logging` CEL follows the golden and conformance vectors: `resource.disabled == true || resource.name.startsWith('org-audit-')`.
  - Design notes for review: (1) List-constraint waivers (for example Golden 01 `wv-sandbox-regions`) emit no GCP override, matching the golden. They stay fail-closed because GCP list rules have no `enforce:false` exemption. (2) Per the golden, `inheritFromParent:false` lets a child folder allowlist replace its ancestor's allowlist. It is not intersected with it, so a child policy can widen past the org allowlist. Consider ancestor intersection in a later ticket.
  - Verification: tested in an isolated copy because ticket 08's `packing/mod.rs` references a missing `aws_scp.rs` in the shared tree. clippy `-D warnings` is clean, `cargo test -p polyscript-core` is green with HEAD `azure.rs`, and the wasm32 check passes. The 3 `core_pipeline` failures seen with the in-progress `azure.rs` come from Azure `E_SCHEMA_DRIFT` against the test fixture pack, not from GCP.

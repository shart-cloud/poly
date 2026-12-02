# Ticket 10: GCP Lowering, Managed Constraint Conflict Merger & Custom CEL

Status: ready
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

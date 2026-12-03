# Ticket v0.2-02: GCP Hierarchy Region-Widening Guard

Status: done
Wave: 1A
Label: compiler
Depends on: none
Owns: `crates/polyscript-core/src/lowering/gcp.rs`, `crates/polyscript-core/tests/gcp_lowering.rs`

## Objective

Prevent a child GCP folder or project from silently widening `constraints/gcp.resourceLocations` allowed regions beyond its ancestor org/folder allowlist in `OrgGraph`.

## Contract Details

- Walk `OrgGraph` parent chains for scopes targeting GCP `constraints/gcp.resourceLocations`.
- Whenever an ancestor scope also enforces `constraints/gcp.resourceLocations` (`allowed_values` non-empty), intersect the child's `allowed_values` with the ancestor's effective `allowed_values`:
  - If the child requested a region NOT allowed by its ancestor, clamp to the intersection (or emit a warning/diagnostic? No: if intersection is **empty**, fail closed with `DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT`; if a child tries to add regions outside its ancestor's allowlist, clamp strictly to `child ∩ ancestor` AND emit a warning or keep strict intersection—check both!). Specifically:
    - If `child_allowed` is a subset of `ancestor_allowed` (narrowing): emit `child_allowed` cleanly.
    - If `child_allowed ∩ ancestor_allowed` is empty (disjoint): fail closed with `DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT`.
    - If `child_allowed` contains regions outside `ancestor_allowed` AND the intersection is non-empty: clamp to `child_allowed ∩ ancestor_allowed` so a child folder can NEVER widen past its parent org/folder!
- Keep all existing 14 GCP tests + Golden 01 intersection + 62/62 conformance green.

## Acceptance Criteria

- [x] Child folder narrowing (`org = [us-east1, us-west2, europe-west1]`, `folder = [us-east1, europe-west1]`) succeeds cleanly.
- [x] Child folder attempting to widen (`org = [us-east1, europe-west1]`, `folder = [us-east1, asia-southeast1]`) is clamped to `[us-east1]` (never widens past org root!).
- [x] Disjoint child folder (`org = [us-east1]`, `folder = [asia-southeast1]`) fails closed with `DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT`.
- [x] Multi-level hierarchy (`root -> env -> app`) enforces transitive ancestor clamping.

## Verify

```bash
cargo test -p polyscript-core --test gcp_lowering && make verify
```

## Comments

- 2026-12-02 (impl agent): Done. `lowering/gcp.rs`: `merge_contributions` now merges into `MergedBinding`s, then `clamp_resource_locations_to_ancestors` resolves OrgGraph scopes ancestors-first (sorted by depth, then name) and intersects each descendant `constraints/gcp.resourceLocations` allowlist with the effective allowlist of its nearest enforcing ancestor scope. This works across more than one level, because ancestors are already clamped and non-enforcing middle scopes are skipped. Narrowing passes through unchanged. Widening is clamped to `child ∩ ancestor` with no diagnostic, as the ticket asked. A disjoint child produces an `E_GCP_CONSTRAINT_CONFLICT` error (naming the child scope, target and policies, plus the ancestor scope, allowlist and policies) and its binding is dropped. One addition: a deny-only child (empty `allowed`, non-empty `denied`) inherits the ancestor allowlist, because with `inheritFromParent: false` it would otherwise replace it, which is a widening path. Clamped policies keep `source_policy_ids` = the child's own contributors, so attribution and coverage don't change.
- Tests: 5 new in `tests/gcp_lowering.rs` (narrowing, widening clamp + order independence, disjoint conflict, 3-level transitive + skip-middle + grandchild conflict, deny-only inherit). The 14 existing GCP tests, the Golden 01 intersection and the golden GCP bundle all pass; no snapshot diffs. `cargo test -p polyscript-core --test gcp_lowering`: 19/19. Clippy `-D warnings` and the wasm32 check pass.
- Note: `core_pipeline::compiled_golden_5_bundles_pass_all_62_multi_cloud_conformance_vectors` currently sees 64 vectors because v0.2-03 added 2 AWS vectors to `conformance/protect_audit_logging.json` in parallel. That count needs updating by v0.2-03, not this ticket.

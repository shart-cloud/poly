# Ticket v0.2-04: Azure Initiative Member-Level Exemptions (`policyDefinitionReferenceIds`)

Status: done
Wave: 1B
Label: compiler
Depends on: v0.2-02, v0.2-03
Owns: `crates/polyscript-ir/**`, `schemas/generated/**`, `packages/*/src/generated/**`, `crates/polyscript-core/src/lowering/azure.rs`, `crates/polyscript-core/tests/azure_lowering.rs`, `crates/polyscript-sim/src/azure.rs`, `crates/polyscript-emit-tf/src/azure.rs`, `packages/pulumi/src/azure.ts`, `packages/alchemy/src/**`

## Objective

Add `policy_definition_reference_ids: Vec<String>` (`policyDefinitionReferenceIds`) to `AzureExemption` across the IR, codegen, Azure lowering, offline simulator, and all 3 IaC adapters (Terraform, Pulumi, Alchemy) so waivered policies can safely share an Azure Policy Initiative without exempting sibling policies in the same Initiative.

## Acceptance Criteria

- [x] `AzureExemption` includes `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub policy_definition_reference_ids: Vec<String>` and `make codegen` updates JSON Schemas + TS types cleanly.
- [x] `lowering/azure.rs` bundles waivered and non-waivered policies on the same `(scope, enforcement_mode)` into one Initiative, scoping each `AzureExemption` strictly to the waivered policy's `policy_definition_reference_ids`.
- [x] `polyscript-sim/src/azure.rs` honors `policy_definition_reference_ids` so exempting member A does NOT exempt sibling member B in the same Initiative.
- [x] Terraform (`policy_definition_reference_ids`), Pulumi (`policyDefinitionReferenceIds`), and Alchemy pass the field through cleanly with tests.

## Verify

```bash
make codegen && make verify
```

## Comments

- 2026-12-02 (Phase 1B): Done.
  - IR: `AzureExemption.policy_definition_reference_ids` (`policyDefinitionReferenceIds?`, omitted when empty); `make codegen` regenerated `schemas/generated/{policy-bundle,compile-output}.v1.schema.json` + pulumi/alchemy `generated/policy-bundle.ts`.
  - Lowering: all policies on a scope (waivered or not) now bundle into `az_init_<scope>_default` when members > 1; single-member scopes stay direct assignments with whole-assignment exemptions (empty ref IDs). Initiative exemptions carry the waived policy's sorted member `reference_id`s. The per-policy `az_init_<scope>_<policy>` Initiative is gone. Duplicate exemption IDs (same policy reaching one assignment via several logical scopes) merge their ref IDs instead of emitting twice.
  - Sim: empty ref IDs exempt the whole assignment; non-empty exempt only listed members (traced as `member exempted by active exemption …`). Unknown ref IDs or ref IDs on a non-Initiative assignment are unsimulated (fail-closed, invalid ARM).
  - Adapters: TF emits `policy_definition_reference_ids` when non-empty (validated with real `tofu validate`, azurerm 4.81.0); Pulumi passes `policyDefinitionReferenceIds` on `PolicyExemption` + `load.ts` validates optional `string[]`; Alchemy forwards the payload verbatim and fails closed (`PolicyBundleIntegrityError`) when ref IDs name non-members or the assignment is not an Initiative.
  - Tests: `azure_lowering.rs` (`waivered_and_unwaivered_siblings_bundle_into_one_initiative_and_assignment`, updated `waivered_policy_shares_initiative_with_member_scoped_exemption`, `waivered_multi_tag_policy_exempts_all_its_initiative_members`, long-subscription test now 2 Initiative assignments), `conformance_oracle.rs` (`azure_member_scoped_exemption_exempts_only_listed_initiative_members`), `emit_tf.rs`, pulumi + alchemy tests.
  - Golden snapshots: no diffs. Golden 05's only Azure policy is single-member at `mg-root`, so it remains a direct assignment with a whole-assignment exemption.


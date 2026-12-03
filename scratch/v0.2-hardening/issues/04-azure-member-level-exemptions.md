# Ticket v0.2-04: Azure Initiative Member-Level Exemptions (`policyDefinitionReferenceIds`)

Status: ready
Wave: 1B
Label: compiler
Depends on: v0.2-02, v0.2-03
Owns: `crates/polyscript-ir/**`, `schemas/generated/**`, `packages/*/src/generated/**`, `crates/polyscript-core/src/lowering/azure.rs`, `crates/polyscript-core/tests/azure_lowering.rs`, `crates/polyscript-sim/src/azure.rs`, `crates/polyscript-emit-tf/src/azure.rs`, `packages/pulumi/src/azure.ts`, `packages/alchemy/src/**`

## Objective

Add `policy_definition_reference_ids: Vec<String>` (`policyDefinitionReferenceIds`) to `AzureExemption` across the IR, codegen, Azure lowering, offline simulator, and all 3 IaC adapters (Terraform, Pulumi, Alchemy) so waivered policies can safely share an Azure Policy Initiative without exempting sibling policies in the same Initiative.

## Acceptance Criteria

- [ ] `AzureExemption` includes `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub policy_definition_reference_ids: Vec<String>` and `make codegen` updates JSON Schemas + TS types cleanly.
- [ ] `lowering/azure.rs` bundles waivered and non-waivered policies on the same `(scope, enforcement_mode)` into one Initiative, scoping each `AzureExemption` strictly to the waivered policy's `policy_definition_reference_ids`.
- [ ] `polyscript-sim/src/azure.rs` honors `policy_definition_reference_ids` so exempting member A does NOT exempt sibling member B in the same Initiative.
- [ ] Terraform (`policy_definition_reference_ids`), Pulumi (`policyDefinitionReferenceIds`), and Alchemy pass the field through cleanly with tests.

## Verify

```bash
make codegen && make verify
```

## Comments

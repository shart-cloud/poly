# Ticket v0.2-01: Offline `tofu validate` Gate & `azurerm_management_group_policy_set_definition` Migration

Status: ready
Wave: 1B
Label: adapter
Depends on: v0.2-04
Owns: `crates/polyscript-emit-tf/**`, `scripts/verify-tf.sh`, `scripts/verify.sh`, `Makefile` (`verify-tf`)

## Objective

Migrate Azure Initiatives in `polyscript-emit-tf` from the deprecated `azurerm_policy_set_definition` (`management_group_id`) resource to `azurerm_management_group_policy_set_definition`, and wire a repeatable offline `tofu validate` gate (`scripts/verify-tf.sh`, `make verify-tf`) validating every compiled Golden 5 AWS/Azure/GCP Terraform root with 0 errors and 0 deprecation warnings.

## Acceptance Criteria

- [ ] `crates/polyscript-emit-tf/src/azure.rs` emits `azurerm_management_group_policy_set_definition` and updates Initiative references accordingly.
- [ ] `scripts/verify-tf.sh` compiles all 5 Golden specs via `polyscript`, caches provider plugins in `.cache/tf-plugins` (offline `-plugin-dir` when cached), and runs `tofu validate` on all AWS/Azure/GCP roots with 0 errors and 0 deprecation warnings.
- [ ] `make verify-tf` runs `scripts/verify-tf.sh`, and `scripts/verify.sh` invokes it automatically when the local plugin mirror is present.

## Verify

```bash
make verify-tf && make verify
```

## Comments

# Ticket 11: Terraform / OpenTofu Emitter (`crates/polyscript-emit-tf`)

Status: ready
Wave: 3
Label: adapter
Depends on: 02, 04
Owns: `crates/polyscript-emit-tf/**`, `scripts/verify-tf.sh`

## Objective

Implement the thin, deterministic Terraform/OpenTofu emitter mapping `PolicyBundle` JSON into per-cloud `*.tf.json` directories (`aws/`, `azure/`, `gcp/`) and wire offline provider schema validation into `make verify`.

## Contract Details

- **ADR 0002 strictness:** Depend ONLY on `polyscript-ir` (never `polyscript-core`). Zero policy logic or SCP packing here.
- Map `PolicyBundle` resources 1:1 onto canonical Terraform resources using `StableLogicalId` as the Terraform resource address:
  - AWS: `aws_organizations_policy`, `aws_organizations_policy_attachment`
  - Azure: `azurerm_policy_definition`, `azurerm_policy_set_definition`, `azurerm_management_group_policy_assignment`, `azurerm_management_group_policy_exemption`
  - GCP: `google_org_policy_custom_constraint`, `google_org_policy_policy`
- Emit separate provider roots (`out/tf/aws/main.tf.json`, `out/tf/azure/main.tf.json`, `out/tf/gcp/main.tf.json`) with canonical sorted keys.
- Add offline validation against pinned `tofu/terraform providers schema -json` (and cached plugin dir `tofu validate` when available).

## Acceptance Criteria

- [ ] Golden `PolicyBundle` fixtures emit byte-deterministic `*.tf.json` files.
- [ ] All emitted `*.tf.json` files validate cleanly against pinned Terraform provider schemas offline.
- [ ] `arch_guardrails.rs` confirms zero forbidden dependencies in `polyscript-emit-tf`.

## Verify

```bash
cargo test -p polyscript-emit-tf && make verify
```

## Comments

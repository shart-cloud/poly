# Ticket 11: Terraform / OpenTofu Emitter (`crates/polyscript-emit-tf`)

Status: done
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

- 2026-12-02 (impl sub-agent): Implemented `crates/polyscript-emit-tf/src/{lib,json,aws,azure,gcp}.rs` + `tests/emit_tf.rs` (15 tests + 1 `#[ignore]` dump hook). Deps unchanged: `polyscript-ir`, `serde`, `serde_json` only; no policy lowering/packing.
  - API: `emit_terraform(&PolicyBundle) -> TerraformOutput { aws_tf_json, azure_tf_json, gcp_tf_json: Option<String> }` (None = no resources for that cloud); `validate_bundle` (schemaVersion, Terraform-name validity, duplicate logical IDs per resource type, dangling refs, attachment/policy type mismatch, nested initiatives); `write_terraform_dir(bundle, out_dir)` validates first, writes `<out>/{aws,azure,gcp}/main.tf.json`, and deletes a stale `main.tf.json` for a cloud that now has no resources.
  - Determinism: all objects rebuilt with sorted keys (independent of serde_json `preserve_order`); embedded JSON (`policy_rule`, `parameters`, `parameter_values`) is compact canonical; output is pretty + trailing newline. Tests assert repeat, JSON round-trip, and reversed-input-order byte identity on all 5 goldens.
  - Mapping notes: Azure MG IDs normalized to `/providers/Microsoft.Management/managementGroups/<id>` (full ARM IDs pass through) on definitions, set definitions, assignments, exemptions; `enforce` = `enforcementMode == Default`; azurerm provider gets `features {}`. GCP custom constraint `name` is the short `custom.*` name; org policy rule `enforce`/`allow_all`/`deny_all` are provider string enums `"TRUE"`/`"FALSE"`; `values`/`condition` blocks omitted when empty; `depends_on` added for every in-bundle custom constraint whose short name matches.
  - Ad-hoc offline check (not wired into verify): `tofu validate` with hashicorp/aws 5.100.0, azurerm 4.81.0, google 6.50.0 on all 14 provider roots → all AWS and GCP roots valid; Azure roots for goldens 02 and 05 valid.
  - **Open, upstream of this crate (needs polyscript-core / golden owner):** azurerm rejects `azurerm_management_group_policy_assignment.name` > 24 chars. Goldens 01 (`ps-restrict-regions-prod-us-eu`, `ps-restrict-regions-global`), 03 (`ps-assign-mg-prod-default`), 04 (`ps-require-cmk-encryption`) fail `tofu validate`. The emitter intentionally does not truncate/rename (that is naming logic and would break stability); core's Azure assignment naming must respect the 24-char MG-scope limit (or emit a Diagnostic).
  - **Deprecation:** azurerm 4.x warns `azurerm_policy_set_definition.management_group_id` is deprecated in favour of `azurerm_management_group_policy_set_definition` (removed in v5). Kept the ticket-specified resource type; consider switching before azurerm 5.
  - **Not done here (outside this round's Owns):** `scripts/verify-tf.sh` + `make verify` wiring for offline provider-schema validation, and the `arch_guardrails.rs` dependency assertion. Hook available: `POLYSCRIPT_TF_OUT=<dir> cargo test -p polyscript-emit-tf -- --ignored` dumps every golden's provider roots for `tofu init -backend=false && tofu validate`.

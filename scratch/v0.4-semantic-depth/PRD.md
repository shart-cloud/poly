# PRD: Poly v0.4 — Semantic Depth & Multi-Cloud Parity

Status: **Done**
Milestone: `v0.4-semantic-depth`

## Goal

Close the highest-impact semantic and multi-cloud parity gaps identified in the pre-`v0.3.0` architecture reviews (Claude Fable 5.2 + DeepSeek V4.1 Flash 1017):

1. **`v0.4-01` — Real CEL Parser & Static Typechecker in Pass 6 Schema Gate (`ADR 0003`):**
   - Extract the Sans-IO CEL lexer and AST parser from `poly-sim` into `poly-ir::cel` so `poly-core::schema_gate` genuinely parses and statically validates every GCP Custom Org Policy `condition_cel` and `GcpOrgPolicyRule.condition_cel` (replacing bracket-balancing), plus validates AWS condition keys per-action/service against `SchemaPack.aws`.
2. **`v0.4-02` — Azure Subscription Scope Parity & Semantic Fixes:**
   - Carry `scope_kind` (`management_group` | `subscription`) through `AzureBundle` and all IaC adapters (`poly-emit-tf`, `@poly/pulumi`, `@poly/alchemy`).
   - Honour `resource_types` in Azure `require_tags_on_create`, use mode `"Indexed"` for Azure `restrict_services` allow-list mode so resource groups and RBAC assignments aren't blocked, and emit `W_WAIVER_NOT_ENFORCEABLE` on principal-only Azure waivers.
3. **`v0.4-03` — AWS Hardening, Waiver Honesty & Balanced SCP Packing:**
   - Optional `breakGlass.protectAwsRoleCreation` (`ProtectBreakGlassRoles` SCP guard preventing member accounts from creating/mutating `OrgBreakGlass*` roles).
   - Harden AWS `block_public_storage` against `s3:x-amz-grant-*` headers (`AllUsers` / `AuthenticatedUsers`), emit `W_WAIVER_NOT_ENFORCEABLE` for unenforced waivers across AWS RCPs / GCP list constraints / principal waivers, and add balanced SCP packing (`--balance` on `poly compile` / `poly check`) so 10-control baselines like FINOS CCC distribute byte headroom evenly across slots!

## Tickets
- [x] `v0.4-01`: Shared `poly-ir::cel` parser + Pass 6 static CEL validator & per-action AWS condition key gate
- [x] `v0.4-02`: Azure `Subscription` scope across IR, lowering, Terraform (`tofu validate`), Pulumi & Alchemy + Azure tag/service fixes
- [x] `v0.4-03`: AWS break-glass role protection, S3 grant-header hardening, `W_WAIVER_NOT_ENFORCEABLE` honesty, and `--balance` SCP packing

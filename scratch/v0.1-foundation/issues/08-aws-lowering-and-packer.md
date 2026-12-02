# Ticket 08: AWS Lowering, Break-Glass Injector & Sticky ≤5120B SCP Packer

Status: done
Wave: 2
Label: compiler
Depends on: 04, 06, 07
Owns: `crates/polyscript-core/src/lowering/aws.rs`, `crates/polyscript-core/src/packing/aws_scp.rs`

## Objective

Implement full AWS preventive lowering (SCP + RCP) for all Golden 5 controls + `aws_scp`/`aws_rcp` escape hatches, break-glass anti-lockout injection, statement coalescing, canonical JSON minification, and sticky lockfile-aware ≤5,120-byte bin-packing (ADR 0005).

## Contract Details

- Lower all Golden 5 controls using **only** actions & condition keys validated against `SchemaPack.aws.sar` / `SchemaPack.aws.rcp`.
- Inject `BreakGlassConfig.aws_principal_arns` (`ArnNotLike`) onto **every** generated `Deny` statement; verify with an always-on post-condition `assert!` (`"every AWS deny statement excludes break-glass principals"`).
- Coalesce statements sharing identical `(Effect, Resource, Condition)` with sorted deduplicated `Action` arrays.
- Implement sticky bin-packing against `Lockfile`:
  - Existing statements stay in their locked slot (`scp_<target>_<slot>`) if they still fit `≤ 5,120` bytes.
  - New statements pack into remaining headroom or allocate new slots up to `max_scps` (default 4, leaving 1 slot for `FullAWSAccess`).
  - Overflow returns `E_AWS_SCP_BUDGET_EXCEEDED` with per-statement byte sizes (operating error, never panic).
  - Post-condition `assert!(doc.len() <= 5120)` and `assert!(target_scps <= max_scps)` on success.

## Acceptance Criteria

- [ ] All AWS `ConformanceVector`s in `conformance/` pass when compiled and simulated via `polyscript-sim`.
- [ ] All AWS Golden 5 fixtures pass including deliberate 5,120-byte overflow error and break-glass allow tests.
- [ ] Lockfile stability test proves adding a new policy does not mutate logical IDs of existing packed SCP slots.
- [ ] Zero `E_SCHEMA_DRIFT` against `schemas/snapshots/schema-pack.v1.json`.

## Verify

```bash
cargo test -p polyscript-core && cargo test -p polyscript-sim && make verify
```

## Comments

- 2026-12-02 (ticket 08 agent): Implemented `lowering/aws.rs`, `packing/{mod.rs,aws_scp.rs}`, `tests/aws_lowering.rs` (15 tests).
  - The compiled AWS sections of all 5 goldens are **byte-identical** to `tests/golden/*/expected-bundle.json` (`aws` + AWS coverage attribution). No golden files were changed.
  - 33/33 AWS conformance vectors pass when `polyscript_sim::evaluate_suite` runs against the *compiled* bundles. The full multi-cloud golden specs also compile with zero errors and zero `E_SCHEMA_DRIFT` against `schemas/snapshots/schema-pack.v1.json`.
  - `spec-scp-overflow.json` returns `E_AWS_SCP_BUDGET_EXCEEDED` with a per-statement byte breakdown. A statement that is too large on its own is also a diagnostic, not a panic.
  - Sticky packing (ADR 0005): locked statements keep their slot IDs. New statements go first-fit-decreasing into existing headroom, then into the smallest unused slot index. Foreign or stale lock entries are ignored. When locked slots are too fragmented to fit, the overflow diagnostic suggests `--repack`. `repack: true` gives the same result as compiling with no lockfile.
  - Coalescing: `Action` statements with identical non-Action fields merge (sorted, de-duplicated actions, first `Sid` kept, source policy IDs unioned). `NotAction` statements merge only when byte-identical. Colliding `Sid`s across policies get `<Sid><PascalPolicyId>`.
  - Break-glass: `ArnNotLike aws:PrincipalArn` is merged onto every SCP `Deny`, with always-on `assert!` before and after packing. RCPs get no break-glass or waiver injection (matches Golden 02).
  - Waivers: an OU waiver becomes `StringNotLike aws:PrincipalOrgPaths` plus a `*AfterWaiver` statement (`StringLike` + `DateGreaterThan`). A principal waiver becomes an `ArnNotLike` entry plus an `*AfterWaiver` statement (`ArnLike` + `DateGreaterThan`). An account-target waiver uses `aws:PrincipalAccount`. With several waivers, Sids become `AfterWaiver<PascalWaiverId>`, and each after-statement still honors the other waivers that are active. A waiver that sets both scope and principal is rejected with `E_UNSUPPORTED_CONTROL`.
  - Deviation from the orchestrator brief (golden wins): `protect_audit_logging` lowers to the single Golden 05 statement `ProtectAuditLoggingAndOrg` (`cloudtrail:{DeleteTrail,PutEventSelectors,StopLogging,UpdateTrail}` + `organizations:LeaveOrganization`). `audit_log_sink` maps to the CloudTrail trail actions, not `logs:*`, because adding `logs:*` would break the checked-in expected bundle.
  - Fail-closed: an intent that lowers to zero AWS statements, or an unknown `resourceTypes` entry, is `E_UNSUPPORTED_CONTROL`. Block/file storage and the `secrets` CMK scope emit `W_PARTIAL_ENFORCEMENT`. The `database` CMK scope lowers to `rds:CreateDB{Instance,Cluster}` with `rds:StorageEncrypted`.
  - **Follow-up for another owner:** `tests/core_pipeline.rs` (not owned here) builds a toy `fixture_schema_pack()` that lacks real actions and keys (for example `s3:PutAccountPublicAccessBlock`, `s3:PutObjectAcl`, `aws:PrincipalOrgPaths`, `aws:CurrentTime`, and the RCP key `aws:PrincipalIsAWSService`). Three of its tests (`enforces_clock_driven_waiver_expiry`, `rejects_audit_mode_and_enforces_fail_closed_honesty`, `aws_org_id_required_for_org_perimeter_rcp_and_scope_waivers`) assume a bundle is produced. They currently fail on Azure lowering errors (ticket 09) against that toy pack, and AWS now correctly trips `E_SCHEMA_DRIFT` against it too. Fix: extend the fixture or use the real snapshot.

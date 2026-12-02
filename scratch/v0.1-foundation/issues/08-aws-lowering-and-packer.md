# Ticket 08: AWS Lowering, Break-Glass Injector & Sticky ≤5120B SCP Packer

Status: ready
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

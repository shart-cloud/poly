# Ticket v0.2-03: AWS `audit_log_sink` (`logs:*`) Protection

Status: done
Wave: 1A
Label: compiler
Depends on: none
Owns: `crates/polyscript-core/src/lowering/aws.rs`, `crates/polyscript-core/tests/aws_lowering.rs`, `tests/golden/05-org-edge-cases/expected-bundle.json`, `conformance/protect_audit_logging.json`

## Objective

Wire `AuditTarget::AuditLogSink` into AWS `ProtectAuditLogging` lowering so requesting `audit_log_sink` actually denies `logs:DeleteLogGroup` and `logs:DeleteRetentionPolicy` (both verified in live `schemas/snapshots/schema-pack.v1.json`) rather than ignoring `AuditLogSink` on AWS.

## Contract Details

- In `crates/polyscript-core/src/lowering/aws.rs`, map `AuditTarget::AuditLogSink` to `logs:DeleteLogGroup` and `logs:DeleteRetentionPolicy`.
- Update `tests/golden/05-org-edge-cases/expected-bundle.json` (which already declares `targets: ["cloud_trail", "activity_log", "audit_log_sink", "org_membership"]`) to include `logs:DeleteLogGroup` and `logs:DeleteRetentionPolicy` in `ProtectAuditLoggingAndOrg` (and recompute exact `byteLen`).
- Add 2 behavioral vectors to `conformance/protect_audit_logging.json` (`aws-deny-delete-log-group` and `aws-allow-break-glass-delete-log-group`), updating any hardcoded total vector count in `conformance_oracle.rs` / `core_pipeline.rs` if needed — note: leave `conformance_oracle.rs` & `core_pipeline.rs` to parent review if outside `Owns:`!

## Acceptance Criteria

- [x] `ProtectAuditLogging { targets: [AuditLogSink] }` emits a valid AWS SCP denying `logs:DeleteLogGroup` and `logs:DeleteRetentionPolicy` with break-glass exclusion and zero `E_SCHEMA_DRIFT`.
- [x] `aws_lowering` tests pass including Golden 05 byte-identical bundle check and behavioral simulation for `logs:DeleteLogGroup`.

## Verify

```bash
cargo test -p polyscript-core --test aws_lowering && make verify
```

## Comments

- 2026-12-02 (impl sub-agent): Done.
  - `lowering/aws.rs`: `lower_protect_audit_logging` now maps `cloud_trail` → `cloudtrail:{DeleteTrail,PutEventSelectors,StopLogging,UpdateTrail}` and `audit_log_sink` → `logs:DeleteLogGroup`, `logs:DeleteRetentionPolicy` (both present in `schema-pack.v1.json`). Either one sets the audit Sid family (`ProtectAuditLogging` / `ProtectAuditLoggingAndOrg`), so `targets: [audit_log_sink]` alone emits a one-statement SCP. **Behaviour change:** `audit_log_sink` no longer adds the CloudTrail actions by itself. Specs that want trail protection must list `cloud_trail` (Golden 05 and every preset already do).
  - Golden 05 `expected-bundle.json` diff: in `aws_scp_r_ab12_slot_0`, both `ProtectAuditLoggingAndOrg` and `ProtectAuditLoggingAndOrgAfterWaiver` gain `logs:DeleteLogGroup` and `logs:DeleteRetentionPolicy` between the `cloudtrail:*` and `organizations:*` actions (canonical sort order). `byteLen` goes from 887 to 989, matching `documentJson.len()`. Nothing else changed.
  - `conformance/protect_audit_logging.json`: added `aws-deny-delete-log-group` (AdminUser → deny) and `aws-allow-break-glass-delete-log-group` (OrgBreakGlassAdmin → allow), after the other AWS vectors. The file now has 17 vectors.
  - `tests/aws_lowering.rs`: added `audit_log_sink_alone_denies_cloudwatch_logs_tampering_with_break_glass`, and changed the AWS vector total from 33 to 35.
  - Parent follow-up (outside Owns): hardcoded total 62 → 64 in `polyscript-sim/tests/conformance_oracle.rs:28`, `polyscript-core/tests/core_pipeline.rs:798-799` **and `polyscript-cli/tests/cli_e2e.rs:324`** (fails now with left 64 / right 62).
  - Verified: `cargo test -p polyscript-core --test aws_lowering` (16/16), `cargo clippy -p polyscript-core --all-targets -D warnings`, `cargo check -p polyscript-core --target wasm32-unknown-unknown`, `cargo test -p polyscript-emit-tf -p polyscript-wasm` all pass. `make verify` not run (the vector-count tests above fail until the parent updates them).

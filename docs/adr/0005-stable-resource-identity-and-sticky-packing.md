# ADR 0005: Stable Resource Identity and Sticky AWS SCP Bin-Packing

Status: Accepted
Date: 2026-12-02

## Context

AWS Organizations limits each Service Control Policy to 5,120 bytes and each target (root/OU/account) to 5 attached policies (typically 4 custom + `FullAWSAccess`). A naive bin-packer that re-sorts and repacks all statements on every compile will reshuffle statements across SCP slots (`scp_0`, `scp_1`, ...), causing Terraform/Pulumi/Alchemy to destroy, detach, or recreate live organizational SCPs when an unrelated policy is added.

## Decision

- Every resource in `PolicyBundle` carries a deterministic `StableLogicalId` derived from policy/target identity rather than list position.
- AWS SCP/RCP packing accepts an optional checked-in **`Lockfile` (`policy.lock.json`)** mapping `(target_id, slot_id) -> [statement_id]`.
- On subsequent compiles, the packer keeps existing statements in their locked slot if they still fit within the 5,120-byte budget, placing newly added statements into remaining slot headroom or new slots.
- Rebalancing slots requires an explicit user action (`--repack`).
- If a target exceeds its allowed slot budget (`max_scps`, default 4), compilation fails with `E_AWS_SCP_BUDGET_EXCEEDED` including a per-statement byte breakdown.

## Consequences

- Adding a new policy produces minimal, predictable IaC plans without churning live SCP attachments.
- State-churn regressions are enforced automatically by lockfile stability tests in Layer 1.

# ADR 0004: Fail-Closed Preventive Honesty and Coverage Reporting

Status: Accepted
Date: 2026-12-02

## Context

Cloud policy engines have asymmetric capabilities (for example, AWS SCPs have no `audit` mode and cannot remediate pre-existing resources; GCP Custom Org Policies only cover a subset of resource types). Multi-cloud policy tools that silently skip unsupported controls or quietly downgrade enforcement create dangerous false confidence.

## Decision

- v0.1 targets **preventive organizational guardrails only**. Requesting `mode = "audit"` is rejected with `E_PREVENTIVE_ONLY`.
- Every `ControlIntent` declares an explicit per-cloud `Fidelity`: `preventive_full`, `preventive_partial` (with mandatory rationale), or `unsupported`.
- Compilation is **fail-closed by default**:
  - `unsupported` fails with `E_UNSUPPORTED_CONTROL` unless the policy explicitly sets `onUnsupported = "skip"`.
  - `preventive_partial` emits `W_PARTIAL_ENFORCEMENT` by default (or fails if `onPartial = "error"`).
- Every compile emits a mandatory `CoverageReport` (`coverage.json`) accounting for every `(policy_id, cloud, scope)` tuple. Nothing may be silently dropped.

## Consequences

- Security teams get an auditable, machine-readable proof of what is truly enforced vs. partially enforced vs. skipped on every cloud.
- Agents cannot "make tests pass" by silently omitting a cloud backend for a control.

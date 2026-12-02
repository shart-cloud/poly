# ADR 0002: PolicyBundle Contract and Executable Architecture Guardrails

Status: Accepted
Date: 2026-12-02

## Context

Supporting three clouds (AWS, Azure, GCP) across three IaC targets (Terraform/OpenTofu, Pulumi, Alchemy.run) risks an $M \times N$ maintenance explosion if IaC codegen is interleaved with cloud policy lowering, SCP packing, or compliance logic. Furthermore, documented architecture boundaries erode rapidly under multi-agent development unless enforced automatically by tests.

## Decision

- The compiler is split into two layers separated by one versioned, JSON-serializable contract: **`PolicyBundle` (`policy-bundle.v1`)**, owned by `crates/polyscript-ir`.
- Cloud lowering, break-glass injection, AWS SCP bin-packing, Azure Initiative bundling, GCP constraint conflict merging, and live-schema validation occur **strictly before** `PolicyBundle` emission inside `polyscript-core`.
- IaC backends (`crates/polyscript-emit-tf`, `packages/pulumi`, `packages/alchemy`) consume **only** `PolicyBundle`. They MUST NOT depend on `polyscript-core` and MUST contain zero policy-lowering or packing logic.
- TypeScript types for `PolicySpec` and `PolicyBundle` are generated from `crates/polyscript-ir` JSON Schemas (`make codegen`), ensuring a single source of truth across Rust and TypeScript.
- Architectural boundaries are enforced by executable tests in `tests/arch_guardrails.rs` that run inside `make verify`.

## Consequences

- Adding a fourth IaC tool (e.g., CloudFormation or Crossplane) requires only a thin adapter mapping ~10 `PolicyBundle` object types—zero changes to AWS/Azure/GCP lowering.
- Adding a new `ControlIntent` automatically flows through Terraform, Pulumi, and Alchemy without touching any IaC adapter.
- Dependency or purity regressions fail `make verify` immediately.

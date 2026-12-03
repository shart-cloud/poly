# Poly Agent Manual

Welcome to **Poly** — a multi-cloud, IaC-agnostic preventive policy compiler (TypeScript fluent DSL → Sans-IO Rust/WASM compiler core + live-schema conformance gate → `PolicyBundle` JSON → Terraform, Pulumi, and Alchemy.run adapters).

## Before touching code, read these

1. `CONTEXT.md` — Ubiquitous language. Do not invent synonyms for defined domain terms.
2. `SPEC.md` — Master compiler specification, contracts, invariants, and verification pyramid.
3. `docs/adr/` — Architecture Decision Records. Flag conflicts; never silently override an accepted ADR.
4. `docs/contributing/assertions.md` — Strict separation between programmer errors (`assert!`) and operating errors (`Diagnostic`).
5. Your assigned ticket under `./scratch/<feature-slug>/issues/<NN>-<slug>.md`.

## Local verification gate

Run the full offline verification gate before declaring any ticket done:

```bash
make verify
```

`make verify` MUST complete in under 10 seconds offline (except on first cold build) and checks:
1. Rust workspace build, clippy lints, and unit/invariant/simulator/golden tests (`cargo test`).
2. Executable architecture guardrails (`tests/arch_guardrails.rs`).
3. WASM compilation of `poly-core` and `poly-wasm` (`wasm32-unknown-unknown`).
4. Bun/TypeScript tests across `packages/dsl`, `packages/packs`, `packages/playground`, `packages/pulumi`, and `packages/alchemy`.
5. Rust IR → TypeScript type codegen parity (once ticket `02` lands).

To check against live upstream cloud schemas (AWS SAR, Azure Policy catalog, GCP Org Policy catalog):

```bash
make schemas-live
```

## Non-negotiable architectural rules

1. **Sans-IO Core (ADR 0001):** `crates/poly-core` MUST NEVER perform filesystem IO, network calls, environment reads, or wall-clock lookups (`SystemTime::now()`). All external inputs enter as typed parameters (`PolicySpec`, `SchemaPack`, `Lockfile`, `now_utc`).
2. **M + N Split via `PolicyBundle` (ADR 0002):** IaC emitters (`poly-emit-tf`, `packages/pulumi`, `packages/alchemy`) MUST depend only on the versioned `PolicyBundle` contract. They contain **zero** cloud policy lowering, SCP packing, or compliance logic.
3. **Live Schema Ground Truth (ADR 0003):** Never hardcode unverified IAM actions, condition keys, Azure Policy aliases/GUIDs, or GCP constraints from memory. Every emitted cloud primitive MUST pass the `SchemaPack` conformance gate (`E_SCHEMA_DRIFT` on mismatch).
4. **Fail-Closed Honesty (ADR 0004):** Preventive guardrails are v0.1's scope. Never silently drop an unsupported control or downgrade `enforce` to `audit`. Missing capability is a compile error unless the policy explicitly opts into `onUnsupported`.
5. **Assertions vs. Operating Errors (`docs/contributing/assertions.md`):**
   - Programmer invariants use `assert!` (never `debug_assert!`, never disabled in release).
   - Bad user input, expired waivers, schema drift, or SCP byte overflows return structured `Diagnostic` values—never panics.
   - Workspace Clippy forbids `unsafe`, `.unwrap()`, `.expect()`, `todo!()`, and `unimplemented!()`.

## Issue tracker & work queue

- PRDs and tickets live as Markdown under `./scratch/` (see `docs/agents/issue-tracker.md`).
- Update your ticket's `Status:` line (`ready` → `in-progress` → `review` / `done`) and append brief handoff notes under `## Comments` before stopping.
- Never overwrite golden snapshots blindly; explain every snapshot diff in your ticket comment.

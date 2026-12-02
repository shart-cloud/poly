# Ticket 01: Repository Docs, ADRs, and Software Factory Harness

Status: done
Wave: 0
Label: foundation
Depends on: none
Owns: `AGENTS.md`, `CONTEXT.md`, `SPEC.md`, `Makefile`, `scripts/verify.sh`, `docs/**`, `schemas/sources.toml`, `crates/polyscript-cli/tests/arch_guardrails.rs`, `scratch/v0.1-foundation/**`

## Objective

Bootstrap the Polyscript Cargo + Bun monorepo, ubiquitous language glossary, master specification, ADRs `0001`–`0006`, executable architecture guardrails, offline verification gate (`make verify`), and wake-up-ready roadmap tickets `01`–`14`.

## Acceptance Criteria

- [x] Cargo workspace with 7 crates (`ir`, `schemas`, `core`, `sim`, `emit-tf`, `cli`, `wasm`) and Bun workspace with 3 packages (`dsl`, `pulumi`, `alchemy`).
- [x] `AGENTS.md`, `CONTEXT.md`, `SPEC.md`, and ADRs `0001`–`0006` written and consistent.
- [x] `crates/polyscript-cli/tests/arch_guardrails.rs` enforces ADR 0001 (Sans-IO), ADR 0002 (emitter boundary), and no `debug_assert!`.
- [x] `make verify` passes offline including `wasm32-unknown-unknown` check and `bun test`.

## Verify

```bash
make verify
```

## Comments

- 2026-12-02: Bootstrapped complete Wave 0 software factory, docs, ADRs, executable guardrails, and roadmap tickets `01`–`14`.

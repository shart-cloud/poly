# ADR 0001: Sans-IO Rust and WebAssembly Compiler Core

Status: Accepted
Date: 2026-12-02

## Context

Polyscript targets both a local CLI workflow (`polyscript compile` / `simulate`) and a future interactive browser playground powered by WebAssembly. Previous policy-compiler experiments mixed filesystem IO, HTTP calls, wall-clock lookups, and compilation logic together, making tests flaky, waiver-expiry logic nondeterministic, and browser execution impossible.

## Decision

- `crates/polyscript-core` and `crates/polyscript-sim` are strictly **Sans-IO** pure Rust crates.
- Neither crate may depend on HTTP clients, async runtimes, filesystem IO, environment variables, or wall-clock time (`std::time::SystemTime`).
- Every external dependency enters `compile(...)` as an immutable value parameter: `PolicySpec`, `SchemaPack`, `Lockfile`, and an explicit UTC timestamp (`now_utc`).
- Both crates plus `crates/polyscript-wasm` MUST compile cleanly for `wasm32-unknown-unknown` on every `make verify` run.
- All process IO (evaluating TS DSL via Bun, fetching live upstream schemas, reading/writing files and lockfiles, reading wall-clock time) lives exclusively in `crates/polyscript-cli` and `crates/polyscript-schemas`.

## Consequences

- Compilation is byte-for-byte deterministic across machines and runs.
- Time-dependent waiver expiry is trivially unit-testable with an injected clock.
- The exact same compiler and policy simulators run natively in the CLI and inside a future browser playground via WASM.
- Executable architecture guardrails (`tests/arch_guardrails.rs`) reject forbidden imports or dependencies in `polyscript-core`.

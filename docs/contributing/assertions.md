# Assertions and Operating Errors

Polyscript strictly separates **programmer errors** from **operating errors**.

| | Programmer error | Operating error |
|---|---|---|
| Meaning | The compiler has a bug | External input or the world is invalid/drifted |
| Examples | An emitted AWS SCP exceeds 5,120 bytes *after* the packer succeeded; a generated AWS Deny statement lacks break-glass exclusion; an invariant post-condition fails | Malformed `PolicySpec`, dangling scope ID, expired waiver, unsupported preventive control, AWS SCP budget overflow, `E_SCHEMA_DRIFT`, HTTP failure fetching live schemas |
| Handling | `assert!` (never disabled) | Structured `Diagnostic` (or `Result::Err`) |

## Rules

1. **Assertions are for programmer errors only.** An assertion states a property guaranteed by construction. If it fails, continuing would emit dangerous or corrupt org policy.
2. **Never use `debug_assert!` for invariants.** Use `assert!`, so checks remain active in release builds and WASM builds. Enforced by `tests/arch_guardrails.rs`.
3. **Operating errors are never assertions.** Bad user DSL, expired waivers, schema drift, or SCP byte overflows MUST return a structured `Diagnostic`—never panic.
4. **Pair every bound check with a post-condition assertion.** Check external limits and return a `Diagnostic` first (e.g., `E_AWS_SCP_BUDGET_EXCEEDED`), then `assert!` the output invariant (`assert!(doc.len() <= 5120, "packed SCP fits within 5120 bytes")`).
5. **Write assertion messages as the property that must hold**, e.g. `"every AWS deny statement excludes break-glass principals"`.
6. **No `.unwrap()`, `.expect()`, `todo!()`, or `unimplemented!()`** anywhere in library code (enforced by workspace Clippy `deny` lints; tests may explicitly allow them per test module if needed).

# Adding a New `ControlIntent`

Adding a new preventive guardrail control is mechanical and enforced by the compiler's type system and executable guardrails. Follow all 5 steps:

1. **Add the typed variant to `crates/polyscript-ir`:**
   - Add the variant to `ControlIntent` with full Rustdoc comments and `schemars` annotations.
   - Run `make codegen` to regenerate `policy-spec.v1.schema.json` and TypeScript types in `packages/dsl`.
2. **Expose the fluent builder in `packages/dsl`:**
   - Add `controls.<yourControl>(...)` with strict TypeScript types matching the generated IR schema.
3. **Declare Capability & Lowering in `crates/polyscript-core`:**
   - Add the entry to the capability table (`Fidelity::PreventiveFull`, `PreventivePartial { rationale }`, or `Unsupported`).
   - Implement lowering in `lowering/aws.rs`, `lowering/azure.rs`, and `lowering/gcp.rs` (Rust's exhaustive `match` ensures no cloud is forgotten).
   - Verify every emitted action, condition key, Azure built-in GUID/alias, and GCP constraint/CEL path exists in `schemas/snapshots/` (or run `make schemas-live`).
4. **Add Behavioral Conformance Vectors in `conformance/`:**
   - Add positive (`allow`), negative (`deny`), break-glass (`allow`), and waiver-expiry (`allow` before / `deny` after) test vectors executed by `crates/polyscript-sim`.
   - `tests/arch_guardrails.rs` fails if a `ControlIntent` variant lacks conformance vectors.
5. **Run `make verify`:**
   - Confirm Rust tests, `wasm32` build, Terraform/Pulumi/Alchemy verification, and golden snapshots are all green.
   - Note: You should **never** need to edit `polyscript-emit-tf`, `packages/pulumi`, or `packages/alchemy` to add a new control.

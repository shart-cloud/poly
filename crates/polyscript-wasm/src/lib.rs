//! WebAssembly bridge over `polyscript-core` and `polyscript-sim` for the browser playground.
//!
//! Architectural invariant (ADR 0001): MUST compile cleanly for `wasm32-unknown-unknown`.
//!
//! Owned by ticket `14-cli-and-wasm-bridge`.

pub fn versions() -> (&'static str, &'static str, &'static str) {
    (
        polyscript_ir::POLICY_SPEC_VERSION,
        polyscript_core::POLICY_BUNDLE_VERSION,
        polyscript_sim::POLICY_BUNDLE_VERSION,
    )
}

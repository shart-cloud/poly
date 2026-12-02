//! Sans-IO policy compiler core.
//!
//! Architectural invariant (ADR 0001): this crate MUST remain pure and deterministic
//! (no filesystem IO, no networking, no system clock, no IaC dependencies) and MUST
//! compile for `wasm32-unknown-unknown`.
//!
//! Owned by tickets `07`..`10`.

pub use polyscript_ir::{POLICY_BUNDLE_VERSION, POLICY_SPEC_VERSION};

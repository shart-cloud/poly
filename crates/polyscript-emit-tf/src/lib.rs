//! Terraform / OpenTofu emitter (`PolicyBundle` -> deterministic `*.tf.json`).
//!
//! Architectural invariant (ADR 0002): MUST depend only on `polyscript-ir`
//! (never `polyscript-core`). Contains zero policy lowering or packing logic.
//!
//! Owned by ticket `11-terraform-emitter`.

pub use polyscript_ir::POLICY_BUNDLE_VERSION;

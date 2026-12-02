//! Polyscript CLI shell.
//!
//! Owns process IO: evaluating TS DSL via Bun, live schema fetching/caching,
//! reading/writing `policy.lock.json`, and invoking `polyscript-core` / emitters.
//!
//! Owned by ticket `14-cli-and-wasm-bridge`.

fn main() {
    println!(
        "polyscript v{} (spec={}, core={}, schemas={}, sim={}, tf={})",
        env!("CARGO_PKG_VERSION"),
        polyscript_ir::POLICY_SPEC_VERSION,
        polyscript_core::POLICY_BUNDLE_VERSION,
        polyscript_schemas::SCHEMA_PACK_VERSION,
        polyscript_sim::POLICY_BUNDLE_VERSION,
        polyscript_emit_tf::POLICY_BUNDLE_VERSION,
    );
}

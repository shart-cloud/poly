//! WebAssembly bridge over `poly-core` and `poly-sim` for the browser playground.
//!
//! Architectural invariant (ADR 0001): MUST compile cleanly for `wasm32-unknown-unknown`
//! and stay Sans-IO — every input (spec, `SchemaPack`, `Lockfile`, clock) is a string
//! argument, every output is a JSON string.
//!
//! Every export is total: malformed input never panics across the JS boundary. Instead
//! the function returns a JSON error envelope:
//!
//! ```json
//! { "error": { "kind": "invalid_json", "argument": "spec_json", "message": "..." } }
//! ```
//!
//! Successful results never carry a top-level `error` key, so callers distinguish
//! the two shapes by checking for it.
//!
//! Owned by ticket `14-cli-and-wasm-bridge`.

use poly_core::CompileOptions;
use poly_ir::{ConformanceSuite, Lockfile, PolicyBundle, PolicySpec, SchemaPack};
use serde::Serialize;
use serde::de::DeserializeOwned;
use wasm_bindgen::prelude::wasm_bindgen;

/// Last-resort envelope if serializing a result itself fails.
const ENCODE_FAILURE: &str =
    r#"{"error":{"kind":"encode","argument":"result","message":"failed to serialize result"}}"#;

fn encode<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| ENCODE_FAILURE.to_owned())
}

fn error_envelope(kind: &str, argument: &str, message: &str) -> String {
    encode(&serde_json::json!({
        "error": { "kind": kind, "argument": argument, "message": message },
    }))
}

fn parse<T: DeserializeOwned>(argument: &str, raw: &str) -> Result<T, String> {
    serde_json::from_str(raw).map_err(|e| error_envelope("invalid_json", argument, &e.to_string()))
}

fn parse_compile_inputs(
    spec_json: &str,
    schema_pack_json: &str,
    lockfile_json: &str,
) -> Result<(PolicySpec, SchemaPack, Lockfile), String> {
    let spec = parse("spec_json", spec_json)?;
    let pack = parse("schema_pack_json", schema_pack_json)?;
    let lockfile = if lockfile_json.trim().is_empty() {
        Lockfile::default()
    } else {
        parse("lockfile_json", lockfile_json)?
    };
    Ok((spec, pack, lockfile))
}

/// Compile a `PolicySpec` against a `SchemaPack`, `Lockfile`, and injected UTC clock.
///
/// Returns the JSON-serialized `CompileOutput` (bundle, coverage, diagnostics, lockfile).
/// An empty `lockfile_json` means "no existing lockfile". An invalid `now_utc` is
/// reported by the compiler as an `E_INVALID_SPEC` diagnostic, not an envelope.
///
/// Equivalent to [`compile_json_with_options`] with `balance_aws_scps = false`.
#[wasm_bindgen]
pub fn compile_json(
    spec_json: &str,
    schema_pack_json: &str,
    lockfile_json: &str,
    now_utc: &str,
    repack: bool,
) -> String {
    compile_json_with_options(
        spec_json,
        schema_pack_json,
        lockfile_json,
        now_utc,
        repack,
        false,
    )
}

/// [`compile_json`] plus the `poly compile --balance` option: when `balance_aws_scps` is
/// true, AWS SCP/RCP statements are spread evenly across a target's slots instead of filling
/// slot 0 to the 5,120-byte ceiling first.
#[wasm_bindgen]
pub fn compile_json_with_options(
    spec_json: &str,
    schema_pack_json: &str,
    lockfile_json: &str,
    now_utc: &str,
    repack: bool,
    balance_aws_scps: bool,
) -> String {
    match parse_compile_inputs(spec_json, schema_pack_json, lockfile_json) {
        Ok((spec, pack, lockfile)) => {
            let opts = CompileOptions {
                repack,
                max_scps_per_target: None,
                balance_aws_scps,
            };
            encode(&poly_core::compile(&spec, &pack, &lockfile, now_utc, &opts))
        }
        Err(envelope) => envelope,
    }
}

/// Run every vector of a `ConformanceSuite` against a compiled `PolicyBundle`.
///
/// Returns the JSON-serialized `SuiteReport` (each vector carries its own `nowUtc`).
#[wasm_bindgen]
pub fn simulate_json(bundle_json: &str, suite_json: &str) -> String {
    let bundle: PolicyBundle = match parse("bundle_json", bundle_json) {
        Ok(b) => b,
        Err(envelope) => return envelope,
    };
    let suite: ConformanceSuite = match parse("suite_json", suite_json) {
        Ok(s) => s,
        Err(envelope) => return envelope,
    };
    encode(&poly_sim::evaluate_suite(&bundle, &suite))
}

/// Re-run the live-schema conformance gate (ADR 0003) on an existing `PolicyBundle`.
///
/// Returns a JSON array of `Diagnostic`s (empty when every symbol matches the pack).
#[wasm_bindgen]
pub fn validate_bundle_json(bundle_json: &str, schema_pack_json: &str) -> String {
    let bundle: PolicyBundle = match parse("bundle_json", bundle_json) {
        Ok(b) => b,
        Err(envelope) => return envelope,
    };
    let pack: SchemaPack = match parse("schema_pack_json", schema_pack_json) {
        Ok(p) => p,
        Err(envelope) => return envelope,
    };
    encode(&poly_core::validate_bundle_against_schemas(&bundle, &pack))
}

/// Emit deterministic per-cloud Terraform (`*.tf.json`) from a compiled `PolicyBundle`.
///
/// Returns `{ "awsTfJson": string | null, "azureTfJson": string | null, "gcpTfJson": string | null }`
/// or a structured `{ "error": ... }` envelope on invalid input.
#[wasm_bindgen]
pub fn emit_terraform_json(bundle_json: &str) -> String {
    let bundle: PolicyBundle = match parse("bundle_json", bundle_json) {
        Ok(b) => b,
        Err(envelope) => return envelope,
    };
    let tf = poly_emit_tf::emit_terraform(&bundle);
    encode(&serde_json::json!({
        "awsTfJson": tf.aws_tf_json,
        "azureTfJson": tf.azure_tf_json,
        "gcpTfJson": tf.gcp_tf_json,
    }))
}

/// Contract versions compiled into this bridge.
#[wasm_bindgen]
pub fn versions_json() -> String {
    encode(&serde_json::json!({
        "poly": env!("CARGO_PKG_VERSION"),
        "policySpec": poly_ir::POLICY_SPEC_VERSION,
        "policyBundle": poly_ir::POLICY_BUNDLE_VERSION,
        "schemaPack": poly_ir::SCHEMA_PACK_VERSION,
        "coverageReport": poly_ir::COVERAGE_REPORT_VERSION,
        "conformanceSuite": poly_ir::CONFORMANCE_SUITE_VERSION,
        "lockfile": poly_ir::LOCKFILE_VERSION,
    }))
}

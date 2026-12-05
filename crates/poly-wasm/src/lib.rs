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
use poly_core::check::CheckOptions;
use poly_core::diff::BehaviorFlip;
use poly_core::drift::{DriftOptions, LIVE_SNAPSHOT_VERSION, LiveOrgSnapshot};
use poly_core::import::{AwsImportInput, ImportOptions};
use poly_core::import_azure::{AzureImportInput, AzureImportOptions};
use poly_core::import_gcp::{GcpImportInput, GcpImportOptions};
use poly_core::report::SuiteOutcome;
use poly_ir::{
    CompileOutput, ConformanceSuite, ConformanceVector, Lockfile, PolicyBundle, PolicySpec,
    SchemaPack,
};
use serde::Serialize;
use serde::de::{DeserializeOwned, IgnoredAny};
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

/// Parse `raw` unless it is blank (an omitted optional input).
fn parse_optional<T: DeserializeOwned>(argument: &str, raw: &str) -> Result<Option<T>, String> {
    if raw.trim().is_empty() {
        Ok(None)
    } else {
        parse(argument, raw).map(Some)
    }
}

/// Parse an optional `T | T[]` argument; blank means "none".
fn parse_one_or_many<T: DeserializeOwned>(argument: &str, raw: &str) -> Result<Vec<T>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(Vec::new())
    } else if trimmed.starts_with('[') {
        parse(argument, trimmed)
    } else {
        parse(argument, trimmed).map(|one| vec![one])
    }
}

/// Reject syntactically invalid JSON in a raw document the importers re-parse themselves.
fn ensure_json(argument: &str, raw: &str) -> Result<(), String> {
    parse::<IgnoredAny>(argument, raw).map(|_| ())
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

/// Semantic diff of two compiled `PolicyBundle`s (`poly diff`).
///
/// `suites_json` is optional: blank means no behavioral comparison; otherwise it is one
/// `ConformanceSuite` or an array of them, and every vector is simulated against both bundles
/// so decision changes are attached as `behaviorFlips`.
///
/// Returns `{ "diff": BundleDiff, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn diff_json(old_bundle_json: &str, new_bundle_json: &str, suites_json: &str) -> String {
    let run = || -> Result<String, String> {
        let old: PolicyBundle = parse("old_bundle_json", old_bundle_json)?;
        let new: PolicyBundle = parse("new_bundle_json", new_bundle_json)?;
        let suites: Vec<ConformanceSuite> = parse_one_or_many("suites_json", suites_json)?;
        let mut diff = poly_core::diff::diff_bundles(&old, &new);
        if !suites.is_empty() {
            diff = diff.with_behavior_flips(behavior_flips(&old, &new, &suites));
        }
        Ok(encode(&serde_json::json!({
            "diff": diff,
            "text": poly_core::diff::format_diff_text(&diff),
            "markdown": poly_core::diff::format_diff_markdown(&diff),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Simulate every vector against both bundles; keep only changed decisions (as `poly diff`).
fn behavior_flips(
    old: &PolicyBundle,
    new: &PolicyBundle,
    suites: &[ConformanceSuite],
) -> Vec<BehaviorFlip> {
    let mut flips = Vec::new();
    for suite in suites {
        for vector in &suite.vectors {
            let old_decision = poly_sim::evaluate_vector(old, vector).decision;
            let new_decision = poly_sim::evaluate_vector(new, vector).decision;
            if old_decision != new_decision {
                flips.push(BehaviorFlip::new(
                    suite.control.clone(),
                    vector.id.clone(),
                    vector.cloud,
                    vector.expected,
                    old_decision,
                    new_decision,
                ));
            }
        }
    }
    flips
}

/// Day-2 governance health check (`poly check`): waiver expiry and AWS SCP/RCP byte budgets.
///
/// `bundle_json` is optional (blank skips the budget check). An invalid `now_utc` is
/// reported as a diagnostic in the report, not an envelope.
///
/// Returns `{ "report": CheckReport, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn check_json(
    spec_json: &str,
    bundle_json: &str,
    schema_pack_json: &str,
    now_utc: &str,
    warn_expiring_days: u32,
    warn_budget_pct: u8,
) -> String {
    let run = || -> Result<String, String> {
        let spec: PolicySpec = parse("spec_json", spec_json)?;
        let bundle: Option<PolicyBundle> = parse_optional("bundle_json", bundle_json)?;
        let pack: SchemaPack = parse("schema_pack_json", schema_pack_json)?;
        let report = poly_core::check::check_spec_and_bundle(
            &spec,
            bundle.as_ref(),
            &pack,
            now_utc,
            &CheckOptions {
                warn_expiring_days,
                warn_budget_pct,
            },
        );
        Ok(encode(&serde_json::json!({
            "report": report,
            "text": poly_core::check::format_check_text(&report),
            "markdown": poly_core::check::format_check_markdown(&report),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Drift between a compiled `PolicyBundle` and an observed `LiveOrgSnapshot` (`poly drift`).
///
/// A snapshot whose `schemaVersion` is not `live-snapshot.v1` yields an
/// `unsupported_version` envelope.
///
/// Returns `{ "report": DriftReport, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn drift_json(bundle_json: &str, snapshot_json: &str, include_unmanaged: bool) -> String {
    let run = || -> Result<String, String> {
        let bundle: PolicyBundle = parse("bundle_json", bundle_json)?;
        let snapshot: LiveOrgSnapshot = parse("snapshot_json", snapshot_json)?;
        if snapshot.schema_version != LIVE_SNAPSHOT_VERSION {
            return Err(error_envelope(
                "unsupported_version",
                "snapshot_json",
                &format!(
                    "schemaVersion `{}`; expected `{LIVE_SNAPSHOT_VERSION}`",
                    snapshot.schema_version
                ),
            ));
        }
        let report =
            poly_core::drift::detect_drift(&bundle, &snapshot, &DriftOptions { include_unmanaged });
        Ok(encode(&serde_json::json!({
            "report": report,
            "text": poly_core::drift::format_drift_text(&report),
            "markdown": poly_core::drift::format_drift_markdown(&report),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Audit one legacy AWS SCP (or RCP when `is_rcp`) and scaffold `@poly/dsl` TypeScript.
///
/// `schema_pack_json` is optional (blank skips live-schema validation of actions).
///
/// Returns `{ "report": ImportReport, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn import_aws_json(
    name: &str,
    document_json: &str,
    is_rcp: bool,
    schema_pack_json: &str,
) -> String {
    let run = || -> Result<String, String> {
        ensure_json("document_json", document_json)?;
        let pack: Option<SchemaPack> = parse_optional("schema_pack_json", schema_pack_json)?;
        let input = AwsImportInput {
            name: name.to_owned(),
            document_json: document_json.to_owned(),
            is_rcp,
        };
        let report = poly_core::import::import_aws_policies(
            &[input],
            pack.as_ref(),
            &ImportOptions::default(),
        );
        Ok(encode(&serde_json::json!({
            "report": report,
            "text": poly_core::import::format_import_text(&report),
            "markdown": poly_core::import::format_import_markdown(&report),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Audit one exported Azure Policy document and scaffold `@poly/dsl` TypeScript.
///
/// `schema_pack_json` is optional (blank skips live-schema validation).
///
/// Returns `{ "report": AzureImportReport, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn import_azure_json(name: &str, document_json: &str, schema_pack_json: &str) -> String {
    let run = || -> Result<String, String> {
        ensure_json("document_json", document_json)?;
        let pack: Option<SchemaPack> = parse_optional("schema_pack_json", schema_pack_json)?;
        let input = AzureImportInput {
            name: name.to_owned(),
            document_json: document_json.to_owned(),
        };
        let report = poly_core::import_azure::import_azure_policies(
            &[input],
            pack.as_ref(),
            &AzureImportOptions::default(),
        );
        Ok(encode(&serde_json::json!({
            "report": report,
            "text": poly_core::import_azure::format_azure_import_text(&report),
            "markdown": poly_core::import_azure::format_azure_import_markdown(&report),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Audit one exported GCP Org Policy document and scaffold `@poly/dsl` TypeScript.
///
/// `schema_pack_json` is optional (blank skips live-schema validation).
///
/// Returns `{ "report": GcpImportReport, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn import_gcp_json(name: &str, document_json: &str, schema_pack_json: &str) -> String {
    let run = || -> Result<String, String> {
        ensure_json("document_json", document_json)?;
        let pack: Option<SchemaPack> = parse_optional("schema_pack_json", schema_pack_json)?;
        let input = GcpImportInput {
            name: name.to_owned(),
            document_json: document_json.to_owned(),
        };
        let report = poly_core::import_gcp::import_gcp_policies(
            &[input],
            pack.as_ref(),
            &GcpImportOptions::default(),
        );
        Ok(encode(&serde_json::json!({
            "report": report,
            "text": poly_core::import_gcp::format_gcp_import_text(&report),
            "markdown": poly_core::import_gcp::format_gcp_import_markdown(&report),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Step-by-step trace of how a `PolicyBundle` decides one `ConformanceVector`.
///
/// Returns `{ "explanation": EvaluationExplanation, "text": string, "markdown": string }`.
#[wasm_bindgen]
pub fn explain_json(bundle_json: &str, vector_json: &str) -> String {
    let run = || -> Result<String, String> {
        let bundle: PolicyBundle = parse("bundle_json", bundle_json)?;
        let vector: ConformanceVector = parse("vector_json", vector_json)?;
        let explanation = poly_sim::explain_vector(&bundle, &vector);
        Ok(encode(&serde_json::json!({
            "explanation": explanation,
            "text": poly_sim::format_explanation_text(&explanation),
            "markdown": poly_sim::format_explanation_markdown(&explanation),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
}

/// Compliance evidence report (`poly report`) from a spec, its `CompileOutput`, and
/// simulated suite outcomes.
///
/// `suites_json` is optional: blank means no conformance proofs; otherwise one suite
/// outcome or an array of them (`SuiteReport`s from [`simulate_json`] are accepted as-is).
///
/// Returns `{ "evidence": ComplianceEvidenceReport, "markdown": string, "csv": string,
/// "oscalJson": string, "sarifJson": string }`.
#[wasm_bindgen]
pub fn report_json(spec_json: &str, compile_output_json: &str, suites_json: &str) -> String {
    let run = || -> Result<String, String> {
        let spec: PolicySpec = parse("spec_json", spec_json)?;
        let compile: CompileOutput = parse("compile_output_json", compile_output_json)?;
        let suites: Vec<SuiteOutcome> = parse_one_or_many("suites_json", suites_json)?;
        let evidence = poly_core::report::build_evidence_report(&spec, &compile, &suites);
        Ok(encode(&serde_json::json!({
            "evidence": evidence,
            "markdown": poly_core::report::format_evidence_markdown(&evidence),
            "csv": poly_core::report::format_evidence_csv(&evidence),
            "oscalJson": poly_core::report::format_evidence_oscal_json(&evidence),
            "sarifJson": poly_core::report::format_sarif_json(&spec, &compile, None, None),
        })))
    };
    run().unwrap_or_else(|envelope| envelope)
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

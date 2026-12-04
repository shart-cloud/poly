//! Native tests of the `wasm-bindgen` exports: the bridge must round-trip the real
//! compiler + simulators and turn every malformed input into a JSON error envelope.

use std::path::{Path, PathBuf};

use poly_ir::{AwsPolicyType, CompileOutput, Diagnostic, DiagnosticCode, PolicyBundle};
use poly_wasm::{
    compile_json, compile_json_with_options, emit_terraform_json, simulate_json,
    validate_bundle_json, versions_json,
};
use serde_json::Value;

const NOW: &str = "2026-12-02T00:00:00Z";

fn repo_file(rel: &str) -> String {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn schema_pack() -> String {
    repo_file("schemas/snapshots/schema-pack.v1.json")
}

fn as_value(raw: &str) -> Value {
    serde_json::from_str(raw)
        .unwrap_or_else(|e| panic!("bridge returned invalid JSON ({e}): {raw}"))
}

fn assert_envelope(raw: &str, argument: &str) {
    let value = as_value(raw);
    assert_eq!(value["error"]["kind"], Value::from("invalid_json"), "{raw}");
    assert_eq!(value["error"]["argument"], Value::from(argument), "{raw}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "{raw}"
    );
}

fn compile_golden_02() -> PolicyBundle {
    let raw = compile_json(
        &repo_file("tests/golden/02-block-public-storage/spec.json"),
        &schema_pack(),
        "",
        NOW,
        false,
    );
    let output: CompileOutput = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("compile_json did not return a CompileOutput ({e}): {raw}"));
    assert!(
        !output.diagnostics.iter().any(Diagnostic::is_error),
        "{:#?}",
        output.diagnostics
    );
    output
        .bundle
        .unwrap_or_else(|| panic!("golden 02 compiles to a bundle"))
}

#[test]
fn compile_json_is_byte_identical_to_native_core_compile() {
    let spec: poly_ir::PolicySpec =
        serde_json::from_str(&repo_file("tests/golden/02-block-public-storage/spec.json"))
            .unwrap_or_else(|e| panic!("golden 02 spec: {e}"));
    let pack: poly_ir::SchemaPack =
        serde_json::from_str(&schema_pack()).unwrap_or_else(|e| panic!("schema pack: {e}"));
    let native = poly_core::compile(
        &spec,
        &pack,
        &poly_ir::Lockfile::default(),
        NOW,
        &poly_core::CompileOptions::default(),
    );
    let native_json =
        serde_json::to_string(&native).unwrap_or_else(|e| panic!("encode native output: {e}"));
    let bridged = compile_json(
        &repo_file("tests/golden/02-block-public-storage/spec.json"),
        &schema_pack(),
        "",
        NOW,
        false,
    );
    assert_eq!(
        bridged, native_json,
        "WASM bridge adds no semantics of its own"
    );
    let bundle = compile_golden_02();
    assert_eq!(bundle.schema_version, poly_ir::POLICY_BUNDLE_VERSION);
    assert_eq!(bundle.coverage.entries.len(), 3);
}

/// Per-slot `(byte_len, statement_ids)` of the SCPs a FINOS CCC baseline compile packs onto
/// its single AWS root target (10 controls -> dense SCPs).
fn finos_scp_slots(balance_aws_scps: bool) -> Vec<(usize, Vec<String>)> {
    let raw = compile_json_with_options(
        &repo_file("tests/v02-controls/spec-finos-ccc-baseline.json"),
        &schema_pack(),
        "",
        NOW,
        false,
        balance_aws_scps,
    );
    let output: CompileOutput =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("CompileOutput ({e}): {raw}"));
    assert!(
        !output.diagnostics.iter().any(Diagnostic::is_error),
        "{:#?}",
        output.diagnostics
    );
    let bundle = output
        .bundle
        .unwrap_or_else(|| panic!("FINOS CCC baseline compiles to a bundle"));
    bundle
        .aws
        .scps
        .iter()
        .filter(|doc| doc.policy_type == AwsPolicyType::ServiceControlPolicy)
        .map(|doc| (doc.byte_len, doc.statement_ids.clone()))
        .collect()
}

#[test]
fn compile_json_with_options_defaults_match_compile_json() {
    let spec = repo_file("tests/golden/02-block-public-storage/spec.json");
    assert_eq!(
        compile_json_with_options(&spec, &schema_pack(), "", NOW, false, false),
        compile_json(&spec, &schema_pack(), "", NOW, false),
        "balance_aws_scps = false is exactly the legacy compile_json"
    );
    assert_envelope(
        &compile_json_with_options("{", &schema_pack(), "", NOW, false, true),
        "spec_json",
    );
}

#[test]
fn compile_json_with_options_balance_spreads_dense_scps_evenly_across_slots() {
    const SCP_MAX_BYTES: usize = 5_120;
    let first_fit_slots = finos_scp_slots(false);
    let balanced_slots = finos_scp_slots(true);
    let statements = |slots: &[(usize, Vec<String>)]| {
        let mut ids: Vec<String> = slots.iter().flat_map(|(_, ids)| ids.clone()).collect();
        ids.sort();
        ids
    };
    assert_eq!(
        statements(&balanced_slots),
        statements(&first_fit_slots),
        "balancing only redistributes the same SCP statements"
    );
    let first_fit: Vec<usize> = first_fit_slots.iter().map(|(bytes, _)| *bytes).collect();
    let balanced: Vec<usize> = balanced_slots.iter().map(|(bytes, _)| *bytes).collect();

    assert!(
        first_fit.len() >= 2,
        "baseline needs several SCP slots: {first_fit:?}"
    );
    assert_eq!(
        balanced.len(),
        first_fit.len(),
        "balancing never adds slots: {first_fit:?} -> {balanced:?}"
    );

    let spread = |slots: &[usize]| {
        slots.iter().max().copied().unwrap_or(0) - slots.iter().min().copied().unwrap_or(0)
    };
    let first_fit_max = first_fit.iter().max().copied().unwrap_or(0);
    let balanced_max = balanced.iter().max().copied().unwrap_or(0);
    assert!(
        first_fit_max * 10 > SCP_MAX_BYTES * 9,
        "first-fit fills slot 0 past 90%: {first_fit:?}"
    );
    assert!(
        balanced_max * 10 <= SCP_MAX_BYTES * 8,
        "balanced keeps every slot at or below 80%: {balanced:?}"
    );
    assert!(
        spread(&balanced) < spread(&first_fit),
        "balanced slots are more even: {first_fit:?} -> {balanced:?}"
    );
}

#[test]
fn compile_json_returns_fail_closed_diagnostics_and_honours_lockfile_and_clock() {
    let raw = compile_json(
        &repo_file("tests/golden/05-org-edge-cases/spec-audit-rejected.json"),
        &schema_pack(),
        r#"{"schemaVersion":"policy-lock.v1"}"#,
        NOW,
        true,
    );
    let output: CompileOutput =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("CompileOutput ({e}): {raw}"));
    assert!(output.bundle.is_none());
    assert!(
        output
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_PREVENTIVE_ONLY)
    );

    let raw = compile_json(
        &repo_file("tests/golden/02-block-public-storage/spec.json"),
        &schema_pack(),
        "",
        "not-a-timestamp",
        false,
    );
    let output: CompileOutput =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("CompileOutput ({e}): {raw}"));
    assert!(
        output.bundle.is_none(),
        "an invalid clock never yields a bundle"
    );
    assert!(output.diagnostics.iter().any(Diagnostic::is_error));
}

#[test]
fn simulate_json_passes_all_golden_02_vectors() {
    let bundle_json = serde_json::to_string(&compile_golden_02())
        .unwrap_or_else(|e| panic!("encode bundle: {e}"));
    let raw = simulate_json(
        &bundle_json,
        &repo_file("conformance/block_public_storage.json"),
    );
    let report = as_value(&raw);
    assert_eq!(report["control"], Value::from("block_public_storage"));
    assert_eq!(report["total"], Value::from(16));
    assert_eq!(report["passed"], Value::from(16));
    assert_eq!(report["failed"], Value::from(0));
    assert!(
        report["results"][0]["trace"]
            .as_array()
            .is_some_and(|t| !t.is_empty())
    );
}

#[test]
fn validate_bundle_json_returns_diagnostic_array() {
    let bundle_json = repo_file("tests/golden/02-block-public-storage/expected-bundle.json");
    let clean: Vec<Diagnostic> =
        serde_json::from_str(&validate_bundle_json(&bundle_json, &schema_pack()))
            .unwrap_or_else(|e| panic!("Diagnostic[]: {e}"));
    assert!(clean.is_empty(), "{clean:#?}");

    // Corrupt one AWS action so the live-schema gate must report E_SCHEMA_DRIFT.
    let drifted = bundle_json.replacen("s3:PutBucketAcl", "s3:PutBucketAclHallucinated", 1);
    assert_ne!(drifted, bundle_json, "fixture contains s3:PutBucketAcl");
    let diags: Vec<Diagnostic> =
        serde_json::from_str(&validate_bundle_json(&drifted, &schema_pack()))
            .unwrap_or_else(|e| panic!("Diagnostic[]: {e}"));
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT),
        "{diags:#?}"
    );
}

#[test]
fn emit_terraform_json_emits_valid_per_cloud_tf_json_for_golden_02() {
    let bundle_json = serde_json::to_string(&compile_golden_02())
        .unwrap_or_else(|e| panic!("encode bundle: {e}"));
    let raw = emit_terraform_json(&bundle_json);
    let envelope = as_value(&raw);
    assert!(envelope.get("error").is_none(), "{raw}");

    for (key, resource_type) in [
        ("awsTfJson", "aws_organizations_policy"),
        ("azureTfJson", "azurerm_management_group_policy_assignment"),
        ("gcpTfJson", "google_org_policy_policy"),
    ] {
        let tf_json = envelope[key].as_str().unwrap_or_else(|| {
            panic!("golden 02 touches every cloud, so `{key}` is non-null: {raw}")
        });
        let tf = as_value(tf_json);
        assert!(
            tf["resource"][resource_type]
                .as_object()
                .is_some_and(|r| !r.is_empty()),
            "`{key}` declares `{resource_type}` resources: {tf_json}"
        );
    }

    assert_eq!(
        emit_terraform_json(&bundle_json),
        raw,
        "Terraform emission is deterministic"
    );
}

#[test]
fn malformed_json_yields_error_envelopes_not_panics() {
    let pack = schema_pack();
    let spec = repo_file("tests/golden/02-block-public-storage/spec.json");
    let bundle = repo_file("tests/golden/02-block-public-storage/expected-bundle.json");
    let suite = repo_file("conformance/block_public_storage.json");

    assert_envelope(&compile_json("{", &pack, "", NOW, false), "spec_json");
    assert_envelope(
        &compile_json(r#"{"schemaVersion":1}"#, &pack, "", NOW, false),
        "spec_json",
    );
    assert_envelope(
        &compile_json(&spec, "[]", "", NOW, false),
        "schema_pack_json",
    );
    assert_envelope(
        &compile_json(&spec, &pack, "nope", NOW, false),
        "lockfile_json",
    );
    assert_envelope(&simulate_json("", &suite), "bundle_json");
    assert_envelope(&simulate_json(&bundle, "{\"vectors\":0}"), "suite_json");
    assert_envelope(&validate_bundle_json("null", &pack), "bundle_json");
    assert_envelope(&validate_bundle_json(&bundle, "\u{0}"), "schema_pack_json");
    assert_envelope(&emit_terraform_json("{"), "bundle_json");
    assert_envelope(&emit_terraform_json(&suite), "bundle_json");
}

#[test]
fn versions_json_reports_contract_versions() {
    let versions = as_value(&versions_json());
    assert_eq!(
        versions["policySpec"],
        Value::from(poly_ir::POLICY_SPEC_VERSION)
    );
    assert_eq!(
        versions["policyBundle"],
        Value::from(poly_ir::POLICY_BUNDLE_VERSION)
    );
    assert_eq!(
        versions["schemaPack"],
        Value::from(poly_ir::SCHEMA_PACK_VERSION)
    );
    assert_eq!(versions["poly"], Value::from(env!("CARGO_PKG_VERSION")));
}

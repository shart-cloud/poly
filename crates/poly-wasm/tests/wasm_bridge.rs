//! Native tests of the `wasm-bindgen` exports: the bridge must round-trip the real
//! compiler + simulators and turn every malformed input into a JSON error envelope.

use std::path::{Path, PathBuf};

use poly_core::drift::LiveOrgSnapshot;
use poly_ir::{AwsPolicyType, CompileOutput, Diagnostic, DiagnosticCode, PolicyBundle};
use poly_wasm::{
    check_json, compile_json, compile_json_with_options, diff_json, drift_json,
    emit_terraform_json, explain_json, import_aws_json, import_azure_json, import_gcp_json,
    report_json, simulate_json, validate_bundle_json, versions_json,
};
use serde_json::{Value, json};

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

// ---------------------------------------------------------------------------
// v0.11-01: browser workbench exports
// ---------------------------------------------------------------------------

fn to_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|e| panic!("encode: {e}"))
}

/// Parse a successful workbench result and assert its rendered `text` / `markdown` fields.
fn workbench_ok(raw: &str, payload_key: &str) -> Value {
    let value = as_value(raw);
    assert!(value.get("error").is_none(), "{raw}");
    assert!(
        value[payload_key].is_object(),
        "`{payload_key}` missing: {raw}"
    );
    for key in ["text", "markdown"] {
        assert!(
            value[key].as_str().is_some_and(|s| !s.is_empty()),
            "`{key}` missing: {raw}"
        );
    }
    value
}

/// Golden 02 bundle with every AWS SCP/RCP (and attachment) stripped: AWS deny vectors open up.
fn golden_02_without_aws_guardrails() -> String {
    let mut bundle = as_value(&to_json(&compile_golden_02()));
    for key in ["scps", "rcps", "attachments"] {
        bundle["aws"][key] = json!([]);
    }
    bundle.to_string()
}

#[test]
fn diff_json_reports_structural_changes_without_suites() {
    let old = to_json(&compile_golden_02());
    let same = workbench_ok(&diff_json(&old, &old, ""), "diff");
    assert_eq!(same["diff"]["hasChanges"], Value::from(false), "{same}");
    assert_eq!(same["diff"]["behaviorFlips"], json!([]), "{same}");

    let new = golden_02_without_aws_guardrails();
    let changed = workbench_ok(&diff_json(&old, &new, "  "), "diff");
    assert_eq!(
        changed["diff"]["hasChanges"],
        Value::from(true),
        "{changed}"
    );
    assert_eq!(
        changed["diff"]["behaviorFlips"],
        json!([]),
        "no suites means no behavioral comparison"
    );
    assert!(
        changed["markdown"]
            .as_str()
            .is_some_and(|m| m.starts_with("## Poly policy diff")),
        "{changed}"
    );
}

#[test]
fn diff_json_attaches_behavior_flips_from_single_suite_or_suite_array() {
    let old = to_json(&compile_golden_02());
    let new = golden_02_without_aws_guardrails();
    let suite = repo_file("conformance/block_public_storage.json");

    let single = workbench_ok(&diff_json(&old, &new, &suite), "diff");
    let flips = single["diff"]["behaviorFlips"]
        .as_array()
        .unwrap_or_else(|| panic!("behaviorFlips array: {single}"));
    assert!(!flips.is_empty(), "stripping AWS guardrails flips vectors");
    assert!(
        flips.iter().all(|f| f["cloud"] == "aws"
            && f["suite"] == "block_public_storage"
            && f["oldDecision"] == "deny"
            && f["newDecision"] == "allow"),
        "{flips:#?}"
    );
    assert!(
        flips
            .iter()
            .any(|f| f["vectorId"] == "aws-deny-public-read-acl" && f["regression"] == true),
        "{flips:#?}"
    );

    // An array of suites is accepted too; an irrelevant extra suite adds no flips.
    let suites = format!(
        "[{suite},{}]",
        repo_file("conformance/restrict_regions.json")
    );
    let many = workbench_ok(&diff_json(&old, &new, &suites), "diff");
    assert_eq!(
        many["diff"]["behaviorFlips"],
        single["diff"]["behaviorFlips"]
    );

    // No change, no flips: the same bundle against the suite.
    let none = workbench_ok(&diff_json(&old, &old, &suite), "diff");
    assert_eq!(none["diff"]["behaviorFlips"], json!([]));
}

#[test]
fn check_json_flags_high_scp_budgets_on_unbalanced_finos_ccc_only() {
    let spec = repo_file("tests/v02-controls/spec-finos-ccc-baseline.json");
    let bundle_for = |balance: bool| {
        let raw = compile_json_with_options(&spec, &schema_pack(), "", NOW, false, balance);
        let output: CompileOutput =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("CompileOutput ({e}): {raw}"));
        to_json(
            &output
                .bundle
                .unwrap_or_else(|| panic!("FINOS CCC compiles to a bundle")),
        )
    };
    let high_budgets = |report: &Value| -> usize {
        report["report"]["awsBudgets"]
            .as_array()
            .unwrap_or_else(|| panic!("awsBudgets: {report}"))
            .iter()
            .filter(|b| b["status"] != "healthy")
            .count()
    };

    let unbalanced = workbench_ok(
        &check_json(&spec, &bundle_for(false), &schema_pack(), NOW, 30, 85),
        "report",
    );
    assert_eq!(unbalanced["report"]["nowUtc"], Value::from(NOW));
    assert_eq!(unbalanced["report"]["warnBudgetPct"], Value::from(85));
    assert!(high_budgets(&unbalanced) >= 1, "{unbalanced}");
    assert_eq!(unbalanced["report"]["hasWarnings"], Value::from(true));

    let balanced = workbench_ok(
        &check_json(&spec, &bundle_for(true), &schema_pack(), NOW, 30, 85),
        "report",
    );
    assert_eq!(high_budgets(&balanced), 0, "{balanced}");
    assert!(
        balanced["report"]["awsBudgets"]
            .as_array()
            .is_some_and(|b| !b.is_empty())
    );

    // Bundle is optional: without one there is no budget section.
    let spec_only = workbench_ok(
        &check_json(&spec, "", &schema_pack(), NOW, 30, 85),
        "report",
    );
    assert_eq!(spec_only["report"]["awsBudgets"], json!([]));
}

#[test]
fn drift_json_reports_in_sync_and_tampered_snapshots() {
    let bundle = compile_golden_02();
    let bundle_json = to_json(&bundle);
    let snapshot = LiveOrgSnapshot::from_bundle(&bundle);

    let in_sync = workbench_ok(
        &drift_json(&bundle_json, &to_json(&snapshot), true),
        "report",
    );
    assert_eq!(
        in_sync["report"]["hasDrift"],
        Value::from(false),
        "{in_sync}"
    );
    assert_eq!(in_sync["report"]["findings"], json!([]));

    let mut tampered = snapshot.clone();
    let removed = tampered.aws.policies.remove(0);
    let drifted = workbench_ok(
        &drift_json(&bundle_json, &to_json(&tampered), true),
        "report",
    );
    assert_eq!(
        drifted["report"]["hasDrift"],
        Value::from(true),
        "{drifted}"
    );
    assert!(
        drifted["report"]["findings"].as_array().is_some_and(|f| f
            .iter()
            .any(|f| f["kind"] == "missing_in_cloud" && f["name"] == removed.name.as_str())),
        "{drifted}"
    );

    // An unmanaged policy is reported only when `include_unmanaged` is set.
    let mut shadow = snapshot.clone();
    let mut extra = removed.clone();
    extra.name = "shadow-scp".to_owned();
    shadow.aws.policies.push(extra);
    let with = workbench_ok(&drift_json(&bundle_json, &to_json(&shadow), true), "report");
    let without = workbench_ok(
        &drift_json(&bundle_json, &to_json(&shadow), false),
        "report",
    );
    assert_eq!(with["report"]["hasDrift"], Value::from(true), "{with}");
    assert_eq!(
        without["report"]["hasDrift"],
        Value::from(false),
        "{without}"
    );

    let mut wrong_version = as_value(&to_json(&snapshot));
    wrong_version["schemaVersion"] = Value::from("live-snapshot.v0");
    let envelope = as_value(&drift_json(&bundle_json, &wrong_version.to_string(), true));
    assert_eq!(
        envelope["error"]["kind"], "unsupported_version",
        "{envelope}"
    );
    assert_eq!(envelope["error"]["argument"], "snapshot_json", "{envelope}");
}

fn assert_generated_ts(value: &Value) {
    let ts = value["report"]["generatedTs"]
        .as_str()
        .unwrap_or_else(|| panic!("generatedTs: {value}"));
    assert!(ts.contains("@poly/dsl"), "{ts}");
    assert!(ts.contains("definePolicySet"), "{ts}");
}

#[test]
fn import_aws_json_lifts_region_scp_into_generated_ts() {
    let document = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyOutsideRegions",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["us-east-1", "eu-west-1"] } }
        }]
    })
    .to_string();
    for pack in [schema_pack(), String::new()] {
        let value = workbench_ok(
            &import_aws_json("regions.json", &document, false, &pack),
            "report",
        );
        assert_generated_ts(&value);
        assert!(
            value["report"]["generatedTs"]
                .as_str()
                .is_some_and(|ts| ts.contains("controls.restrictRegions(")),
            "{value}"
        );
        assert_eq!(
            value["report"]["documents"][0]["name"], "regions.json",
            "{value}"
        );
    }
    let rcp = workbench_ok(&import_aws_json("rcp.json", &document, true, ""), "report");
    assert_generated_ts(&rcp);
}

#[test]
fn import_azure_json_lifts_allowed_locations_into_generated_ts() {
    let scope = "/providers/Microsoft.Management/managementGroups/corp";
    let document = json!({
        "name": "allowed-locations",
        "displayName": "allowed-locations",
        "type": "Microsoft.Authorization/policyAssignments",
        "id": format!("{scope}/providers/Microsoft.Authorization/policyAssignments/allowed-locations"),
        "scope": scope,
        "policyDefinitionId": format!(
            "/providers/Microsoft.Authorization/policyDefinitions/{}",
            poly_core::import_azure::GUID_ALLOWED_LOCATIONS
        ),
        "enforcementMode": "Default",
        "parameters": { "listOfAllowedLocations": { "value": ["eastus", "West US 2"] } },
    })
    .to_string();
    let value = workbench_ok(
        &import_azure_json("assignments.json", &document, &schema_pack()),
        "report",
    );
    assert_generated_ts(&value);
    assert!(
        value["report"]["generatedTs"]
            .as_str()
            .is_some_and(|ts| ts.contains("controls.restrictRegions(")),
        "{value}"
    );
    assert!(
        value["markdown"]
            .as_str()
            .is_some_and(|m| m.starts_with("# Poly Azure import report"))
    );
}

#[test]
fn import_gcp_json_lifts_managed_constraints_into_generated_ts() {
    let org = "organizations/123456789012";
    let document = json!([
        {
            "name": format!("{org}/policies/gcp.resourceLocations"),
            "spec": { "rules": [{ "values": { "allowedValues": ["in:us-east1-locations"] } }] },
        },
        {
            "name": format!("{org}/policies/storage.publicAccessPrevention"),
            "spec": { "rules": [{ "enforce": true }] },
        },
    ])
    .to_string();
    let value = workbench_ok(
        &import_gcp_json("org-policies.json", &document, &schema_pack()),
        "report",
    );
    assert_generated_ts(&value);
    assert!(
        value["report"]["policies"]
            .as_array()
            .is_some_and(|p| p.len() >= 2),
        "{value}"
    );
    assert!(
        value["markdown"]
            .as_str()
            .is_some_and(|m| m.starts_with("# Poly GCP import report"))
    );
}

#[test]
fn explain_json_traces_golden_02_vectors() {
    let bundle_json = to_json(&compile_golden_02());
    let suite = as_value(&repo_file("conformance/block_public_storage.json"));
    let vectors = suite["vectors"]
        .as_array()
        .unwrap_or_else(|| panic!("suite vectors"));
    assert_eq!(vectors.len(), 16);
    for vector in vectors {
        let value = workbench_ok(
            &explain_json(&bundle_json, &vector.to_string()),
            "explanation",
        );
        let exp = &value["explanation"];
        assert_eq!(exp["vectorId"], vector["id"], "{value}");
        assert_eq!(exp["decision"], vector["expected"], "{value}");
        assert_eq!(exp["passed"], Value::from(true), "{value}");
        assert!(
            exp["steps"].as_array().is_some_and(|s| !s.is_empty()),
            "{value}"
        );
    }

    let deny = vectors
        .iter()
        .find(|v| v["id"] == "aws-deny-public-read-acl")
        .unwrap_or_else(|| panic!("golden 02 deny vector"));
    let value = workbench_ok(
        &explain_json(&bundle_json, &deny.to_string()),
        "explanation",
    );
    assert!(
        value["explanation"]["matchedArtifacts"]
            .as_array()
            .is_some_and(|m| !m.is_empty()),
        "{value}"
    );
    assert!(
        value["text"]
            .as_str()
            .is_some_and(|t| t.starts_with("Vector: aws-deny-public-read-acl")),
        "{value}"
    );
}

#[test]
fn report_json_renders_evidence_markdown_csv_oscal_and_sarif() {
    let spec = repo_file("tests/golden/02-block-public-storage/spec.json");
    let compile_output = compile_json(&spec, &schema_pack(), "", NOW, false);
    let bundle_json = to_json(&compile_golden_02());
    let suite_report = simulate_json(
        &bundle_json,
        &repo_file("conformance/block_public_storage.json"),
    );

    let single = as_value(&report_json(&spec, &compile_output, &suite_report));
    let many = as_value(&report_json(
        &spec,
        &compile_output,
        &format!("[{suite_report}]"),
    ));
    assert_eq!(single, many, "one suite or an array of suites");
    assert!(single.get("error").is_none(), "{single}");

    let evidence = &single["evidence"];
    assert_eq!(
        evidence["schemaVersion"],
        Value::from(poly_core::report::EVIDENCE_REPORT_VERSION)
    );
    assert_eq!(evidence["generatedAtUtc"], Value::from(NOW));
    assert!(
        evidence["frameworks"]
            .as_array()
            .is_some_and(|f| !f.is_empty()),
        "{evidence}"
    );

    let markdown = single["markdown"].as_str().unwrap_or_default();
    assert!(
        markdown.starts_with("# Compliance Evidence Report"),
        "{markdown}"
    );

    let csv = single["csv"].as_str().unwrap_or_default();
    let header = csv.split("\r\n").next().unwrap_or_default();
    assert_eq!(header, poly_core::report::EVIDENCE_CSV_HEADER);
    assert!(
        csv.split("\r\n").filter(|l| !l.is_empty()).count() > 1,
        "{csv}"
    );
    assert!(
        csv.contains(",16,16"),
        "block_public_storage conformance 16/16 lands in the CSV: {csv}"
    );

    let oscal = as_value(single["oscalJson"].as_str().unwrap_or_default());
    assert_eq!(
        oscal["assessment-results"]["metadata"]["oscal-version"],
        Value::from("1.1.2"),
        "{oscal}"
    );

    let sarif = as_value(single["sarifJson"].as_str().unwrap_or_default());
    assert_eq!(sarif["version"], Value::from("2.1.0"), "{sarif}");
    assert!(
        sarif["runs"].as_array().is_some_and(|r| r.len() == 1),
        "{sarif}"
    );

    // Suites are optional: no proofs, but the report still renders.
    let no_suites = as_value(&report_json(&spec, &compile_output, ""));
    assert!(no_suites.get("error").is_none(), "{no_suites}");
    assert_ne!(no_suites["csv"], single["csv"]);
}

#[test]
fn workbench_exports_yield_error_envelopes_on_malformed_json() {
    let pack = schema_pack();
    let spec = repo_file("tests/golden/02-block-public-storage/spec.json");
    let bundle = repo_file("tests/golden/02-block-public-storage/expected-bundle.json");
    let suite = repo_file("conformance/block_public_storage.json");
    let compile_output = compile_json(&spec, &pack, "", NOW, false);
    let snapshot = to_json(&LiveOrgSnapshot::default());

    assert_envelope(&diff_json("{", &bundle, ""), "old_bundle_json");
    assert_envelope(&diff_json(&bundle, "", ""), "new_bundle_json");
    assert_envelope(&diff_json(&bundle, &bundle, "{"), "suites_json");
    assert_envelope(&diff_json(&bundle, &bundle, "[{}]"), "suites_json");

    assert_envelope(&check_json("{", &bundle, &pack, NOW, 30, 85), "spec_json");
    assert_envelope(
        &check_json(&spec, "nope", &pack, NOW, 30, 85),
        "bundle_json",
    );
    assert_envelope(
        &check_json(&spec, &bundle, "[]", NOW, 30, 85),
        "schema_pack_json",
    );

    assert_envelope(&drift_json(&suite, &snapshot, true), "bundle_json");
    assert_envelope(&drift_json(&bundle, "{", true), "snapshot_json");
    assert_envelope(
        &drift_json(&bundle, r#"{"aws":{"unknownField":1}}"#, true),
        "snapshot_json",
    );

    assert_envelope(
        &import_aws_json("x.json", "{ \"Statement\": [", false, ""),
        "document_json",
    );
    assert_envelope(
        &import_aws_json("x.json", "{}", false, "{"),
        "schema_pack_json",
    );
    assert_envelope(&import_azure_json("x.json", "", ""), "document_json");
    assert_envelope(
        &import_azure_json("x.json", "{}", "[1]"),
        "schema_pack_json",
    );
    assert_envelope(&import_gcp_json("x.json", "[", ""), "document_json");
    assert_envelope(&import_gcp_json("x.json", "{}", "null"), "schema_pack_json");

    assert_envelope(&explain_json("{", &suite), "bundle_json");
    assert_envelope(&explain_json(&bundle, &suite), "vector_json");

    assert_envelope(&report_json("{", &compile_output, ""), "spec_json");
    assert_envelope(&report_json(&spec, &bundle, ""), "compile_output_json");
    assert_envelope(&report_json(&spec, &compile_output, "[1]"), "suites_json");
}

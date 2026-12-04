//! Pass 6 schema gate: real CEL parsing + static validation for GCP custom constraints and Org
//! Policy rule conditions, and per-service AWS condition key validation (v0.4-01).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use poly_core::{CompileOptions, compile, validate_bundle_against_schemas};
use poly_ir::{
    AwsPolicyDoc, AwsPolicyType, Diagnostic, DiagnosticCode, GcpCustomConstraint, Lockfile,
    PolicyBundle, PolicySpec, SchemaPack,
};

const NOW: &str = "2026-12-02T00:00:00Z";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json<T: serde::de::DeserializeOwned>(path: &PathBuf) -> T {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn schema_pack() -> SchemaPack {
    load_json(&repo_root().join("schemas/snapshots/schema-pack.v1.json"))
}

/// Golden 04 carries a GCP custom constraint, an org policy, and AWS SCPs.
fn base_bundle() -> PolicyBundle {
    load_json(&repo_root().join("tests/golden/04-require-cmk-encryption/expected-bundle.json"))
}

fn gate(bundle: &PolicyBundle) -> Vec<Diagnostic> {
    validate_bundle_against_schemas(bundle, &schema_pack())
}

fn assert_passes(bundle: &PolicyBundle, label: &str) {
    let diags = gate(bundle);
    assert!(
        diags.is_empty(),
        "{label}: expected no drift, got {diags:#?}"
    );
}

fn assert_drift(bundle: &PolicyBundle, label: &str, needle: &str) {
    let diags = gate(bundle);
    assert!(
        !diags.is_empty()
            && diags
                .iter()
                .all(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
            && diags.iter().any(|d| d.message.contains(needle)),
        "{label}: expected E_SCHEMA_DRIFT mentioning `{needle}`, got {diags:#?}"
    );
}

fn with_custom_constraint(resource_type: &str, cel: &str) -> PolicyBundle {
    let mut bundle = base_bundle();
    let cc: &mut GcpCustomConstraint = &mut bundle.gcp.custom_constraints[0];
    cc.resource_types = vec![resource_type.to_owned()];
    cc.condition_cel = cel.to_owned();
    bundle
}

fn with_rule_condition(cel: &str) -> PolicyBundle {
    let mut bundle = base_bundle();
    bundle.gcp.org_policies[0].rules[0].condition_cel = Some(cel.to_owned());
    bundle
}

fn with_aws_doc(policy_type: AwsPolicyType, statement: serde_json::Value) -> PolicyBundle {
    let mut bundle = base_bundle();
    let document_json = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [statement],
    })
    .to_string();
    let doc = AwsPolicyDoc {
        logical_id: "test_doc".to_owned(),
        name: "test-doc".to_owned(),
        description: "test".to_owned(),
        policy_type,
        byte_len: document_json.len(),
        document_json,
        source_policy_ids: vec!["test".to_owned()],
        statement_ids: vec!["Test".to_owned()],
    };
    if policy_type == AwsPolicyType::ResourceControlPolicy {
        bundle.aws.rcps.push(doc);
    } else {
        bundle.aws.scps.push(doc);
    }
    bundle
}

// ---------------------------------------------------------------------------
// Regression: everything Poly emits passes the stricter gate.
// ---------------------------------------------------------------------------

#[test]
fn golden_bundles_and_compiled_golden_specs_have_no_schema_drift() {
    let pack = schema_pack();
    let golden = repo_root().join("tests/golden");
    let mut specs = 0;
    for dir in fs::read_dir(&golden).unwrap().flatten() {
        for file in fs::read_dir(dir.path()).unwrap().flatten() {
            let path = file.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name == "expected-bundle.json" {
                let bundle: PolicyBundle = load_json(&path);
                let diags = validate_bundle_against_schemas(&bundle, &pack);
                assert!(diags.is_empty(), "{}: {diags:#?}", path.display());
            } else if name.starts_with("spec") && name.ends_with(".json") {
                specs += 1;
                let spec: PolicySpec = load_json(&path);
                let out = compile(
                    &spec,
                    &pack,
                    &Lockfile::default(),
                    NOW,
                    &CompileOptions::default(),
                );
                let drift: Vec<_> = out
                    .diagnostics
                    .iter()
                    .filter(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
                    .collect();
                assert!(drift.is_empty(), "{}: {drift:#?}", path.display());
            }
        }
    }
    assert!(specs >= 5, "expected golden specs, found {specs}");
}

#[test]
fn valid_cel_passes_for_every_gcp_custom_resource_type() {
    for (resource_type, cel) in [
        // Poly's built-in templates (lowering/gcp.rs).
        (
            "storage.googleapis.com/Bucket",
            "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == ''",
        ),
        (
            "sqladmin.googleapis.com/Instance",
            "!has(resource.diskEncryptionConfiguration.kmsKeyName) || resource.diskEncryptionConfiguration.kmsKeyName == ''",
        ),
        (
            "logging.googleapis.com/LogSink",
            "resource.disabled == true || resource.name.startsWith('org-audit-') || resource.name.contains('/sinks/org-audit-')",
        ),
        (
            "sqladmin.googleapis.com/Instance",
            "!has(resource.settings.ipConfiguration.requireSsl) || resource.settings.ipConfiguration.requireSsl == false",
        ),
        // Hand-written `gcp_cel` escape hatches.
        (
            "sqladmin.googleapis.com/Instance",
            "resource.settings.ipConfiguration.ipv4Enabled == true && resource.settings.userLabels['env'] == 'prod'",
        ),
        (
            "storage.googleapis.com/Bucket",
            "resource.iamConfiguration.uniformBucketLevelAccess.enabled == false || resource.iamConfiguration.publicAccessPrevention != 'enforced'",
        ),
        (
            "storage.googleapis.com/Bucket",
            "!(resource.location in ['US-EAST1', 'EU']) && has(resource.labels.owner) && resource.name.matches('^prod-')",
        ),
        (
            "container.googleapis.com/Cluster",
            "resource.databaseEncryption.state != 'ENCRYPTED' || size(resource.databaseEncryption.keyName) == 0",
        ),
        (
            "container.googleapis.com/Cluster",
            "resource.resourceLabels.exists(k, k.startsWith('team-')) && resource.name.endsWith('-gke')",
        ),
        (
            "logging.googleapis.com/LogSink",
            "resource.destination.startsWith('storage.googleapis.com/') && resource.filter.contains('severity')",
        ),
    ] {
        assert_passes(
            &with_custom_constraint(resource_type, cel),
            &format!("{resource_type}: {cel}"),
        );
    }
}

// ---------------------------------------------------------------------------
// GCP custom constraint rejections.
// ---------------------------------------------------------------------------

#[test]
fn malformed_custom_constraint_cel_is_schema_drift() {
    for cel in [
        "resource.name == == 'x'",
        "resource.name == 'unterminated",
        "resource.name == 'x' &&",
        "resource.name.startsWith('a',)",
        "resource.name == 'bad \\q escape'",
        "(resource.name == 'x'",
        "",
    ] {
        assert_drift(
            &with_custom_constraint("storage.googleapis.com/Bucket", cel),
            cel,
            "invalid CEL syntax",
        );
    }
}

#[test]
fn unknown_root_identifier_is_schema_drift() {
    assert_drift(
        &with_custom_constraint(
            "storage.googleapis.com/Bucket",
            "unknownVar.enabled == true",
        ),
        "unknown root",
        "undeclared reference `unknownVar`",
    );
    // `request` is only bound in Org Policy rule conditions, not in custom constraints.
    assert_drift(
        &with_custom_constraint(
            "storage.googleapis.com/Bucket",
            "request.time < timestamp('2027-01-01T00:00:00Z')",
        ),
        "request in custom constraint",
        "undeclared reference `request`",
    );
}

#[test]
fn unknown_method_or_function_is_schema_drift() {
    assert_drift(
        &with_custom_constraint(
            "storage.googleapis.com/Bucket",
            "resource.name.hallucinatedMethod('x')",
        ),
        "unknown method",
        "unknown CEL method `.hallucinatedMethod()`",
    );
    assert_drift(
        &with_custom_constraint("storage.googleapis.com/Bucket", "isPublic(resource.name)"),
        "unknown function",
        "unknown CEL function `isPublic()`",
    );
    assert_drift(
        &with_custom_constraint(
            "storage.googleapis.com/Bucket",
            "has(resource.name, resource.location)",
        ),
        "has arity",
        "`has` expects 1 argument(s), got 2",
    );
}

#[test]
fn static_type_mismatch_is_schema_drift() {
    for (cel, needle) in [
        (
            "resource.name.startsWith(123)",
            "`.startsWith()` argument expects string, got int",
        ),
        (
            "resource.name.endsWith(true)",
            "`.endsWith()` argument expects string, got bool",
        ),
        ("resource.name == 'x' && 1", "`&&` expects bool, got int"),
        (
            "(resource.name == 'x') > 1",
            "no `>` overload for bool and int",
        ),
        ("'not a bool'", "condition must evaluate to bool"),
    ] {
        assert_drift(
            &with_custom_constraint("storage.googleapis.com/Bucket", cel),
            cel,
            needle,
        );
    }
}

#[test]
fn unknown_custom_resource_field_is_schema_drift() {
    for (resource_type, cel, path) in [
        (
            "storage.googleapis.com/Bucket",
            "resource.iamConfiguration.nonExistentField == true",
            "resource.iamConfiguration.nonExistentField",
        ),
        (
            "storage.googleapis.com/Bucket",
            "has(resource.softDeletePolicy.retentionDurationSeconds)",
            "resource.softDeletePolicy.retentionDurationSeconds",
        ),
        (
            "logging.googleapis.com/LogSink",
            "resource.writerIdentity.startsWith('serviceAccount:')",
            "resource.writerIdentity",
        ),
    ] {
        assert_drift(
            &with_custom_constraint(resource_type, cel),
            cel,
            &format!("references unknown field path `{path}`"),
        );
    }
}

// ---------------------------------------------------------------------------
// GCP Org Policy rule conditions.
// ---------------------------------------------------------------------------

#[test]
fn valid_org_policy_rule_conditions_pass() {
    for cel in [
        "resource.matchTag('123456/env', 'prod')",
        "resource.matchTagId('tagKeys/123', 'tagValues/456') || !resource.hasTagKey('123456/env')",
        "request.time < timestamp('2027-06-01T00:00:00Z')",
    ] {
        assert_passes(&with_rule_condition(cel), cel);
    }
}

#[test]
fn invalid_org_policy_rule_conditions_are_schema_drift() {
    for (cel, needle) in [
        ("resource.matchTag(", "syntax error"),
        (
            "resource.matchTag('123456/env')",
            "`matchTag` expects 2 argument(s), got 1",
        ),
        (
            "resource.matchTag('123456/env', 7)",
            "argument expects string, got int",
        ),
        ("principal.email == 'x'", "undeclared reference `principal`"),
        (
            "request.time < timestamp('next week')",
            "is not an RFC 3339 timestamp",
        ),
    ] {
        assert_drift(&with_rule_condition(cel), cel, needle);
    }
}

// ---------------------------------------------------------------------------
// AWS per-service condition keys.
// ---------------------------------------------------------------------------

fn deny(action: serde_json::Value, condition: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "Sid": "Test",
        "Effect": "Deny",
        "Action": action,
        "Resource": "*",
        "Condition": condition,
    })
}

#[test]
fn service_mismatched_aws_condition_keys_are_schema_drift() {
    for (action, key) in [
        ("rds:CreateDBInstance", "s3:x-amz-acl"),
        ("rds:CreateDBInstance", "ec2:Region"),
        ("s3:PutObject", "kms:ViaService"),
    ] {
        let bundle = with_aws_doc(
            AwsPolicyType::ServiceControlPolicy,
            deny(
                serde_json::json!([action]),
                serde_json::json!({ "StringEquals": { key: "x" } }),
            ),
        );
        assert_drift(
            &bundle,
            &format!("{action} + {key}"),
            &format!("uses condition key `{key}`"),
        );
    }
    // RCPs check the statement's RCP-supported services only.
    let bundle = with_aws_doc(
        AwsPolicyType::ResourceControlPolicy,
        serde_json::json!({
            "Sid": "Test", "Effect": "Deny", "Principal": "*",
            "Action": ["kms:Decrypt"], "Resource": "*",
            "Condition": { "StringEquals": { "s3:x-amz-acl": "public-read" } },
        }),
    );
    assert_drift(
        &bundle,
        "rcp kms + s3 key",
        "uses condition key `s3:x-amz-acl`",
    );
}

#[test]
fn service_matched_global_and_unrestricted_aws_condition_keys_pass() {
    let cases = [
        (
            serde_json::json!(["rds:CreateDBInstance"]),
            "rds:StorageEncrypted",
        ),
        (serde_json::json!("s3:PutObject"), "s3:x-amz-acl"),
        (
            serde_json::json!(["rds:CreateDBInstance", "s3:PutObject"]),
            "s3:x-amz-acl",
        ),
        (serde_json::json!(["ec2:RunInstances"]), "ec2:InstanceType"),
        (
            serde_json::json!(["ec2:RunInstances"]),
            "aws:RequestTag/owner",
        ),
        (
            serde_json::json!(["rds:CreateDBInstance"]),
            "aws:RequestedRegion",
        ),
        (
            serde_json::json!(["sts:AssumeRoleWithWebIdentity"]),
            "token.actions.githubusercontent.com:repository",
        ),
        (serde_json::json!("*"), "s3:x-amz-acl"),
    ];
    for (action, key) in cases {
        let bundle = with_aws_doc(
            AwsPolicyType::ServiceControlPolicy,
            deny(
                action.clone(),
                serde_json::json!({ "StringEquals": { key: "x" } }),
            ),
        );
        assert_passes(&bundle, &format!("{action} + {key}"));
    }
    // `NotAction` statements apply to every service, so any catalog key is allowed.
    let bundle = with_aws_doc(
        AwsPolicyType::ServiceControlPolicy,
        serde_json::json!({
            "Sid": "Test", "Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*",
            "Condition": { "StringEquals": { "ec2:Region": "us-east-1" } },
        }),
    );
    assert_passes(&bundle, "NotAction");
}

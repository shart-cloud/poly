//! Layer-2 behavioral oracle: executes every `conformance/*.json` vector against the
//! Golden 5 `expected-bundle.json` artifacts, plus edge-case tests for traces and
//! fail-closed behavior.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use polyscript_ir::{
    AzureEnforcementMode, ConformanceSuite, ConformanceVector, ExpectedDecision, GcpOrgPolicy,
    GcpOrgPolicyRule, PolicyBundle,
};
use polyscript_sim::{SimResult, evaluate_suite, evaluate_vector};

/// `(conformance suite, golden bundle directory)` pairs.
const PAIRS: [(&str, &str); 5] = [
    ("restrict_regions", "01-restrict-regions"),
    ("block_public_storage", "02-block-public-storage"),
    ("require_tags_on_create", "03-require-tags-on-create"),
    ("require_cmk_encryption", "04-require-cmk-encryption"),
    ("protect_audit_logging", "05-org-edge-cases"),
];

const TOTAL_VECTORS: usize = 64;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn golden(dir: &str) -> PolicyBundle {
    load_json(&format!("tests/golden/{dir}/expected-bundle.json"))
}

fn suite(control: &str) -> ConformanceSuite {
    load_json(&format!("conformance/{control}.json"))
}

fn vector(value: Value) -> ConformanceVector {
    serde_json::from_value(value).expect("valid conformance vector")
}

fn aws_vector(
    path: &[&str],
    principal: &str,
    action: &str,
    context: Value,
    now: &str,
) -> ConformanceVector {
    vector(json!({
        "id": "edge", "description": "edge case", "cloud": "aws",
        "targetPath": path, "nowUtc": now, "expected": "deny",
        "input": {"kind": "aws_api_call", "principalArn": principal, "action": action,
                  "resource": "*", "context": context}
    }))
}

fn azure_vector(
    path: &[&str],
    resource_type: &str,
    properties: Value,
    now: &str,
) -> ConformanceVector {
    vector(json!({
        "id": "edge", "description": "edge case", "cloud": "azure",
        "targetPath": path, "nowUtc": now, "expected": "deny",
        "input": {"kind": "azure_arm_resource", "resourceType": resource_type,
                  "location": "eastus", "properties": properties, "tags": {}}
    }))
}

fn gcp_vector(
    path: &[&str],
    resource_type: &str,
    method: &str,
    resource: Value,
) -> ConformanceVector {
    vector(json!({
        "id": "edge", "description": "edge case", "cloud": "gcp",
        "targetPath": path, "nowUtc": "2026-12-02T00:00:00Z", "expected": "deny",
        "input": {"kind": "gcp_resource_op", "resourceType": resource_type, "method": method,
                  "location": "us-east1", "resource": resource}
    }))
}

fn trace_contains(result: &SimResult, needle: &str) -> bool {
    result.trace.iter().any(|line| line.contains(needle))
}

// ---------------------------------------------------------------------------
// Golden oracle
// ---------------------------------------------------------------------------

#[test]
fn golden_bundles_satisfy_all_62_conformance_vectors() {
    let mut total = 0;
    let mut passed = 0;
    let mut failures = String::new();

    for (control, dir) in PAIRS {
        let report = evaluate_suite(&golden(dir), &suite(control));
        assert!(report.errors.is_empty(), "{control}: {:?}", report.errors);
        assert_eq!(report.control, control);
        total += report.total;
        passed += report.passed;
        for failure in report.failures() {
            failures.push_str(&failure.failure_report());
        }
    }

    assert!(
        failures.is_empty(),
        "conformance failures ({passed}/{total} passed):\n{failures}"
    );
    assert_eq!(total, TOTAL_VECTORS, "conformance vector count changed");
    assert_eq!(passed, TOTAL_VECTORS);
}

#[test]
fn every_golden_bundle_cloud_is_exercised_by_a_vector() {
    for (control, dir) in PAIRS {
        let report = evaluate_suite(&golden(dir), &suite(control));
        let clouds: BTreeSet<&str> = report.results.iter().map(|r| r.cloud.as_str()).collect();
        let bundle = golden(dir);
        if !bundle.aws.scps.is_empty() {
            assert!(clouds.contains("aws"), "{control}: AWS artifacts untested");
        }
        if !bundle.azure.assignments.is_empty() {
            assert!(
                clouds.contains("azure"),
                "{control}: Azure artifacts untested"
            );
        }
        if !bundle.gcp.org_policies.is_empty() {
            assert!(clouds.contains("gcp"), "{control}: GCP artifacts untested");
        }
    }
}

// ---------------------------------------------------------------------------
// Trace content
// ---------------------------------------------------------------------------

#[test]
fn aws_deny_trace_names_statement_and_conditions() {
    let bundle = golden("01-restrict-regions");
    let v = aws_vector(
        &["r-ab12", "ou-ab12-prod0001"],
        "arn:aws:iam::111122223333:role/AppDeployer",
        "ec2:RunInstances",
        json!({"aws:RequestedRegion": "ap-southeast-1"}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Deny);
    assert!(result.passed);
    assert_eq!(
        result.matched_artifacts,
        vec![
            "aws:aws_scp_r_ab12_slot_0#RestrictRegionsGlobal@r-ab12".to_owned(),
            "aws:aws_scp_ou_ab12_prod0001_slot_0#RestrictRegionsProdUsEu@ou-ab12-prod0001"
                .to_owned(),
        ]
    );
    assert!(trace_contains(
        &result,
        "StringNotEquals(aws:RequestedRegion=\"ap-southeast-1\""
    ));
    assert!(trace_contains(
        &result,
        "aws:CurrentTime := 2026-12-02T00:00:00Z"
    ));
    assert_eq!(
        result.trace.last().map(String::as_str),
        Some("decision: Deny")
    );
    assert!(result.failure_report().is_empty());
}

#[test]
fn failure_report_is_surgical() {
    let bundle = golden("01-restrict-regions");
    let mut v = aws_vector(
        &["r-ab12"],
        "arn:aws:iam::1:role/App",
        "ec2:RunInstances",
        json!({"aws:RequestedRegion": "us-east-1"}),
        "2026-12-02T00:00:00Z",
    );
    v.id = "should-deny-but-allowed".into();
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    let report = result.failure_report();
    assert!(
        report.contains("vector `should-deny-but-allowed` (aws): expected Deny, simulated Allow")
    );
    assert!(report.contains("RestrictRegionsGlobal: not matched"));
}

#[test]
fn result_serializes_camel_case() {
    let bundle = golden("05-org-edge-cases");
    let report = evaluate_suite(&bundle, &suite("protect_audit_logging"));
    let json = serde_json::to_value(&report).expect("serializable");
    assert_eq!(json["total"], 17);
    assert!(json["results"][0]["matchedArtifacts"].is_array());
    assert!(json["results"][0]["vectorId"].is_string());
}

// ---------------------------------------------------------------------------
// AWS edge cases
// ---------------------------------------------------------------------------

#[test]
fn aws_explicit_context_overrides_auto_population() {
    let bundle = golden("02-block-public-storage");
    // aws:CurrentTime supplied explicitly (after waiver) wins over nowUtc (before waiver).
    let v = aws_vector(
        &["r-ab12", "ou-ab12-sand0002"],
        "arn:aws:iam::2:role/SandboxDemo",
        "s3:PutBucketAcl",
        json!({"s3:x-amz-acl": "public-read",
               "aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-sand0002/2",
               "aws:CurrentTime": "2027-06-02T00:00:00Z"}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Deny);
    assert!(!trace_contains(&result, "aws:CurrentTime :="));
    assert!(result.matched_artifacts[0].ends_with("#DenyS3PublicCannedAclAfterWaiver@r-ab12"));
}

#[test]
fn aws_scp_check_ignores_rcps_and_vice_versa() {
    let bundle = golden("02-block-public-storage");
    let mut v = aws_vector(
        &["r-ab12"],
        "arn:aws:iam::9:role/External",
        "s3:GetObject",
        json!({"aws:PrincipalOrgID": "o-external", "aws:PrincipalIsAWSService": false}),
        "2026-12-02T00:00:00Z",
    );
    let scp_result = evaluate_vector(&bundle, &v);
    assert_eq!(
        scp_result.decision,
        ExpectedDecision::Allow,
        "SCPs do not gate GetObject"
    );

    if let polyscript_ir::SimInput::AwsApiCall { is_rcp_check, .. } = &mut v.input {
        *is_rcp_check = true;
    }
    let rcp_result = evaluate_vector(&bundle, &v);
    assert_eq!(rcp_result.decision, ExpectedDecision::Deny);
    assert_eq!(
        rcp_result.matched_artifacts,
        vec!["aws:aws_rcp_r_ab12_slot_0#EnforceS3OrgPerimeter@r-ab12".to_owned()]
    );
}

#[test]
fn aws_missing_attached_policy_and_bad_document_are_unsimulated() {
    let mut bundle = golden("05-org-edge-cases");
    bundle.aws.scps[0].document_json = "{not json".into();
    let v = aws_vector(
        &["r-ab12"],
        "arn:aws:iam::1:role/A",
        "cloudtrail:StopLogging",
        json!({}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("documentJson is not JSON"));

    bundle.aws.scps.clear();
    let result = evaluate_vector(&bundle, &v);
    assert!(result.unsimulated[0].contains("references missing SCP"));
}

#[test]
fn aws_unknown_condition_operator_is_unsimulated() {
    let mut bundle = golden("05-org-edge-cases");
    bundle.aws.scps[0].document_json = json!({
        "Version": "2012-10-17",
        "Statement": [{"Sid": "Ip", "Effect": "Deny", "Action": "*", "Resource": "*",
                       "Condition": {"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}]
    })
    .to_string();
    let v = aws_vector(
        &["r-ab12"],
        "arn:aws:iam::1:role/A",
        "s3:GetObject",
        json!({}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("unsupported IAM condition operator `NotIpAddress`"));
}

// ---------------------------------------------------------------------------
// Azure edge cases
// ---------------------------------------------------------------------------

#[test]
fn azure_expired_exemption_is_traced_and_grants_nothing() {
    let bundle = golden("02-block-public-storage");
    let v = azure_vector(
        &["mg-root", "mg-sandbox"],
        "Microsoft.Storage/storageAccounts",
        json!({"publicNetworkAccess": "Enabled"}),
        "2027-06-01T00:00:00Z", // exactly at expiresOn: no longer active
    );
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Deny);
    assert!(trace_contains(
        &result,
        "az_exempt_wv_sandbox_demo @ mg-sandbox EXPIRED"
    ));
    assert_eq!(
        result.matched_artifacts,
        vec!["azure:az_assign_mg_root_block_public_storage#builtin:b2982f36-99f2-4db5-8eff-283140c09693".to_owned()]
    );
}

#[test]
fn azure_initiative_members_are_expanded_with_parameters() {
    let bundle = golden("03-require-tags-on-create");
    let v = azure_vector(
        &["mg-root", "mg-prod"],
        "Microsoft.Compute/virtualMachines",
        json!({}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Deny);
    assert_eq!(result.matched_artifacts.len(), 2, "{:#?}", result.trace);
    assert!(
        result.matched_artifacts[0].ends_with("az_init_mg_prod_default:require_tags_on_create_env")
    );
    assert!(
        result.matched_artifacts[1]
            .ends_with("az_init_mg_prod_default:require_tags_on_create_owner")
    );
}

fn member_exemption(reference_ids: &[&str]) -> polyscript_ir::AzureExemption {
    polyscript_ir::AzureExemption {
        logical_id: "az_exempt_member".into(),
        name: "ps-exempt-member".into(),
        scope_id: "mg-prod".into(),
        assignment_logical_id: "az_assign_mg_prod_init_default".into(),
        category: "Waiver".into(),
        expires_on: "2027-06-01T00:00:00Z".into(),
        description: "member waiver".into(),
        waiver_id: "wv-member".into(),
        policy_definition_reference_ids: reference_ids.iter().map(|r| (*r).to_owned()).collect(),
    }
}

#[test]
fn azure_member_scoped_exemption_exempts_only_listed_initiative_members() {
    let path = ["mg-root", "mg-prod"];
    let untagged = || {
        azure_vector(
            &path,
            "Microsoft.Compute/virtualMachines",
            json!({}),
            "2026-12-02T00:00:00Z",
        )
    };

    // Member A (`env`) exempted: sibling member B (`owner`) in the SAME Initiative still denies.
    let mut bundle = golden("03-require-tags-on-create");
    bundle
        .azure
        .exemptions
        .push(member_exemption(&["require_tags_on_create_env"]));
    let result = evaluate_vector(&bundle, &untagged());
    assert!(result.passed, "{}", result.failure_report());
    assert_eq!(result.decision, ExpectedDecision::Deny);
    assert_eq!(result.matched_artifacts.len(), 1, "{:#?}", result.trace);
    assert!(
        result.matched_artifacts[0]
            .ends_with("az_init_mg_prod_default:require_tags_on_create_owner")
    );
    assert!(trace_contains(
        &result,
        "require_tags_on_create_env: member exempted by active exemption az_exempt_member"
    ));

    // After expiry the member exemption grants nothing: both members deny again.
    let mut expired = untagged();
    expired.now_utc = "2027-06-01T00:00:00Z".into();
    let result = evaluate_vector(&bundle, &expired);
    assert_eq!(result.matched_artifacts.len(), 2, "{:#?}", result.trace);

    // Exempting every member allows; an empty list exempts the whole assignment.
    for refs in [
        &["require_tags_on_create_env", "require_tags_on_create_owner"][..],
        &[][..],
    ] {
        let mut bundle = golden("03-require-tags-on-create");
        bundle.azure.exemptions.push(member_exemption(refs));
        let result = evaluate_vector(&bundle, &untagged());
        assert_eq!(result.decision, ExpectedDecision::Allow, "{refs:?}");
        assert!(result.unsimulated.is_empty(), "{:#?}", result.unsimulated);
    }

    // A referenceId absent from the Initiative is invalid ARM: fail closed (unsimulated).
    let mut bundle = golden("03-require-tags-on-create");
    bundle
        .azure
        .exemptions
        .push(member_exemption(&["no_such_member"]));
    let result = evaluate_vector(&bundle, &untagged());
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("unknown Initiative member `no_such_member`"));

    // referenceIds on a direct (non-Initiative) assignment are invalid ARM too.
    let mut bundle = golden("02-block-public-storage");
    bundle.azure.exemptions[0].policy_definition_reference_ids = vec!["x".into()];
    let v = azure_vector(
        &["mg-root", "mg-sandbox"],
        "Microsoft.Storage/storageAccounts",
        json!({"publicNetworkAccess": "Enabled"}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("does not target an Initiative"));
}

#[test]
fn azure_do_not_enforce_assignments_are_skipped() {
    let mut bundle = golden("01-restrict-regions");
    for assignment in &mut bundle.azure.assignments {
        assignment.enforcement_mode = AzureEnforcementMode::DoNotEnforce;
    }
    let mut v = azure_vector(
        &["mg-root", "mg-prod"],
        "Microsoft.Storage/storageAccounts",
        json!({}),
        "2026-12-02T00:00:00Z",
    );
    if let polyscript_ir::SimInput::AzureArmResource { location, .. } = &mut v.input {
        *location = "southeastasia".into();
    }
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Allow);
    assert!(trace_contains(
        &result,
        "enforcementMode DoNotEnforce, skipped"
    ));
}

#[test]
fn azure_unknown_builtin_guid_fails_closed() {
    let mut bundle = golden("01-restrict-regions");
    if let polyscript_ir::AzurePolicyRef::Builtin { guid, .. } =
        &mut bundle.azure.assignments[0].policy_ref
    {
        *guid = "00000000-0000-0000-0000-000000000000".into();
    }
    let v = azure_vector(
        &["mg-root", "mg-prod"],
        "Microsoft.Storage/storageAccounts",
        json!({}),
        "2026-12-02T00:00:00Z",
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("no simulation hook for built-in policy GUID"));
}

#[test]
fn azure_wildcard_alias_requires_every_element() {
    let bundle = golden("05-org-edge-cases");
    let mixed = azure_vector(
        &["mg-root"],
        "Microsoft.Insights/diagnosticSettings",
        json!({"logs": [{"enabled": false}, {"enabled": true}]}),
        "2026-12-02T00:00:00Z",
    );
    // `[*]` conditions AND across elements: one enabled category makes `equals false` false.
    assert_eq!(
        evaluate_vector(&bundle, &mixed).decision,
        ExpectedDecision::Allow
    );
}

// ---------------------------------------------------------------------------
// GCP edge cases
// ---------------------------------------------------------------------------

fn locations_policy(target: &str, allowed: &[&str], inherit: bool, reset: bool) -> GcpOrgPolicy {
    GcpOrgPolicy {
        logical_id: format!("test_{target}"),
        parent_target: target.into(),
        constraint_name: "constraints/gcp.resourceLocations".into(),
        inherit_from_parent: inherit,
        reset,
        rules: vec![GcpOrgPolicyRule {
            enforce: None,
            allow_all: None,
            deny_all: None,
            allowed_values: allowed.iter().map(|s| (*s).to_owned()).collect(),
            denied_values: vec![],
            condition_cel: None,
        }],
        source_policy_ids: vec!["test".into()],
    }
}

#[test]
fn gcp_list_inheritance_merges_and_reset_restores_default() {
    let mut bundle = golden("01-restrict-regions");
    bundle.gcp.org_policies = vec![
        locations_policy(
            "organizations/1",
            &["in:asia-southeast1-locations"],
            false,
            false,
        ),
        locations_policy("folders/2", &["in:us-east1-locations"], true, false),
    ];
    let bucket = |loc: &str| {
        let mut v = gcp_vector(
            &["organizations/1", "folders/2"],
            "storage.googleapis.com/Bucket",
            "CREATE",
            json!({}),
        );
        if let polyscript_ir::SimInput::GcpResourceOp { location, .. } = &mut v.input {
            *location = Some(loc.into());
        }
        v
    };
    assert_eq!(
        evaluate_vector(&bundle, &bucket("asia-southeast1")).decision,
        ExpectedDecision::Allow
    );
    assert_eq!(
        evaluate_vector(&bundle, &bucket("us-east1-b")).decision,
        ExpectedDecision::Allow
    );
    assert_eq!(
        evaluate_vector(&bundle, &bucket("europe-west1")).decision,
        ExpectedDecision::Deny
    );

    bundle.gcp.org_policies[1] = locations_policy("folders/2", &[], false, true);
    let result = evaluate_vector(&bundle, &bucket("europe-west1"));
    assert_eq!(result.decision, ExpectedDecision::Allow);
    assert!(trace_contains(&result, "reset to default"));
}

#[test]
fn gcp_custom_constraint_skips_unlisted_methods() {
    let bundle = golden("05-org-edge-cases");
    let v = gcp_vector(
        &["organizations/123456789"],
        "logging.googleapis.com/LogSink",
        "CREATE",
        json!({"name": "org-audit-new", "disabled": true}),
    );
    let result = evaluate_vector(&bundle, &v);
    assert_eq!(result.decision, ExpectedDecision::Allow);
    assert!(trace_contains(
        &result,
        "not applicable to CREATE logging.googleapis.com/LogSink"
    ));
}

#[test]
fn gcp_unknown_managed_constraint_and_cel_errors_fail_closed() {
    let mut bundle = golden("02-block-public-storage");
    bundle.gcp.org_policies[1].constraint_name = "constraints/compute.vmExternalIpAccess".into();
    let v = gcp_vector(
        &["organizations/123456789"],
        "storage.googleapis.com/Bucket",
        "CREATE",
        json!({}),
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("no simulation hook for managed constraint"));

    let mut bundle = golden("05-org-edge-cases");
    bundle.gcp.custom_constraints[0].condition_cel = "resource.missing.field == 1".into();
    let v = gcp_vector(
        &["organizations/123456789"],
        "logging.googleapis.com/LogSink",
        "UPDATE",
        json!({}),
    );
    let result = evaluate_vector(&bundle, &v);
    assert!(!result.passed);
    assert!(result.unsimulated[0].contains("no such key"));
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

#[test]
fn malformed_vectors_and_versions_fail_closed() {
    let bundle = golden("01-restrict-regions");
    let mut v = aws_vector(
        &["r-ab12"],
        "arn:aws:iam::1:role/A",
        "ec2:RunInstances",
        json!({}),
        "not-a-time",
    );
    assert!(evaluate_vector(&bundle, &v).unsimulated[0].contains("nowUtc"));

    v.now_utc = "2026-12-02T00:00:00Z".into();
    v.target_path.clear();
    assert!(evaluate_vector(&bundle, &v).unsimulated[0].contains("targetPath is empty"));

    v.target_path = vec!["r-ab12".into()];
    v.cloud = polyscript_ir::Cloud::Gcp;
    assert!(evaluate_vector(&bundle, &v).unsimulated[0].contains("does not match vector cloud"));

    let mut old_bundle = bundle.clone();
    old_bundle.schema_version = "policy-bundle.v0".into();
    v.cloud = polyscript_ir::Cloud::Aws;
    assert!(evaluate_vector(&old_bundle, &v).unsimulated[0].contains("schemaVersion"));

    let mut s = suite("restrict_regions");
    s.schema_version = "conformance.v0".into();
    let report = evaluate_suite(&bundle, &s);
    assert!(!report.all_passed());
    assert!(
        report
            .failure_report()
            .contains("unsupported conformance schemaVersion")
    );
}

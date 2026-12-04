//! Offline mock-HTTP & E_SCHEMA_DRIFT conformance tests for `poly-schemas`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use poly_ir::{DiagnosticCode, SchemaPack};
use poly_schemas::{
    FetchedDoc, HttpFetcher, SchemaError, SchemaSourcesConfig, fetch_schema_pack,
    load_schema_snapshot, validate_aws_action, validate_aws_condition_key, validate_azure_alias,
    validate_azure_builtin, validate_gcp_custom_resource, validate_gcp_managed_constraint,
};

struct MockFetcher {
    responses: BTreeMap<String, String>,
}

impl HttpFetcher for MockFetcher {
    fn get_text(&self, url: &str) -> Result<FetchedDoc, SchemaError> {
        self.responses
            .get(url)
            .map(|body| FetchedDoc {
                body: body.clone(),
                etag: Some("\"mock-etag\"".to_owned()),
            })
            .ok_or_else(|| SchemaError::Http {
                url: url.to_owned(),
                message: "404 Not Found (mock)".to_owned(),
            })
    }
}

fn mock_config_and_fetcher() -> (SchemaSourcesConfig, MockFetcher) {
    let toml_src = r#"
schema_version = "schema-sources.v1"

[aws.sar]
index_url = "https://mock.aws/index.json"
services = ["s3", "ec2"]

[aws.quotas]
scp_max_bytes = 5120
rcp_max_bytes = 5120
max_scps_per_target = 5
default_reserved_scps = 1

[azure.builtins]
repo = "Azure/azure-policy"
branch = "master"

[azure.builtins.entries]
allowed_locations = "built-in-policies/policyDefinitions/General/AllowedLocations_Deny.json"

[gcp.org_policy]
managed_constraints_doc = "https://mock.gcp/managed.html"
custom_constraints_doc = "https://mock.gcp/custom.html"
"#;
    let cfg = match SchemaSourcesConfig::parse_toml(toml_src) {
        Ok(c) => c,
        Err(e) => panic!("failed to parse mock config: {e}"),
    };

    let mut responses = BTreeMap::new();
    responses.insert(
        "https://mock.aws/index.json".to_owned(),
        r#"[
            {"service": "s3", "url": "https://mock.aws/v1/s3.json"},
            {"service": "ec2", "url": "https://mock.aws/v1/ec2.json"}
        ]"#
        .to_owned(),
    );
    responses.insert(
        "https://mock.aws/v1/s3.json".to_owned(),
        r#"{
            "Name": "s3",
            "Actions": [
                {"Name": "PutBucketPublicAccessBlock", "ActionConditionKeys": ["s3:TlsVersion"]},
                {"Name": "PutBucketAcl", "ActionConditionKeys": ["s3:x-amz-acl"]}
            ],
            "ConditionKeys": [
                {"Name": "s3:x-amz-server-side-encryption"},
                {"Name": "aws:RequestTag/${TagKey}"}
            ]
        }"#
        .to_owned(),
    );
    responses.insert(
        "https://mock.aws/v1/ec2.json".to_owned(),
        r#"{
            "Name": "ec2",
            "Actions": [
                {"Name": "RunInstances", "ActionConditionKeys": ["ec2:Encrypted"]}
            ],
            "ConditionKeys": [
                {"Name": "ec2:Encrypted"}
            ]
        }"#
        .to_owned(),
    );
    responses.insert(
        "https://raw.githubusercontent.com/Azure/azure-policy/master/built-in-policies/policyDefinitions/General/AllowedLocations_Deny.json".to_owned(),
        r#"{
            "id": "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c",
            "name": "e56962a6-4747-49cd-b67b-bf8b01975c4c",
            "properties": {
                "displayName": "Allowed locations",
                "mode": "Indexed",
                "parameters": {
                    "listOfAllowedLocations": {"type": "Array"},
                    "effect": {"type": "String"}
                },
                "policyRule": {
                    "if": {
                        "allOf": [
                            {"field": "location", "notIn": "[parameters('listOfAllowedLocations')]"}
                        ]
                    },
                    "then": {"effect": "[parameters('effect')]"}
                }
            }
        }"#
        .to_owned(),
    );
    responses.insert(
        "https://mock.gcp/managed.html".to_owned(),
        "gcp.resourceLocations storage.publicAccessPrevention storage.uniformBucketLevelAccess compute.vmExternalIpAccess iam.disableServiceAccountKeyCreation gcp.restrictServiceUsage iam.allowedPolicyMemberDomains sql.restrictPublicIp cloudkms.disableBeforeDestroy compute.skipDefaultNetworkCreation compute.requireShieldedVm compute.disableSerialPortAccess".to_owned(),
    );
    responses.insert(
        "https://mock.gcp/custom.html".to_owned(),
        "storage.googleapis.com/Bucket container.googleapis.com/Cluster sqladmin.googleapis.com/Instance logging.googleapis.com/LogSink".to_owned(),
    );

    (cfg, MockFetcher { responses })
}

fn build_mock_pack() -> SchemaPack {
    let (cfg, fetcher) = mock_config_and_fetcher();
    match fetch_schema_pack(&cfg, &fetcher, "2026-12-02T00:00:00Z".to_owned()) {
        Ok(p) => p,
        Err(e) => panic!("mock fetch_schema_pack failed: {e}"),
    }
}

#[test]
fn fetch_schema_pack_is_deterministic_and_normalizes_all_three_clouds() {
    let pack_a = build_mock_pack();
    let pack_b = build_mock_pack();

    assert_eq!(pack_a.digest_sha256, pack_b.digest_sha256);
    assert_eq!(pack_a.aws.services.len(), 2);
    assert!(pack_a.aws.rcp_supported_services.contains_key("s3"));
    assert!(!pack_a.aws.rcp_supported_services.contains_key("ec2"));
    assert!(pack_a.azure.builtins.contains_key("allowed_locations"));
    assert!(pack_a.gcp.managed_constraints.contains_key("constraints/gcp.resourceLocations"));
    assert!(pack_a.gcp.custom_resources.contains_key("storage.googleapis.com/Bucket"));
}

#[test]
fn fetch_fails_hard_when_upstream_symbol_disappears() {
    let (cfg, mut fetcher) = mock_config_and_fetcher();
    fetcher.responses.insert(
        "https://mock.gcp/managed.html".to_owned(),
        "gcp.resourceLocations".to_owned(), // missing storage.publicAccessPrevention!
    );
    let err = fetch_schema_pack(&cfg, &fetcher, "2026-12-02T00:00:00Z".to_owned());
    assert!(matches!(err, Err(SchemaError::MissingUpstreamSymbol { .. })));
}

#[test]
fn validators_accept_valid_symbols_and_reject_drift_with_e_schema_drift() {
    let pack = build_mock_pack();

    // AWS valid
    assert!(validate_aws_action(&pack, "s3:PutBucketPublicAccessBlock", false, Some("p1")).is_ok());
    assert!(validate_aws_action(&pack, "s3:PutBucketAcl", true, Some("p1")).is_ok());
    assert!(validate_aws_condition_key(&pack, "aws:RequestTag/owner", false, Some("p1")).is_ok());
    assert!(validate_aws_condition_key(&pack, "aws:PrincipalOrgID", true, Some("p1")).is_ok());

    // AWS hallucinated action / unsupported RCP service / bad condition key
    let bad_action = validate_aws_action(&pack, "s3:MakeBucketPublic", false, Some("p1"));
    assert_eq!(bad_action.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
    let bad_rcp_svc = validate_aws_action(&pack, "ec2:RunInstances", true, Some("p1"));
    assert_eq!(bad_rcp_svc.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
    let bad_key = validate_aws_condition_key(&pack, "s3:DoesNotExist", false, Some("p1"));
    assert_eq!(bad_key.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));

    // Azure valid & drift
    assert!(validate_azure_builtin(
        &pack,
        "e56962a6-4747-49cd-b67b-bf8b01975c4c",
        &["listOfAllowedLocations", "effect"],
        Some("p2"),
    )
    .is_ok());
    assert!(validate_azure_alias(&pack, "tags['owner']", Some("p2")).is_ok());
    let bad_guid = validate_azure_builtin(&pack, "00000000-0000-0000-0000-000000000000", &[], Some("p2"));
    assert_eq!(bad_guid.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
    let bad_param = validate_azure_builtin(
        &pack,
        "e56962a6-4747-49cd-b67b-bf8b01975c4c",
        &["nonexistentParam"],
        Some("p2"),
    );
    assert_eq!(bad_param.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
    let bad_alias = validate_azure_alias(&pack, "Microsoft.Fake/widgets/isPublic", Some("p2"));
    assert_eq!(bad_alias.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));

    // GCP valid & drift
    assert!(validate_gcp_managed_constraint(&pack, "constraints/storage.publicAccessPrevention", Some("p3")).is_ok());
    assert!(validate_gcp_custom_resource(&pack, "storage.googleapis.com/Bucket", &["CREATE", "UPDATE"], Some("p3")).is_ok());
    let bad_gcp = validate_gcp_managed_constraint(&pack, "constraints/storage.hallucinatedConstraint", Some("p3"));
    assert_eq!(bad_gcp.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
    let bad_method = validate_gcp_custom_resource(&pack, "storage.googleapis.com/Bucket", &["DELETE"], Some("p3"));
    assert_eq!(bad_method.err().map(|d| d.code), Some(DiagnosticCode::E_SCHEMA_DRIFT));
}

#[test]
fn checked_in_live_schema_snapshot_loads_and_covers_golden_5_symbols() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let snapshot_path = manifest_dir
        .join("../../schemas/snapshots/schema-pack.v1.json");
    if !snapshot_path.is_file() {
        // Before first `make schemas-live`, skip only if snapshot doesn't exist yet.
        return;
    }
    let pack = match load_schema_snapshot(&snapshot_path) {
        Ok(p) => p,
        Err(e) => panic!("checked-in schema snapshot failed to load: {e}"),
    };

    assert!(validate_aws_action(&pack, "s3:PutBucketPublicAccessBlock", false, None).is_ok());
    assert!(validate_aws_action(&pack, "cloudtrail:StopLogging", false, None).is_ok());
    assert!(validate_aws_action(&pack, "organizations:LeaveOrganization", false, None).is_ok());
    assert!(validate_aws_condition_key(&pack, "aws:RequestedRegion", false, None).is_ok());
    assert!(validate_aws_condition_key(&pack, "aws:RequestTag/owner", false, None).is_ok());
    assert!(pack.azure.builtins.contains_key("allowed_locations"));
    assert!(pack.azure.builtins.contains_key("require_tag_deny"));
    assert!(validate_gcp_managed_constraint(&pack, "constraints/gcp.resourceLocations", None).is_ok());
    assert!(validate_gcp_managed_constraint(&pack, "constraints/storage.publicAccessPrevention", None).is_ok());
}

//! Round-trip serialization, byte determinism, and strict rejection tests for `poly-ir`.

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::{
    AuditTarget, AwsBundle, AwsPolicyAttachment, AwsPolicyDoc, AwsPolicyType, AwsQuotas,
    AwsSchemaCatalog, AwsScpSlotLock, AwsTarget, AwsTargetKind, AzureBundle, AzureTarget,
    AzureTargetKind, BreakGlassConfig, BundleSchemaLock, Cloud, CloudTargets, CompileOutput,
    ConformanceSuite, ConformanceVector, ControlIntent, CoverageEntry, CoverageReport,
    CoverageStatus, Diagnostic, DiagnosticCode, DiagnosticSeverity, EncryptionScope,
    EnforcementMode, ExpectedDecision, Fidelity, GcpActionType, GcpBundle, GcpTarget,
    GcpTargetKind, Lockfile, OrgGraph, POLICY_BUNDLE_VERSION, POLICY_SPEC_VERSION,
    PartialPolicyBehavior, PolicyBundle, PolicyDefinition, PolicyMetadata, PolicySpec,
    PublicNetworkTarget, SCHEMA_PACK_VERSION, SchemaPack, ScopeNode, SimInput, SourceSpan,
    StorageType, TagConstraint, TlsService, UnsupportedPolicyBehavior, Waiver,
};
use serde_json::json;

fn sample_spec() -> PolicySpec {
    let mut scopes = BTreeMap::new();
    scopes.insert(
        "root".to_owned(),
        ScopeNode {
            parent: None,
            targets: CloudTargets {
                aws: vec![AwsTarget {
                    kind: AwsTargetKind::Root,
                    id: "r-ab12".to_owned(),
                }],
                azure: vec![AzureTarget {
                    kind: AzureTargetKind::ManagementGroup,
                    id: "mg-root".to_owned(),
                }],
                gcp: vec![GcpTarget {
                    kind: GcpTargetKind::Organization,
                    id: "organizations/123456789".to_owned(),
                }],
            },
        },
    );
    scopes.insert(
        "prod".to_owned(),
        ScopeNode {
            parent: Some("root".to_owned()),
            targets: CloudTargets {
                aws: vec![AwsTarget {
                    kind: AwsTargetKind::Ou,
                    id: "ou-ab12-prod0001".to_owned(),
                }],
                azure: vec![AzureTarget {
                    kind: AzureTargetKind::ManagementGroup,
                    id: "mg-prod".to_owned(),
                }],
                gcp: vec![GcpTarget {
                    kind: GcpTargetKind::Folder,
                    id: "folders/987654321".to_owned(),
                }],
            },
        },
    );

    let mut required_tags = BTreeMap::new();
    required_tags.insert("owner".to_owned(), TagConstraint::default());
    required_tags.insert(
        "env".to_owned(),
        TagConstraint {
            allowed_values: Some(vec!["prod".to_owned(), "stage".to_owned()]),
        },
    );

    PolicySpec {
        schema_version: POLICY_SPEC_VERSION.to_owned(),
        org: OrgGraph {
            aws_org_id: Some("o-org1234567".to_owned()),
            break_glass: BreakGlassConfig {
                aws_principal_arns: vec!["arn:aws:iam::*:role/OrgBreakGlass*".to_owned()],
                azure_principal_ids: vec![],
                gcp_principals: vec![],
                protect_aws_role_creation: false,
            },
            scopes,
        },
        policies: vec![
            PolicyDefinition {
                id: "restrict-regions".to_owned(),
                description: "Approved US/EU regions only".to_owned(),
                metadata: PolicyMetadata {
                    frameworks: vec!["FINOS-CCC-GEO-01".to_owned()],
                    owner: Some("cloud-sec@example.com".to_owned()),
                    tags: BTreeMap::new(),
                },
                scopes: vec!["root".to_owned()],
                clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Error,
                intent: Some(ControlIntent::RestrictRegions {
                    regions: vec!["us-east-1".to_owned(), "eu-west-1".to_owned()],
                    exempt_global_services: true,
                }),
                escape_hatches: BTreeMap::new(),
                waivers: vec![],
                source_span: Some(SourceSpan {
                    file: "policies.ts".to_owned(),
                    line: 12,
                    col: 3,
                }),
            },
            PolicyDefinition {
                id: "block-public-storage".to_owned(),
                description: "Prevent public object storage".to_owned(),
                metadata: PolicyMetadata::default(),
                scopes: vec!["prod".to_owned()],
                clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Error,
                intent: Some(ControlIntent::BlockPublicStorage {
                    storage_types: vec![StorageType::Object],
                    require_org_perimeter_rcp: true,
                }),
                escape_hatches: BTreeMap::new(),
                waivers: vec![Waiver {
                    id: "wv-sandbox-1".to_owned(),
                    scope: Some("sandbox".to_owned()),
                    principal: None,
                    owner: "platform@example.com".to_owned(),
                    reason: "Demo bucket".to_owned(),
                    expires_at: "2026-12-31T00:00:00Z".to_owned(),
                }],
                source_span: None,
            },
            PolicyDefinition {
                id: "require-tags".to_owned(),
                description: "Mandatory creation tags".to_owned(),
                metadata: PolicyMetadata::default(),
                scopes: vec!["prod".to_owned()],
                clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Skip,
                intent: Some(ControlIntent::RequireTagsOnCreate {
                    required_tags,
                    resource_types: vec!["ec2_instance".to_owned(), "storage_bucket".to_owned()],
                }),
                escape_hatches: BTreeMap::new(),
                waivers: vec![],
                source_span: None,
            },
            PolicyDefinition {
                id: "require-cmk".to_owned(),
                description: "Require customer-managed KMS encryption".to_owned(),
                metadata: PolicyMetadata::default(),
                scopes: vec!["prod".to_owned()],
                clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Error,
                intent: Some(ControlIntent::RequireCmkEncryption {
                    scopes: vec![
                        EncryptionScope::ObjectStorage,
                        EncryptionScope::BlockStorage,
                    ],
                    kms_key_pattern: Some("arn:aws:kms:*:*:key/*".to_owned()),
                }),
                escape_hatches: BTreeMap::new(),
                waivers: vec![],
                source_span: None,
            },
            PolicyDefinition {
                id: "protect-audit".to_owned(),
                description: "Protect org audit trails".to_owned(),
                metadata: PolicyMetadata::default(),
                scopes: vec!["root".to_owned()],
                clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Error,
                intent: Some(ControlIntent::ProtectAuditLogging {
                    targets: vec![AuditTarget::CloudTrail, AuditTarget::OrgMembership],
                }),
                escape_hatches: BTreeMap::new(),
                waivers: vec![],
                source_span: None,
            },
            simple_policy(
                "require-tls",
                "prod",
                ControlIntent::RequireTlsInTransit {
                    services: vec![TlsService::ObjectStorage, TlsService::Database],
                    min_tls_version: Some("1.2".to_owned()),
                    enforce_rcp: true,
                },
            ),
            simple_policy(
                "block-public-network",
                "prod",
                ControlIntent::BlockPublicNetwork {
                    targets: vec![
                        PublicNetworkTarget::ComputeVm,
                        PublicNetworkTarget::Database,
                        PublicNetworkTarget::InternetGateway,
                    ],
                },
            ),
            simple_policy(
                "restrict-static-credentials",
                "root",
                ControlIntent::RestrictStaticCredentials {
                    block_root_usage: true,
                    block_long_lived_keys: true,
                    block_storage_shared_keys: false,
                },
            ),
            simple_policy(
                "restrict-services",
                "prod",
                ControlIntent::RestrictServices {
                    denied_services: vec!["rds".to_owned(), "sagemaker".to_owned()],
                    allowed_services: vec![],
                },
            ),
            simple_policy(
                "enforce-data-perimeter",
                "root",
                ControlIntent::EnforceDataPerimeter {
                    allowed_org_ids: vec!["o-org1234567".to_owned()],
                    allowed_domains: vec!["C03abc123".to_owned()],
                    services: vec!["s3".to_owned(), "kms".to_owned()],
                    require_secure_transport: true,
                },
            ),
            simple_policy(
                "protect-kms-keys",
                "root",
                ControlIntent::ProtectKmsKeys {
                    protect_key_policy: true,
                },
            ),
            simple_policy(
                "require-imdsv2",
                "root",
                ControlIntent::RequireImdsv2 {
                    max_hop_limit: Some(2),
                },
            ),
            simple_policy(
                "harden-compute-runtime",
                "root",
                ControlIntent::HardenComputeRuntime {
                    block_default_vpc: true,
                    block_public_snapshots: true,
                    require_shielded_vm: true,
                },
            ),
        ],
    }
}

fn simple_policy(id: &str, scope: &str, intent: ControlIntent) -> PolicyDefinition {
    PolicyDefinition {
        id: id.to_owned(),
        description: String::new(),
        metadata: PolicyMetadata::default(),
        scopes: vec![scope.to_owned()],
        clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
        mode: EnforcementMode::Enforce,
        on_partial: PartialPolicyBehavior::AllowWithWarning,
        on_unsupported: UnsupportedPolicyBehavior::Error,
        intent: Some(intent),
        escape_hatches: BTreeMap::new(),
        waivers: vec![],
        source_span: None,
    }
}

#[test]
fn policy_spec_round_trips_deterministically() {
    let spec = sample_spec();
    let json_a = match serde_json::to_string_pretty(&spec) {
        Ok(j) => j,
        Err(e) => panic!("failed to serialize spec: {e}"),
    };
    let parsed: PolicySpec = match serde_json::from_str(&json_a) {
        Ok(p) => p,
        Err(e) => panic!("failed to deserialize spec: {e}"),
    };
    let json_b = match serde_json::to_string_pretty(&parsed) {
        Ok(j) => j,
        Err(e) => panic!("failed to re-serialize spec: {e}"),
    };
    assert_eq!(spec, parsed);
    assert_eq!(
        json_a, json_b,
        "PolicySpec JSON serialization must be byte-deterministic"
    );
}

#[test]
fn org_graph_aws_org_id_serializes_as_camel_case_and_is_optional() {
    let spec = sample_spec();
    let json = match serde_json::to_value(&spec) {
        Ok(v) => v,
        Err(e) => panic!("failed to serialize spec: {e}"),
    };
    assert_eq!(json["org"]["awsOrgId"], "o-org1234567");

    let without = r#"{
        "schemaVersion": "policy-spec.v1",
        "org": { "breakGlass": {}, "scopes": {} },
        "policies": []
    }"#;
    let parsed: PolicySpec = match serde_json::from_str(without) {
        Ok(s) => s,
        Err(e) => panic!("awsOrgId must be optional: {e}"),
    };
    assert_eq!(parsed.org.aws_org_id, None);
    let reserialized = match serde_json::to_string(&parsed) {
        Ok(s) => s,
        Err(e) => panic!("failed to re-serialize spec: {e}"),
    };
    assert!(
        !reserialized.contains("awsOrgId"),
        "absent awsOrgId must not be emitted"
    );
}

#[test]
fn policy_spec_rejects_unknown_fields() {
    let bad = r#"{
        "schemaVersion": "policy-spec.v1",
        "org": { "breakGlass": {}, "scopes": {} },
        "policies": [],
        "typoField": true
    }"#;
    let res: Result<PolicySpec, _> = serde_json::from_str(bad);
    assert!(
        res.is_err(),
        "PolicySpec must reject unknown fields via deny_unknown_fields"
    );
}

#[test]
fn control_intent_slugs_match_all_slugs_catalog() {
    let spec = sample_spec();
    let mut seen = BTreeSet::new();
    for pol in &spec.policies {
        if let Some(intent) = &pol.intent {
            seen.insert(intent.slug());
        }
    }
    let expected: BTreeSet<&str> = ControlIntent::ALL_SLUGS.iter().copied().collect();
    assert_eq!(seen, expected);
}

#[test]
fn compile_output_bundle_lockfile_schema_pack_and_conformance_round_trip() {
    let coverage = CoverageReport {
        schema_version: poly_ir::COVERAGE_REPORT_VERSION.to_owned(),
        generated_at_utc: "2026-12-02T00:00:00Z".to_owned(),
        entries: vec![CoverageEntry {
            policy_id: "block-public-storage".to_owned(),
            cloud: Cloud::Aws,
            scope: "prod".to_owned(),
            fidelity: Fidelity::PreventivePartial,
            status: CoverageStatus::Enforced,
            rationale: Some(
                "SCP prevents disabling BPA; cannot remediate pre-existing buckets".to_owned(),
            ),
            artifact_logical_ids: vec!["aws_scp_ou_ab12_prod0001_slot_0".to_owned()],
        }],
    };

    let bundle = PolicyBundle {
        schema_version: POLICY_BUNDLE_VERSION.to_owned(),
        schema_lock: BundleSchemaLock {
            schema_pack_version: SCHEMA_PACK_VERSION.to_owned(),
            digest_sha256: "deadbeef".to_owned(),
            fetched_at_utc: "2026-12-02T00:00:00Z".to_owned(),
        },
        aws: AwsBundle {
            scps: vec![AwsPolicyDoc {
                logical_id: "aws_scp_ou_ab12_prod0001_slot_0".to_owned(),
                name: "poly-prod-0".to_owned(),
                description: "Managed by Poly".to_owned(),
                policy_type: AwsPolicyType::ServiceControlPolicy,
                document_json: r#"{"Version":"2012-10-17","Statement":[]}"#.to_owned(),
                byte_len: 39,
                source_policy_ids: vec!["block-public-storage".to_owned()],
                statement_ids: vec!["DenyDisableS3Bpa".to_owned()],
            }],
            rcps: vec![],
            attachments: vec![AwsPolicyAttachment {
                logical_id: "aws_attach_prod_0".to_owned(),
                policy_logical_id: "aws_scp_ou_ab12_prod0001_slot_0".to_owned(),
                target_id: "ou-ab12-prod0001".to_owned(),
                policy_type: AwsPolicyType::ServiceControlPolicy,
            }],
        },
        azure: AzureBundle::default(),
        gcp: GcpBundle::default(),
        coverage: coverage.clone(),
    };

    let mut lockfile = Lockfile::default();
    lockfile.aws_scp_slots.insert(
        "ou-ab12-prod0001".to_owned(),
        vec![AwsScpSlotLock {
            slot_id: "aws_scp_ou_ab12_prod0001_slot_0".to_owned(),
            statement_ids: vec!["DenyDisableS3Bpa".to_owned()],
        }],
    );

    let out = CompileOutput {
        bundle: Some(bundle),
        coverage,
        diagnostics: vec![Diagnostic {
            code: DiagnosticCode::W_PARTIAL_ENFORCEMENT,
            severity: DiagnosticSeverity::Warning,
            policy_id: Some("block-public-storage".to_owned()),
            cloud: Some(Cloud::Aws),
            scope: Some("prod".to_owned()),
            source_span: None,
            message: "AWS SCP cannot remediate pre-existing public buckets".to_owned(),
            remediation: None,
        }],
        lockfile,
    };

    let raw = match serde_json::to_string(&out) {
        Ok(s) => s,
        Err(e) => panic!("serialize CompileOutput failed: {e}"),
    };
    let parsed: CompileOutput = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => panic!("deserialize CompileOutput failed: {e}"),
    };
    assert_eq!(out, parsed);

    let schema_pack = SchemaPack {
        schema_version: SCHEMA_PACK_VERSION.to_owned(),
        fetched_at_utc: "2026-12-02T00:00:00Z".to_owned(),
        digest_sha256: "abc123".to_owned(),
        sources: BTreeMap::new(),
        aws: AwsSchemaCatalog {
            quotas: AwsQuotas::default(),
            ..AwsSchemaCatalog::default()
        },
        azure: Default::default(),
        gcp: Default::default(),
    };
    let sp_raw = match serde_json::to_string(&schema_pack) {
        Ok(s) => s,
        Err(e) => panic!("serialize SchemaPack failed: {e}"),
    };
    let sp_parsed: SchemaPack = match serde_json::from_str(&sp_raw) {
        Ok(p) => p,
        Err(e) => panic!("deserialize SchemaPack failed: {e}"),
    };
    assert_eq!(schema_pack, sp_parsed);

    let suite = ConformanceSuite {
        schema_version: poly_ir::CONFORMANCE_SUITE_VERSION.to_owned(),
        control: "block_public_storage".to_owned(),
        vectors: vec![ConformanceVector {
            id: "aws-deny-disable-bpa".to_owned(),
            description: "Deny disabling S3 account BPA".to_owned(),
            cloud: Cloud::Aws,
            target_path: vec!["r-ab12".to_owned(), "ou-ab12-prod0001".to_owned()],
            now_utc: "2026-12-02T00:00:00Z".to_owned(),
            expected: ExpectedDecision::Deny,
            input: SimInput::AwsApiCall {
                principal_arn: "arn:aws:iam::111122223333:role/Dev".to_owned(),
                action: "s3:PutAccountPublicAccessBlock".to_owned(),
                resource: "*".to_owned(),
                context: BTreeMap::from([("aws:RequestedRegion".to_owned(), json!("us-east-1"))]),
                is_rcp_check: false,
            },
        }],
    };
    let cs_raw = match serde_json::to_string(&suite) {
        Ok(s) => s,
        Err(e) => panic!("serialize ConformanceSuite failed: {e}"),
    };
    let cs_parsed: ConformanceSuite = match serde_json::from_str(&cs_raw) {
        Ok(p) => p,
        Err(e) => panic!("deserialize ConformanceSuite failed: {e}"),
    };
    assert_eq!(suite, cs_parsed);

    // Ensure GcpActionType and DiagnosticCode serialize cleanly without mangling.
    let gcp_action = match serde_json::to_string(&GcpActionType::Deny) {
        Ok(s) => s,
        Err(e) => panic!("serialize GcpActionType failed: {e}"),
    };
    assert_eq!(gcp_action, r#""DENY""#);

    let diag_code = match serde_json::to_string(&DiagnosticCode::E_PREVENTIVE_ONLY) {
        Ok(s) => s,
        Err(e) => panic!("serialize DiagnosticCode failed: {e}"),
    };
    assert_eq!(diag_code, r#""E_PREVENTIVE_ONLY""#);
}

#[test]
fn v0_2_control_intents_apply_serde_defaults_and_reject_unknown_fields() {
    let parsed: ControlIntent = match serde_json::from_value(json!({
        "kind": "restrict_static_credentials"
    })) {
        Ok(i) => i,
        Err(e) => panic!("restrict_static_credentials defaults must parse: {e}"),
    };
    assert_eq!(
        parsed,
        ControlIntent::RestrictStaticCredentials {
            block_root_usage: true,
            block_long_lived_keys: true,
            block_storage_shared_keys: true,
        }
    );

    let perimeter: ControlIntent = match serde_json::from_value(json!({
        "kind": "enforce_data_perimeter",
        "allowedOrgIds": ["o-org1234567"]
    })) {
        Ok(i) => i,
        Err(e) => panic!("enforce_data_perimeter defaults must parse: {e}"),
    };
    assert_eq!(
        perimeter,
        ControlIntent::EnforceDataPerimeter {
            allowed_org_ids: vec!["o-org1234567".to_owned()],
            allowed_domains: vec![],
            services: vec![],
            require_secure_transport: true,
        }
    );

    let tls: ControlIntent = match serde_json::from_value(json!({
        "kind": "require_tls_in_transit",
        "services": ["object_storage"]
    })) {
        Ok(i) => i,
        Err(e) => panic!("require_tls_in_transit defaults must parse: {e}"),
    };
    let tls_json = match serde_json::to_value(&tls) {
        Ok(v) => v,
        Err(e) => panic!("failed to serialize tls intent: {e}"),
    };
    assert_eq!(
        tls_json,
        json!({"kind": "require_tls_in_transit", "services": ["object_storage"], "enforceRcp": false})
    );

    for bad in [
        json!({"kind": "block_public_network", "targets": ["compute_vm"], "typo": 1}),
        json!({"kind": "block_public_network", "targets": ["load_balancer"]}),
        json!({"kind": "restrict_services", "deniedService": ["rds"]}),
        json!({"kind": "require_tls_in_transit", "services": ["smtp"]}),
    ] {
        let res: Result<ControlIntent, _> = serde_json::from_value(bad.clone());
        assert!(res.is_err(), "expected strict rejection of {bad}");
    }
}

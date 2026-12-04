//! Unit & pipeline tests for `poly-core` (Ticket 07).

use std::collections::BTreeMap;

use poly_core::{
    CompileOptions, compile, intent_fidelity, resolve_region, resolve_regions_for_cloud,
    validate_bundle_against_schemas,
};
use poly_ir::{
    AwsBundle, AwsPolicyDoc, AwsPolicyType, AwsTarget, AwsTargetKind, AzureAssignment, AzureBundle,
    AzureCustomDefinition, AzureEnforcementMode, AzurePolicyRef, AzureTarget, AzureTargetKind,
    BreakGlassConfig, BundleSchemaLock, COVERAGE_REPORT_VERSION, Cloud, CloudTargets,
    CompileOutput, ConformanceSuite, ControlIntent, CoverageReport, CoverageStatus, DiagnosticCode,
    DiagnosticSeverity, EncryptionScope, EnforcementMode, Fidelity, GcpActionType, GcpBundle,
    GcpCustomConstraint, GcpOrgPolicy, GcpOrgPolicyRule, GcpTarget, GcpTargetKind, Lockfile,
    OrgGraph, POLICY_BUNDLE_VERSION, POLICY_SPEC_VERSION, PartialPolicyBehavior, PolicyBundle,
    PolicyDefinition, PolicyMetadata, PolicySpec, PublicNetworkTarget, SCHEMA_PACK_VERSION,
    SchemaPack, ScopeNode, StorageType, TagConstraint, TlsService, UnsupportedPolicyBehavior,
    Waiver,
};
use serde_json::json;

fn fixture_schema_pack() -> SchemaPack {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../schemas/snapshots/schema-pack.v1.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {}: {e}", path.display()),
    };
    match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => panic!("failed to parse {}: {e}", path.display()),
    }
}

fn base_org() -> OrgGraph {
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
    OrgGraph {
        aws_org_id: Some("o-org1234567".to_owned()),
        break_glass: BreakGlassConfig {
            aws_principal_arns: vec!["arn:aws:iam::*:role/OrgBreakGlass*".to_owned()],
            azure_principal_ids: vec![],
            gcp_principals: vec![],
            protect_aws_role_creation: false,
        },
        scopes,
    }
}

fn simple_policy(id: &str, intent: ControlIntent) -> PolicyDefinition {
    PolicyDefinition {
        id: id.to_owned(),
        description: "test policy".to_owned(),
        metadata: PolicyMetadata::default(),
        scopes: vec!["prod".to_owned()],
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
fn detects_org_graph_cycles_and_dangling_scopes() {
    let mut org = base_org();
    if let Some(root) = org.scopes.get_mut("root") {
        root.parent = Some("prod".to_owned()); // creates root -> prod -> root cycle
    }
    let spec = PolicySpec {
        schema_version: POLICY_SPEC_VERSION.to_owned(),
        org,
        policies: vec![simple_policy(
            "p1",
            ControlIntent::RestrictRegions {
                regions: vec!["us-east-1".to_owned()],
                exempt_global_services: true,
            },
        )],
    };
    let out = compile(
        &spec,
        &fixture_schema_pack(),
        &Lockfile::default(),
        "2026-12-02T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC && d.message.contains("cycle"))
    );
}

#[test]
fn enforces_clock_driven_waiver_expiry() {
    let mut pol = simple_policy(
        "block-public",
        ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: false,
        },
    );
    pol.waivers.push(Waiver {
        id: "wv-1".to_owned(),
        scope: Some("prod".to_owned()),
        principal: None,
        owner: "sec@example.com".to_owned(),
        reason: "Temporary migration".to_owned(),
        expires_at: "2026-12-10T00:00:00Z".to_owned(),
    });
    let spec = PolicySpec {
        schema_version: POLICY_SPEC_VERSION.to_owned(),
        org: base_org(),
        policies: vec![pol],
    };

    // Before expiry -> succeeds (with partial warning on AWS)
    let before = compile(
        &spec,
        &fixture_schema_pack(),
        &Lockfile::default(),
        "2026-12-02T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(before.bundle.is_some());
    assert!(
        !before
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_WAIVER_EXPIRED)
    );

    // At or after expiry -> fails with E_WAIVER_EXPIRED
    let after = compile(
        &spec,
        &fixture_schema_pack(),
        &Lockfile::default(),
        "2026-12-10T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(after.bundle.is_none());
    assert!(
        after
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_WAIVER_EXPIRED && d.is_error())
    );
}

#[test]
fn rejects_audit_mode_and_enforces_fail_closed_honesty() {
    let pack = fixture_schema_pack();

    // 1. Audit mode rejected with E_PREVENTIVE_ONLY
    let mut audit_pol = simple_policy(
        "audit-attempt",
        ControlIntent::RestrictRegions {
            regions: vec!["us-east-1".to_owned()],
            exempt_global_services: true,
        },
    );
    audit_pol.mode = EnforcementMode::Audit;
    let audit_out = compile(
        &PolicySpec {
            schema_version: POLICY_SPEC_VERSION.to_owned(),
            org: base_org(),
            policies: vec![audit_pol],
        },
        &pack,
        &Lockfile::default(),
        "2026-12-02T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(audit_out.bundle.is_none());
    assert!(
        audit_out
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_PREVENTIVE_ONLY)
    );
    assert_eq!(audit_out.coverage.entries.len(), 3);

    // 2. RequireTagsOnCreate fails closed on GCP by default
    let mut tags = BTreeMap::new();
    tags.insert("owner".to_owned(), TagConstraint::default());
    let tag_pol = simple_policy(
        "require-tags",
        ControlIntent::RequireTagsOnCreate {
            required_tags: tags,
            resource_types: vec!["storage_bucket".to_owned()],
        },
    );
    let fail_closed = compile(
        &PolicySpec {
            schema_version: POLICY_SPEC_VERSION.to_owned(),
            org: base_org(),
            policies: vec![tag_pol.clone()],
        },
        &pack,
        &Lockfile::default(),
        "2026-12-02T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(fail_closed.bundle.is_none());
    assert!(
        fail_closed
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.cloud == Some(Cloud::Gcp))
    );

    // 3. Explicit onUnsupported = Skip succeeds and records Skipped in CoverageReport
    let mut skip_pol = tag_pol;
    skip_pol.on_unsupported = UnsupportedPolicyBehavior::Skip;
    let skip_out = compile(
        &PolicySpec {
            schema_version: POLICY_SPEC_VERSION.to_owned(),
            org: base_org(),
            policies: vec![skip_pol],
        },
        &pack,
        &Lockfile::default(),
        "2026-12-02T00:00:00Z",
        &CompileOptions::default(),
    );
    assert!(skip_out.bundle.is_some());
    assert!(skip_out.diagnostics.iter().any(|d| {
        d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT
            && d.severity == DiagnosticSeverity::Warning
            && d.cloud == Some(Cloud::Aws)
    }));
    let gcp_cov = skip_out
        .coverage
        .entries
        .iter()
        .find(|e| e.cloud == Cloud::Gcp);
    assert_eq!(gcp_cov.map(|c| c.status), Some(CoverageStatus::Skipped));
    assert_eq!(gcp_cov.map(|c| c.fidelity), Some(Fidelity::Unsupported));
}

#[test]
fn schema_gate_detects_drift_across_aws_azure_and_gcp() {
    let pack = fixture_schema_pack();
    let doc_json = r#"{"Version":"2012-10-17","Statement":[{"Sid":"Bad","Effect":"Deny","Action":["s3:HallucinatedAction"],"Resource":"*","Condition":{"StringEquals":{"s3:FakeKey":"x"}}}]}"#.to_owned();
    let bundle = PolicyBundle {
        schema_version: POLICY_BUNDLE_VERSION.to_owned(),
        schema_lock: BundleSchemaLock {
            schema_pack_version: SCHEMA_PACK_VERSION.to_owned(),
            digest_sha256: "test-digest".to_owned(),
            fetched_at_utc: "2026-12-02T00:00:00Z".to_owned(),
        },
        aws: AwsBundle {
            scps: vec![AwsPolicyDoc {
                logical_id: "scp_0".to_owned(),
                name: "scp-0".to_owned(),
                description: "test".to_owned(),
                policy_type: AwsPolicyType::ServiceControlPolicy,
                byte_len: doc_json.len(),
                document_json: doc_json,
                source_policy_ids: vec!["p-aws".to_owned()],
                statement_ids: vec!["Bad".to_owned()],
            }],
            rcps: vec![],
            attachments: vec![],
        },
        azure: AzureBundle {
            custom_definitions: vec![AzureCustomDefinition {
                logical_id: "az_custom_0".to_owned(),
                name: "az-custom-0".to_owned(),
                display_name: "Bad Alias".to_owned(),
                description: "test".to_owned(),
                mode: "Indexed".to_owned(),
                scope_kind: AzureTargetKind::ManagementGroup,
                management_group_id: "mg-prod".to_owned(),
                policy_rule: json!({
                    "if": { "field": "Microsoft.Fake/widgets/isPublic", "equals": true },
                    "then": { "effect": "deny" }
                }),
                parameters: BTreeMap::new(),
                source_policy_id: "p-az".to_owned(),
            }],
            initiatives: vec![],
            assignments: vec![AzureAssignment {
                logical_id: "az_assign_0".to_owned(),
                name: "az-assign-0".to_owned(),
                display_name: "Bad GUID".to_owned(),
                scope_kind: AzureTargetKind::ManagementGroup,
                scope_id: "mg-prod".to_owned(),
                policy_ref: AzurePolicyRef::Builtin {
                    definition_id: "/providers/Microsoft.Authorization/policyDefinitions/00000000-0000-0000-0000-000000000000".to_owned(),
                    guid: "00000000-0000-0000-0000-000000000000".to_owned(),
                },
                enforcement_mode: AzureEnforcementMode::Default,
                parameter_values: BTreeMap::new(),
                source_policy_ids: vec!["p-az".to_owned()],
            }],
            exemptions: vec![],
        },
        gcp: GcpBundle {
            custom_constraints: vec![GcpCustomConstraint {
                logical_id: "gcp_cc_0".to_owned(),
                name: "organizations/123/customConstraints/custom.badCel".to_owned(),
                parent_org: "organizations/123".to_owned(),
                display_name: "Bad CEL".to_owned(),
                description: "test".to_owned(),
                resource_types: vec!["storage.googleapis.com/Bucket".to_owned()],
                method_types: vec!["CREATE".to_owned()],
                condition_cel: "resource.nonExistentField.startsWith('foo')".to_owned(),
                action_type: GcpActionType::Deny,
                source_policy_id: "p-gcp".to_owned(),
            }],
            org_policies: vec![GcpOrgPolicy {
                logical_id: "gcp_op_0".to_owned(),
                parent_target: "folders/987".to_owned(),
                constraint_name: "constraints/storage.fakeConstraint".to_owned(),
                inherit_from_parent: false,
                reset: false,
                rules: vec![GcpOrgPolicyRule {
                    enforce: Some(true),
                    allow_all: None,
                    deny_all: None,
                    allowed_values: vec![],
                    denied_values: vec![],
                    condition_cel: None,
                }],
                source_policy_ids: vec!["p-gcp".to_owned()],
            }],
        },
        coverage: CoverageReport {
            schema_version: COVERAGE_REPORT_VERSION.to_owned(),
            generated_at_utc: "2026-12-02T00:00:00Z".to_owned(),
            entries: vec![],
        },
    };

    let diags = validate_bundle_against_schemas(&bundle, &pack);
    assert!(
        diags
            .iter()
            .all(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
    );
    // Expect 2 AWS (action + condition key), 2 Azure (alias + GUID), 2 GCP (CEL field + managed constraint)
    assert_eq!(
        diags.len(),
        6,
        "expected 6 E_SCHEMA_DRIFT errors, got: {diags:#?}"
    );
}

const NOW: &str = "2026-12-02T00:00:00Z";

fn compile_spec(org: OrgGraph, policies: Vec<PolicyDefinition>) -> CompileOutput {
    compile(
        &PolicySpec {
            schema_version: POLICY_SPEC_VERSION.to_owned(),
            org,
            policies,
        },
        &fixture_schema_pack(),
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    )
}

fn has_invalid_spec(out: &CompileOutput, needle: &str) -> bool {
    out.diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC && d.message.contains(needle))
}

fn sandbox_scope_waiver() -> Waiver {
    Waiver {
        id: "wv-sandbox".to_owned(),
        scope: Some("prod".to_owned()),
        principal: None,
        owner: "sec@example.com".to_owned(),
        reason: "Temporary migration".to_owned(),
        expires_at: "2027-01-01T00:00:00Z".to_owned(),
    }
}

fn perimeter_rcp_policy() -> PolicyDefinition {
    simple_policy(
        "block-public-rcp",
        ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: true,
        },
    )
}

#[test]
fn aws_org_id_required_for_org_perimeter_rcp_and_scope_waivers() {
    let mut no_org_id = base_org();
    no_org_id.aws_org_id = None;

    // (a) AWS org-perimeter RCP without awsOrgId -> E_INVALID_SPEC.
    let rcp = compile_spec(no_org_id.clone(), vec![perimeter_rcp_policy()]);
    assert!(rcp.bundle.is_none());
    assert!(
        has_invalid_spec(&rcp, "requires `org.awsOrgId`"),
        "{:#?}",
        rcp.diagnostics
    );

    // (b) AWS-applicable scope waiver without awsOrgId -> E_INVALID_SPEC.
    let mut waived = simple_policy(
        "block-public-waived",
        ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: false,
        },
    );
    waived.waivers.push(sandbox_scope_waiver());
    let scope_waiver = compile_spec(no_org_id.clone(), vec![waived.clone()]);
    assert!(scope_waiver.bundle.is_none());
    assert!(has_invalid_spec(&scope_waiver, "requires `org.awsOrgId`"));

    // Scope waivers on non-AWS policies do not need an AWS org ID.
    let mut azure_only = waived.clone();
    azure_only.clouds = vec![Cloud::Azure];
    let azure_out = compile_spec(no_org_id.clone(), vec![azure_only]);
    assert!(
        !has_invalid_spec(&azure_out, "awsOrgId"),
        "{:#?}",
        azure_out.diagnostics
    );

    // Malformed awsOrgId is rejected even when present.
    let mut bad_org_id = base_org();
    bad_org_id.aws_org_id = Some("org1234567".to_owned());
    let bad = compile_spec(bad_org_id, vec![perimeter_rcp_policy()]);
    assert!(has_invalid_spec(&bad, "not a valid AWS Organizations ID"));

    // Valid awsOrgId compiles both shapes.
    let ok = compile_spec(base_org(), vec![perimeter_rcp_policy(), waived]);
    assert!(ok.bundle.is_some(), "{:#?}", ok.diagnostics);
}

#[test]
fn azure_cmk_fidelity_is_scope_aware() {
    let object_only = ControlIntent::RequireCmkEncryption {
        scopes: vec![EncryptionScope::ObjectStorage],
        kms_key_pattern: None,
    };
    assert_eq!(
        intent_fidelity(&object_only, Cloud::Azure),
        (Fidelity::PreventiveFull, None)
    );

    let object_and_block = ControlIntent::RequireCmkEncryption {
        scopes: vec![
            EncryptionScope::ObjectStorage,
            EncryptionScope::BlockStorage,
        ],
        kms_key_pattern: None,
    };
    let (fidelity, rationale) = intent_fidelity(&object_and_block, Cloud::Azure);
    assert_eq!(fidelity, Fidelity::PreventivePartial);
    assert_eq!(
        rationale,
        Some(
            "Custom Deny Azure Policy enforces CMK on Microsoft.Storage/storageAccounts; block storage, database, and secrets CMK aliases are not yet covered in v0.1."
        )
    );

    let empty_scopes = ControlIntent::RequireCmkEncryption {
        scopes: vec![],
        kms_key_pattern: None,
    };
    assert_eq!(
        intent_fidelity(&empty_scopes, Cloud::Azure).0,
        Fidelity::PreventivePartial
    );

    // Compiled coverage + warnings reflect the scope-aware Azure fidelity.
    let out = compile_spec(base_org(), vec![simple_policy("cmk", object_and_block)]);
    let azure_cov = out
        .coverage
        .entries
        .iter()
        .find(|e| e.cloud == Cloud::Azure);
    assert_eq!(
        azure_cov.map(|c| c.fidelity),
        Some(Fidelity::PreventivePartial)
    );
    assert!(out.diagnostics.iter().any(|d| {
        d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT && d.cloud == Some(Cloud::Azure)
    }));

    let full = compile_spec(base_org(), vec![simple_policy("cmk-obj", object_only)]);
    let azure_full = full
        .coverage
        .entries
        .iter()
        .find(|e| e.cloud == Cloud::Azure);
    assert_eq!(
        azure_full.map(|c| c.fidelity),
        Some(Fidelity::PreventiveFull)
    );
}

#[test]
fn region_table_normalizes_across_all_three_clouds() {
    let golden = vec![
        "us-east-1".to_owned(),
        "us-west-2".to_owned(),
        "eu-west-1".to_owned(),
    ];
    // Matches tests/golden/01-restrict-regions/expected-bundle.json.
    assert_eq!(
        resolve_regions_for_cloud(&golden, Cloud::Aws),
        Ok(vec![
            "eu-west-1".to_owned(),
            "us-east-1".to_owned(),
            "us-west-2".to_owned()
        ])
    );
    assert_eq!(
        resolve_regions_for_cloud(&golden, Cloud::Azure),
        Ok(vec![
            "eastus".to_owned(),
            "westeurope".to_owned(),
            "westus2".to_owned()
        ])
    );
    assert_eq!(
        resolve_regions_for_cloud(&golden, Cloud::Gcp),
        Ok(vec![
            "in:europe-west1-locations".to_owned(),
            "in:us-east1-locations".to_owned(),
            "in:us-west2-locations".to_owned(),
        ])
    );

    let ap = resolve_region("ap-southeast-1");
    assert_eq!(ap.map(|m| m.azure), Ok("southeastasia"));
    assert_eq!(
        resolve_region("ap-southeast-1").map(|m| m.gcp_location),
        Ok("in:asia-southeast1-locations")
    );

    // Duplicates collapse deterministically.
    let dup = vec!["us-east-1".to_owned(), "us-east-1".to_owned()];
    assert_eq!(
        resolve_regions_for_cloud(&dup, Cloud::Azure),
        Ok(vec!["eastus".to_owned()])
    );

    assert!(resolve_region("mars-north-1").is_err());
    assert!(
        resolve_region("eastus").is_err(),
        "native Azure names are not canonical codes"
    );
    assert!(resolve_regions_for_cloud(&[], Cloud::Gcp).is_err());
}

#[test]
fn restrict_regions_rejects_unknown_and_empty_region_lists() {
    let unknown = simple_policy(
        "bad-regions",
        ControlIntent::RestrictRegions {
            regions: vec!["us-east-1".to_owned(), "mars-north-1".to_owned()],
            exempt_global_services: true,
        },
    );
    let out = compile_spec(base_org(), vec![unknown]);
    assert!(out.bundle.is_none());
    assert!(has_invalid_spec(
        &out,
        "unknown canonical region `mars-north-1`"
    ));

    let empty = simple_policy(
        "empty-regions",
        ControlIntent::RestrictRegions {
            regions: vec![],
            exempt_global_services: true,
        },
    );
    let out = compile_spec(base_org(), vec![empty]);
    assert!(out.bundle.is_none());
    assert!(has_invalid_spec(&out, "lists no regions"));
}

#[test]
fn rejects_policy_scope_without_targets_for_a_targeted_cloud() {
    let mut org = base_org();
    if let Some(prod) = org.scopes.get_mut("prod") {
        prod.targets.gcp.clear();
    }
    let pol = simple_policy(
        "regions",
        ControlIntent::RestrictRegions {
            regions: vec!["us-east-1".to_owned()],
            exempt_global_services: true,
        },
    );
    let out = compile_spec(org.clone(), vec![pol.clone()]);
    assert!(out.bundle.is_none());
    let diag = out.diagnostics.iter().find(|d| {
        d.code == DiagnosticCode::E_INVALID_SPEC && d.message.contains("binds no `gcp` targets")
    });
    assert_eq!(diag.and_then(|d| d.cloud), Some(Cloud::Gcp));
    assert_eq!(diag.and_then(|d| d.scope.clone()), Some("prod".to_owned()));

    // Dropping GCP from `.clouds(...)` makes the same scope valid.
    let mut aws_azure = pol;
    aws_azure.clouds = vec![Cloud::Aws, Cloud::Azure];
    let ok = compile_spec(org, vec![aws_azure]);
    assert!(
        !ok.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC)
    );
}

fn bundle_with_scp(doc: AwsPolicyDoc, rcps: Vec<AwsPolicyDoc>) -> PolicyBundle {
    PolicyBundle {
        schema_version: POLICY_BUNDLE_VERSION.to_owned(),
        schema_lock: BundleSchemaLock {
            schema_pack_version: SCHEMA_PACK_VERSION.to_owned(),
            digest_sha256: "test-digest".to_owned(),
            fetched_at_utc: NOW.to_owned(),
        },
        aws: AwsBundle {
            scps: vec![doc],
            rcps,
            attachments: vec![],
        },
        azure: AzureBundle::default(),
        gcp: GcpBundle::default(),
        coverage: CoverageReport {
            schema_version: COVERAGE_REPORT_VERSION.to_owned(),
            generated_at_utc: NOW.to_owned(),
            entries: vec![],
        },
    }
}

fn scp_doc(document_json: String, byte_len: usize, policy_type: AwsPolicyType) -> AwsPolicyDoc {
    AwsPolicyDoc {
        logical_id: "scp_ext".to_owned(),
        name: "scp-ext".to_owned(),
        description: "external".to_owned(),
        policy_type,
        byte_len,
        document_json,
        source_policy_ids: vec!["p-ext".to_owned()],
        statement_ids: vec![],
    }
}

#[test]
fn schema_gate_reports_oversized_and_corrupt_external_bundles_without_panicking() {
    let pack = fixture_schema_pack();

    // Oversized SCP (> 5120 bytes) with honest byteLen -> E_AWS_SCP_BUDGET_EXCEEDED.
    let padding = "x".repeat(6000);
    let big_json = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"{padding}","Effect":"Deny","Action":["s3:PutBucketAcl"],"Resource":"*"}}]}}"#
    );
    let big_len = big_json.len();
    let oversized = bundle_with_scp(
        scp_doc(big_json, big_len, AwsPolicyType::ServiceControlPolicy),
        vec![],
    );
    let diags = validate_bundle_against_schemas(&oversized, &pack);
    assert_eq!(diags.len(), 1, "{diags:#?}");
    assert_eq!(diags[0].code, DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED);

    // Lying byteLen (claims small, document is large) still trips the quota + drift.
    let lying_json = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Sid":"{padding}","Effect":"Deny","Action":["s3:PutBucketAcl"],"Resource":"*"}}]}}"#
    );
    let lying = bundle_with_scp(
        scp_doc(lying_json, 10, AwsPolicyType::ServiceControlPolicy),
        vec![],
    );
    let diags = validate_bundle_against_schemas(&lying, &pack);
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.message.contains("byteLen"))
    );
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED)
    );

    // RCP listed under `scps` and SCP listed under `rcps` -> E_SCHEMA_DRIFT, plus invalid JSON.
    let small = r#"{"Version":"2012-10-17","Statement":[]}"#.to_owned();
    let small_len = small.len();
    let mislabeled = bundle_with_scp(
        scp_doc(
            small.clone(),
            small_len,
            AwsPolicyType::ResourceControlPolicy,
        ),
        vec![scp_doc(
            "not json".to_owned(),
            8,
            AwsPolicyType::ServiceControlPolicy,
        )],
    );
    let diags = validate_bundle_against_schemas(&mislabeled, &pack);
    assert!(
        diags
            .iter()
            .all(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT),
        "{diags:#?}"
    );
    assert_eq!(
        diags
            .iter()
            .filter(|d| d.message.contains("policyType"))
            .count(),
        2,
        "{diags:#?}"
    );
    assert!(diags.iter().any(|d| d.message.contains("invalid JSON")));
}

#[test]
fn golden_specs_pass_structural_validation() {
    let golden_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden");
    let mut checked = 0usize;
    let mut dirs: Vec<_> = std::fs::read_dir(&golden_dir)
        .unwrap_or_else(|e| panic!("failed to list {}: {e}", golden_dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("failed to list {}: {e}", dir.display()))
            .flatten()
            .map(|e| e.path())
            .collect();
        files.sort();
        for file in files {
            let Some(name) = file.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !(name.starts_with("spec") && name.ends_with(".json")) {
                continue;
            }
            let raw = std::fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", file.display()));
            let spec: PolicySpec = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{} failed PolicySpec parse: {e}", file.display()));
            let out = compile(
                &spec,
                &fixture_schema_pack(),
                &Lockfile::default(),
                NOW,
                &CompileOptions::default(),
            );
            let invalid: Vec<_> = out
                .diagnostics
                .iter()
                .filter(|d| d.code == DiagnosticCode::E_INVALID_SPEC)
                .collect();
            assert!(
                invalid.is_empty(),
                "golden spec {} must pass Pass 1 validation: {invalid:#?}",
                file.display()
            );
            checked += 1;
        }
    }
    assert!(checked >= 5, "expected >= 5 golden specs, found {checked}");
}

#[test]
fn compiled_golden_5_bundles_pass_all_69_multi_cloud_conformance_vectors() {
    let pack = fixture_schema_pack();
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let pairs = [
        (
            "restrict_regions",
            "tests/golden/01-restrict-regions/spec.json",
        ),
        (
            "block_public_storage",
            "tests/golden/02-block-public-storage/spec.json",
        ),
        (
            "require_tags_on_create",
            "tests/golden/03-require-tags-on-create/spec.json",
        ),
        (
            "require_cmk_encryption",
            "tests/golden/04-require-cmk-encryption/spec.json",
        ),
        (
            "protect_audit_logging",
            "tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json",
        ),
    ];

    let mut total = 0usize;
    let mut passed = 0usize;
    for (control, spec_rel) in pairs {
        let spec_raw = match std::fs::read_to_string(root.join(spec_rel)) {
            Ok(s) => s,
            Err(e) => panic!("failed reading {spec_rel}: {e}"),
        };
        let spec: PolicySpec = match serde_json::from_str(&spec_raw) {
            Ok(s) => s,
            Err(e) => panic!("failed parsing {spec_rel}: {e}"),
        };
        let out = compile(
            &spec,
            &pack,
            &Lockfile::default(),
            "2026-12-02T00:00:00Z",
            &CompileOptions::default(),
        );
        let Some(bundle) = out.bundle else {
            panic!("failed to compile {spec_rel}: {:#?}", out.diagnostics);
        };

        let suite_rel = format!("conformance/{control}.json");
        let suite_raw = match std::fs::read_to_string(root.join(&suite_rel)) {
            Ok(s) => s,
            Err(e) => panic!("failed reading {suite_rel}: {e}"),
        };
        let suite: ConformanceSuite = match serde_json::from_str(&suite_raw) {
            Ok(s) => s,
            Err(e) => panic!("failed parsing {suite_rel}: {e}"),
        };
        let report = poly_sim::evaluate_suite(&bundle, &suite);
        assert!(report.errors.is_empty(), "{control}: {:?}", report.errors);
        let mut failure_msgs = String::new();
        for f in report.failures() {
            failure_msgs.push_str(&f.failure_report());
        }
        assert!(
            failure_msgs.is_empty(),
            "compiled bundle for {control} failed behavioral vectors:\n{failure_msgs}"
        );
        total += report.total;
        passed += report.passed;
    }

    // 11 restrict_regions + 16 block_public_storage + 10 tags + 13 cmk + 19 audit logging.
    assert_eq!(total, 69);
    assert_eq!(passed, 69);
}

// ---------------------------------------------------------------------------
// v0.2 preventive controls: validation + capability matrix (Wave 2A)
// ---------------------------------------------------------------------------

fn tls(services: Vec<TlsService>, min: Option<&str>) -> ControlIntent {
    ControlIntent::RequireTlsInTransit {
        services,
        min_tls_version: min.map(str::to_owned),
        enforce_rcp: false,
    }
}

fn perimeter(org_ids: &[&str], domains: &[&str]) -> ControlIntent {
    ControlIntent::EnforceDataPerimeter {
        allowed_org_ids: org_ids.iter().map(|s| (*s).to_owned()).collect(),
        allowed_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
        services: vec![],
        require_secure_transport: true,
    }
}

#[test]
fn v0_2_controls_reject_structurally_invalid_parameters() {
    let cases: Vec<(ControlIntent, &str)> = vec![
        (tls(vec![], None), "lists no services"),
        (
            tls(vec![TlsService::ObjectStorage], Some("1.1")),
            "unsupported `minTlsVersion` `1.1`",
        ),
        (
            ControlIntent::BlockPublicNetwork { targets: vec![] },
            "block_public_network lists no targets",
        ),
        (
            ControlIntent::RestrictStaticCredentials {
                block_root_usage: false,
                block_long_lived_keys: false,
                block_storage_shared_keys: false,
            },
            "would enforce nothing",
        ),
        (
            ControlIntent::RestrictServices {
                denied_services: vec![],
                allowed_services: vec![],
            },
            "neither `deniedServices` nor `allowedServices`",
        ),
        (
            ControlIntent::RestrictServices {
                denied_services: vec!["rds".to_owned()],
                allowed_services: vec!["s3".to_owned()],
            },
            "sets both `deniedServices` and `allowedServices`",
        ),
        (
            ControlIntent::RestrictServices {
                denied_services: vec![" ".to_owned()],
                allowed_services: vec![],
            },
            "empty service name",
        ),
        (
            perimeter(&["org1234567"], &["C03abc123"]),
            "is not a valid AWS Organizations ID",
        ),
        (
            perimeter(&["o-org1234567"], &[]),
            "targets GCP but lists no `allowedDomains`",
        ),
    ];
    for (intent, needle) in cases {
        let out = compile_spec(base_org(), vec![simple_policy("v02", intent.clone())]);
        assert!(out.bundle.is_none(), "{intent:?} must not compile");
        assert!(
            has_invalid_spec(&out, needle),
            "{intent:?}: expected E_INVALID_SPEC containing `{needle}`, got {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn enforce_data_perimeter_aws_org_id_resolution() {
    let mut no_org_id = base_org();
    no_org_id.aws_org_id = None;

    // No allowedOrgIds and no org.awsOrgId -> E_INVALID_SPEC on AWS.
    let missing = compile_spec(
        no_org_id.clone(),
        vec![simple_policy("dp", perimeter(&[], &["C03abc123"]))],
    );
    assert!(
        has_invalid_spec(&missing, "lists no `allowedOrgIds`"),
        "{:#?}",
        missing.diagnostics
    );

    // org.awsOrgId fallback satisfies the AWS requirement.
    let fallback = compile_spec(
        base_org(),
        vec![simple_policy("dp", perimeter(&[], &["C03abc123"]))],
    );
    assert!(
        !has_invalid_spec(&fallback, "allowedOrgIds"),
        "{:#?}",
        fallback.diagnostics
    );

    // Explicit allowedOrgIds satisfy the AWS requirement without org.awsOrgId.
    let explicit = compile_spec(
        no_org_id.clone(),
        vec![simple_policy(
            "dp",
            perimeter(&["o-org1234567"], &["C03abc123"]),
        )],
    );
    assert!(
        !has_invalid_spec(&explicit, "allowedOrgIds"),
        "{:#?}",
        explicit.diagnostics
    );

    // Non-AWS / non-GCP targets skip the cloud-specific requirements.
    let mut azure_only = simple_policy("dp-az", perimeter(&[], &[]));
    azure_only.clouds = vec![Cloud::Azure];
    let az = compile_spec(no_org_id, vec![azure_only]);
    assert!(
        !az.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC),
        "{:#?}",
        az.diagnostics
    );
}

#[test]
fn v0_2_valid_parameters_pass_structural_validation() {
    let intents = vec![
        tls(vec![TlsService::ObjectStorage], Some("1.2")),
        tls(vec![TlsService::Database], Some("1.3")),
        ControlIntent::BlockPublicNetwork {
            targets: vec![PublicNetworkTarget::ComputeVm],
        },
        ControlIntent::RestrictStaticCredentials {
            block_root_usage: false,
            block_long_lived_keys: true,
            block_storage_shared_keys: false,
        },
        ControlIntent::RestrictServices {
            denied_services: vec!["relational_database".to_owned()],
            allowed_services: vec![],
        },
        ControlIntent::RestrictServices {
            denied_services: vec![],
            allowed_services: vec!["object_storage".to_owned()],
        },
        perimeter(&["o-org1234567"], &["C03abc123"]),
    ];
    for intent in intents {
        let out = compile_spec(base_org(), vec![simple_policy("v02", intent.clone())]);
        assert!(
            !out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC),
            "{intent:?}: {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn v0_2_capability_matrix_classifies_every_cloud() {
    use Fidelity::{PreventiveFull as Full, PreventivePartial as Partial, Unsupported};

    let obj = tls(vec![TlsService::ObjectStorage], None);
    let obj_db = tls(vec![TlsService::ObjectStorage, TlsService::Database], None);
    let db = tls(vec![TlsService::Database], None);
    let api = tls(vec![TlsService::Api], None);
    assert_eq!(intent_fidelity(&obj, Cloud::Aws).0, Full);
    assert_eq!(intent_fidelity(&db, Cloud::Aws).0, Partial);
    assert_eq!(intent_fidelity(&obj, Cloud::Azure).0, Full);
    assert_eq!(intent_fidelity(&obj_db, Cloud::Azure).0, Partial);
    assert_eq!(intent_fidelity(&db, Cloud::Azure).0, Unsupported);
    assert_eq!(intent_fidelity(&api, Cloud::Azure).0, Unsupported);
    assert_eq!(intent_fidelity(&db, Cloud::Gcp).0, Partial);
    assert_eq!(intent_fidelity(&obj, Cloud::Gcp).0, Unsupported);
    assert_eq!(intent_fidelity(&api, Cloud::Gcp).0, Unsupported);

    let network_all = ControlIntent::BlockPublicNetwork {
        targets: vec![
            PublicNetworkTarget::ComputeVm,
            PublicNetworkTarget::Database,
            PublicNetworkTarget::InternetGateway,
        ],
    };
    let network_vm = ControlIntent::BlockPublicNetwork {
        targets: vec![PublicNetworkTarget::ComputeVm],
    };
    let network_db = ControlIntent::BlockPublicNetwork {
        targets: vec![PublicNetworkTarget::Database],
    };
    let network_igw = ControlIntent::BlockPublicNetwork {
        targets: vec![PublicNetworkTarget::InternetGateway],
    };
    let creds = ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: true,
        block_storage_shared_keys: true,
    };
    let creds_root_only = ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: false,
        block_storage_shared_keys: false,
    };
    let creds_shared_only = ControlIntent::RestrictStaticCredentials {
        block_root_usage: false,
        block_long_lived_keys: false,
        block_storage_shared_keys: true,
    };
    let services = ControlIntent::RestrictServices {
        denied_services: vec!["rds".to_owned()],
        allowed_services: vec![],
    };
    let dp = perimeter(&["o-org1234567"], &["C03abc123"]);
    let expected = [
        (&network_all, [Partial, Partial, Partial]),
        (&network_vm, [Partial, Full, Full]),
        (&network_db, [Unsupported, Unsupported, Full]),
        (&network_igw, [Partial, Unsupported, Unsupported]),
        (&creds, [Full, Partial, Full]),
        (&creds_root_only, [Full, Unsupported, Unsupported]),
        (&creds_shared_only, [Unsupported, Full, Unsupported]),
        (&services, [Full, Full, Full]),
        (&dp, [Full, Partial, Full]),
    ];
    for (intent, fidelities) in expected {
        for (cloud, want) in [Cloud::Aws, Cloud::Azure, Cloud::Gcp]
            .into_iter()
            .zip(fidelities)
        {
            let (got, rationale) = intent_fidelity(intent, cloud);
            assert_eq!(got, want, "{} on {}", intent.slug(), cloud.as_str());
            assert_eq!(
                rationale.is_some(),
                want != Full,
                "{} on {}: non-full fidelity must carry a rationale",
                intent.slug(),
                cloud.as_str()
            );
        }
    }
}

#[test]
fn compiled_v0_2_controls_pass_all_57_multi_cloud_conformance_vectors() {
    let pack = fixture_schema_pack();
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let spec_raw = match std::fs::read_to_string(root.join("tests/v02-controls/spec-all-five.json"))
    {
        Ok(s) => s,
        Err(e) => panic!("failed reading v02-controls spec: {e}"),
    };
    let full_spec: PolicySpec = match serde_json::from_str(&spec_raw) {
        Ok(s) => s,
        Err(e) => panic!("failed parsing v02-controls spec: {e}"),
    };

    // 1. All 5 controls compile together cleanly against live SchemaPack (0 errors, 0 drift).
    let combined = compile(
        &full_spec,
        &pack,
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    );
    let combined_errors: Vec<_> = combined
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Error)
        .collect();
    assert!(
        combined_errors.is_empty(),
        "combined v0.2 spec must compile without errors: {combined_errors:#?}"
    );
    assert!(
        combined.bundle.is_some(),
        "combined v0.2 spec must emit a PolicyBundle"
    );

    // 2. Each of the 5 controls compiled individually passes 100% of its multi-cloud conformance suite.
    let mut total = 0usize;
    let mut passed = 0usize;
    for policy in &full_spec.policies {
        let slug = match &policy.intent {
            Some(intent) => intent.slug(),
            None => panic!("v0.2 fixture policy `{}` missing intent", policy.id),
        };
        let single_spec = PolicySpec {
            schema_version: full_spec.schema_version.clone(),
            org: full_spec.org.clone(),
            policies: vec![policy.clone()],
        };
        let out = compile(
            &single_spec,
            &pack,
            &Lockfile::default(),
            NOW,
            &CompileOptions::default(),
        );
        let errors: Vec<_> = out
            .diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "v0.2 control `{slug}` compiled with errors: {errors:#?}"
        );
        let Some(bundle) = out.bundle else {
            panic!("v0.2 control `{slug}` emitted no bundle");
        };

        let suite_path = root.join(format!("conformance/{slug}.json"));
        let suite_raw = match std::fs::read_to_string(&suite_path) {
            Ok(s) => s,
            Err(e) => panic!("failed reading {}: {e}", suite_path.display()),
        };
        let suite: ConformanceSuite = match serde_json::from_str(&suite_raw) {
            Ok(s) => s,
            Err(e) => panic!("failed parsing {}: {e}", suite_path.display()),
        };

        for vector in &suite.vectors {
            total += 1;
            let res = poly_sim::evaluate_vector(&bundle, vector);
            assert!(
                res.passed,
                "v0.2 conformance vector `{slug}/{}` FAILED: expected {:?}, got {:?}, unsimulated={:?}, trace={:#?}",
                vector.id, res.expected, res.decision, res.unsimulated, res.trace
            );
            passed += 1;
        }
    }

    assert_eq!(
        total, 57,
        "expected 57 multi-cloud v0.2 conformance vectors"
    );
    assert_eq!(passed, total);
}

// ---------------------------------------------------------------------------
// v0.3 Pass 1 totality blockers
// ---------------------------------------------------------------------------

fn regions_policy(id: &str) -> PolicyDefinition {
    simple_policy(
        id,
        ControlIntent::RestrictRegions {
            regions: vec!["us-east-1".to_owned()],
            exempt_global_services: true,
        },
    )
}

fn assert_rejected(out: &CompileOutput, code: DiagnosticCode, needle: &str) {
    assert!(out.bundle.is_none(), "{needle}: no bundle on rejection");
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == code && d.is_error() && d.message.contains(needle)),
        "expected {code:?} containing `{needle}`: {:#?}",
        out.diagnostics
    );
}

type OrgMutation = fn(&mut OrgGraph);

#[test]
fn rejects_empty_whitespace_and_misprefixed_cloud_target_ids() {
    let mutations: [(&str, OrgMutation); 6] = [
        ("empty aws", |org| {
            if let Some(p) = org.scopes.get_mut("prod") {
                p.targets.aws[0].id = String::new();
            }
        }),
        ("space azure", |org| {
            if let Some(p) = org.scopes.get_mut("prod") {
                p.targets.azure[0].id = "mg prod".to_owned();
            }
        }),
        ("trailing gcp", |org| {
            if let Some(p) = org.scopes.get_mut("prod") {
                p.targets.gcp[0].id = "folders/987654321 ".to_owned();
            }
        }),
        ("empty gcp org", |org| {
            if let Some(r) = org.scopes.get_mut("root") {
                r.targets.gcp[0].id = String::new();
            }
        }),
        ("folder as org", |org| {
            if let Some(r) = org.scopes.get_mut("root") {
                r.targets.gcp[0].id = "folders/1".to_owned();
            }
        }),
        ("empty suffix", |org| {
            if let Some(p) = org.scopes.get_mut("prod") {
                p.targets.gcp[0].id = "folders/".to_owned();
            }
        }),
    ];
    for (label, mutate) in mutations {
        let mut org = base_org();
        mutate(&mut org);
        let out = compile_spec(org, vec![regions_policy("regions")]);
        assert!(out.bundle.is_none(), "{label}: rejected");
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC && d.message.contains("target")),
            "{label}: {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn gcp_lowering_returns_invalid_spec_instead_of_panicking_on_empty_org_id() {
    let mut org = base_org();
    if let Some(r) = org.scopes.get_mut("root") {
        r.targets.gcp[0].id = String::new();
    }
    let mut pol = simple_policy(
        "cmk",
        ControlIntent::RequireCmkEncryption {
            scopes: vec![EncryptionScope::ObjectStorage],
            kms_key_pattern: None,
        },
    );
    pol.clouds = vec![Cloud::Gcp];
    let spec = PolicySpec {
        schema_version: POLICY_SPEC_VERSION.to_owned(),
        org,
        policies: vec![pol],
    };
    let pack = fixture_schema_pack();
    let waivers = BTreeMap::new();
    let ctx = poly_core::lowering::LoweringContext {
        spec: &spec,
        schemas: &pack,
        lockfile: &Lockfile::default(),
        active_waivers: &waivers,
        repack: false,
        max_scps_per_target: 5,
    };
    let item = poly_core::LoweringItem {
        policy_id: "cmk".to_owned(),
        cloud: Cloud::Gcp,
        scope: "prod".to_owned(),
        fidelity: Fidelity::PreventiveFull,
        rationale: None,
    };
    let result = poly_core::lowering::gcp::lower_gcp(&ctx, &[&item]);
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC
                && d.message.contains("organizations/")),
        "{:#?}",
        result.diagnostics
    );
    assert!(result.bundle.custom_constraints.is_empty());
}

#[test]
fn azure_subscription_targets_compile_cleanly_in_v0_4() {
    let mut org = base_org();
    if let Some(p) = org.scopes.get_mut("prod") {
        p.targets.azure = vec![AzureTarget {
            kind: AzureTargetKind::Subscription,
            id: "00000000-1111-2222-3333-444444444444".to_owned(),
        }];
    }
    let out = compile_spec(org, vec![regions_policy("regions")]);
    assert!(
        !out.diagnostics.iter().any(|d| d.is_error()),
        "{:#?}",
        out.diagnostics
    );
    let bundle = match out.bundle {
        Some(b) => b,
        None => panic!("expected bundle for Azure subscription target"),
    };
    let sub_assignment = bundle
        .azure
        .assignments
        .iter()
        .find(|a| a.scope_id == "00000000-1111-2222-3333-444444444444");
    assert!(
        matches!(
            sub_assignment,
            Some(a) if a.scope_kind == AzureTargetKind::Subscription
        ),
        "expected Subscription-scoped AzureAssignment, got {:#?}",
        bundle.azure.assignments
    );
}

#[test]
fn rejects_bare_wildcard_and_empty_break_glass_arns() {
    for arn in ["*", " * ", "", "  "] {
        let mut org = base_org();
        org.break_glass.aws_principal_arns.push(arn.to_owned());
        let out = compile_spec(org, vec![regions_policy("regions")]);
        assert_rejected(&out, DiagnosticCode::E_INVALID_SPEC, "break-glass ARN");
    }
}

#[test]
fn rejects_policy_and_target_ids_that_collide_after_normalization() {
    let out = compile_spec(
        base_org(),
        vec![regions_policy("deny.x"), regions_policy("deny-x")],
    );
    assert_rejected(&out, DiagnosticCode::E_INVALID_SPEC, "both normalize to");
    assert!(has_invalid_spec(&out, "`deny.x`") && has_invalid_spec(&out, "`deny-x`"));

    let out = compile_spec(
        base_org(),
        vec![regions_policy("denyX"), regions_policy("deny_x")],
    );
    assert_rejected(&out, DiagnosticCode::E_INVALID_SPEC, "both normalize to");

    let mut org = base_org();
    if let Some(r) = org.scopes.get_mut("root") {
        r.targets.azure[0].id = "mg.a".to_owned();
    }
    if let Some(p) = org.scopes.get_mut("prod") {
        p.targets.azure[0].id = "mg-a".to_owned();
    }
    let out = compile_spec(org, vec![regions_policy("regions")]);
    assert_rejected(&out, DiagnosticCode::E_INVALID_SPEC, "both normalize to");
    assert!(has_invalid_spec(&out, "`mg.a`") && has_invalid_spec(&out, "`mg-a`"));

    let mut org = base_org();
    if let Some(p) = org.scopes.get_mut("prod") {
        p.targets.gcp.push(GcpTarget {
            kind: GcpTargetKind::Folder,
            id: "folders/ABC".to_owned(),
        });
        p.targets.gcp.push(GcpTarget {
            kind: GcpTargetKind::Folder,
            id: "folders/abc".to_owned(),
        });
    }
    let out = compile_spec(org, vec![regions_policy("regions")]);
    assert_rejected(&out, DiagnosticCode::E_INVALID_SPEC, "both normalize to");

    // The same target id bound in two scopes is one target, not a collision.
    let mut org = base_org();
    if let Some(p) = org.scopes.get_mut("prod") {
        p.targets.azure[0].id = "mg-root".to_owned();
    }
    let out = compile_spec(org, vec![regions_policy("regions")]);
    assert!(
        !has_invalid_spec(&out, "both normalize to"),
        "{:#?}",
        out.diagnostics
    );
}

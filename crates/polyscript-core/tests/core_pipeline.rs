//! Unit & pipeline tests for `polyscript-core` (Ticket 07).

use std::collections::{BTreeMap, BTreeSet};

use polyscript_core::{CompileOptions, compile, validate_bundle_against_schemas};
use polyscript_ir::{
    AwsBundle, AwsPolicyDoc, AwsPolicyType, AwsQuotas, AwsRcpServiceSchema, AwsSchemaCatalog,
    AwsServiceSchema, AwsTarget, AwsTargetKind, AzureAssignment, AzureBuiltinPolicy, AzureBundle,
    AzureCustomDefinition, AzureEnforcementMode, AzurePolicyRef, AzureSchemaCatalog, AzureTarget,
    AzureTargetKind, BreakGlassConfig, BundleSchemaLock, COVERAGE_REPORT_VERSION, Cloud,
    CloudTargets, ControlIntent, CoverageReport, CoverageStatus, DiagnosticCode,
    DiagnosticSeverity, EnforcementMode, Fidelity, GcpActionType, GcpBundle, GcpConstraintKind,
    GcpCustomConstraint, GcpCustomResourceSchema, GcpManagedConstraintSchema, GcpOrgPolicy,
    GcpOrgPolicyRule, GcpSchemaCatalog, GcpTarget, GcpTargetKind, Lockfile, OrgGraph,
    POLICY_BUNDLE_VERSION, POLICY_SPEC_VERSION, PartialPolicyBehavior, PolicyBundle,
    PolicyDefinition, PolicyMetadata, PolicySpec, SCHEMA_PACK_VERSION, SchemaPack, ScopeNode,
    StorageType, TagConstraint, UnsupportedPolicyBehavior, Waiver,
};
use serde_json::json;

fn fixture_schema_pack() -> SchemaPack {
    let mut aws_services = BTreeMap::new();
    aws_services.insert(
        "s3".to_owned(),
        AwsServiceSchema {
            prefix: "s3".to_owned(),
            actions: ["s3:PutBucketPublicAccessBlock", "s3:PutBucketAcl"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            condition_keys: ["s3:x-amz-acl", "s3:TlsVersion"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    );
    let mut rcp_services = BTreeMap::new();
    rcp_services.insert(
        "s3".to_owned(),
        AwsRcpServiceSchema {
            actions: ["s3:PutBucketAcl"].into_iter().map(str::to_owned).collect(),
            condition_keys: ["aws:PrincipalOrgID", "aws:SecureTransport"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    );

    let mut azure_builtins = BTreeMap::new();
    azure_builtins.insert(
        "allowed_locations".to_owned(),
        AzureBuiltinPolicy {
            guid: "e56962a6-4747-49cd-b67b-bf8b01975c4c".to_owned(),
            definition_id: "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c".to_owned(),
            display_name: "Allowed locations".to_owned(),
            mode: "Indexed".to_owned(),
            parameters: ["listOfAllowedLocations", "effect"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    );

    let mut gcp_managed = BTreeMap::new();
    gcp_managed.insert(
        "constraints/storage.publicAccessPrevention".to_owned(),
        GcpManagedConstraintSchema {
            name: "constraints/storage.publicAccessPrevention".to_owned(),
            kind: GcpConstraintKind::Boolean,
        },
    );
    let mut gcp_custom = BTreeMap::new();
    gcp_custom.insert(
        "storage.googleapis.com/Bucket".to_owned(),
        GcpCustomResourceSchema {
            resource_type: "storage.googleapis.com/Bucket".to_owned(),
            supported_methods: ["CREATE", "UPDATE"].into_iter().map(str::to_owned).collect(),
            fields: ["resource.encryption.defaultKmsKeyName", "resource.location"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
    );

    SchemaPack {
        schema_version: SCHEMA_PACK_VERSION.to_owned(),
        fetched_at_utc: "2026-12-02T00:00:00Z".to_owned(),
        digest_sha256: "test-digest".to_owned(),
        sources: BTreeMap::new(),
        aws: AwsSchemaCatalog {
            global_condition_keys: [
                "aws:RequestedRegion",
                "aws:RequestTag/${TagKey}",
                "aws:PrincipalArn",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            services: aws_services,
            rcp_supported_services: rcp_services,
            global_service_prefixes: BTreeSet::from(["iam".to_owned()]),
            quotas: AwsQuotas::default(),
        },
        azure: AzureSchemaCatalog {
            builtins: azure_builtins,
            aliases: [
                "location",
                "tags['*']",
                "Microsoft.Storage/storageAccounts/allowBlobPublicAccess",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        },
        gcp: GcpSchemaCatalog {
            managed_constraints: gcp_managed,
            custom_resources: gcp_custom,
        },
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
        break_glass: BreakGlassConfig {
            aws_principal_arns: vec!["arn:aws:iam::*:role/OrgBreakGlass*".to_owned()],
            azure_principal_ids: vec![],
            gcp_principals: vec![],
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
    assert!(!before.diagnostics.iter().any(|d| d.code == DiagnosticCode::E_WAIVER_EXPIRED));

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
    assert!(diags.iter().all(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT));
    // Expect 2 AWS (action + condition key), 2 Azure (alias + GUID), 2 GCP (CEL field + managed constraint)
    assert_eq!(diags.len(), 6, "expected 6 E_SCHEMA_DRIFT errors, got: {diags:#?}");
}

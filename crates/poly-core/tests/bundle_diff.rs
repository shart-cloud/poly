//! Semantic `PolicyBundle` diff engine tests (ticket `v0.3-01`).

use std::collections::BTreeMap;

use poly_core::diff::{
    AWS_POLICY_BYTE_BUDGET, BehaviorFlip, BundleDiff, ChangeKind, NO_CHANGES_TEXT, diff_bundles,
    format_diff_markdown, format_diff_text, is_regression,
};
use poly_core::{CompileOptions, compile};
use poly_ir::{
    AwsBundle, AwsPolicyAttachment, AwsPolicyDoc, AwsPolicyType, AwsTarget, AwsTargetKind,
    AzureAssignment, AzureBundle, AzureEnforcementMode, AzureExemption, AzureInitiative,
    AzureInitiativeMember, AzurePolicyRef, AzureTarget, AzureTargetKind, BreakGlassConfig,
    BundleSchemaLock, COVERAGE_REPORT_VERSION, Cloud, CloudTargets, ControlIntent, CoverageReport,
    EnforcementMode, ExpectedDecision, GcpActionType, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    GcpOrgPolicyRule, GcpTarget, GcpTargetKind, Lockfile, OrgGraph, POLICY_BUNDLE_VERSION,
    POLICY_SPEC_VERSION, PartialPolicyBehavior, PolicyBundle, PolicyDefinition, PolicyMetadata,
    PolicySpec, PublicNetworkTarget, SchemaPack, ScopeNode, UnsupportedPolicyBehavior,
};
use serde_json::json;

const NOW: &str = "2026-12-02T00:00:00Z";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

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

fn org() -> OrgGraph {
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

fn policy(id: &str, intent: ControlIntent) -> PolicyDefinition {
    PolicyDefinition {
        id: id.to_owned(),
        description: "test policy".to_owned(),
        metadata: PolicyMetadata::default(),
        scopes: vec!["prod".to_owned()],
        clouds: vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp],
        mode: EnforcementMode::Enforce,
        on_partial: PartialPolicyBehavior::AllowWithWarning,
        on_unsupported: UnsupportedPolicyBehavior::Skip,
        intent: Some(intent),
        escape_hatches: BTreeMap::new(),
        waivers: vec![],
        source_span: None,
    }
}

fn regions(list: &[&str]) -> ControlIntent {
    ControlIntent::RestrictRegions {
        regions: list.iter().map(|r| (*r).to_owned()).collect(),
        exempt_global_services: true,
    }
}

fn block_network() -> ControlIntent {
    ControlIntent::BlockPublicNetwork {
        targets: vec![
            PublicNetworkTarget::ComputeVm,
            PublicNetworkTarget::Database,
            PublicNetworkTarget::InternetGateway,
        ],
    }
}

fn compile_bundle(policies: Vec<PolicyDefinition>) -> PolicyBundle {
    let out = compile(
        &PolicySpec {
            schema_version: POLICY_SPEC_VERSION.to_owned(),
            org: org(),
            policies,
        },
        &fixture_schema_pack(),
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    );
    match out.bundle {
        Some(b) => b,
        None => panic!("compile failed: {:#?}", out.diagnostics),
    }
}

fn empty_bundle() -> PolicyBundle {
    PolicyBundle {
        schema_version: POLICY_BUNDLE_VERSION.to_owned(),
        schema_lock: BundleSchemaLock {
            schema_pack_version: "schema-pack.v1".to_owned(),
            digest_sha256: "00".repeat(32),
            fetched_at_utc: NOW.to_owned(),
        },
        aws: AwsBundle::default(),
        azure: AzureBundle::default(),
        gcp: GcpBundle::default(),
        coverage: CoverageReport {
            schema_version: COVERAGE_REPORT_VERSION.to_owned(),
            generated_at_utc: NOW.to_owned(),
            entries: vec![],
        },
    }
}

fn scp(logical_id: &str, statements: &serde_json::Value) -> AwsPolicyDoc {
    let document_json = json!({ "Version": "2012-10-17", "Statement": statements }).to_string();
    AwsPolicyDoc {
        logical_id: logical_id.to_owned(),
        name: format!("poly-{logical_id}"),
        description: "test scp".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        byte_len: document_json.len(),
        document_json,
        source_policy_ids: vec!["p1".to_owned()],
        statement_ids: vec![],
    }
}

fn deny_stmt(sid: &str, action: &str) -> serde_json::Value {
    json!({ "Sid": sid, "Effect": "Deny", "Action": action, "Resource": "*" })
}

fn json_of(diff: &BundleDiff) -> String {
    match serde_json::to_string_pretty(diff) {
        Ok(s) => s,
        Err(e) => panic!("serialize BundleDiff: {e}"),
    }
}

fn creds() -> ControlIntent {
    ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: true,
        block_storage_shared_keys: true,
    }
}

fn base_initiative() -> AzureInitiative {
    let member = |reference_id: &str, guid: &str| AzureInitiativeMember {
        reference_id: reference_id.to_owned(),
        policy_ref: AzurePolicyRef::Builtin {
            definition_id: format!("/providers/Microsoft.Authorization/policyDefinitions/{guid}"),
            guid: guid.to_owned(),
        },
        parameter_values: BTreeMap::new(),
    };
    AzureInitiative {
        logical_id: "az_init_prod".to_owned(),
        name: "ps-init-prod".to_owned(),
        display_name: "Prod guardrails".to_owned(),
        description: "test".to_owned(),
        scope_kind: AzureTargetKind::ManagementGroup,
        management_group_id: "mg-prod".to_owned(),
        members: vec![member("regions", "g-1"), member("network", "g-2")],
        source_policy_ids: vec!["network".to_owned(), "regions".to_owned()],
    }
}

fn base_assignment() -> AzureAssignment {
    AzureAssignment {
        logical_id: "az_assign_prod".to_owned(),
        name: "ps-assign-prod".to_owned(),
        display_name: "Prod guardrails".to_owned(),
        scope_kind: AzureTargetKind::ManagementGroup,
        scope_id: "/providers/Microsoft.Management/managementGroups/mg-prod".to_owned(),
        policy_ref: AzurePolicyRef::Initiative {
            logical_id: "az_init_prod".to_owned(),
        },
        enforcement_mode: AzureEnforcementMode::Default,
        parameter_values: BTreeMap::new(),
        source_policy_ids: vec!["regions".to_owned()],
    }
}

fn exemption(ids: &[&str], expires_on: &str) -> AzureExemption {
    AzureExemption {
        logical_id: "az_exempt_w1".to_owned(),
        name: "ps-exempt-w1".to_owned(),
        scope_kind: AzureTargetKind::ManagementGroup,
        scope_id: "/subscriptions/sub-1".to_owned(),
        assignment_logical_id: "az_assign_prod".to_owned(),
        category: "Waiver".to_owned(),
        expires_on: expires_on.to_owned(),
        description: "legacy app".to_owned(),
        waiver_id: "w1".to_owned(),
        policy_definition_reference_ids: ids.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn constraint(cel: &str) -> GcpCustomConstraint {
    GcpCustomConstraint {
        logical_id: "gcp_cc_require_cmk".to_owned(),
        name: "organizations/123456789/customConstraints/custom.requireCmk".to_owned(),
        parent_org: "organizations/123456789".to_owned(),
        display_name: "Require CMK".to_owned(),
        description: "test".to_owned(),
        resource_types: vec!["storage.googleapis.com/Bucket".to_owned()],
        method_types: vec!["CREATE".to_owned(), "UPDATE".to_owned()],
        condition_cel: cel.to_owned(),
        action_type: GcpActionType::Deny,
        source_policy_id: "cmk".to_owned(),
    }
}

fn org_policy(logical_id: &str, constraint_name: &str, rule: GcpOrgPolicyRule) -> GcpOrgPolicy {
    GcpOrgPolicy {
        logical_id: logical_id.to_owned(),
        parent_target: "folders/987654321".to_owned(),
        constraint_name: constraint_name.to_owned(),
        inherit_from_parent: false,
        reset: false,
        rules: vec![rule],
        source_policy_ids: vec!["p1".to_owned()],
    }
}

fn rule() -> GcpOrgPolicyRule {
    GcpOrgPolicyRule {
        enforce: None,
        allow_all: None,
        deny_all: None,
        allowed_values: vec![],
        denied_values: vec![],
        condition_cel: None,
    }
}

fn sample_flips() -> Vec<BehaviorFlip> {
    vec![
        BehaviorFlip::new(
            "restrict_regions",
            "rr-aws-deny-eu",
            Cloud::Aws,
            ExpectedDecision::Deny,
            ExpectedDecision::Deny,
            ExpectedDecision::Allow,
        ),
        BehaviorFlip::new(
            "block_public_network",
            "bpn-gcp-allow-private",
            Cloud::Gcp,
            ExpectedDecision::Allow,
            ExpectedDecision::Deny,
            ExpectedDecision::Allow,
        ),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn identical_bundles_have_no_changes() {
    let bundle = compile_bundle(vec![
        policy("regions", regions(&["us-east-1"])),
        policy("network", block_network()),
    ]);
    let diff = diff_bundles(&bundle, &bundle.clone());
    assert!(!diff.has_changes);
    assert_eq!(diff.summary.added, 0);
    assert_eq!(diff.summary.removed, 0);
    assert_eq!(diff.summary.modified, 0);
    assert_eq!(diff.summary.coverage_changed, 0);
    assert_eq!(diff.summary.aws_byte_delta, 0);
    assert!(diff.aws.scps.is_empty() && diff.aws.attachments.is_empty());
    assert!(diff.azure.initiatives.is_empty() && diff.azure.assignments.is_empty());
    assert!(diff.gcp.org_policies.is_empty() && diff.coverage.is_empty());
    assert!(diff.behavior_flips.is_empty());
    assert_eq!(format_diff_text(&diff), format!("{NO_CHANGES_TEXT}\n"));
    assert!(format_diff_markdown(&diff).contains(NO_CHANGES_TEXT));

    let empty = diff_bundles(&empty_bundle(), &empty_bundle());
    assert!(!empty.has_changes);
}

#[test]
fn coverage_timestamp_alone_is_not_a_change() {
    let old = compile_bundle(vec![policy("regions", regions(&["us-east-1"]))]);
    let mut new = old.clone();
    new.coverage.generated_at_utc = "2027-01-01T00:00:00Z".to_owned();
    assert!(!diff_bundles(&old, &new).has_changes);
}

#[test]
fn aws_scp_statement_added_removed_and_modified() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    old.aws.scps.push(scp(
        "scp_a",
        &json!([
            deny_stmt("Keep", "s3:DeleteBucket"),
            deny_stmt("Gone", "iam:CreateUser"),
            deny_stmt("Tweak", "ec2:RunInstances"),
        ]),
    ));
    new.aws.scps.push(scp(
        "scp_a",
        &json!([
            deny_stmt("Keep", "s3:DeleteBucket"),
            deny_stmt("Tweak", "ec2:*"),
            deny_stmt("Fresh", "kms:ScheduleKeyDeletion"),
        ]),
    ));
    let (old_len, new_len) = (old.aws.scps[0].byte_len, new.aws.scps[0].byte_len);

    let diff = diff_bundles(&old, &new);
    assert!(diff.has_changes);
    assert_eq!(diff.aws.scps.len(), 1);
    let d = &diff.aws.scps[0];
    assert_eq!(d.kind, ChangeKind::Modified);
    assert_eq!(d.added_sids, vec!["Fresh"]);
    assert_eq!(d.removed_sids, vec!["Gone"]);
    assert_eq!(d.modified_sids, vec!["Tweak"]);
    assert_eq!(d.old_bytes, Some(old_len));
    assert_eq!(d.new_bytes, Some(new_len));
    let expected_delta = new_len as isize - old_len as isize;
    assert_eq!(d.byte_delta, expected_delta);
    assert_eq!(diff.summary.aws_byte_delta, expected_delta);
    assert_eq!(diff.summary.modified, 1);

    let text = format_diff_text(&diff);
    assert!(
        text.contains(&format!("{old_len}B -> {new_len}B")),
        "{text}"
    );
    assert!(text.contains("/ 5,120B)"), "{text}");
    assert!(text.contains("+ sid Fresh"));
    assert!(text.contains("- sid Gone"));
    assert!(text.contains("~ sid Tweak"));
}

#[test]
fn aws_scp_added_removed_byte_deltas_and_thousands_formatting() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    let mut big = scp("scp_big", &json!([deny_stmt("A", "s3:*")]));
    big.byte_len = 1240;
    let mut grown = big.clone();
    grown.byte_len = 1580;
    grown.description = "grown".to_owned();
    old.aws.scps.push(big);
    new.aws.scps.push(grown);
    old.aws
        .scps
        .push(scp("scp_old", &json!([deny_stmt("X", "iam:*")])));
    new.aws.rcps.push(scp(
        "rcp_new",
        &json!({ "Effect": "Deny", "Action": "s3:*" }),
    ));

    let diff = diff_bundles(&old, &new);
    let ids: Vec<&str> = diff
        .aws
        .scps
        .iter()
        .map(|d| d.logical_id.as_str())
        .collect();
    assert_eq!(ids, vec!["scp_big", "scp_old"], "sorted by logical_id");
    assert_eq!(diff.aws.scps[0].byte_delta, 340);
    assert!(
        diff.aws.scps[0]
            .changes
            .iter()
            .any(|c| c.starts_with("description:"))
    );
    assert_eq!(diff.aws.scps[1].kind, ChangeKind::Removed);
    assert_eq!(diff.aws.scps[1].removed_sids, vec!["X"]);
    assert_eq!(diff.aws.rcps[0].kind, ChangeKind::Added);
    assert_eq!(
        diff.aws.rcps[0].added_sids,
        vec!["#0"],
        "Sid-less single statement"
    );

    let text = format_diff_text(&diff);
    assert!(text.contains("1,240B -> 1,580B (+340B / 5,120B)"), "{text}");
    assert_eq!(AWS_POLICY_BYTE_BUDGET, 5120);
    let md = format_diff_markdown(&diff);
    assert!(md.contains("1,240B → 1,580B | +340B"), "{md}");
}

#[test]
fn malformed_and_sidless_statements_do_not_panic() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    let mut broken = scp("scp_x", &json!([]));
    broken.document_json = "{not json".to_owned();
    old.aws.scps.push(broken);
    new.aws.scps.push(scp(
        "scp_x",
        &json!([
            { "Effect": "Deny", "Action": "a:*", "Resource": "*" },
            { "Effect": "Deny", "Action": "b:*", "Resource": "*" },
            deny_stmt("Dup", "c:*"),
            deny_stmt("Dup", "d:*"),
        ]),
    ));
    let diff = diff_bundles(&old, &new);
    let d = &diff.aws.scps[0];
    assert_eq!(d.kind, ChangeKind::Modified);
    assert_eq!(d.added_sids, vec!["#0", "#1", "Dup", "Dup#3"]);
    assert!(
        d.changes
            .iter()
            .any(|c| c.contains("not a parseable IAM policy"))
    );
}

#[test]
fn aws_attachment_changes_are_reported() {
    let attach = |id: &str, target: &str| AwsPolicyAttachment {
        logical_id: id.to_owned(),
        policy_logical_id: "scp_a".to_owned(),
        target_id: target.to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
    };
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    old.aws.attachments = vec![attach("att_1", "ou-1"), attach("att_2", "ou-2")];
    new.aws.attachments = vec![attach("att_1", "ou-9"), attach("att_3", "r-root")];
    let diff = diff_bundles(&old, &new);
    let kinds: Vec<(&str, ChangeKind)> = diff
        .aws
        .attachments
        .iter()
        .map(|e| (e.logical_id.as_str(), e.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("att_1", ChangeKind::Modified),
            ("att_2", ChangeKind::Removed),
            ("att_3", ChangeKind::Added),
        ]
    );
    assert_eq!(
        diff.aws.attachments[0].changes,
        vec![r#"targetId: "ou-1" -> "ou-9""#]
    );
    assert_eq!(
        diff.aws.attachments[2].new_summary.as_deref(),
        Some("scp_a -> r-root (SCP)")
    );
    assert_eq!(
        (
            diff.summary.added,
            diff.summary.removed,
            diff.summary.modified
        ),
        (1, 1, 1)
    );
}

#[test]
fn real_compiled_specs_diff_across_all_clouds() {
    // Adding a region and a second control (block_public_network) onto restrict_regions.
    let old = compile_bundle(vec![policy("regions", regions(&["us-east-1"]))]);
    let new = compile_bundle(vec![
        policy("regions", regions(&["us-east-1", "eu-west-1"])),
        policy("network", block_network()),
    ]);
    let diff = diff_bundles(&old, &new);
    assert!(diff.has_changes);

    // AWS: the packed SCP gains a statement and the Regions statement changes.
    let scp = diff
        .aws
        .scps
        .iter()
        .find(|d| d.kind == ChangeKind::Modified)
        .unwrap_or_else(|| panic!("expected modified SCP: {diff:#?}"));
    assert!(
        scp.added_sids.iter().any(|s| s == "BlockPublicNetwork"),
        "{scp:#?}"
    );
    assert!(scp.modified_sids.iter().any(|s| s == "Regions"), "{scp:#?}");
    assert!(scp.byte_delta > 0);
    let expected = scp.new_bytes.unwrap_or(0) as isize - scp.old_bytes.unwrap_or(0) as isize;
    assert_eq!(scp.byte_delta, expected);
    assert_eq!(diff.summary.aws_byte_delta, expected);

    // GCP: resourceLocations allowed values changed; new network constraints added.
    let locations = diff
        .gcp
        .org_policies
        .iter()
        .find(|p| p.constraint_name == "constraints/gcp.resourceLocations")
        .unwrap_or_else(|| panic!("expected resourceLocations diff: {diff:#?}"));
    assert_eq!(locations.kind, ChangeKind::Modified);
    let old_summary = locations.old_summary.clone().unwrap_or_default();
    let new_summary = locations.new_summary.clone().unwrap_or_default();
    assert!(!old_summary.contains("europe-west1"), "{old_summary}");
    assert!(
        new_summary.contains("in:europe-west1-locations"),
        "{new_summary}"
    );
    assert!(
        diff.gcp
            .org_policies
            .iter()
            .any(|p| p.kind == ChangeKind::Added),
        "network control adds GCP org policies"
    );

    // Azure: regions moves from a direct assignment into an Initiative.
    assert!(
        diff.azure
            .initiatives
            .iter()
            .any(|i| i.kind == ChangeKind::Added && i.added_members.iter().any(|m| m == "network")),
        "{:#?}",
        diff.azure
    );

    // Coverage: new policy tuples appear.
    assert!(
        diff.coverage
            .iter()
            .any(|c| c.logical_id == "network/aws/prod" && c.kind == ChangeKind::Added)
    );
}

#[test]
fn real_compiled_azure_initiative_member_added() {
    let old = compile_bundle(vec![
        policy("regions", regions(&["us-east-1"])),
        policy("network", block_network()),
    ]);
    let new = compile_bundle(vec![
        policy("regions", regions(&["us-east-1"])),
        policy("network", block_network()),
        policy("creds", creds()),
    ]);
    let diff = diff_bundles(&old, &new);
    let init = diff
        .azure
        .initiatives
        .iter()
        .find(|i| i.kind == ChangeKind::Modified)
        .unwrap_or_else(|| panic!("expected modified initiative: {:#?}", diff.azure));
    assert!(init.added_members.iter().any(|m| m == "creds"), "{init:#?}");
    assert!(init.removed_members.is_empty(), "{init:#?}");
    assert!(format_diff_text(&diff).contains("+ member creds"));
}

#[test]
fn azure_initiative_member_level_changes() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    old.azure.initiatives.push(base_initiative());
    let mut changed = base_initiative();
    changed.members[0].parameter_values.insert(
        "listOfAllowedLocations".to_owned(),
        json!({ "value": ["eastus"] }),
    );
    changed.members.remove(1);
    changed.members.push(AzureInitiativeMember {
        reference_id: "creds".to_owned(),
        policy_ref: AzurePolicyRef::Custom {
            logical_id: "az_def_creds".to_owned(),
        },
        parameter_values: BTreeMap::new(),
    });
    new.azure.initiatives.push(changed);

    let diff = diff_bundles(&old, &new);
    let init = &diff.azure.initiatives[0];
    assert_eq!(init.kind, ChangeKind::Modified);
    assert_eq!(init.added_members, vec!["creds"]);
    assert_eq!(init.removed_members, vec!["network"]);
    assert_eq!(init.modified_members, vec!["regions"]);
    let md = format_diff_markdown(&diff);
    assert!(md.contains("+`creds` -`network` ~`regions`"), "{md}");
}

#[test]
fn azure_member_level_exemption_added_and_modified() {
    let base = || {
        let mut b = empty_bundle();
        b.azure.initiatives.push(base_initiative());
        b.azure.assignments.push(base_assignment());
        b
    };
    let old = base();
    let mut added = base();
    added
        .azure
        .exemptions
        .push(exemption(&["regions"], "2027-01-01T00:00:00Z"));

    let diff = diff_bundles(&old, &added);
    assert_eq!(diff.azure.exemptions.len(), 1);
    let e = &diff.azure.exemptions[0];
    assert_eq!(e.kind, ChangeKind::Added);
    let summary = e.new_summary.clone().unwrap_or_default();
    assert!(summary.contains("/subscriptions/sub-1"), "{summary}");
    assert!(summary.contains("2027-01-01T00:00:00Z"), "{summary}");
    assert!(summary.contains("members [regions]"), "{summary}");

    let mut widened = base();
    widened
        .azure
        .exemptions
        .push(exemption(&[], "2027-03-01T00:00:00Z"));
    let diff = diff_bundles(&added, &widened);
    let e = &diff.azure.exemptions[0];
    assert_eq!(e.kind, ChangeKind::Modified);
    assert!(
        e.changes
            .iter()
            .any(|c| c == "policyDefinitionReferenceIds: members [regions] -> all members"),
        "{:?}",
        e.changes
    );
    assert!(
        e.changes
            .iter()
            .any(|c| c == r#"expiresOn: "2027-01-01T00:00:00Z" -> "2027-03-01T00:00:00Z""#),
        "{:?}",
        e.changes
    );

    let mut do_not_enforce = widened.clone();
    do_not_enforce.azure.assignments[0].enforcement_mode = AzureEnforcementMode::DoNotEnforce;
    let diff = diff_bundles(&widened, &do_not_enforce);
    assert_eq!(
        diff.azure.assignments[0].changes,
        vec!["enforcementMode: Default -> DoNotEnforce"]
    );
    assert!(
        diff.azure.assignments[0]
            .new_summary
            .as_deref()
            .is_some_and(|s| s.contains("initiative:az_init_prod") && s.contains("DoNotEnforce"))
    );
}

#[test]
fn gcp_custom_constraint_cel_and_org_policy_rule_changes() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    old.gcp
        .custom_constraints
        .push(constraint("resource.encryption.defaultKmsKeyName == ''"));
    let mut tightened = constraint("!has(resource.encryption.defaultKmsKeyName)");
    tightened
        .resource_types
        .push("sqladmin.googleapis.com/Instance".to_owned());
    new.gcp.custom_constraints.push(tightened);

    old.gcp.org_policies.push(org_policy(
        "gcp_orgpol_vm_ip",
        "constraints/compute.vmExternalIpAccess",
        GcpOrgPolicyRule {
            allow_all: Some(true),
            ..rule()
        },
    ));
    new.gcp.org_policies.push(org_policy(
        "gcp_orgpol_vm_ip",
        "constraints/compute.vmExternalIpAccess",
        GcpOrgPolicyRule {
            deny_all: Some(true),
            ..rule()
        },
    ));
    old.gcp.org_policies.push(org_policy(
        "gcp_orgpol_sql",
        "constraints/sql.restrictPublicIp",
        GcpOrgPolicyRule {
            enforce: Some(false),
            ..rule()
        },
    ));
    let mut sql_new = org_policy(
        "gcp_orgpol_sql",
        "constraints/sql.restrictPublicIp",
        GcpOrgPolicyRule {
            enforce: Some(true),
            ..rule()
        },
    );
    sql_new.rules.insert(
        0,
        GcpOrgPolicyRule {
            enforce: Some(false),
            condition_cel: Some("resource.matchTag('123/waiver', 'w1')".to_owned()),
            ..rule()
        },
    );
    new.gcp.org_policies.push(sql_new);

    let diff = diff_bundles(&old, &new);
    let cc = &diff.gcp.custom_constraints[0];
    assert_eq!(cc.kind, ChangeKind::Modified);
    assert!(
        cc.changes.iter().any(|c| c.starts_with("conditionCel:")
            && c.contains("!has(resource.encryption.defaultKmsKeyName)")),
        "{:?}",
        cc.changes
    );
    assert!(cc.changes.iter().any(|c| c.starts_with("resourceTypes:")));
    assert!(
        cc.new_summary
            .as_deref()
            .is_some_and(|s| s.starts_with("DENY [storage.googleapis.com/Bucket"))
    );

    let ids: Vec<&str> = diff
        .gcp
        .org_policies
        .iter()
        .map(|p| p.logical_id.as_str())
        .collect();
    assert_eq!(ids, vec!["gcp_orgpol_sql", "gcp_orgpol_vm_ip"]);
    let sql = &diff.gcp.org_policies[0];
    assert_eq!(sql.old_summary.as_deref(), Some("enforce=false"));
    assert_eq!(
        sql.new_summary.as_deref(),
        Some("enforce=false when resource.matchTag('123/waiver', 'w1'); enforce")
    );
    let vm = &diff.gcp.org_policies[1];
    assert_eq!(vm.old_summary.as_deref(), Some("allow_all"));
    assert_eq!(vm.new_summary.as_deref(), Some("deny_all"));
    assert_eq!(vm.parent_target, "folders/987654321");

    let text = format_diff_text(&diff);
    assert!(text.contains("old: allow_all"), "{text}");
    assert!(text.contains("new: deny_all"), "{text}");
}

#[test]
fn regression_classification() {
    use ExpectedDecision::{Allow, Deny};
    assert!(is_regression(Deny, Deny, Allow), "deny vector opened");
    assert!(
        is_regression(Allow, Allow, Deny),
        "allow vector now blocked"
    );
    assert!(!is_regression(Deny, Allow, Deny), "fixed deny vector");
    assert!(!is_regression(Allow, Deny, Allow), "fixed allow vector");
}

#[test]
fn behavior_flips_render_in_text_markdown_and_json() {
    let old = compile_bundle(vec![policy("regions", regions(&["us-east-1"]))]);
    let new = compile_bundle(vec![policy(
        "regions",
        regions(&["us-east-1", "eu-west-1"]),
    )]);
    let diff = diff_bundles(&old, &new).with_behavior_flips(sample_flips());

    // Sorted by suite then vector id.
    assert_eq!(diff.behavior_flips[0].suite, "block_public_network");
    assert!(!diff.behavior_flips[0].regression);
    assert!(diff.behavior_flips[1].regression);
    assert_eq!(diff.regression_count(), 1);

    let text = format_diff_text(&diff);
    assert!(text.contains("Behavior flips (2, 1 regression)"), "{text}");
    assert!(
        text.contains(
            "! REGRESSION restrict_regions/rr-aws-deny-eu [aws] deny -> allow (expected deny)"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "flip block_public_network/bpn-gcp-allow-private [gcp] deny -> allow (expected allow)"
        ),
        "{text}"
    );

    let md = format_diff_markdown(&diff);
    assert!(md.contains("> [!WARNING]"), "{md}");
    assert!(md.contains("**1 behavioral regression(s)**"), "{md}");
    assert!(
        md.contains(
            "| 🚨 regression | `restrict_regions` | `rr-aws-deny-eu` | aws | deny | allow | deny |"
        ),
        "{md}"
    );
    let warn_at = md.find("[!WARNING]").unwrap_or(usize::MAX);
    let aws_at = md.find("### AWS").unwrap_or(0);
    assert!(
        warn_at < aws_at,
        "flip warning must precede per-cloud tables"
    );

    let json = json_of(&diff);
    let value: serde_json::Value = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(value["behaviorFlips"][1]["vectorId"], "rr-aws-deny-eu");
    assert_eq!(value["behaviorFlips"][1]["oldDecision"], "deny");
    assert_eq!(value["behaviorFlips"][1]["newDecision"], "allow");
    assert_eq!(value["behaviorFlips"][1]["regression"], true);
    assert_eq!(value["behaviorFlips"][1]["cloud"], "aws");
    let round_trip: BundleDiff = match serde_json::from_str(&json) {
        Ok(d) => d,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(round_trip, diff);

    // Flips on an otherwise-unchanged bundle still render after "No policy changes."
    let quiet = diff_bundles(&old, &old).with_behavior_flips(sample_flips());
    let text = format_diff_text(&quiet);
    assert!(text.starts_with(NO_CHANGES_TEXT), "{text}");
    assert!(text.contains("Behavior flips (2, 1 regression)"), "{text}");
}

#[test]
fn markdown_escapes_table_cells() {
    let mut old = empty_bundle();
    let mut new = empty_bundle();
    old.gcp.custom_constraints.push(constraint("a || b"));
    new.gcp.custom_constraints.push(constraint("a || c"));
    let md = format_diff_markdown(&diff_bundles(&old, &new));
    assert!(md.contains(r"a \|\| c"), "{md}");
    assert!(!md.contains("a || c"), "{md}");
}

#[test]
fn diff_and_renderings_are_deterministic() {
    let old = compile_bundle(vec![
        policy("regions", regions(&["us-east-1"])),
        policy("network", block_network()),
    ]);
    let new = compile_bundle(vec![
        policy(
            "regions",
            regions(&["us-east-1", "eu-west-1", "ap-southeast-1"]),
        ),
        policy("network", block_network()),
        policy("creds", creds()),
    ]);
    let first = diff_bundles(&old, &new).with_behavior_flips(sample_flips());
    let mut reversed_flips = sample_flips();
    reversed_flips.reverse();
    for _ in 0..5 {
        let again = diff_bundles(&old, &new).with_behavior_flips(reversed_flips.clone());
        assert_eq!(again, first);
        assert_eq!(format_diff_text(&again), format_diff_text(&first));
        assert_eq!(format_diff_markdown(&again), format_diff_markdown(&first));
        assert_eq!(json_of(&again), json_of(&first));
    }

    // Input artifact order must not affect the diff.
    let mut shuffled = new.clone();
    shuffled.gcp.org_policies.reverse();
    shuffled.azure.assignments.reverse();
    shuffled.coverage.entries.reverse();
    let from_shuffled = diff_bundles(&old, &shuffled).with_behavior_flips(sample_flips());
    assert_eq!(from_shuffled, first);
}

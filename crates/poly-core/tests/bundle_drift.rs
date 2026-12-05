//! Multi-cloud desired-vs-observed drift detector tests (ticket `v0.6-03`).

use poly_core::drift::{
    DriftFinding, DriftKind, DriftOptions, DriftReport, DriftResourceKind, DriftSeverity,
    LIVE_SNAPSHOT_VERSION, LiveOrgSnapshot, ObservedAwsPolicy, ObservedAzureAssignment,
    ObservedAzureExemption, ObservedGcpOrgPolicy, detect_drift, format_drift_markdown,
    format_drift_text,
};
use poly_ir::{
    AwsPolicyType, AzureEnforcementMode, AzureTargetKind, Cloud, GcpOrgPolicyRule, PolicyBundle,
};
use serde_json::{Value, json};

const GOLDEN: [&str; 5] = [
    "01-restrict-regions",
    "02-block-public-storage",
    "03-require-tags-on-create",
    "04-require-cmk-encryption",
    "05-org-edge-cases",
];

// ---------------------------------------------------------------------------
// Fixtures & helpers
// ---------------------------------------------------------------------------

fn golden(name: &str) -> PolicyBundle {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/golden")
        .join(name)
        .join("expected-bundle.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

fn drift(bundle: &PolicyBundle, snapshot: &LiveOrgSnapshot) -> DriftReport {
    detect_drift(bundle, snapshot, &DriftOptions::default())
}

fn only(report: &DriftReport) -> &DriftFinding {
    assert_eq!(
        report.findings.len(),
        1,
        "expected exactly one finding, got {:#?}",
        report.findings
    );
    &report.findings[0]
}

fn assert_clean(bundle: &PolicyBundle, snapshot: &LiveOrgSnapshot) {
    let report = drift(bundle, snapshot);
    assert!(
        !report.has_drift && report.findings.is_empty(),
        "expected no drift, got {:#?}",
        report.findings
    );
    assert_eq!(report.summary.in_sync, report.summary.desired_total);
}

fn details(f: &DriftFinding) -> String {
    f.details.join("\n")
}

fn aws_policy<'a>(snap: &'a mut LiveOrgSnapshot, name: &str) -> &'a mut ObservedAwsPolicy {
    snap.aws
        .policies
        .iter_mut()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("observed AWS policy {name} not found"))
}

fn assignment<'a>(snap: &'a mut LiveOrgSnapshot, name: &str) -> &'a mut ObservedAzureAssignment {
    snap.azure
        .assignments
        .iter_mut()
        .find(|a| a.name == name)
        .unwrap_or_else(|| panic!("observed assignment {name} not found"))
}

fn exemption<'a>(snap: &'a mut LiveOrgSnapshot, name: &str) -> &'a mut ObservedAzureExemption {
    snap.azure
        .exemptions
        .iter_mut()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("observed exemption {name} not found"))
}

fn org_policy<'a>(snap: &'a mut LiveOrgSnapshot, parent: &str) -> &'a mut ObservedGcpOrgPolicy {
    snap.gcp
        .org_policies
        .iter_mut()
        .find(|p| p.parent_target == parent)
        .unwrap_or_else(|| panic!("observed org policy on {parent} not found"))
}

/// Serialize JSON with reversed object key order and noisy whitespace (simulates an API
/// that reformats documents).
fn reformat_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            entries.reverse();
            let inner: Vec<String> = entries
                .into_iter()
                .map(|(k, v)| format!("\n    {} :  {}", Value::String(k.clone()), reformat_json(v)))
                .collect();
            format!("{{{}\n}}", inner.join(" ,"))
        }
        Value::Array(items) => {
            let inner: Vec<String> = items.iter().map(reformat_json).collect();
            format!("[ {} ]", inner.join(" , "))
        }
        other => other.to_string(),
    }
}

/// Collapse single-element `Action`/`Resource`/condition arrays to bare strings and reverse
/// statement order (both are semantically equivalent in IAM).
fn denormalize_iam(doc: &str) -> String {
    let mut v: Value = serde_json::from_str(doc).unwrap_or_else(|e| panic!("bad doc: {e}"));
    let collapse = |x: &mut Value| {
        if let Value::Array(items) = x
            && items.len() == 1
        {
            *x = items[0].clone();
        }
    };
    if let Some(Value::Array(stmts)) = v.get_mut("Statement") {
        stmts.reverse();
        for stmt in stmts.iter_mut() {
            if let Value::Object(s) = stmt {
                for key in ["Action", "Resource", "NotAction", "NotResource"] {
                    if let Some(x) = s.get_mut(key) {
                        collapse(x);
                    }
                }
                if let Some(Value::Object(ops)) = s.get_mut("Condition") {
                    for keys in ops.values_mut() {
                        if let Value::Object(k) = keys {
                            for val in k.values_mut() {
                                collapse(val);
                            }
                        }
                    }
                }
            }
        }
    }
    reformat_json(&v)
}

// ---------------------------------------------------------------------------
// Snapshot schema & zero-drift baselines
// ---------------------------------------------------------------------------

#[test]
fn from_bundle_yields_zero_drift_for_all_golden_bundles() {
    for name in GOLDEN {
        let bundle = golden(name);
        let snapshot = LiveOrgSnapshot::from_bundle(&bundle);
        assert_eq!(snapshot.schema_version, LIVE_SNAPSHOT_VERSION);
        let report = drift(&bundle, &snapshot);
        assert!(!report.has_drift, "{name}: {:#?}", report.findings);
        assert!(!report.has_critical_drift, "{name}");
        assert!(report.summary.desired_total > 0, "{name}");
        assert_eq!(
            report.summary.in_sync, report.summary.desired_total,
            "{name}"
        );

        // Snapshot JSON round-trips losslessly and still yields zero drift.
        let json = serde_json::to_string(&snapshot).unwrap_or_else(|e| panic!("{e}"));
        let back: LiveOrgSnapshot = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back, snapshot, "{name}");
        assert!(!drift(&bundle, &back).has_drift, "{name}");
    }
}

#[test]
fn golden_desired_totals_count_every_resource() {
    // 01: 2 SCPs + 2 assignments + 2 org policies.
    assert_eq!(
        drift(
            &golden(GOLDEN[0]),
            &LiveOrgSnapshot::from_bundle(&golden(GOLDEN[0]))
        )
        .summary
        .desired_total,
        6
    );
    // 05: 1 SCP + 1 def + 1 assignment + 1 exemption + 1 constraint + 2 org policies.
    let b = golden(GOLDEN[4]);
    assert_eq!(
        drift(&b, &LiveOrgSnapshot::from_bundle(&b))
            .summary
            .desired_total,
        7
    );
}

#[test]
fn partial_snapshots_deserialize_with_defaults() {
    let empty: LiveOrgSnapshot = serde_json::from_str("{}").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(empty.schema_version, LIVE_SNAPSHOT_VERSION);
    assert!(empty.aws.policies.is_empty() && empty.azure.assignments.is_empty());
    assert_eq!(empty, LiveOrgSnapshot::default());

    let aws_only: LiveOrgSnapshot = serde_json::from_value(json!({
        "capturedAtUtc": "2026-12-04T00:00:00Z",
        "aws": { "policies": [{
            "name": "x", "policyType": "SERVICE_CONTROL_POLICY", "documentJson": "{}"
        }]}
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        aws_only.aws.policies[0].attached_target_ids,
        Vec::<String>::new()
    );
    assert!(aws_only.gcp.org_policies.is_empty());

    let azure_only: LiveOrgSnapshot = serde_json::from_value(json!({
        "azure": { "assignments": [{
            "name": "a", "scope": "sub-1", "scopeKind": "subscription",
            "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/x"
        }]}
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    let a = &azure_only.azure.assignments[0];
    assert_eq!(a.enforcement_mode, AzureEnforcementMode::Default);
    assert_eq!(a.scope_kind, AzureTargetKind::Subscription);
}

#[test]
fn empty_snapshot_reports_every_desired_resource_missing() {
    let bundle = golden(GOLDEN[4]);
    let report = drift(&bundle, &LiveOrgSnapshot::default());
    assert!(report.has_critical_drift);
    assert_eq!(report.summary.in_sync, 0);
    // Missing desired exemption is a warning-level exemption drift, not a missing guardrail.
    assert_eq!(report.summary.missing, 6);
    assert_eq!(report.summary.exemption_drifted, 1);
    let ex = report
        .findings
        .iter()
        .find(|f| f.kind == DriftKind::ExemptionDrifted)
        .unwrap_or_else(|| panic!("no exemption finding"));
    assert_eq!(ex.severity, DriftSeverity::Warning);
}

// ---------------------------------------------------------------------------
// AWS
// ---------------------------------------------------------------------------

#[test]
fn aws_missing_scp_is_critical_and_not_double_reported_as_attachment_drift() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.aws.policies.retain(|p| p.name != "poly-r-ab12-0");
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::MissingInCloud);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(f.cloud, Cloud::Aws);
    assert_eq!(f.resource_kind, DriftResourceKind::AwsScp);
    assert_eq!(f.logical_id.as_deref(), Some("aws_scp_r_ab12_slot_0"));
    assert!(details(f).contains("r-ab12"), "{f:#?}");
    assert!(report.has_critical_drift);
    assert_eq!(report.summary.missing, 1);
    assert_eq!(report.summary.in_sync, report.summary.desired_total - 1);
}

#[test]
fn aws_reformatted_documents_do_not_drift() {
    for name in GOLDEN {
        let bundle = golden(name);
        let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
        for p in &mut snap.aws.policies {
            p.document_json = denormalize_iam(&p.document_json);
            p.attached_target_ids.reverse();
        }
        assert_clean(&bundle, &snap);
    }
}

#[test]
fn aws_reformatting_sanity_check_actually_changes_bytes() {
    let bundle = golden(GOLDEN[4]);
    let original = &bundle.aws.scps[0].document_json;
    let reformatted = denormalize_iam(original);
    assert_ne!(&reformatted, original);
    assert!(reformatted.contains("\"Version\""));
    assert!(
        reformatted.contains("\"arn:aws:iam::*:role/OrgBreakGlass*\" ,")
            || reformatted.contains(":  \"arn:aws:iam::*:role/OrgBreakGlass*\"")
    );
}

#[test]
fn aws_tampered_statement_is_content_drift_with_field_diff() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    let policy = aws_policy(&mut snap, "poly-r-ab12-0");
    let mut doc: Value =
        serde_json::from_str(&policy.document_json).unwrap_or_else(|e| panic!("{e}"));
    let stmt = &mut doc["Statement"][0];
    assert_eq!(stmt["Sid"], "ProtectAuditLoggingAndOrg");
    stmt["Action"] = json!([
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "logs:DeleteLogGroup"
    ]);
    stmt["Condition"]["ArnNotLike"]["aws:PrincipalArn"] = json!(["arn:aws:iam::*:role/*"]);
    policy.document_json = doc.to_string();

    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.severity, DriftSeverity::Critical);
    let d = details(f);
    assert!(
        d.contains("statement \"ProtectAuditLoggingAndOrg\" Action: -[cloudtrail:PutEventSelectors, cloudtrail:StopLogging, logs:DeleteRetentionPolicy, organizations:LeaveOrganization]"),
        "{d}"
    );
    assert!(
        d.contains("statement \"ProtectAuditLoggingAndOrg\" Condition ArnNotLike aws:PrincipalArn: -[arn:aws:iam::*:role/OrgBreakGlass*] +[arn:aws:iam::*:role/*]"),
        "{d}"
    );
    assert!(!d.contains("AfterWaiver"), "{d}");
    assert_eq!(report.summary.content_drifted, 1);
}

#[test]
fn aws_removed_and_added_statements_are_reported() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    let policy = aws_policy(&mut snap, "poly-r-ab12-0");
    let mut doc: Value =
        serde_json::from_str(&policy.document_json).unwrap_or_else(|e| panic!("{e}"));
    let stmts = doc["Statement"]
        .as_array_mut()
        .unwrap_or_else(|| panic!("no stmts"));
    stmts.remove(1);
    stmts.push(json!({"Sid": "Shadow", "Effect": "Allow", "Action": "*", "Resource": "*"}));
    policy.document_json = doc.to_string();

    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    let d = details(&f);
    assert!(
        d.contains("statement \"ProtectAuditLoggingAndOrgAfterWaiver\" missing"),
        "{d}"
    );
    assert!(
        d.contains("statement \"Shadow\" unexpected (not in bundle)"),
        "{d}"
    );
}

#[test]
fn aws_detached_target_is_critical_attachment_drift() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    aws_policy(&mut snap, "poly-r-ab12-0")
        .attached_target_ids
        .clear();
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::AttachmentDrifted);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(f.details, vec!["detached from r-ab12".to_owned()]);
    assert_eq!(report.summary.attachment_drifted, 1);
}

#[test]
fn aws_extra_attachment_only_is_warning() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    aws_policy(&mut snap, "poly-r-ab12-0")
        .attached_target_ids
        .push("123456789012".to_owned());
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::AttachmentDrifted);
    assert_eq!(f.severity, DriftSeverity::Warning);
    assert_eq!(
        f.details,
        vec!["unexpectedly attached to 123456789012".to_owned()]
    );
    assert!(report.has_drift && !report.has_critical_drift);
}

#[test]
fn aws_unmanaged_shadow_scp_is_info_and_hidden_without_include_unmanaged() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.aws.policies.push(ObservedAwsPolicy {
        name: "clickops-allow-everything".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#.to_owned(),
        attached_target_ids: vec!["ou-ab12-prod0001".to_owned()],
    });
    // AWS-managed default policy is never reported.
    snap.aws.policies.push(ObservedAwsPolicy {
        name: "FullAWSAccess".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#.to_owned(),
        attached_target_ids: vec!["r-ab12".to_owned()],
    });

    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::UnmanagedInCloud);
    assert_eq!(f.severity, DriftSeverity::Info);
    assert_eq!(f.logical_id, None);
    assert_eq!(f.name, "clickops-allow-everything");
    assert!(report.has_drift && !report.has_critical_drift);
    assert_eq!(report.summary.unmanaged, 1);
    assert_eq!(report.summary.in_sync, report.summary.desired_total);

    let hidden = detect_drift(
        &bundle,
        &snap,
        &DriftOptions {
            include_unmanaged: false,
        },
    );
    assert!(!hidden.has_drift && hidden.findings.is_empty());
    assert_eq!(hidden.summary.unmanaged, 0);
}

#[test]
fn aws_policy_type_participates_in_identity() {
    let bundle = golden(GOLDEN[1]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    let rcp = snap
        .aws
        .policies
        .iter_mut()
        .find(|p| p.policy_type == AwsPolicyType::ResourceControlPolicy)
        .unwrap_or_else(|| panic!("golden 02 has an RCP"));
    rcp.policy_type = AwsPolicyType::ServiceControlPolicy;
    let report = drift(&bundle, &snap);
    let kinds: Vec<(DriftResourceKind, DriftKind)> = report
        .findings
        .iter()
        .map(|f| (f.resource_kind, f.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (DriftResourceKind::AwsScp, DriftKind::UnmanagedInCloud),
            (DriftResourceKind::AwsRcp, DriftKind::MissingInCloud),
        ]
    );
}

// ---------------------------------------------------------------------------
// Azure
// ---------------------------------------------------------------------------

#[test]
fn azure_management_group_scope_forms_are_equivalent() {
    let bundle = golden(GOLDEN[0]);
    // from_bundle emits full ARM paths for bare desired IDs.
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    assert_eq!(
        snap.azure.assignments[0].scope,
        "/providers/Microsoft.Management/managementGroups/mg-prod"
    );
    assert_clean(&bundle, &snap);

    // Bare IDs, mixed case, and trailing slashes also match.
    for a in &mut snap.azure.assignments {
        a.scope = a
            .scope
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        a.policy_definition_id = a.policy_definition_id.to_ascii_uppercase();
        a.name = a.name.to_ascii_uppercase();
    }
    assert_clean(&bundle, &snap);
    for a in &mut snap.azure.assignments {
        a.scope = format!(
            "/PROVIDERS/microsoft.management/managementgroups/{}/",
            a.scope.to_ascii_lowercase()
        );
    }
    assert_clean(&bundle, &snap);
}

fn subscription_bundle() -> PolicyBundle {
    let mut bundle = golden(GOLDEN[3]);
    for a in &mut bundle.azure.assignments {
        a.scope_kind = AzureTargetKind::Subscription;
        a.scope_id = "11111111-2222-3333-4444-555555555555".to_owned();
    }
    bundle
}

#[test]
fn azure_subscription_scope_matches_full_arm_path() {
    let bundle = subscription_bundle();
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    let a = &mut snap.azure.assignments[0];
    assert_eq!(
        a.scope,
        "/subscriptions/11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(a.scope_kind, AzureTargetKind::Subscription);
    assert_clean(&bundle, &snap);

    // Full ARM path with default (management group) scope kind still resolves correctly.
    let a = &mut snap.azure.assignments[0];
    a.scope_kind = AzureTargetKind::ManagementGroup;
    a.scope = "/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/".to_owned();
    assert_clean(&bundle, &snap);

    // The same bare ID under the wrong kind is a different scope.
    let a = &mut snap.azure.assignments[0];
    a.scope = "11111111-2222-3333-4444-555555555555".to_owned();
    let report = drift(&bundle, &snap);
    let kinds: Vec<DriftKind> = report.findings.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        vec![DriftKind::MissingInCloud, DriftKind::UnmanagedInCloud]
    );
}

#[test]
fn azure_do_not_enforce_downgrade_is_critical_content_drift() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    assignment(&mut snap, "ps-regions-prod").enforcement_mode = AzureEnforcementMode::DoNotEnforce;
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(f.resource_kind, DriftResourceKind::AzureAssignment);
    assert_eq!(
        f.logical_id.as_deref(),
        Some("az_assign_mg_prod_restrict_regions_prod_us_eu")
    );
    assert!(f.summary.contains("DoNotEnforce"), "{}", f.summary);
    assert!(f.summary.contains("downgraded"), "{}", f.summary);
}

#[test]
fn azure_parameter_and_definition_reference_changes_are_content_drift() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    let a = assignment(&mut snap, "ps-regions-root");
    a.parameter_values.insert(
        "listOfAllowedLocations".to_owned(),
        json!({"value": ["eastus", "westeurope", "westus2", "brazilsouth"]}),
    );
    a.policy_definition_id =
        "/providers/Microsoft.Authorization/policyDefinitions/00000000-0000-0000-0000-000000000000"
            .to_owned();
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    let d = details(&f);
    assert!(d.contains("policyDefinitionId:"), "{d}");
    assert!(
        d.contains("parameterValues.listofallowedlocations.value"),
        "{d}"
    );
}

#[test]
fn azure_missing_assignment_is_critical() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.azure
        .assignments
        .retain(|a| a.name != "ps-regions-root");
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::MissingInCloud);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(f.name, "ps-regions-root @ mg-root");
}

#[test]
fn azure_exemption_expiry_changes_classified_by_direction() {
    let bundle = golden(GOLDEN[1]);
    let name = "ps-exempt-wv-sandbox-demo";

    // Equivalent `+00:00` formatting does not drift.
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    exemption(&mut snap, name).expires_on = Some("2027-06-01T00:00:00+00:00".to_owned());
    exemption(&mut snap, name).category = "waiver".to_owned();
    assert_clean(&bundle, &snap);

    // Extended expiry widens the exemption: critical.
    exemption(&mut snap, name).expires_on = Some("2028-01-01T00:00:00Z".to_owned());
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::ExemptionDrifted);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert!(f.summary.contains("extended"), "{}", f.summary);
    assert_eq!(report.summary.exemption_drifted, 1);

    // Permanent exemption: critical.
    exemption(&mut snap, name).expires_on = None;
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert!(f.summary.contains("permanent"), "{}", f.summary);

    // Shortened expiry narrows the exemption: warning.
    exemption(&mut snap, name).expires_on = Some("2027-01-01T00:00:00Z".to_owned());
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::ExemptionDrifted);
    assert_eq!(f.severity, DriftSeverity::Warning);
    assert!(!report.has_critical_drift);
}

#[test]
fn azure_exemption_scope_and_retargeting() {
    let bundle = golden(GOLDEN[1]);
    let name = "ps-exempt-wv-sandbox-demo";
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    exemption(&mut snap, name).policy_definition_reference_ids = vec!["member-a".to_owned()];
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(
        f.severity,
        DriftSeverity::Warning,
        "narrowed from all members"
    );

    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    exemption(&mut snap, name).policy_assignment_id =
        "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyAssignments/other".to_owned();
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert!(details(&f).contains("re-targeted"), "{f:#?}");
}

#[test]
fn azure_unmanaged_assignment_and_exemptions() {
    let bundle = golden(GOLDEN[1]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.azure.assignments.push(ObservedAzureAssignment {
        name: "clickops-audit".to_owned(),
        scope: "mg-prod".to_owned(),
        scope_kind: AzureTargetKind::ManagementGroup,
        policy_definition_id: "/providers/Microsoft.Authorization/policyDefinitions/abc".to_owned(),
        enforcement_mode: AzureEnforcementMode::DoNotEnforce,
        parameter_values: Default::default(),
        not_scopes: vec![],
        overrides: vec![],
        resource_selectors: vec![],
    });
    // Shadow exemption against the *managed* assignment weakens a guardrail.
    snap.azure.exemptions.push(ObservedAzureExemption {
        name: "shadow-exempt".to_owned(),
        scope: "/subscriptions/9999".to_owned(),
        scope_kind: AzureTargetKind::Subscription,
        policy_assignment_id: "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyAssignments/ps-block-public-storage".to_owned(),
        category: "Mitigated".to_owned(),
        expires_on: None,
        policy_definition_reference_ids: vec![],
    });
    // Shadow exemption against an unmanaged assignment is merely unmanaged.
    snap.azure.exemptions.push(ObservedAzureExemption {
        name: "shadow-exempt-2".to_owned(),
        scope: "mg-prod".to_owned(),
        scope_kind: AzureTargetKind::ManagementGroup,
        policy_assignment_id: "/providers/Microsoft.Management/managementGroups/mg-prod/providers/Microsoft.Authorization/policyAssignments/clickops-audit".to_owned(),
        category: "Waiver".to_owned(),
        expires_on: Some("2027-01-01T00:00:00Z".to_owned()),
        policy_definition_reference_ids: vec![],
    });

    let report = drift(&bundle, &snap);
    let got: Vec<(DriftResourceKind, DriftKind, DriftSeverity, &str)> = report
        .findings
        .iter()
        .map(|f| (f.resource_kind, f.kind, f.severity, f.name.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                DriftResourceKind::AzureAssignment,
                DriftKind::UnmanagedInCloud,
                DriftSeverity::Info,
                "clickops-audit @ mg-prod"
            ),
            (
                DriftResourceKind::AzureExemption,
                DriftKind::ExemptionDrifted,
                DriftSeverity::Critical,
                "shadow-exempt @ subscriptions/9999"
            ),
            (
                DriftResourceKind::AzureExemption,
                DriftKind::UnmanagedInCloud,
                DriftSeverity::Info,
                "shadow-exempt-2 @ mg-prod"
            ),
        ]
    );
    assert!(report.has_critical_drift);

    // Hiding unmanaged keeps the critical shadow exemption.
    let hidden = detect_drift(
        &bundle,
        &snap,
        &DriftOptions {
            include_unmanaged: false,
        },
    );
    assert_eq!(hidden.findings.len(), 1);
    assert_eq!(hidden.findings[0].kind, DriftKind::ExemptionDrifted);
}

fn no_unmanaged() -> DriftOptions {
    DriftOptions {
        include_unmanaged: false,
    }
}

#[test]
fn azure_assignment_not_scopes_overrides_and_selectors_are_critical_content_drift() {
    let bundle = golden(GOLDEN[4]);
    type Tamper = fn(&mut ObservedAzureAssignment);
    let cases: [(&str, Tamper); 3] = [
        ("notScopes", |a| {
            a.not_scopes = vec!["/subscriptions/00000000-0000-0000-0000-00000000beef".to_owned()];
        }),
        ("overrides", |a| {
            a.overrides = vec![json!({"kind": "policyEffect", "value": "Audit"})];
        }),
        ("resourceSelectors", |a| {
            a.resource_selectors = vec![json!({
                "name": "only-westus",
                "selectors": [{"kind": "resourceLocation", "in": ["westus"]}]
            })];
        }),
    ];
    for (field, tamper) in cases {
        let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
        tamper(assignment(&mut snap, "ps-protect-audit-logging"));
        // Never "in sync", and never hideable as unmanaged noise.
        for report in [
            drift(&bundle, &snap),
            detect_drift(&bundle, &snap, &no_unmanaged()),
        ] {
            let f = only(&report);
            assert_eq!(f.kind, DriftKind::ContentDrifted, "{field}");
            assert_eq!(f.severity, DriftSeverity::Critical, "{field}");
            assert_eq!(f.resource_kind, DriftResourceKind::AzureAssignment);
            assert_eq!(
                f.logical_id.as_deref(),
                Some("az_assign_mg_root_protect_audit_logging")
            );
            assert!(
                f.summary.starts_with(&format!("{field}: [] -> ")),
                "{}",
                f.summary
            );
            assert!(report.has_critical_drift);
            assert_eq!(report.summary.in_sync, report.summary.desired_total - 1);
        }
    }

    // The Audit override value is surfaced verbatim.
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    assignment(&mut snap, "ps-protect-audit-logging").overrides =
        vec![json!({"kind": "policyEffect", "value": "Audit"})];
    let report = drift(&bundle, &snap);
    assert!(details(only(&report)).contains("\"value\":\"Audit\""));

    // All three at once are all listed.
    let a = assignment(&mut snap, "ps-protect-audit-logging");
    a.not_scopes = vec!["/subscriptions/x".to_owned()];
    a.resource_selectors = vec![json!({"name": "s"})];
    let report = drift(&bundle, &snap);
    let d = details(only(&report));
    for field in ["notScopes", "overrides", "resourceSelectors"] {
        assert!(d.contains(&format!("{field}: [] -> ")), "{d}");
    }
}

#[test]
fn snapshot_assignment_modifiers_deserialize_from_camel_case() {
    let snap: LiveOrgSnapshot = serde_json::from_value(json!({
        "azure": { "assignments": [{
            "name": "a", "scope": "mg-root",
            "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/x",
            "notScopes": ["/subscriptions/s"],
            "overrides": [{"kind": "policyEffect", "value": "Audit"}],
            "resourceSelectors": [{"name": "r"}]
        }]}
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    let a = &snap.azure.assignments[0];
    assert_eq!(a.not_scopes, vec!["/subscriptions/s".to_owned()]);
    assert_eq!(a.overrides.len(), 1);
    assert_eq!(a.resource_selectors.len(), 1);
    // Empty modifiers are omitted on serialization.
    let clean = LiveOrgSnapshot::from_bundle(&golden(GOLDEN[4]));
    let v = serde_json::to_value(&clean).unwrap_or_else(|e| panic!("{e}"));
    let asg = &v["azure"]["assignments"][0];
    assert!(asg.get("notScopes").is_none() && asg.get("overrides").is_none());
    assert!(asg.get("resourceSelectors").is_none());
}

#[test]
fn snapshot_unknown_fields_are_rejected_at_every_level() {
    let cases = [
        json!({ "unexpected": true }),
        json!({ "aws": { "policies": [], "extra": 1 } }),
        json!({ "aws": { "policies": [{
            "name": "x", "policyType": "SERVICE_CONTROL_POLICY", "documentJson": "{}",
            "unexpected": 1
        }]}}),
        json!({ "azure": { "assignments": [], "extra": [] } }),
        json!({ "azure": { "customDefinitions": [{
            "name": "d", "scope": "mg", "policyRule": {}, "metadata": {}
        }]}}),
        json!({ "azure": { "initiatives": [{
            "name": "i", "scope": "mg", "members": [{
                "referenceId": "r", "policyDefinitionId": "p", "groupNames": []
            }]
        }]}}),
        json!({ "azure": { "initiatives": [{ "name": "i", "scope": "mg", "extra": 1 }]}}),
        // Misspelled or unmodelled assignment modifiers must never be silently dropped.
        json!({ "azure": { "assignments": [{
            "name": "a", "scope": "mg", "policyDefinitionId": "p",
            "notScope": ["/subscriptions/s"]
        }]}}),
        json!({ "azure": { "assignments": [{
            "name": "a", "scope": "mg", "policyDefinitionId": "p",
            "nonComplianceMessages": []
        }]}}),
        json!({ "azure": { "exemptions": [{
            "name": "e", "scope": "mg", "policyAssignmentId": "a", "resourceSelectors": []
        }]}}),
        json!({ "gcp": { "orgPolicies": [], "extra": 1 } }),
        json!({ "gcp": { "customConstraints": [{
            "name": "c", "actionType": "DENY", "extra": 1
        }]}}),
        json!({ "gcp": { "orgPolicies": [{
            "parentTarget": "organizations/1", "constraintName": "c", "dryRunSpec": {}
        }]}}),
    ];
    for case in cases {
        let err = serde_json::from_value::<LiveOrgSnapshot>(case.clone())
            .err()
            .unwrap_or_else(|| panic!("accepted unknown field: {case}"));
        assert!(err.to_string().contains("unknown field"), "{case}: {err}");
    }
}

#[test]
fn azure_initiative_member_drift() {
    let bundle = golden(GOLDEN[2]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    assert!(
        snap.azure.initiatives[0].members[0]
            .policy_definition_id
            .starts_with("/providers/Microsoft.Authorization/policyDefinitions/")
    );
    assert!(snap.azure.assignments[0].policy_definition_id.ends_with(
        "/providers/Microsoft.Authorization/policySetDefinitions/ps-init-mg-prod-default"
    ));
    snap.azure.initiatives[0].members.reverse();
    assert_clean(&bundle, &snap);

    let init = &mut snap.azure.initiatives[0];
    init.members
        .retain(|m| m.reference_id != "require_tags_on_create_owner");
    init.members[0]
        .parameter_values
        .insert("tagValue".to_owned(), json!({"value": "dev"}));
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.resource_kind, DriftResourceKind::AzureInitiative);
    let d = details(&f);
    assert!(
        d.contains("member \"require_tags_on_create_owner\" missing"),
        "{d}"
    );
    assert!(d.contains("tagvalue.value: \"prod\" -> \"dev\""), "{d}");
}

#[test]
fn azure_custom_definition_rule_semantics() {
    let bundle = golden(GOLDEN[3]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    // Azure is case-insensitive on property names and effect values.
    let def = &mut snap.azure.custom_definitions[0];
    def.policy_rule = json!({
        "If": { "ALLOF": [
            { "Field": "type", "Equals": "Microsoft.Storage/storageAccounts" },
            { "field": "Microsoft.Storage/storageAccounts/encryption.keySource", "notEquals": "Microsoft.Keyvault" }
        ]},
        "then": { "effect": "deny" }
    });
    def.mode = "indexed".to_owned();
    assert_clean(&bundle, &snap);

    snap.azure.custom_definitions[0].policy_rule["then"]["effect"] = json!("audit");
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.resource_kind, DriftResourceKind::AzureCustomDefinition);
    assert_eq!(f.summary, "policyRule.then.effect: \"deny\" -> \"audit\"");
}

// ---------------------------------------------------------------------------
// GCP
// ---------------------------------------------------------------------------

#[test]
fn gcp_enforce_disabled_is_critical_content_drift() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    org_policy(&mut snap, "organizations/123456789").rules[0].enforce = Some(false);
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(f.resource_kind, DriftResourceKind::GcpOrgPolicy);
    assert_eq!(
        f.summary,
        "rule enforce: true -> false (enforcement disabled)"
    );
}

#[test]
fn gcp_altered_allowed_regions_is_content_drift() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    // Reordering, `constraints/` prefix, and `is:` prefix are formatting only.
    let p = org_policy(&mut snap, "organizations/123456789");
    p.rules[0].allowed_values.reverse();
    p.constraint_name = "gcp.resourceLocations".to_owned();
    assert_clean(&bundle, &snap);

    let p = org_policy(&mut snap, "organizations/123456789");
    p.rules[0].allowed_values = vec![
        "in:us-east1-locations".to_owned(),
        "in:asia-east1-locations".to_owned(),
    ];
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(
        f.summary,
        "rule allowedValues: -[in:europe-west1-locations, in:us-west2-locations] +[in:asia-east1-locations]"
    );
}

#[test]
fn gcp_missing_org_policy_is_critical() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.gcp
        .org_policies
        .retain(|p| p.parent_target != "folders/987654321");
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::MissingInCloud);
    assert_eq!(f.severity, DriftSeverity::Critical);
    assert_eq!(
        f.name,
        "constraints/gcp.resourceLocations @ folders/987654321"
    );
}

#[test]
fn gcp_custom_constraint_cel_changes() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    // Whitespace-only CEL reformatting and method order are not drift.
    let c = &mut snap.gcp.custom_constraints[0];
    c.condition_cel = "resource.disabled  ==  true ||\n  resource.name.startsWith( 'org-audit-' ) || resource.name.contains('/sinks/org-audit-')".to_owned();
    c.method_types.reverse();
    assert_clean(&bundle, &snap);

    snap.gcp.custom_constraints[0].condition_cel = "resource.disabled == true".to_owned();
    let f = only(&drift(&bundle, &snap)).clone();
    assert_eq!(f.kind, DriftKind::ContentDrifted);
    assert_eq!(f.resource_kind, DriftResourceKind::GcpCustomConstraint);
    assert!(f.summary.starts_with("conditionCel: "), "{}", f.summary);
    assert_eq!(f.severity, DriftSeverity::Critical);
}

#[test]
fn gcp_conditional_rule_and_flags() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    // Rule order is not semantic.
    org_policy(&mut snap, "folders/111222333").rules.reverse();
    assert_clean(&bundle, &snap);

    let p = org_policy(&mut snap, "folders/111222333");
    let conditional = p
        .rules
        .iter_mut()
        .find(|r| r.condition_cel.is_some())
        .unwrap_or_else(|| panic!("golden 05 folder policy has a conditional rule"));
    conditional.condition_cel = Some("request.time < timestamp('2030-01-01T00:00:00Z')".to_owned());
    p.inherit_from_parent = true;
    let f = only(&drift(&bundle, &snap)).clone();
    let d = details(&f);
    assert!(d.contains("inheritFromParent: false -> true"), "{d}");
    assert!(
        d.contains(
            "rule missing: enforce=false when request.time<timestamp('2027-03-01T00:00:00Z')"
        ),
        "{d}"
    );
    assert!(
        d.contains(
            "rule unexpected: enforce=false when request.time<timestamp('2030-01-01T00:00:00Z')"
        ),
        "{d}"
    );
}

#[test]
fn gcp_unmanaged_org_policy_is_info() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.gcp.org_policies.push(ObservedGcpOrgPolicy {
        parent_target: "projects/shadow-project".to_owned(),
        constraint_name: "constraints/compute.vmExternalIpAccess".to_owned(),
        inherit_from_parent: false,
        reset: false,
        rules: vec![GcpOrgPolicyRule {
            enforce: None,
            allow_all: Some(true),
            deny_all: None,
            allowed_values: vec![],
            denied_values: vec![],
            condition_cel: None,
        }],
    });
    let report = drift(&bundle, &snap);
    let f = only(&report);
    assert_eq!(f.kind, DriftKind::UnmanagedInCloud);
    assert_eq!(f.severity, DriftSeverity::Info);
    assert_eq!(
        f.name,
        "constraints/compute.vmExternalIpAccess @ projects/shadow-project"
    );
    assert_eq!(f.details, vec!["rules: allow_all".to_owned()]);
    assert!(!report.has_critical_drift);
}

fn child_policy(
    parent: &str,
    constraint: &str,
    reset: bool,
    enforce: Option<bool>,
) -> ObservedGcpOrgPolicy {
    ObservedGcpOrgPolicy {
        parent_target: parent.to_owned(),
        constraint_name: constraint.to_owned(),
        inherit_from_parent: false,
        reset,
        rules: enforce
            .map(|e| {
                vec![GcpOrgPolicyRule {
                    enforce: Some(e),
                    allow_all: None,
                    deny_all: None,
                    allowed_values: vec![],
                    denied_values: vec![],
                    condition_cel: None,
                }]
            })
            .unwrap_or_default(),
    }
}

#[test]
fn gcp_child_scope_override_of_managed_constraint_is_critical_even_without_unmanaged() {
    let bundle = golden(GOLDEN[4]);
    let org_id = "gcp_orgpol_organizations_123456789_custom_protect_audit_log_sink";
    let cases = [
        (
            child_policy(
                "projects/prod-1",
                "custom.protectAuditLogSink",
                false,
                Some(false),
            ),
            "rule",
        ),
        (
            child_policy(
                "folders/55",
                "constraints/custom.protectAuditLogSink",
                true,
                None,
            ),
            "reset: true",
        ),
    ];
    for (policy, expect) in cases {
        let name = format!("{} @ {}", policy.constraint_name, policy.parent_target);
        let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
        snap.gcp.org_policies.push(policy);
        for report in [
            drift(&bundle, &snap),
            detect_drift(&bundle, &snap, &no_unmanaged()),
        ] {
            let f = only(&report);
            assert_eq!(f.kind, DriftKind::ContentDrifted, "{name}");
            assert_eq!(f.severity, DriftSeverity::Critical, "{name}");
            assert_eq!(f.resource_kind, DriftResourceKind::GcpOrgPolicy);
            assert_eq!(f.name, name);
            assert_eq!(f.logical_id.as_deref(), Some(org_id));
            assert!(
                f.summary
                    .contains("child-scope override of managed constraint"),
                "{}",
                f.summary
            );
            let d = details(f);
            assert!(d.contains(expect), "{d}");
            assert!(d.contains("organizations/123456789"), "{d}");
            assert!(report.has_critical_drift);
            assert_eq!(report.summary.unmanaged, 0);
            assert_eq!(report.summary.in_sync, report.summary.desired_total - 1);
        }
    }

    // A project override is attributed to every managing ancestor (org first, then folder).
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.gcp.org_policies.push(child_policy(
        "projects/prod-1",
        "custom.protectAuditLogSink",
        false,
        Some(false),
    ));
    let d = details(only(&drift(&bundle, &snap)));
    assert!(
        d.contains("constraint managed at [organizations/123456789 (gcp_orgpol_organizations_123456789_custom_protect_audit_log_sink), folders/111222333 (gcp_orgpol_folders_111222333_custom_protect_audit_log_sink)]"),
        "{d}"
    );
}

#[test]
fn gcp_unrelated_or_peer_scope_policies_stay_unmanaged() {
    let bundle = golden(GOLDEN[4]);
    // Another organization, and an unmanaged constraint on a child scope, are not overrides.
    for policy in [
        child_policy(
            "organizations/999",
            "custom.protectAuditLogSink",
            false,
            Some(false),
        ),
        child_policy(
            "projects/prod-1",
            "compute.requireOsLogin",
            false,
            Some(false),
        ),
    ] {
        let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
        snap.gcp.org_policies.push(policy);
        let report = drift(&bundle, &snap);
        let f = only(&report);
        assert_eq!(f.kind, DriftKind::UnmanagedInCloud);
        assert_eq!(f.severity, DriftSeverity::Info);
        assert!(
            detect_drift(&bundle, &snap, &no_unmanaged())
                .findings
                .is_empty()
        );
    }
}

// ---------------------------------------------------------------------------
// Determinism & rendering
// ---------------------------------------------------------------------------

/// Multi-cloud drift scenario touching every finding kind.
fn messy_snapshot(bundle: &PolicyBundle) -> LiveOrgSnapshot {
    let mut snap = LiveOrgSnapshot::from_bundle(bundle);
    snap.captured_at_utc = Some("2026-12-04T09:00:00Z".to_owned());
    aws_policy(&mut snap, "poly-r-ab12-0")
        .attached_target_ids
        .clear();
    snap.aws.policies.push(ObservedAwsPolicy {
        name: "shadow|scp".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: "{}".to_owned(),
        attached_target_ids: vec![],
    });
    assignment(&mut snap, "ps-protect-audit-logging").enforcement_mode =
        AzureEnforcementMode::DoNotEnforce;
    exemption(&mut snap, "ps-exempt-wv-sandbox-audit-test").expires_on =
        Some("2029-01-01T00:00:00Z".to_owned());
    org_policy(&mut snap, "organizations/123456789").rules[0].enforce = Some(false);
    snap.gcp.custom_constraints.clear();
    snap
}

#[test]
fn findings_are_sorted_and_reports_are_deterministic() {
    let bundle = golden(GOLDEN[4]);
    let snap = messy_snapshot(&bundle);
    let a = drift(&bundle, &snap);

    // Reversing every observed collection yields a byte-identical report.
    let mut reversed = snap.clone();
    reversed.aws.policies.reverse();
    reversed.azure.assignments.reverse();
    reversed.azure.exemptions.reverse();
    reversed.gcp.org_policies.reverse();
    let b = drift(&bundle, &reversed);
    assert_eq!(a, b);
    assert_eq!(format_drift_text(&a), format_drift_text(&b));
    assert_eq!(format_drift_markdown(&a), format_drift_markdown(&b));
    let json_a = serde_json::to_string_pretty(&a).unwrap_or_else(|e| panic!("{e}"));
    let json_b = serde_json::to_string_pretty(&b).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(json_a, json_b);

    let keys: Vec<_> = a.findings.iter().map(DriftFinding::sort_key).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);

    let got: Vec<(Cloud, DriftResourceKind, DriftKind, DriftSeverity)> = a
        .findings
        .iter()
        .map(|f| (f.cloud, f.resource_kind, f.kind, f.severity))
        .collect();
    assert_eq!(
        got,
        vec![
            (
                Cloud::Aws,
                DriftResourceKind::AwsScp,
                DriftKind::AttachmentDrifted,
                DriftSeverity::Critical
            ),
            (
                Cloud::Aws,
                DriftResourceKind::AwsScp,
                DriftKind::UnmanagedInCloud,
                DriftSeverity::Info
            ),
            (
                Cloud::Azure,
                DriftResourceKind::AzureAssignment,
                DriftKind::ContentDrifted,
                DriftSeverity::Critical
            ),
            (
                Cloud::Azure,
                DriftResourceKind::AzureExemption,
                DriftKind::ExemptionDrifted,
                DriftSeverity::Critical
            ),
            (
                Cloud::Gcp,
                DriftResourceKind::GcpCustomConstraint,
                DriftKind::MissingInCloud,
                DriftSeverity::Critical
            ),
            (
                Cloud::Gcp,
                DriftResourceKind::GcpOrgPolicy,
                DriftKind::ContentDrifted,
                DriftSeverity::Critical
            ),
        ]
    );
    let s = &a.summary;
    assert_eq!(
        (
            s.desired_total,
            s.in_sync,
            s.missing,
            s.content_drifted,
            s.attachment_drifted,
            s.exemption_drifted,
            s.unmanaged
        ),
        (7, 2, 1, 2, 1, 1, 1)
    );
    assert!(a.has_drift && a.has_critical_drift);
    assert_eq!(a.captured_at_utc.as_deref(), Some("2026-12-04T09:00:00Z"));
}

#[test]
fn json_report_is_camel_case_and_round_trips() {
    let bundle = golden(GOLDEN[4]);
    let report = drift(&bundle, &messy_snapshot(&bundle));
    let v = serde_json::to_value(&report).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(v["hasDrift"], json!(true));
    assert_eq!(v["hasCriticalDrift"], json!(true));
    assert_eq!(v["capturedAtUtc"], json!("2026-12-04T09:00:00Z"));
    assert_eq!(v["summary"]["desiredTotal"], json!(7));
    assert_eq!(v["summary"]["attachmentDrifted"], json!(1));
    assert_eq!(v["findings"][0]["resourceKind"], json!("aws_scp"));
    assert_eq!(v["findings"][0]["kind"], json!("attachment_drifted"));
    assert_eq!(v["findings"][0]["severity"], json!("critical"));
    assert_eq!(
        v["findings"][0]["logicalId"],
        json!("aws_scp_r_ab12_slot_0")
    );
    assert_eq!(v["findings"][0]["cloud"], json!("aws"));
    let back: DriftReport = serde_json::from_value(v).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, report);
}

#[test]
fn clean_text_and_markdown() {
    let bundle = golden(GOLDEN[0]);
    let report = drift(&bundle, &LiveOrgSnapshot::from_bundle(&bundle));
    assert_eq!(
        format_drift_text(&report),
        "No drift detected (6/6 resources in sync).\n"
    );
    assert_eq!(
        format_drift_markdown(&report),
        "## Poly drift report\n\n✅ No drift detected (6/6 resources in sync).\n"
    );
}

#[test]
fn drift_text_rendering() {
    let bundle = golden(GOLDEN[4]);
    let text = format_drift_text(&drift(&bundle, &messy_snapshot(&bundle)));
    let expected = "\
Drift detected: 5 critical, 0 warning, 1 info (2/7 resources in sync)
  1 missing, 2 content drifted, 1 attachment drifted, 1 exemption drifted, 1 unmanaged
  observed at 2026-12-04T09:00:00Z

AWS
  [CRITICAL] attachment_drifted  SCP aws_scp_r_ab12_slot_0 (poly-r-ab12-0)
      detached from 1 desired target(s)
      - detached from r-ab12
  [INFO] unmanaged_in_cloud  SCP shadow|scp
      SCP exists in cloud but is not managed by this bundle

Azure
  [CRITICAL] content_drifted  Assignment az_assign_mg_root_protect_audit_logging (ps-protect-audit-logging @ mg-root)
      enforcementMode: Default -> DoNotEnforce (enforcement downgraded to audit-only)
  [CRITICAL] exemption_drifted  Exemption az_exempt_wv_sandbox_audit_test (ps-exempt-wv-sandbox-audit-test @ mg-sandbox)
      expiresOn: 2027-03-01T00:00:00Z -> 2029-01-01T00:00:00Z (exemption extended)

GCP
  [CRITICAL] missing_in_cloud  Custom constraint gcp_cc_protect_audit_logging (organizations/123456789/customConstraints/custom.protectAuditLogSink)
      Custom constraint not found in cloud
  [CRITICAL] content_drifted  Org policy gcp_orgpol_organizations_123456789_custom_protect_audit_log_sink (custom.protectAuditLogSink @ organizations/123456789)
      rule enforce: true -> false (enforcement disabled)
";
    assert_eq!(text, expected);
}

#[test]
fn drift_markdown_rendering() {
    let bundle = golden(GOLDEN[4]);
    let md = format_drift_markdown(&drift(&bundle, &messy_snapshot(&bundle)));
    assert!(
        md.starts_with("## Poly drift report\n\n> [!CAUTION]\n> **5 critical drift finding(s)**"),
        "{md}"
    );
    assert!(md.contains(
        "| Desired | In sync | Missing | Content drifted | Attachment drifted | Exemption drifted | Unmanaged |\n|---:|---:|---:|---:|---:|---:|---:|\n| 7 | 2 | 1 | 2 | 1 | 1 | 1 |\n"
    ), "{md}");
    assert!(md.contains("_Observed at `2026-12-04T09:00:00Z`._"), "{md}");
    assert!(
        md.contains("### AWS (2)\n\n| Severity | Kind | Resource | Logical ID | Name | Details |"),
        "{md}"
    );
    assert!(md.contains("### Azure (2)"), "{md}");
    assert!(md.contains("### GCP (2)"), "{md}");
    assert!(md.contains(
        "| 🚨 critical | `attachment_drifted` | SCP | `aws_scp_r_ab12_slot_0` | `poly-r-ab12-0` | detached from 1 desired target(s)<br>• detached from r-ab12 |"
    ), "{md}");
    // Pipes inside names are escaped so the table stays intact.
    assert!(
        md.contains("| ℹ️ info | `unmanaged_in_cloud` | SCP |  | `shadow\\|scp` |"),
        "{md}"
    );
    assert!(!md.ends_with("\n\n"));

    // Non-critical drift uses a NOTE alert.
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    exemption(&mut snap, "ps-exempt-wv-sandbox-audit-test").expires_on =
        Some("2027-01-01T00:00:00Z".to_owned());
    let md = format_drift_markdown(&drift(&bundle, &snap));
    assert!(
        md.contains("> [!NOTE]\n> Drift detected (no critical findings)."),
        "{md}"
    );
    assert!(md.contains("⚠️ warning"), "{md}");
}

#[test]
fn drift_markdown_escapes_untrusted_observed_text() {
    let bundle = golden(GOLDEN[0]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    snap.aws.policies.push(ObservedAwsPolicy {
        name: "evil``name` | x".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: "{}".to_owned(),
        attached_target_ids: vec![
            "[click](https://evil.example)".to_owned(),
            "<img src=x onerror=alert(1)>".to_owned(),
            "**bold**_em_~~s~~&amp;\\".to_owned(),
        ],
    });
    let md = format_drift_markdown(&drift(&bundle, &snap));
    let row = md
        .lines()
        .find(|l| l.contains("unmanaged_in_cloud"))
        .unwrap_or_else(|| panic!("{md}"));
    // The name's code span uses a fence longer than any embedded backtick run.
    assert!(row.contains("| ```evil``name` \\| x``` |"), "{row}");
    // Details render literally: no link, raw HTML, emphasis, strikethrough, or entity.
    assert!(row.contains("\\[click\\](https://evil.example)"), "{row}");
    assert!(row.contains("\\<img src=x onerror=alert(1)>"), "{row}");
    assert!(
        row.contains("\\*\\*bold\\*\\*\\_em\\_\\~\\~s\\~\\~\\&amp;\\\\"),
        "{row}"
    );
    assert!(!row.contains(" <img"), "{row}");
    // Six pipe-delimited cells survive (7 unescaped pipes).
    let unescaped = row
        .char_indices()
        .filter(|&(i, c)| c == '|' && (i == 0 || row.as_bytes()[i - 1] != b'\\'))
        .count();
    assert_eq!(unescaped, 7, "{row}");
}

// ---------------------------------------------------------------------------
// Declared coverage (`capturedClouds`, ticket `v0.9-01`)
// ---------------------------------------------------------------------------

/// Snapshot of `bundle` restricted to `clouds`: uncaptured sections are emptied and the
/// declared coverage is set, mirroring a single-cloud `capture-snapshot.sh` export.
fn captured_only(bundle: &PolicyBundle, clouds: &[Cloud]) -> LiveOrgSnapshot {
    let mut snap = LiveOrgSnapshot::from_bundle(bundle);
    let full = LiveOrgSnapshot::default();
    if !clouds.contains(&Cloud::Aws) {
        snap.aws = full.aws.clone();
    }
    if !clouds.contains(&Cloud::Azure) {
        snap.azure = full.azure.clone();
    }
    if !clouds.contains(&Cloud::Gcp) {
        snap.gcp = full.gcp.clone();
    }
    snap.captured_clouds = Some(clouds.to_vec());
    snap
}

#[test]
fn captured_clouds_defaults_to_none_and_keeps_full_coverage() {
    let empty: LiveOrgSnapshot = serde_json::from_str("{}").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(empty.captured_clouds, None);
    for cloud in [Cloud::Aws, Cloud::Azure, Cloud::Gcp] {
        assert!(empty.covers(cloud));
    }

    // `from_bundle` leaves coverage undeclared and never serializes the field.
    let bundle = golden(GOLDEN[4]);
    let snap = LiveOrgSnapshot::from_bundle(&bundle);
    assert_eq!(snap.captured_clouds, None);
    let json = serde_json::to_value(&snap).unwrap_or_else(|e| panic!("{e}"));
    assert!(json.get("capturedClouds").is_none(), "{json}");

    // Without `capturedClouds`, an empty snapshot still reports every cloud missing.
    let report = drift(&bundle, &LiveOrgSnapshot::default());
    assert!(report.skipped_clouds.is_empty());
    assert_eq!(report.summary.desired_total, 7);
    let report_json = serde_json::to_value(&report).unwrap_or_else(|e| panic!("{e}"));
    assert!(report_json.get("skippedClouds").is_none(), "{report_json}");
}

#[test]
fn captured_clouds_deserializes_and_round_trips() {
    let snap: LiveOrgSnapshot = serde_json::from_value(json!({
        "schemaVersion": LIVE_SNAPSHOT_VERSION,
        "capturedClouds": ["gcp", "aws"],
    }))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(snap.captured_clouds, Some(vec![Cloud::Gcp, Cloud::Aws]));
    assert!(snap.covers(Cloud::Aws) && snap.covers(Cloud::Gcp) && !snap.covers(Cloud::Azure));
    let back: LiveOrgSnapshot =
        serde_json::from_str(&serde_json::to_string(&snap).unwrap_or_else(|e| panic!("{e}")))
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(back, snap);

    let bad = serde_json::from_value::<LiveOrgSnapshot>(json!({ "capturedClouds": ["oci"] }));
    assert!(bad.is_err(), "unknown cloud must be rejected");
}

#[test]
fn single_cloud_capture_skips_uncaptured_clouds() {
    let bundle = golden(GOLDEN[4]);
    let snap = captured_only(&bundle, &[Cloud::Gcp]);
    let report = drift(&bundle, &snap);
    assert!(!report.has_drift, "{:#?}", report.findings);
    assert_eq!(report.skipped_clouds, vec![Cloud::Aws, Cloud::Azure]);
    // 05: GCP = 1 custom constraint + 2 org policies.
    assert_eq!(report.summary.desired_total, 3);
    assert_eq!(report.summary.in_sync, 3);
    assert_eq!(report.summary.missing, 0);

    let json = serde_json::to_value(&report).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(json["skippedClouds"], json!(["aws", "azure"]));

    // The same snapshot without declared coverage flags AWS + Azure as missing.
    let mut undeclared = snap.clone();
    undeclared.captured_clouds = None;
    let full = drift(&bundle, &undeclared);
    assert!(full.has_critical_drift && full.skipped_clouds.is_empty());
    assert!(
        full.findings
            .iter()
            .any(|f| f.cloud == Cloud::Aws && f.kind == DriftKind::MissingInCloud)
    );
    assert!(
        full.findings
            .iter()
            .any(|f| f.cloud == Cloud::Azure && f.kind == DriftKind::MissingInCloud)
    );
    assert!(full.findings.iter().all(|f| f.cloud != Cloud::Gcp));
}

#[test]
fn two_cloud_capture_still_detects_drift_in_captured_clouds() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = captured_only(&bundle, &[Cloud::Azure, Cloud::Aws]);
    snap.aws.policies.clear();
    let report = drift(&bundle, &snap);
    assert_eq!(report.skipped_clouds, vec![Cloud::Gcp]);
    // 05: AWS 1 SCP + Azure def/assignment/exemption.
    assert_eq!(report.summary.desired_total, 4);
    let f = only(&report);
    assert_eq!((f.cloud, f.kind), (Cloud::Aws, DriftKind::MissingInCloud));
    assert!(report.has_critical_drift);
}

#[test]
fn uncaptured_cloud_observed_state_is_ignored_and_duplicates_are_harmless() {
    let bundle = golden(GOLDEN[4]);
    let mut snap = LiveOrgSnapshot::from_bundle(&bundle);
    // Shadow AWS policy + tampered GCP policy in clouds the snapshot does not claim.
    snap.aws.policies.push(ObservedAwsPolicy {
        name: "shadow".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: "{}".to_owned(),
        attached_target_ids: vec![],
    });
    org_policy(&mut snap, "organizations/123456789").rules[0].enforce = Some(false);
    snap.captured_clouds = Some(vec![Cloud::Azure, Cloud::Azure]);
    let report = drift(&bundle, &snap);
    assert!(!report.has_drift, "{:#?}", report.findings);
    assert_eq!(report.skipped_clouds, vec![Cloud::Aws, Cloud::Gcp]);
    assert_eq!(report.summary.desired_total, 3);
}

#[test]
fn skipped_clouds_only_lists_clouds_the_bundle_manages() {
    // Bundle with only AWS resources: skipping Azure/GCP is not worth reporting.
    let mut bundle = golden(GOLDEN[4]);
    let aws_only = captured_only(&bundle, &[Cloud::Aws]);
    bundle.azure = poly_ir::AzureBundle::default();
    bundle.gcp = poly_ir::GcpBundle::default();
    let report = drift(&bundle, &aws_only);
    assert!(!report.has_drift && report.skipped_clouds.is_empty());
    assert_eq!(report.summary.desired_total, 1);
}

#[test]
fn empty_captured_clouds_skips_every_cloud() {
    let bundle = golden(GOLDEN[4]);
    let snap = LiveOrgSnapshot {
        captured_clouds: Some(vec![]),
        ..LiveOrgSnapshot::default()
    };
    let report = drift(&bundle, &snap);
    assert!(!report.has_drift);
    assert_eq!(
        report.skipped_clouds,
        vec![Cloud::Aws, Cloud::Azure, Cloud::Gcp]
    );
    assert_eq!(report.summary.desired_total, 0);
    assert_eq!(
        format_drift_text(&report),
        "No drift detected (0/0 resources in sync). (skipped uncaptured clouds: aws, azure, gcp)\n"
    );
}

#[test]
fn skipped_clouds_are_noted_in_text_and_markdown() {
    let bundle = golden(GOLDEN[4]);

    // Clean report.
    let clean = drift(&bundle, &captured_only(&bundle, &[Cloud::Gcp]));
    assert_eq!(
        format_drift_text(&clean),
        "No drift detected (3/3 resources in sync). (skipped uncaptured clouds: aws, azure)\n"
    );
    let md = format_drift_markdown(&clean);
    assert!(
        md.contains(
            "_Skipped uncaptured clouds: `aws`, `azure` (not in the snapshot's `capturedClouds`)._"
        ),
        "{md}"
    );

    // Drifted report.
    let mut snap = captured_only(&bundle, &[Cloud::Gcp]);
    snap.gcp.custom_constraints.clear();
    let drifted = drift(&bundle, &snap);
    assert!(drifted.has_drift);
    let text = format_drift_text(&drifted);
    assert!(
        text.contains("\n  (skipped uncaptured clouds: aws, azure)\n"),
        "{text}"
    );
    assert!(
        !text.contains("\nAWS\n") && !text.contains("\nAzure\n"),
        "{text}"
    );
    let md = format_drift_markdown(&drifted);
    assert!(
        md.contains("_Skipped uncaptured clouds: `aws`, `azure`"),
        "{md}"
    );
    assert!(!md.contains("### AWS") && !md.contains("### Azure"), "{md}");

    // Full coverage never mentions skipped clouds.
    let full = drift(&bundle, &messy_snapshot(&bundle));
    assert!(!format_drift_text(&full).contains("skipped"));
    assert!(!format_drift_markdown(&full).contains("Skipped"));
}

// ---------------------------------------------------------------------------
// Severity threshold (`--fail-on`, ticket `v0.9-01`)
// ---------------------------------------------------------------------------

#[test]
fn severity_rank_is_explicit() {
    assert!(DriftSeverity::Critical.rank() > DriftSeverity::Warning.rank());
    assert!(DriftSeverity::Warning.rank() > DriftSeverity::Info.rank());
    assert!(DriftSeverity::Critical.is_at_least(DriftSeverity::Info));
    assert!(DriftSeverity::Warning.is_at_least(DriftSeverity::Warning));
    assert!(!DriftSeverity::Info.is_at_least(DriftSeverity::Warning));
    assert!(!DriftSeverity::Warning.is_at_least(DriftSeverity::Critical));
}

/// Golden 01 drifted so that its most severe finding is `max` (`None` = clean).
fn report_with_max(bundle: &PolicyBundle, max: Option<DriftSeverity>) -> DriftReport {
    let mut snap = LiveOrgSnapshot::from_bundle(bundle);
    match max {
        None => {}
        // Shadow SCP only.
        Some(DriftSeverity::Info) => snap.aws.policies.push(ObservedAwsPolicy {
            name: "shadow".to_owned(),
            policy_type: AwsPolicyType::ServiceControlPolicy,
            document_json: "{}".to_owned(),
            attached_target_ids: vec![],
        }),
        // Extra attachment only.
        Some(DriftSeverity::Warning) => aws_policy(&mut snap, "poly-r-ab12-0")
            .attached_target_ids
            .push("123456789012".to_owned()),
        // Missing SCP.
        Some(DriftSeverity::Critical) => snap.aws.policies.retain(|p| p.name != "poly-r-ab12-0"),
    }
    drift(bundle, &snap)
}

#[test]
fn has_finding_at_or_above_across_all_severities() {
    let bundle = golden(GOLDEN[0]);
    let all = [
        DriftSeverity::Critical,
        DriftSeverity::Warning,
        DriftSeverity::Info,
    ];

    let clean = report_with_max(&bundle, None);
    assert!(all.iter().all(|s| !clean.has_finding_at_or_above(*s)));

    let info = report_with_max(&bundle, Some(DriftSeverity::Info));
    assert_eq!(info.count_severity(DriftSeverity::Info), 1);
    assert!(info.has_finding_at_or_above(DriftSeverity::Info));
    assert!(!info.has_finding_at_or_above(DriftSeverity::Warning));
    assert!(!info.has_finding_at_or_above(DriftSeverity::Critical));

    let warning = report_with_max(&bundle, Some(DriftSeverity::Warning));
    assert_eq!(warning.count_severity(DriftSeverity::Warning), 1);
    assert_eq!(warning.count_severity(DriftSeverity::Critical), 0);
    assert!(warning.has_finding_at_or_above(DriftSeverity::Info));
    assert!(warning.has_finding_at_or_above(DriftSeverity::Warning));
    assert!(!warning.has_finding_at_or_above(DriftSeverity::Critical));

    let critical = report_with_max(&bundle, Some(DriftSeverity::Critical));
    assert!(critical.count_severity(DriftSeverity::Critical) > 0);
    assert!(all.iter().all(|s| critical.has_finding_at_or_above(*s)));
    assert_eq!(
        critical.has_finding_at_or_above(DriftSeverity::Critical),
        critical.has_critical_drift
    );
}

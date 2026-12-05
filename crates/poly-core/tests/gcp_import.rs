//! Ticket v0.6-02: Sans-IO GCP Org Policy brownfield importer & auditor
//! (`poly_core::import_gcp`).
//!
//! Lifts recognized managed / custom constraints into portable controls, preserves everything
//! else behind `escapeHatch.gcpOrgPolicy` / `escapeHatch.gcpCel`, audits dry-run / unenforced /
//! drifted / broken-CEL policies, and proves every generated policy set compiles cleanly through
//! `poly_core::compile` against the checked-in `schema-pack.v1.json` snapshot.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use poly_core::import_gcp::{
    FindingSeverity, GcpFindingKind, GcpImportInput, GcpImportMappingKind, GcpImportOptions,
    GcpImportReport, format_gcp_import_json, format_gcp_import_markdown, format_gcp_import_text,
    import_gcp_policies,
};
use poly_core::{CompileOptions, compile};
use poly_ir::{
    AuditTarget, Cloud, CompileOutput, ControlIntent, EncryptionScope, EscapeHatch, GcpActionType,
    GcpOrgPolicyRule, GcpTargetKind, Lockfile, PublicNetworkTarget, SchemaPack, StorageType,
    TlsService,
};
use serde_json::{Value, json};

const NOW: &str = "2026-12-02T00:00:00Z";
const ORG: &str = "organizations/123456789012";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn schema_pack() -> SchemaPack {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/snapshots/schema-pack.v1.json");
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn input(name: &str, value: &Value) -> GcpImportInput {
    GcpImportInput {
        name: name.to_owned(),
        document_json: serde_json::to_string_pretty(value).unwrap(),
    }
}

/// `gcloud org-policies describe` shape with one or more `spec.rules`.
fn pol(parent: &str, constraint: &str, rules: Value) -> Value {
    json!({
        "name": format!("{parent}/policies/{constraint}"),
        "etag": "BwYabc123=",
        "spec": { "etag": "BwYabc123=", "updateTime": "2026-01-01T00:00:00Z", "rules": rules },
    })
}

fn custom(short: &str, resource_type: &str, methods: &[&str], condition: &str) -> Value {
    json!({
        "name": format!("{ORG}/customConstraints/{short}"),
        "resourceTypes": [resource_type],
        "methodTypes": methods,
        "condition": condition,
        "actionType": "DENY",
        "displayName": short,
        "description": "imported",
    })
}

/// An org-level `enforce: true` binding of custom constraint `short` (unbound custom constraints
/// are skipped by the importer).
fn bind(short: &str) -> Value {
    pol(ORG, short, json!([{ "enforce": true }]))
}

fn import(inputs: &[GcpImportInput]) -> GcpImportReport {
    import_gcp_policies(inputs, Some(&schema_pack()), &GcpImportOptions::default())
}

fn compile_report(report: &GcpImportReport) -> CompileOutput {
    compile(
        &report.spec,
        &schema_pack(),
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    )
}

/// The generated policy set compiles with zero error diagnostics and emits a bundle.
fn assert_compiles(report: &GcpImportReport) -> CompileOutput {
    let out = compile_report(report);
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(
        errors.is_empty(),
        "compile errors: {errors:#?}\n{}",
        report.generated_ts
    );
    assert!(out.bundle.is_some(), "compile emitted no bundle");
    out
}

fn kinds(report: &GcpImportReport) -> Vec<GcpFindingKind> {
    report.findings.iter().map(|f| f.kind).collect()
}

fn has(report: &GcpImportReport, kind: GcpFindingKind) -> bool {
    report.findings.iter().any(|f| f.kind == kind)
}

fn intent_of<'a>(report: &'a GcpImportReport, id: &str) -> &'a ControlIntent {
    let p = report
        .spec
        .policies
        .iter()
        .find(|p| p.id == id)
        .unwrap_or_else(|| panic!("no policy `{id}`: {:#?}", report.policies));
    p.intent
        .as_ref()
        .unwrap_or_else(|| panic!("policy `{id}` is not lifted"))
}

fn hatch_of<'a>(report: &'a GcpImportReport, id: &str) -> &'a EscapeHatch {
    let p = report
        .spec
        .policies
        .iter()
        .find(|p| p.id == id)
        .unwrap_or_else(|| panic!("no policy `{id}`: {:#?}", report.policies));
    assert!(p.intent.is_none(), "policy `{id}` unexpectedly lifted");
    p.escape_hatches
        .get(&Cloud::Gcp)
        .unwrap_or_else(|| panic!("policy `{id}` has no GCP escape hatch"))
}

fn all_managed() -> Value {
    json!([
        pol(
            ORG,
            "gcp.resourceLocations",
            json!([
                { "values": { "allowedValues": ["in:us-east1-locations", "in:europe-west1-locations"] } }
            ])
        ),
        pol(
            ORG,
            "storage.publicAccessPrevention",
            json!([{ "enforce": true }])
        ),
        pol(
            ORG,
            "compute.vmExternalIpAccess",
            json!([{ "denyAll": true }])
        ),
        pol(ORG, "sql.restrictPublicIp", json!([{ "enforce": true }])),
        pol(
            ORG,
            "iam.disableServiceAccountKeyCreation",
            json!([{ "enforce": true }])
        ),
        pol(
            ORG,
            "iam.allowedPolicyMemberDomains",
            json!([
                { "values": { "allowedValues": ["C03xyz123", "C01abc456"] } }
            ])
        ),
        pol(
            ORG,
            "gcp.restrictServiceUsage",
            json!([
                { "values": { "deniedValues": ["deploymentmanager.googleapis.com", "appengine.googleapis.com"] } }
            ])
        ),
    ])
}

const CMK_CEL: &str =
    "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == \"\"";
const TLS_CEL: &str = "!has(resource.settings.ipConfiguration.requireSsl) || !resource.settings.ipConfiguration.requireSsl";
const SINK_CEL: &str = "(resource.disabled) || resource.name.contains('/sinks/org-audit-') || resource.name.startsWith(\"org-audit-\")";
const GKE_CEL: &str = "!('team' in resource.resourceLabels)";

// ---------------------------------------------------------------------------
// Managed constraint lifting
// ---------------------------------------------------------------------------

#[test]
fn lifts_every_recognized_managed_constraint_and_compiles() {
    let report = import(&[input("org-policies.json", &all_managed())]);
    assert_eq!(report.summary.lifted_controls, 7, "{:#?}", report.findings);
    assert_eq!(report.summary.escape_hatches, 0);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);

    assert_eq!(
        intent_of(&report, "restrict-regions"),
        &ControlIntent::RestrictRegions {
            regions: vec!["eu-west-1".to_owned(), "us-east-1".to_owned()],
            exempt_global_services: true,
        }
    );
    assert_eq!(
        intent_of(&report, "block-public-storage"),
        &ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: false,
        }
    );
    assert_eq!(
        intent_of(&report, "block-public-network"),
        &ControlIntent::BlockPublicNetwork {
            targets: vec![PublicNetworkTarget::ComputeVm]
        }
    );
    assert_eq!(
        intent_of(&report, "block-public-network-2"),
        &ControlIntent::BlockPublicNetwork {
            targets: vec![PublicNetworkTarget::Database]
        }
    );
    assert_eq!(
        intent_of(&report, "restrict-static-credentials"),
        &ControlIntent::RestrictStaticCredentials {
            block_root_usage: false,
            block_long_lived_keys: true,
            block_storage_shared_keys: false,
        }
    );
    assert_eq!(
        intent_of(&report, "enforce-data-perimeter"),
        &ControlIntent::EnforceDataPerimeter {
            allowed_org_ids: vec![],
            allowed_domains: vec!["C01abc456".to_owned(), "C03xyz123".to_owned()],
            services: vec![],
            require_secure_transport: false,
        }
    );
    assert_eq!(
        intent_of(&report, "restrict-services"),
        &ControlIntent::RestrictServices {
            denied_services: vec![
                "appengine.googleapis.com".to_owned(),
                "deploymentmanager.googleapis.com".to_owned()
            ],
            allowed_services: vec![],
        }
    );

    // The single named organization replaces the placeholder default target.
    let root = &report.spec.org.scopes["root"];
    assert_eq!(report.spec.org.scopes.len(), 1);
    assert_eq!(root.targets.gcp[0].id, ORG);
    assert_eq!(root.targets.gcp[0].kind, GcpTargetKind::Organization);

    // Round trip: the compiled bindings reproduce the source constraints.
    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    let constraints: Vec<&str> = bundle
        .gcp
        .org_policies
        .iter()
        .map(|p| p.constraint_name.as_str())
        .collect();
    for c in [
        "constraints/gcp.resourceLocations",
        "constraints/storage.publicAccessPrevention",
        "constraints/compute.vmExternalIpAccess",
        "constraints/sql.restrictPublicIp",
        "constraints/iam.disableServiceAccountKeyCreation",
        "constraints/iam.allowedPolicyMemberDomains",
        "constraints/gcp.restrictServiceUsage",
    ] {
        assert!(constraints.contains(&c), "{c} missing from {constraints:?}");
    }
    let locations = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.constraint_name == "constraints/gcp.resourceLocations")
        .unwrap();
    assert_eq!(locations.parent_target, ORG);
    assert_eq!(
        locations.rules[0].allowed_values,
        vec!["in:europe-west1-locations", "in:us-east1-locations"]
    );

    let ts = &report.generated_ts;
    assert!(
        ts.contains("import { controls, defineOrg, definePolicySet, policy } from \"@poly/dsl\";")
    );
    assert!(ts.contains("controls.restrictRegions({ exemptGlobalServices: true, regions: [\"eu-west-1\", \"us-east-1\"] })"), "{ts}");
    assert!(
        ts.contains("controls.blockPublicStorage({ storageTypes: [\"object\"] })"),
        "{ts}"
    );
    assert!(ts.contains("controls.restrictServices({"), "{ts}");
    assert!(
        !ts.contains("allowedServices"),
        "empty allow list must be omitted: {ts}"
    );
    assert!(ts.contains("gcp: [{ kind: \"organization\", id: \"organizations/123456789012\" }]"));
    assert!(ts.contains(".clouds(\"gcp\")"));
    assert!(!ts.contains("escapeHatch"));
}

#[test]
fn allow_listed_service_usage_lifts_to_allowed_services() {
    let doc = pol(
        ORG,
        "gcp.restrictServiceUsage",
        json!([
            { "values": { "allowedValues": ["storage.googleapis.com", "compute.googleapis.com"] } }
        ]),
    );
    let report = import(&[input("svc.json", &doc)]);
    assert_eq!(
        intent_of(&report, "restrict-services"),
        &ControlIntent::RestrictServices {
            denied_services: vec![],
            allowed_services: vec![
                "compute.googleapis.com".to_owned(),
                "storage.googleapis.com".to_owned()
            ],
        }
    );
    assert!(report.generated_ts.contains("allowedServices"));
    assert!(!report.generated_ts.contains("deniedServices"));
    assert_compiles(&report);
}

#[test]
fn unmappable_location_groups_stay_escape_hatches() {
    let doc = pol(
        ORG,
        "gcp.resourceLocations",
        json!([
            { "values": { "allowedValues": ["in:us-locations", "in:us-east1-locations"] } }
        ]),
    );
    let report = import(&[input("loc.json", &doc)]);
    assert_eq!(report.summary.lifted_controls, 0);
    assert_eq!(
        hatch_of(&report, "gcp-resource-locations"),
        &EscapeHatch::GcpOrgPolicy {
            constraint: "constraints/gcp.resourceLocations".to_owned(),
            enforce: None,
            allowed_values: vec![
                "in:us-locations".to_owned(),
                "in:us-east1-locations".to_owned()
            ],
            denied_values: vec![],
            rules: vec![],
        }
    );
    assert_eq!(kinds(&report), vec![GcpFindingKind::UnsupportedPattern]);
    assert_eq!(report.findings[0].severity, FindingSeverity::Info);
    assert!(report.generated_ts.contains("escapeHatch.gcpOrgPolicy({"));
    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    let rule = &bundle.gcp.org_policies[0].rules[0];
    assert_eq!(
        rule.allowed_values,
        vec!["in:us-east1-locations", "in:us-locations"]
    );
}

#[test]
fn verified_but_unmapped_managed_constraint_is_preserved_verbatim() {
    let doc = pol(
        ORG,
        "storage.uniformBucketLevelAccess",
        json!([{ "enforce": true }]),
    );
    let report = import(&[input("ubla.json", &doc)]);
    assert_eq!(
        hatch_of(&report, "storage-uniform-bucket-level-access"),
        &EscapeHatch::GcpOrgPolicy {
            constraint: "constraints/storage.uniformBucketLevelAccess".to_owned(),
            enforce: Some(true),
            allowed_values: vec![],
            denied_values: vec![],
            rules: vec![],
        }
    );
    assert_eq!(kinds(&report), vec![GcpFindingKind::UnsupportedPattern]);
    assert!(report.generated_ts.contains(
        "escapeHatch.gcpOrgPolicy({\n        constraint: \"constraints/storage.uniformBucketLevelAccess\",\n        enforce: true,\n      })"
    ), "{}", report.generated_ts);
    assert_compiles(&report);
}

// ---------------------------------------------------------------------------
// Conditional rules
// ---------------------------------------------------------------------------

const SANDBOX_TAG: &str = "resource.matchTag('123456789012/env', 'sandbox')";

#[test]
fn conditional_rules_are_preserved_verbatim_and_never_lifted() {
    let doc = pol(
        ORG,
        "storage.publicAccessPrevention",
        json!([
            { "condition": { "expression": SANDBOX_TAG, "title": "sandbox" }, "enforce": false },
            { "enforce": true },
        ]),
    );
    let report = import(&[input("pap.json", &doc)]);
    assert_eq!(
        report.summary.lifted_controls, 0,
        "conditional policies never lift"
    );
    assert_eq!(
        hatch_of(&report, "storage-public-access-prevention"),
        &EscapeHatch::GcpOrgPolicy {
            constraint: "constraints/storage.publicAccessPrevention".to_owned(),
            enforce: None,
            allowed_values: vec![],
            denied_values: vec![],
            rules: vec![
                GcpOrgPolicyRule {
                    enforce: Some(false),
                    allow_all: None,
                    deny_all: None,
                    allowed_values: vec![],
                    denied_values: vec![],
                    condition_cel: Some(SANDBOX_TAG.to_owned()),
                },
                GcpOrgPolicyRule {
                    enforce: Some(true),
                    allow_all: None,
                    deny_all: None,
                    allowed_values: vec![],
                    denied_values: vec![],
                    condition_cel: None,
                },
            ],
        }
    );
    assert!(
        !has(&report, GcpFindingKind::ConditionalRule),
        "preserved conditions are not reported as dropped: {:#?}",
        report.findings
    );
    assert!(
        !has(&report, GcpFindingKind::SchemaDrift),
        "valid tag CEL: {:#?}",
        report.findings
    );
    assert!(!report.summary.has_warnings, "{:#?}", report.findings);
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == GcpFindingKind::UnsupportedPattern)
        .unwrap();
    assert_eq!(f.severity, FindingSeverity::Info);
    assert!(f.message.contains("1 conditional rule(s)"), "{}", f.message);
    let ts = &report.generated_ts;
    assert!(ts.contains("escapeHatch.gcpOrgPolicy({"), "{ts}");
    assert!(ts.contains("rules: ["), "{ts}");
    assert!(
        ts.contains(&format!(
            "conditionCel: {}",
            serde_json::to_string(SANDBOX_TAG).unwrap()
        )),
        "{ts}"
    );
    assert!(!ts.contains("dropped conditional rule"), "{ts}");
    assert!(
        ts.contains("// NOTE: 1 conditional rule(s) preserved verbatim"),
        "{ts}"
    );
    assert_compiles(&report);
}

#[test]
fn imported_conditional_policy_round_trips_condition_cel_through_compile() {
    let window = "request.time < timestamp('2027-01-01T00:00:00Z')";
    let doc = json!([
        pol(
            ORG,
            "compute.disableSerialPortAccess",
            json!([
                { "condition": { "expression": SANDBOX_TAG }, "enforce": false },
                { "condition": { "expression": window }, "enforce": false },
                { "enforce": true },
            ]),
        ),
        pol(
            "folders/42",
            "compute.vmExternalIpAccess",
            json!([
                { "condition": { "expression": "resource.hasTagKey('123456789012/public')" }, "allowAll": true },
                { "denyAll": true },
            ]),
        ),
    ]);
    let report = import(&[input("conditional.json", &doc)]);
    assert_eq!(report.summary.lifted_controls, 0);
    assert_eq!(report.summary.escape_hatches, 2);
    assert!(!has(&report, GcpFindingKind::ConditionalRule));

    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    let serial = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.constraint_name == "constraints/compute.disableSerialPortAccess")
        .unwrap();
    assert_eq!(serial.parent_target, ORG);
    let conds: Vec<Option<&str>> = serial
        .rules
        .iter()
        .map(|r| r.condition_cel.as_deref())
        .collect();
    assert_eq!(conds, vec![Some(SANDBOX_TAG), Some(window), None]);
    let enforce: Vec<Option<bool>> = serial.rules.iter().map(|r| r.enforce).collect();
    assert_eq!(enforce, vec![Some(false), Some(false), Some(true)]);

    let ext_ip = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.constraint_name == "constraints/compute.vmExternalIpAccess")
        .unwrap();
    assert_eq!(ext_ip.parent_target, "folders/42");
    assert_eq!(ext_ip.rules.len(), 2);
    assert_eq!(ext_ip.rules[0].allow_all, Some(true));
    assert_eq!(
        ext_ip.rules[0].condition_cel.as_deref(),
        Some("resource.hasTagKey('123456789012/public')")
    );
    assert_eq!(ext_ip.rules[1].deny_all, Some(true));
    assert_eq!(ext_ip.rules[1].condition_cel, None);
}

#[test]
fn conditional_rules_with_parameters_or_mixed_effects_are_unrepresentable() {
    let doc = json!([
        pol(
            ORG,
            "compute.requireOsLogin",
            json!([
                { "condition": { "expression": SANDBOX_TAG }, "enforce": false, "parameters": { "x": 1 } },
                { "enforce": true },
            ]),
        ),
        pol(
            "folders/7",
            "gcp.resourceLocations",
            json!([
                { "condition": { "expression": SANDBOX_TAG }, "values": { "allowedValues": ["in:us-locations"], "deniedValues": ["in:asia-locations"] } },
                { "values": { "allowedValues": ["in:eu-locations"] } },
            ]),
        ),
    ]);
    let report = import(&[input("bad.json", &doc)]);
    assert!(report.policies.is_empty(), "{:#?}", report.policies);
    let unrepresentable: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == GcpFindingKind::UnrepresentableRule)
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(unrepresentable.len(), 2, "{unrepresentable:#?}");
    assert!(unrepresentable.iter().any(|m| m.contains("`parameters`")));
    assert!(unrepresentable.iter().any(|m| m.contains("deniedValues")));
    assert_compiles(&report);
}

#[test]
fn only_conditional_rules_generate_nothing_but_warn() {
    let doc = pol(
        ORG,
        "iam.disableServiceAccountKeyCreation",
        json!([
            { "condition": { "expression": "resource.hasTagKey('123456789012/prod')" }, "enforce": true },
        ]),
    );
    let report = import(&[input("cond.json", &doc)]);
    assert!(report.policies.is_empty());
    assert!(has(&report, GcpFindingKind::ConditionalRule));
    assert!(has(&report, GcpFindingKind::UnrepresentableRule));
    assert_compiles(&report);
}

// ---------------------------------------------------------------------------
// Custom constraints
// ---------------------------------------------------------------------------

#[test]
fn lifts_cmk_tls_and_log_sink_custom_constraints_from_wrapper_export() {
    let doc = json!({
        "customConstraints": [
            custom("custom.requireCmk", "storage.googleapis.com/Bucket", &["CREATE", "UPDATE"], CMK_CEL),
            custom("custom.sqlRequireSsl", "sqladmin.googleapis.com/Instance", &["UPDATE", "CREATE"], TLS_CEL),
            custom("custom.lockAuditSinks", "logging.googleapis.com/LogSink", &["DELETE", "UPDATE"], SINK_CEL),
        ],
        "policies": [
            pol(ORG, "custom.requireCmk", json!([{ "enforce": true }])),
            pol(ORG, "custom.sqlRequireSsl", json!([{ "enforce": true }])),
            pol(ORG, "custom.lockAuditSinks", json!([{ "enforce": true }])),
        ],
    });
    let report = import(&[input("export.json", &doc)]);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.summary.custom_constraints_read, 3);
    assert_eq!(report.summary.policies_read, 3);
    assert_eq!(report.summary.lifted_controls, 3);
    assert_eq!(
        intent_of(&report, "require-cmk-encryption"),
        &ControlIntent::RequireCmkEncryption {
            scopes: vec![EncryptionScope::ObjectStorage],
            kms_key_pattern: None,
        }
    );
    assert_eq!(
        intent_of(&report, "require-tls-in-transit"),
        &ControlIntent::RequireTlsInTransit {
            services: vec![TlsService::Database],
            min_tls_version: None,
            enforce_rcp: false,
        }
    );
    assert_eq!(
        intent_of(&report, "protect-audit-logging"),
        &ControlIntent::ProtectAuditLogging {
            targets: vec![AuditTarget::AuditLogSink]
        }
    );
    let entry = report
        .policies
        .iter()
        .find(|p| p.id == "require-cmk-encryption")
        .unwrap();
    assert_eq!(
        entry.source_names,
        vec![
            format!("{ORG}/customConstraints/custom.requireCmk"),
            format!("{ORG}/policies/custom.requireCmk"),
        ]
    );
    assert!(
        report
            .generated_ts
            .contains(".onPartial(\"allow_with_warning\")")
    );

    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    let names: Vec<&str> = bundle
        .gcp
        .custom_constraints
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert!(
        names.contains(
            &"organizations/123456789012/customConstraints/custom.requireCmkStorageBucket"
        )
    );
    assert!(
        names.contains(&"organizations/123456789012/customConstraints/custom.requireSslCloudSql")
    );
    assert!(
        names.contains(&"organizations/123456789012/customConstraints/custom.protectAuditLogSink")
    );
}

#[test]
fn bound_deny_custom_constraint_lifts_at_its_binding_organization() {
    let doc = json!([
        custom(
            "custom.requireCmk",
            "storage.googleapis.com/Bucket",
            &["CREATE", "UPDATE"],
            CMK_CEL
        ),
        pol(ORG, "custom.requireCmk", json!([{ "enforce": true }])),
    ]);
    let report = import(&[input("custom.json", &doc)]);
    assert_eq!(report.summary.lifted_controls, 1);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(report.spec.policies[0].scopes, vec!["root"]);
    assert_eq!(report.spec.org.scopes["root"].targets.gcp[0].id, ORG);
    assert_compiles(&report);
}

#[test]
fn unbound_custom_constraint_is_skipped_with_a_warning_and_note() {
    let doc = json!([
        custom(
            "custom.requireCmk",
            "storage.googleapis.com/Bucket",
            &["CREATE", "UPDATE"],
            CMK_CEL
        ),
        custom(
            "custom.denyAllBuckets",
            "storage.googleapis.com/Bucket",
            &["CREATE"],
            "resource.name != ''"
        ),
    ]);
    let report = import(&[input("custom.json", &doc)]);
    assert!(
        report.spec.policies.is_empty(),
        "{:#?}",
        report.spec.policies
    );
    assert!(report.policies.is_empty());
    assert_eq!(report.summary.generated_policies, 0);
    assert_eq!(
        kinds(&report),
        vec![
            GcpFindingKind::UnboundCustomConstraint,
            GcpFindingKind::UnboundCustomConstraint
        ]
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.severity == FindingSeverity::Warning
                && f.message.contains("was not imported"))
    );
    // `poly import --strict` fails on warnings without any errors.
    assert!(report.summary.has_warnings && !report.summary.has_errors);

    let ts = &report.generated_ts;
    assert!(
        ts.contains("// NOTE: unbound custom constraints were skipped"),
        "{ts}"
    );
    assert!(
        ts.contains(&format!(
            "//   - custom constraint {ORG}/customConstraints/custom.denyAllBuckets (custom.json)"
        )),
        "{ts}"
    );
    assert!(!ts.contains("escapeHatch."), "{ts}");
    assert!(ts.contains("policies: [],"), "{ts}");

    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    assert!(bundle.gcp.custom_constraints.is_empty());
    assert!(bundle.gcp.org_policies.is_empty());
}

#[test]
fn unrecognized_custom_constraint_is_preserved_with_its_name_and_exemptions() {
    let project = "projects/legacy-app";
    let doc = json!([
        custom(
            "custom.requireGkeTeamLabel",
            "container.googleapis.com/Cluster",
            &["CREATE", "UPDATE"],
            GKE_CEL
        ),
        pol(
            ORG,
            "custom.requireGkeTeamLabel",
            json!([{ "enforce": true }])
        ),
        pol(
            project,
            "custom.requireGkeTeamLabel",
            json!([{ "enforce": false }])
        ),
    ]);
    let report = import(&[input("gke.json", &doc)]);
    assert_eq!(report.summary.lifted_controls, 0);
    assert_eq!(
        hatch_of(&report, "requireGkeTeamLabel"),
        &EscapeHatch::GcpCel {
            resource_types: vec!["container.googleapis.com/Cluster".to_owned()],
            method_types: vec!["CREATE".to_owned(), "UPDATE".to_owned()],
            condition_cel: GKE_CEL.to_owned(),
            action_type: GcpActionType::Deny,
        }
    );
    assert_eq!(
        hatch_of(
            &report,
            "require-gke-team-label-exemption-project-legacy-app"
        ),
        &EscapeHatch::GcpOrgPolicy {
            constraint: "custom.requireGkeTeamLabel".to_owned(),
            enforce: Some(false),
            allowed_values: vec![],
            denied_values: vec![],
            rules: vec![],
        }
    );
    assert!(has(&report, GcpFindingKind::UnsupportedPattern));
    assert!(has(&report, GcpFindingKind::UnenforcedPolicy));
    assert!(report.generated_ts.contains("escapeHatch.gcpCel({"));
    assert!(report.generated_ts.contains("actionType: \"DENY\""));

    let out = assert_compiles(&report);
    let bundle = out.bundle.unwrap();
    assert_eq!(
        bundle.gcp.custom_constraints[0].name,
        "organizations/123456789012/customConstraints/custom.requireGkeTeamLabel",
        "the source constraint name survives the round trip"
    );
    let exemption = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == project)
        .unwrap();
    assert_eq!(exemption.constraint_name, "custom.requireGkeTeamLabel");
    assert_eq!(exemption.rules[0].enforce, Some(false));
}

#[test]
fn narrower_custom_constraints_are_never_widened_by_lifting() {
    // Each is covered by a Poly template, but lifting would add methods or clauses.
    let cases = [
        (
            custom(
                "custom.sqlRequireSslOnCreate",
                "sqladmin.googleapis.com/Instance",
                &["CREATE"],
                TLS_CEL,
            ),
            "methodTypes [CREATE] would become [CREATE, UPDATE]",
        ),
        (
            custom(
                "custom.lockAuditSinkDeletes",
                "logging.googleapis.com/LogSink",
                &["DELETE"],
                "resource.name.contains('/sinks/org-audit-')",
            ),
            "methodTypes [DELETE] would become [UPDATE, DELETE]",
        ),
        (
            custom(
                "custom.requireCmkKeyField",
                "storage.googleapis.com/Bucket",
                &["CREATE", "UPDATE"],
                "!has(resource.encryption.defaultKmsKeyName)",
            ),
            "the condition would gain [`resource.encryption.defaultKmsKeyName==''`]",
        ),
    ];
    for (constraint, why) in cases {
        let short = constraint["name"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        let report = import(&[input("cc.json", &json!([constraint.clone(), bind(&short)]))]);
        assert_eq!(report.summary.lifted_controls, 0, "{short}");
        let hatch_id = short.trim_start_matches("custom.");
        match hatch_of(&report, hatch_id) {
            EscapeHatch::GcpCel {
                method_types,
                condition_cel,
                ..
            } => {
                assert_eq!(
                    serde_json::to_value(method_types).unwrap(),
                    constraint["methodTypes"],
                    "methods preserved exactly"
                );
                assert_eq!(
                    condition_cel.as_str(),
                    constraint["condition"].as_str().unwrap()
                );
            }
            other => panic!("expected gcpCel for {short}, got {other:?}"),
        }
        let msg = report
            .findings
            .iter()
            .find(|f| f.kind == GcpFindingKind::UnsupportedPattern)
            .map(|f| f.message.as_str())
            .unwrap_or_else(|| panic!("{:#?}", report.findings));
        assert!(msg.contains("narrower than Poly's"), "{msg}");
        assert!(msg.contains(why), "{msg}");
        assert!(msg.contains("would broaden enforcement"), "{msg}");
        assert_compiles(&report);
    }
}

#[test]
fn allow_action_and_broader_cel_custom_constraints_are_not_lifted() {
    let mut allow = custom(
        "custom.allowCmk",
        "storage.googleapis.com/Bucket",
        &["CREATE"],
        CMK_CEL,
    );
    allow["actionType"] = json!("ALLOW");
    let narrower = custom(
        "custom.cmkFromProject",
        "storage.googleapis.com/Bucket",
        &["CREATE"],
        "resource.encryption.defaultKmsKeyName.startsWith('projects/legacy/')",
    );
    let report = import(&[input(
        "cc.json",
        &json!([
            allow,
            narrower,
            bind("custom.allowCmk"),
            bind("custom.cmkFromProject")
        ]),
    )]);
    assert_eq!(report.summary.lifted_controls, 0);
    assert!(matches!(
        hatch_of(&report, "allowCmk"),
        EscapeHatch::GcpCel {
            action_type: GcpActionType::Allow,
            ..
        }
    ));
    assert!(matches!(
        hatch_of(&report, "cmkFromProject"),
        EscapeHatch::GcpCel { .. }
    ));
    assert_compiles(&report);
}

// ---------------------------------------------------------------------------
// Audits
// ---------------------------------------------------------------------------

#[test]
fn dry_run_only_policy_is_flagged_and_not_generated() {
    let doc = json!({
        "name": format!("{ORG}/policies/storage.publicAccessPrevention"),
        "dryRunSpec": { "rules": [{ "enforce": true }] },
    });
    let report = import(&[input("dry.json", &doc)]);
    assert_eq!(kinds(&report), vec![GcpFindingKind::DryRunOnly]);
    assert_eq!(report.findings[0].severity, FindingSeverity::Warning);
    assert!(report.policies.is_empty());
    assert!(report.summary.has_warnings && !report.summary.has_errors);
    assert!(report.generated_ts.contains("policies: [],"));
    assert_compiles(&report);
}

#[test]
fn unenforced_policies_are_flagged() {
    let doc = json!([
        { "name": format!("{ORG}/policies/sql.restrictPublicIp"), "spec": { "reset": true } },
        { "name": format!("{ORG}/policies/compute.vmExternalIpAccess"), "spec": { "rules": [] } },
        pol("folders/42", "iam.disableServiceAccountKeyCreation", json!([{ "enforce": false }])),
        pol(ORG, "gcp.restrictServiceUsage", json!([{ "allowAll": true }])),
    ]);
    let report = import(&[input("unenforced.json", &doc)]);
    let unenforced = report
        .findings
        .iter()
        .filter(|f| f.kind == GcpFindingKind::UnenforcedPolicy)
        .count();
    assert_eq!(unenforced, 4, "{:#?}", report.findings);
    // Only the explicit `enforce: false` exemption is preserved (verbatim, never lifted).
    assert_eq!(report.policies.len(), 1);
    assert_eq!(
        hatch_of(
            &report,
            "iam-disable-service-account-key-creation-folder-42"
        ),
        &EscapeHatch::GcpOrgPolicy {
            constraint: "constraints/iam.disableServiceAccountKeyCreation".to_owned(),
            enforce: Some(false),
            allowed_values: vec![],
            denied_values: vec![],
            rules: vec![],
        }
    );
    assert_compiles(&report);
}

#[test]
fn unknown_managed_constraint_is_schema_drift() {
    let doc = pol(
        ORG,
        "compute.requireOsLoginTypo",
        json!([{ "enforce": true }]),
    );
    let report = import(&[input("typo.json", &doc)]);
    assert!(has(&report, GcpFindingKind::SchemaDrift));
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == GcpFindingKind::SchemaDrift)
        .unwrap();
    assert!(f.message.contains("constraints/compute.requireOsLoginTypo"));
    assert_eq!(
        f.item.as_deref(),
        Some("organizations/123456789012/policies/compute.requireOsLoginTypo")
    );
    // Preserved verbatim so `poly compile` fails loudly instead of silently dropping it.
    assert!(matches!(
        hatch_of(&report, "compute-require-os-login-typo"),
        EscapeHatch::GcpOrgPolicy { .. }
    ));

    // Without a SchemaPack there is nothing to drift against.
    let offline = import_gcp_policies(
        &[input("typo.json", &doc)],
        None,
        &GcpImportOptions::default(),
    );
    assert!(!has(&offline, GcpFindingKind::SchemaDrift));
}

#[test]
fn broken_cel_is_schema_drift() {
    let doc = json!([
        custom(
            "custom.brokenCel",
            "storage.googleapis.com/Bucket",
            &["CREATE"],
            "resource.name.startsWith('a' ||"
        ),
        custom(
            "custom.unknownField",
            "storage.googleapis.com/Bucket",
            &["CREATE"],
            "resource.nope == 'x'"
        ),
        custom(
            "custom.badResource",
            "example.googleapis.com/Widget",
            &["CREATE"],
            "resource.name == 'x'"
        ),
        bind("custom.brokenCel"),
        bind("custom.unknownField"),
        bind("custom.badResource"),
        pol(
            ORG,
            "storage.publicAccessPrevention",
            json!([
                { "condition": { "expression": "resource.matchTag('a/b', " }, "enforce": false },
                { "enforce": true },
            ])
        ),
    ]);
    let report = import(&[input("cel.json", &doc)]);
    let drift: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == GcpFindingKind::SchemaDrift)
        .map(|f| f.message.as_str())
        .collect();
    assert!(
        drift
            .iter()
            .any(|m| m.contains("custom.brokenCel") && m.contains("invalid CEL")),
        "{drift:#?}"
    );
    assert!(
        drift
            .iter()
            .any(|m| m.contains("custom.unknownField") && m.contains("resource.nope")),
        "{drift:#?}"
    );
    assert!(
        drift
            .iter()
            .any(|m| m.contains("example.googleapis.com/Widget")),
        "{drift:#?}"
    );
    assert!(
        drift
            .iter()
            .any(|m| m.contains("rules[0]") && m.contains("invalid CEL")),
        "{drift:#?}"
    );
    // Invalid rule conditions are dropped (never preserved verbatim into a spec that fails to compile).
    assert!(has(&report, GcpFindingKind::ConditionalRule));
    assert!(matches!(
        hatch_of(&report, "storage-public-access-prevention"),
        EscapeHatch::GcpOrgPolicy { rules, .. } if rules.is_empty()
    ));
    // Broken CEL is never lifted.
    assert!(matches!(
        hatch_of(&report, "brokenCel"),
        EscapeHatch::GcpCel { .. }
    ));
}

#[test]
fn malformed_inputs_are_invalid_documents() {
    let report = import(&[
        GcpImportInput {
            name: "broken.json".to_owned(),
            document_json: "{ not json".to_owned(),
        },
        input(
            "no-name.json",
            &json!({ "spec": { "rules": [{ "enforce": true }] } }),
        ),
        input("scalar.json", &json!(42)),
        input(
            "bad-parent.json",
            &pol(
                "billingAccounts/1",
                "sql.restrictPublicIp",
                json!([{ "enforce": true }]),
            ),
        ),
        input(
            "folder-custom.json",
            &json!({
                "name": "folders/1/customConstraints/custom.x",
                "resourceTypes": ["storage.googleapis.com/Bucket"],
                "methodTypes": ["CREATE"],
                "condition": "resource.name == 'x'",
                "actionType": "DENY",
            }),
        ),
        input(
            "bad-rule.json",
            &pol(ORG, "sql.restrictPublicIp", json!([{ "enforce": "yes" }])),
        ),
        input(
            "bad-action.json",
            &json!({
                "name": format!("{ORG}/customConstraints/custom.y"),
                "resourceTypes": ["storage.googleapis.com/Bucket"],
                "methodTypes": ["CREATE"],
                "condition": "resource.name == 'y'",
                "actionType": "AUDIT",
            }),
        ),
    ]);
    assert_eq!(report.findings.len(), 7, "{:#?}", report.findings);
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind == GcpFindingKind::InvalidDocument
                && f.severity == FindingSeverity::Error)
    );
    assert!(report.summary.has_errors);
    assert!(report.findings[0].message.contains("not valid JSON"));
    assert!(report.policies.is_empty());
    assert_eq!(report.documents.len(), 7);
    assert!(report.documents.iter().all(|d| d.invalid_items == 1));
    // Still a valid, compilable (empty) scaffold.
    assert_compiles(&report);
}

// ---------------------------------------------------------------------------
// Hierarchy
// ---------------------------------------------------------------------------

#[test]
fn extracts_organization_folder_and_project_scopes() {
    let doc = json!([
        pol(
            ORG,
            "storage.publicAccessPrevention",
            json!([{ "enforce": true }])
        ),
        pol(
            "folders/456",
            "compute.vmExternalIpAccess",
            json!([{ "denyAll": true }])
        ),
        pol(
            "projects/my-proj",
            "sql.restrictPublicIp",
            json!([{ "enforce": true }])
        ),
    ]);
    let report = import(&[input("hierarchy.json", &doc)]);
    let scopes = &report.spec.org.scopes;
    assert_eq!(scopes.len(), 3);
    let target = |s: &str| (&scopes[s].targets.gcp[0].id, scopes[s].targets.gcp[0].kind);
    assert_eq!(
        target("root"),
        (&ORG.to_owned(), GcpTargetKind::Organization)
    );
    assert_eq!(
        target("folder_456"),
        (&"folders/456".to_owned(), GcpTargetKind::Folder)
    );
    assert_eq!(
        target("project_my_proj"),
        (&"projects/my-proj".to_owned(), GcpTargetKind::Project)
    );
    assert_eq!(report.policies[1].id, "block-public-network-folder-456");
    assert_eq!(report.policies[1].scopes, vec!["folder_456"]);
    assert_eq!(
        report.policies[2].id,
        "block-public-network-project-my-proj"
    );
    assert!(
        report
            .generated_ts
            .contains(".in(org.scopes.project_my_proj)")
    );
    assert!(
        report
            .generated_ts
            .contains("gcp: [{ kind: \"folder\", id: \"folders/456\" }]")
    );

    let out = assert_compiles(&report);
    let parents: Vec<(&str, &str)> = out
        .bundle
        .as_ref()
        .unwrap()
        .gcp
        .org_policies
        .iter()
        .map(|p| (p.parent_target.as_str(), p.constraint_name.as_str()))
        .collect();
    assert!(parents.contains(&("folders/456", "constraints/compute.vmExternalIpAccess")));
    assert!(parents.contains(&("projects/my-proj", "constraints/sql.restrictPublicIp")));
    assert!(parents.contains(&(ORG, "constraints/storage.publicAccessPrevention")));
}

#[test]
fn parentless_names_fall_back_to_the_options_target() {
    let opts = GcpImportOptions {
        target_scope: "prod".to_owned(),
        target_kind: GcpTargetKind::Folder,
        target_id: "folders/99".to_owned(),
        break_glass_principals: vec!["group:breakglass@example.com".to_owned()],
    };
    let doc = json!({ "name": "constraints/sql.restrictPublicIp", "spec": { "rules": [{ "enforce": true }] } });
    let report = import_gcp_policies(&[input("bare.json", &doc)], Some(&schema_pack()), &opts);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(
        report.spec.org.scopes["prod"].targets.gcp[0].id,
        "folders/99"
    );
    assert_eq!(
        report.spec.org.scopes["prod"].targets.gcp[0].kind,
        GcpTargetKind::Folder
    );
    assert_eq!(
        report.spec.org.break_glass.gcp_principals,
        vec!["group:breakglass@example.com"]
    );
    assert!(
        report
            .generated_ts
            .contains("gcpPrincipals: [\"group:breakglass@example.com\"]")
    );
    assert!(report.generated_ts.contains(".in(org.scopes.prod)"));
    assert_compiles(&report);
}

#[test]
fn default_options_match_the_ticket() {
    let opts = GcpImportOptions::default();
    assert_eq!(opts.target_scope, "root");
    assert_eq!(opts.target_kind, GcpTargetKind::Organization);
    assert_eq!(opts.target_id, "organizations/000000000000");
    assert!(opts.break_glass_principals.is_empty());
}

// ---------------------------------------------------------------------------
// Rendering, determinism, escaping
// ---------------------------------------------------------------------------

#[test]
fn renders_text_markdown_and_json_reports() {
    let doc = json!([
        pol(
            ORG,
            "storage.publicAccessPrevention",
            json!([{ "enforce": true }])
        ),
        pol(ORG, "compute.requireOsLogin", json!([{ "enforce": true }])),
    ]);
    let report = import(&[input("org|policies.json", &doc)]);

    let text = format_gcp_import_text(&report);
    assert!(
        text.starts_with("poly import --cloud gcp: 1 document(s), 2 policy(ies)"),
        "{text}"
    );
    assert!(text.contains("root -> organizations/123456789012 (organization)"));
    assert!(text.contains("block-public-storage [root]"));
    assert!(text.contains("escape hatch `gcp_org_policy`"));
    assert!(text.contains("[warning] schema_drift"));
    assert!(text.contains("remediation:"));

    let md = format_gcp_import_markdown(&report);
    assert!(md.starts_with("# Poly GCP import report"));
    assert!(md.contains("| Document | Bytes | Policies |"));
    assert!(
        md.contains("org\\|policies.json"),
        "pipes are escaped: {md}"
    );
    assert!(md.contains("| `block-public-storage` |"));
    assert!(md.contains("`schema_drift`"));

    let parsed: Value = serde_json::from_str(&format_gcp_import_json(&report)).unwrap();
    assert_eq!(parsed["summary"]["generatedPolicies"], 2);
    assert_eq!(parsed["summary"]["liftedControls"], 1);
    assert_eq!(parsed["policies"][0]["mapping"]["type"], "portable_control");
    assert_eq!(parsed["policies"][1]["mapping"]["kind"], "gcp_org_policy");
    assert_eq!(parsed["spec"]["schemaVersion"], "policy-spec.v1");
    assert!(
        parsed["generatedTs"]
            .as_str()
            .unwrap()
            .contains("definePolicySet")
    );
}

#[test]
fn import_is_deterministic() {
    let inputs = [
        input("managed.json", &all_managed()),
        input(
            "custom.json",
            &json!([
                custom(
                    "custom.requireGkeTeamLabel",
                    "container.googleapis.com/Cluster",
                    &["CREATE"],
                    GKE_CEL
                ),
                pol(
                    "folders/7",
                    "custom.requireGkeTeamLabel",
                    json!([{ "enforce": true }])
                ),
            ]),
        ),
    ];
    let a = import(&inputs);
    let b = import(&inputs);
    assert_eq!(a, b);
    assert_eq!(format_gcp_import_json(&a), format_gcp_import_json(&b));
    assert_eq!(a.generated_ts, b.generated_ts);
    assert_compiles(&a);
}

#[test]
fn untrusted_text_cannot_escape_strings_or_comments() {
    let evil_doc = "evil.json\nimport { pwn } from \"evil\";\u{2028}process.exit(1);";
    let cel = "resource.name.matches(\"^a\\\\b\") && resource.name != '\"); process.exit(1); (\"'";
    let doc = json!([
        custom(
            "custom.evilCel",
            "storage.googleapis.com/Bucket",
            &["CREATE"],
            cel
        ),
        bind("custom.evilCel"),
        pol(
            ORG,
            "storage.publicAccessPrevention",
            json!([
                { "condition": { "expression": "resource.matchTag('a/b', 'c')\n}); process.exit(1); //" }, "enforce": false },
                { "enforce": true },
            ])
        ),
    ]);
    let report = import(&[input(evil_doc, &doc)]);
    let ts = &report.generated_ts;
    for line in ts.lines() {
        let trimmed = line.trim_start();
        assert!(
            !trimmed.starts_with("import { pwn }")
                && !trimmed.starts_with("process.exit")
                && !trimmed.starts_with("});  process.exit"),
            "injected code escaped onto its own line: {line:?}\n{ts}"
        );
    }
    assert!(
        !ts.contains('\u{2028}'),
        "JS line terminators never reach comments"
    );
    // Every comment line stays a comment; the CEL survives as one escaped string literal.
    assert!(
        ts.contains("//   - evil.json import { pwn } from \"evil\"; process.exit(1);"),
        "{ts}"
    );
    let escaped_cel = serde_json::to_string(cel).unwrap();
    assert!(ts.contains(&escaped_cel), "{ts}");
    assert!(
        ts.lines()
            .filter(|l| l.contains("process.exit"))
            .all(|l| l.trim_start().starts_with("//")
                || l.contains(&escaped_cel)
                || l.contains("conditionCel")),
        "{ts}"
    );
    // The text report sanitizes untrusted names too.
    assert!(!format_gcp_import_text(&report).contains("\nimport { pwn }"));
    assert!(matches!(
        report
            .policies
            .iter()
            .find(|p| p.id == "evilCel")
            .map(|p| &p.mapping),
        Some(GcpImportMappingKind::EscapeHatch { .. })
    ));
}

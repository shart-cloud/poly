//! Ticket v0.3-04: Sans-IO legacy AWS SCP/RCP importer & auditor (`poly_core::import`).
//!
//! Audits byte budgets, break-glass coverage, and live-schema drift; lifts recognized guardrail
//! patterns into portable controls; and proves every generated policy set compiles cleanly
//! through `poly_core::compile` against the checked-in `schema-pack.v1.json` snapshot.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use poly_core::import::{
    AwsImportInput, FindingKind, FindingSeverity, ImportMappingKind, ImportOptions, ImportReport,
    format_import_json, format_import_markdown, format_import_text, import_aws_policies,
    import_aws_policy_spec,
};
use poly_core::packing::canonical_json;
use poly_core::{CompileOptions, compile};
use poly_ir::{CompileOutput, ControlIntent, EscapeHatch, Lockfile, SchemaPack};
use serde_json::{Value, json};

const NOW: &str = "2026-12-02T00:00:00Z";
const BREAK_GLASS: &str = "arn:aws:iam::*:role/OrgBreakGlass*";

fn schema_pack() -> SchemaPack {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/snapshots/schema-pack.v1.json");
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn doc(statements: &[Value]) -> String {
    serde_json::to_string_pretty(&json!({ "Version": "2012-10-17", "Statement": statements }))
        .unwrap()
}

fn scp(name: &str, statements: &[Value]) -> AwsImportInput {
    AwsImportInput {
        name: name.to_owned(),
        document_json: doc(statements),
        is_rcp: false,
    }
}

fn rcp(name: &str, statements: &[Value]) -> AwsImportInput {
    AwsImportInput {
        name: name.to_owned(),
        document_json: doc(statements),
        is_rcp: true,
    }
}

fn import(inputs: &[AwsImportInput]) -> ImportReport {
    import_aws_policies(inputs, Some(&schema_pack()), &ImportOptions::default())
}

fn compile_import(inputs: &[AwsImportInput], opts: &ImportOptions) -> CompileOutput {
    let schemas = schema_pack();
    let spec = import_aws_policy_spec(inputs, Some(&schemas), opts);
    compile(
        &spec,
        &schemas,
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    )
}

/// The generated policy set compiles with zero error diagnostics and emits a bundle.
fn assert_compiles(inputs: &[AwsImportInput], opts: &ImportOptions) -> CompileOutput {
    let out = compile_import(inputs, opts);
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(errors.is_empty(), "compile errors: {errors:#?}");
    assert!(out.bundle.is_some(), "compile emitted no bundle");
    out
}

fn kinds(report: &ImportReport) -> Vec<FindingKind> {
    report.findings.iter().map(|f| f.kind).collect()
}

fn has(report: &ImportReport, kind: FindingKind) -> bool {
    report.findings.iter().any(|f| f.kind == kind)
}

fn mappings(report: &ImportReport) -> Vec<(String, ImportMappingKind)> {
    report
        .policies
        .iter()
        .map(|p| (p.id.clone(), p.mapping.clone()))
        .collect()
}

fn portable(slug: &str) -> ImportMappingKind {
    ImportMappingKind::PortableControl {
        slug: slug.to_owned(),
    }
}

/// `NotAction` list exempting exactly the SchemaPack's AWS global-service prefixes (what
/// `restrictRegions({ exemptGlobalServices: true })` lowers to).
fn global_not_actions() -> Vec<String> {
    schema_pack()
        .aws
        .global_service_prefixes
        .iter()
        .map(|p| format!("{p}:*"))
        .collect()
}

fn single_intent(inputs: &[AwsImportInput]) -> ControlIntent {
    let spec = import_aws_policy_spec(inputs, Some(&schema_pack()), &ImportOptions::default());
    assert_eq!(spec.policies.len(), 1, "expected exactly one policy");
    spec.policies[0].intent.clone().expect("lifted intent")
}

// ---------------------------------------------------------------------------
// Byte budget audit
// ---------------------------------------------------------------------------

/// Deny statements with enough padding that the minified document lands in `[lo, hi]` bytes.
fn padded_doc(lo: usize, hi: usize) -> String {
    let mut statements: Vec<Value> = Vec::new();
    let mut n = 0usize;
    loop {
        let compact = canonical_json(&json!({ "Version": "2012-10-17", "Statement": statements }));
        if compact.len() >= lo {
            assert!(compact.len() <= hi, "padding overshot: {}", compact.len());
            return doc(&statements);
        }
        n += 1;
        let sid = format!("DenyTag{n:04}");
        let remaining = lo - compact.len();
        // Each statement is ~150 bytes; the tag value fills the final gap exactly.
        let filler = if remaining > 400 {
            "x".repeat(40)
        } else {
            "x".repeat(remaining.saturating_sub(160).max(1))
        };
        statements.push(json!({
            "Sid": sid,
            "Effect": "Deny",
            "Action": "ec2:RunInstances",
            "Resource": "*",
            "Condition": {
                "StringEquals": { "aws:RequestTag/blocked": filler },
                "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
            }
        }));
    }
}

#[test]
fn budget_reports_raw_vs_minified_savings() {
    let input = scp(
        "legacy-tls.json",
        &[json!({
            "Sid": "DenyInsecureS3",
            "Effect": "Deny",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": { "Bool": { "aws:SecureTransport": "false" }, "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
        })],
    );
    let report = import(std::slice::from_ref(&input));
    let d = &report.documents[0];
    assert_eq!(d.raw_bytes, input.document_json.len());
    assert!(d.compact_bytes < d.raw_bytes, "pretty JSON minifies: {d:?}");
    assert_eq!(d.max_bytes, 5120);
    assert_eq!(report.total_raw_bytes, d.raw_bytes);
    assert_eq!(report.total_compact_bytes, d.compact_bytes);
    assert!(!has(&report, FindingKind::BudgetHigh));
    assert!(!has(&report, FindingKind::BudgetExceeded));
    assert!(!report.has_errors && !report.has_warnings, "{report:#?}");
}

#[test]
fn budget_high_warns_at_eighty_five_percent() {
    let input = AwsImportInput {
        name: "big.json".to_owned(),
        document_json: padded_doc(4500, 5000),
        is_rcp: false,
    };
    let report = import(&[input]);
    let d = &report.documents[0];
    assert!((88..=97).contains(&d.utilization_pct), "{d:?}");
    assert!(
        has(&report, FindingKind::BudgetHigh),
        "{:?}",
        kinds(&report)
    );
    assert!(!has(&report, FindingKind::BudgetExceeded));
    assert!(report.has_warnings && !report.has_errors);
}

#[test]
fn budget_exceeded_errors_above_quota() {
    let input = AwsImportInput {
        name: "huge.json".to_owned(),
        document_json: padded_doc(5200, 5500),
        is_rcp: false,
    };
    let report = import(std::slice::from_ref(&input));
    let d = &report.documents[0];
    assert!(d.compact_bytes > 5120 && d.utilization_pct > 100, "{d:?}");
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::BudgetExceeded)
        .expect("budget exceeded finding");
    assert_eq!(f.severity, FindingSeverity::Error);
    assert!(!has(&report, FindingKind::BudgetHigh));
    assert!(report.has_errors);
    // The oversized legacy document still migrates: the packer splits it across SCP slots.
    assert!(d.statement_count > 10);
    assert_eq!(report.policies.len(), d.statement_count);
    assert_compiles(&[input], &ImportOptions::default());
}

// ---------------------------------------------------------------------------
// Break-glass audit
// ---------------------------------------------------------------------------

#[test]
fn wildcard_deny_without_break_glass_is_lockout_risk() {
    let report = import(&[scp(
        "lockout.json",
        &[json!({
            "Sid": "DenyOutsideEu",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1"] } }
        })],
    )]);
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::LockoutRisk)
        .expect("lockout finding");
    assert_eq!(f.severity, FindingSeverity::Error);
    assert_eq!(f.sid.as_deref(), Some("DenyOutsideEu"));
    assert!(report.has_errors);
}

#[test]
fn not_action_deny_without_break_glass_is_lockout_risk() {
    let report = import(&[scp(
        "allowlist.json",
        &[json!({ "Sid": "OnlyS3", "Effect": "Deny", "NotAction": ["s3:*"], "Resource": "*" })],
    )]);
    assert!(
        has(&report, FindingKind::LockoutRisk),
        "{:?}",
        kinds(&report)
    );
}

#[test]
fn scoped_deny_without_break_glass_is_missing_break_glass_warning() {
    let report = import(&[scp(
        "trail.json",
        &[json!({
            "Sid": "ProtectTrail",
            "Effect": "Deny",
            "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"],
            "Resource": "*"
        })],
    )]);
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::MissingBreakGlass)
        .expect("missing break-glass finding");
    assert_eq!(f.severity, FindingSeverity::Warning);
    assert!(!has(&report, FindingKind::LockoutRisk));
    assert!(report.has_warnings && !report.has_errors);
}

#[test]
fn deny_with_principal_arn_exclusion_is_clean() {
    let report = import(&[scp(
        "guarded.json",
        &[
            json!({
                "Sid": "DenyOutsideEu",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1"] },
                    "ArnNotLike": { "aws:PrincipalArn": [BREAK_GLASS] }
                }
            }),
            json!({
                "Sid": "ProtectTrail",
                "Effect": "Deny",
                "Action": "cloudtrail:StopLogging",
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/LegacyAdmin" } }
            }),
        ],
    )]);
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert!(!report.has_errors && !report.has_warnings);
}

// ---------------------------------------------------------------------------
// Live-schema SAR drift audit
// ---------------------------------------------------------------------------

#[test]
fn unknown_action_and_condition_key_are_schema_drift() {
    let report = import(&[scp(
        "typos.json",
        &[json!({
            "Sid": "DenyCoffee",
            "Effect": "Deny",
            "Action": ["s3:MakeCoffee", "s3:GetObject"],
            "Resource": "*",
            "Condition": {
                "StringEquals": { "aws:FakeKey": "x" },
                "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
            }
        })],
    )]);
    let drift: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::SchemaDrift)
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(drift.len(), 2, "{drift:#?}");
    assert!(drift.iter().any(|m| m.contains("s3:MakeCoffee")));
    assert!(drift.iter().any(|m| m.contains("aws:FakeKey")));
    assert!(
        report
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::SchemaDrift)
            .all(|f| f.severity == FindingSeverity::Warning)
    );
    assert!(report.has_warnings && !report.has_errors);
}

#[test]
fn schema_audit_is_skipped_without_schema_pack() {
    let report = import_aws_policies(
        &[scp(
            "typos.json",
            &[
                json!({ "Sid": "DenyCoffee", "Effect": "Deny", "Action": "s3:MakeCoffee", "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } } }),
            ],
        )],
        None,
        &ImportOptions::default(),
    );
    assert!(!has(&report, FindingKind::SchemaDrift));
    assert_eq!(report.documents[0].max_bytes, 5120);
}

// ---------------------------------------------------------------------------
// Pattern lifting
// ---------------------------------------------------------------------------

#[test]
fn lifts_restrict_regions_with_and_without_global_exemption() {
    let wildcard = scp(
        "regions.json",
        &[json!({
            "Sid": "DenyOutsideApproved",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "StringNotEquals": { "aws:RequestedRegion": ["us-east-1", "eu-west-1"] },
                "ArnNotLike": { "aws:PrincipalArn": [BREAK_GLASS] }
            }
        })],
    );
    assert_eq!(
        single_intent(std::slice::from_ref(&wildcard)),
        ControlIntent::RestrictRegions {
            regions: vec!["eu-west-1".to_owned(), "us-east-1".to_owned()],
            exempt_global_services: false,
        }
    );
    let report = import(std::slice::from_ref(&wildcard));
    assert_eq!(
        mappings(&report),
        vec![("restrict-regions".to_owned(), portable("restrict_regions"))]
    );
    assert!(report.generated_ts.contains(
        r#"controls.restrictRegions({ exemptGlobalServices: false, regions: ["eu-west-1", "us-east-1"] })"#
    ), "{}", report.generated_ts);
    assert_compiles(&[wildcard], &ImportOptions::default());

    let not_action = scp(
        "regions-global.json",
        &[json!({
            "Sid": "DenyOutsideApproved",
            "Effect": "Deny",
            "NotAction": global_not_actions(),
            "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": "us-west-2" } }
        })],
    );
    assert_eq!(
        single_intent(std::slice::from_ref(&not_action)),
        ControlIntent::RestrictRegions {
            regions: vec!["us-west-2".to_owned()],
            exempt_global_services: true,
        }
    );
    assert_compiles(&[not_action], &ImportOptions::default());
}

#[test]
fn unknown_region_falls_back_to_escape_hatch() {
    let report = import(&[scp(
        "regions.json",
        &[json!({
            "Sid": "DenyOutsideMars",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "StringNotEquals": { "aws:RequestedRegion": ["mars-north-1"] },
                "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
            }
        })],
    )]);
    assert_eq!(
        mappings(&report),
        vec![(
            "deny-outside-mars".to_owned(),
            ImportMappingKind::EscapeHatch {
                kind: "aws_scp".to_owned()
            }
        )]
    );
}

#[test]
fn lifts_block_public_storage_with_on_partial() {
    let inputs = [scp(
        "s3.json",
        &[
            json!({
                "Sid": "DenyDisablePab",
                "Effect": "Deny",
                "Action": ["s3:PutBucketPublicAccessBlock", "s3:PutAccountPublicAccessBlock"],
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
            }),
            json!({
                "Sid": "DenyPublicAcl",
                "Effect": "Deny",
                "Action": "s3:PutBucketAcl",
                "Resource": "*",
                "Condition": {
                    "StringEquals": { "s3:x-amz-acl": ["public-read", "public-read-write"] },
                    "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                }
            }),
        ],
    )];
    let report = import(&inputs);
    assert_eq!(
        mappings(&report),
        vec![
            (
                "block-public-storage".to_owned(),
                portable("block_public_storage")
            ),
            (
                "block-public-storage-2".to_owned(),
                portable("block_public_storage")
            ),
        ]
    );
    assert!(report.generated_ts.contains(
        ".onPartial(\"allow_with_warning\")\n      .prevent(controls.blockPublicStorage({ storageTypes: [\"object\"] })),"
    ), "{}", report.generated_ts);
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn lifts_protect_audit_logging() {
    let inputs = [scp(
        "audit.json",
        &[json!({
            "Sid": "ProtectAudit",
            "Effect": "Deny",
            "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "logs:DeleteLogGroup"],
            "Resource": "*",
            "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
        })],
    )];
    let intent = single_intent(&inputs);
    assert_eq!(
        serde_json::to_value(&intent).unwrap(),
        json!({ "kind": "protect_audit_logging", "targets": ["cloud_trail", "audit_log_sink"] })
    );
    let report = import(&inputs);
    assert!(
        report.generated_ts.contains(
            r#"controls.protectAuditLogging({ targets: ["cloud_trail", "audit_log_sink"] })"#
        ),
        "{}",
        report.generated_ts
    );
    assert!(!report.generated_ts.contains("onPartial"));
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn lifts_require_tls_secure_transport_and_min_version() {
    let inputs = [scp(
        "tls.json",
        &[
            json!({
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Action": ["s3:*", "rds:*"],
                "Resource": "*",
                "Condition": {
                    "Bool": { "aws:SecureTransport": false },
                    "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                }
            }),
            json!({
                "Sid": "DenyOldTls",
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": {
                    "NumericLessThan": { "s3:TlsVersion": "1.2" },
                    "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                }
            }),
        ],
    )];
    let spec = import_aws_policy_spec(&inputs, Some(&schema_pack()), &ImportOptions::default());
    let intents: Vec<Value> = spec
        .policies
        .iter()
        .map(|p| serde_json::to_value(p.intent.as_ref().unwrap()).unwrap())
        .collect();
    assert_eq!(
        intents,
        vec![
            json!({ "kind": "require_tls_in_transit", "services": ["object_storage", "database"], "enforceRcp": false }),
            json!({ "kind": "require_tls_in_transit", "services": ["object_storage"], "minTlsVersion": "1.2", "enforceRcp": false }),
        ]
    );
    let report = import(&inputs);
    let ts = &report.generated_ts;
    // Database TLS is preventive_partial on AWS -> explicit onPartial; S3-only is full.
    assert!(ts.contains(".onPartial(\"allow_with_warning\")\n      .prevent(controls.requireTlsInTransit({ services: [\"object_storage\", \"database\"] })),"), "{ts}");
    assert!(ts.contains("      .clouds(\"aws\")\n      .prevent(controls.requireTlsInTransit({ minTlsVersion: \"1.2\", services: [\"object_storage\"] })),"), "{ts}");
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn lifts_rcp_secure_transport_with_enforce_rcp() {
    let inputs = [rcp(
        "rcp-tls.json",
        &[json!({
            "Sid": "EnforceTls",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": { "BoolIfExists": { "aws:SecureTransport": "false" } }
        })],
    )];
    assert_eq!(
        single_intent(&inputs),
        ControlIntent::RequireTlsInTransit {
            services: vec![poly_ir::TlsService::ObjectStorage],
            min_tls_version: None,
            enforce_rcp: true,
        }
    );
    let report = import(&inputs);
    assert!(
        report.generated_ts.contains(
            r#"controls.requireTlsInTransit({ enforceRcp: true, services: ["object_storage"] })"#
        ),
        "{}",
        report.generated_ts
    );
    // RCP statements are never audited for SCP break-glass.
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    let out = assert_compiles(&inputs, &ImportOptions::default());
    assert!(!out.bundle.unwrap().aws.rcps.is_empty());
}

#[test]
fn lifts_block_public_network_with_on_partial() {
    let inputs = [scp(
        "network.json",
        &[json!({
            "Sid": "DenyInternetEgress",
            "Effect": "Deny",
            "Action": ["ec2:CreateInternetGateway", "ec2:AttachInternetGateway", "ec2:AllocateAddress"],
            "Resource": "*",
            "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
        })],
    )];
    assert_eq!(
        serde_json::to_value(single_intent(&inputs)).unwrap(),
        json!({ "kind": "block_public_network", "targets": ["compute_vm", "internet_gateway"] })
    );
    let report = import(&inputs);
    assert!(report.generated_ts.contains(
        ".onPartial(\"allow_with_warning\")\n      .prevent(controls.blockPublicNetwork({ targets: [\"compute_vm\", \"internet_gateway\"] })),"
    ), "{}", report.generated_ts);
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn lifts_restrict_static_credentials_root_and_access_keys() {
    let inputs = [scp(
        "creds.json",
        &[
            json!({
                "Sid": "DenyRootUser",
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": { "ArnLike": { "aws:PrincipalArn": "arn:aws:iam::*:root" } }
            }),
            json!({
                "Sid": "DenyAccessKeys",
                "Effect": "Deny",
                "Action": "iam:CreateAccessKey",
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
            }),
        ],
    )];
    let report = import(&inputs);
    // Root-scoped deny targets specific principals: no lockout / break-glass finding.
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
    assert_eq!(
        mappings(&report),
        vec![
            (
                "restrict-static-credentials".to_owned(),
                portable("restrict_static_credentials")
            ),
            (
                "restrict-static-credentials-2".to_owned(),
                portable("restrict_static_credentials")
            ),
        ]
    );
    let ts = &report.generated_ts;
    assert!(ts.contains("controls.restrictStaticCredentials({\n        blockLongLivedKeys: false,\n        blockRootUsage: true,\n        blockStorageSharedKeys: false,\n      })),"), "{ts}");
    assert!(ts.contains("controls.restrictStaticCredentials({\n        blockLongLivedKeys: true,\n        blockRootUsage: false,\n        blockStorageSharedKeys: false,\n      })),"), "{ts}");
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn lifts_restrict_services_deny_and_allow_lists() {
    let inputs = [scp(
        "services.json",
        &[
            json!({
                "Sid": "DenyKmsAndRds",
                "Effect": "Deny",
                "Action": ["rds:*", "kms:*"],
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
            }),
            json!({
                "Sid": "AllowOnlyCore",
                "Effect": "Deny",
                "NotAction": ["s3:*", "ec2:*", "iam:*", "sts:*"],
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
            }),
        ],
    )];
    let spec = import_aws_policy_spec(&inputs, Some(&schema_pack()), &ImportOptions::default());
    assert_eq!(
        spec.policies[0].intent,
        Some(ControlIntent::RestrictServices {
            denied_services: vec!["kms".to_owned(), "rds".to_owned()],
            allowed_services: Vec::new(),
        })
    );
    assert_eq!(
        spec.policies[1].intent,
        Some(ControlIntent::RestrictServices {
            denied_services: Vec::new(),
            allowed_services: vec!["ec2".into(), "iam".into(), "s3".into(), "sts".into()],
        })
    );
    let ts = import(&inputs).generated_ts;
    assert!(
        ts.contains(r#"controls.restrictServices({ deniedServices: ["kms", "rds"] })"#),
        "{ts}"
    );
    assert!(
        ts.contains(
            r#"controls.restrictServices({ allowedServices: ["ec2", "iam", "s3", "sts"] })"#
        ),
        "{ts}"
    );
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn restrict_services_with_unknown_prefix_stays_escape_hatch() {
    let report = import(&[scp(
        "services.json",
        &[json!({
            "Sid": "DenyLightsail",
            "Effect": "Deny",
            "Action": "lightsail:*",
            "Resource": "*",
            "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
        })],
    )]);
    assert!(matches!(
        report.policies[0].mapping,
        ImportMappingKind::EscapeHatch { .. }
    ));
    assert!(has(&report, FindingKind::SchemaDrift));
}

#[test]
fn lifts_rcp_data_perimeter_and_extracts_org_id() {
    let inputs = [rcp(
        "perimeter.json",
        &[json!({
            "Sid": "EnforceOrgIdentities",
            "Effect": "Deny",
            "Principal": "*",
            "Action": ["s3:*", "kms:*"],
            "Resource": "*",
            "Condition": {
                "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-a1b2c3d4e5" },
                "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
            }
        })],
    )];
    assert_eq!(
        single_intent(&inputs),
        ControlIntent::EnforceDataPerimeter {
            allowed_org_ids: vec!["o-a1b2c3d4e5".to_owned()],
            allowed_domains: Vec::new(),
            services: vec!["kms".to_owned(), "s3".to_owned()],
            require_secure_transport: false,
        }
    );
    let report = import(&inputs);
    let ts = &report.generated_ts;
    assert!(ts.contains("  awsOrgId: \"o-a1b2c3d4e5\",\n"), "{ts}");
    assert!(ts.contains("controls.enforceDataPerimeter({\n        allowedOrgIds: [\"o-a1b2c3d4e5\"],\n        requireSecureTransport: false,\n        services: [\"kms\", \"s3\"],\n      })),"), "{ts}");
    let spec = import_aws_policy_spec(&inputs, Some(&schema_pack()), &ImportOptions::default());
    assert_eq!(spec.org.aws_org_id.as_deref(), Some("o-a1b2c3d4e5"));
    assert_compiles(&inputs, &ImportOptions::default());

    // An explicit option wins over the extracted ID.
    let opts = ImportOptions {
        aws_org_id: Some("o-zzzzzzzzzz".to_owned()),
        ..ImportOptions::default()
    };
    let ts = import_aws_policies(&inputs, Some(&schema_pack()), &opts).generated_ts;
    assert!(ts.contains("awsOrgId: \"o-zzzzzzzzzz\""), "{ts}");
}

#[test]
fn custom_deny_is_preserved_losslessly_as_escape_hatch() {
    let statement = json!({
        "Sid": "DenyLargeInstances",
        "Effect": "Deny",
        "Action": "ec2:RunInstances",
        "Resource": "arn:aws:ec2:*:*:instance/*",
        "Condition": {
            "StringNotEquals": { "ec2:InstanceType": ["t3.micro", "t3.small"] },
            "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/LegacyAdmin" }
        }
    });
    let inputs = [scp("custom.json", std::slice::from_ref(&statement))];
    let report = import(&inputs);
    assert_eq!(
        mappings(&report),
        vec![(
            "deny-large-instances".to_owned(),
            ImportMappingKind::EscapeHatch {
                kind: "aws_scp".to_owned()
            }
        )]
    );
    assert_eq!(report.documents[0].escape_hatches, 1);
    assert_eq!(report.documents[0].lifted_controls, 0);
    let ts = &report.generated_ts;
    assert!(
        ts.contains(
            r#"import { defineOrg, definePolicySet, escapeHatch, policy } from "@poly/dsl";"#
        ),
        "{ts}"
    );
    assert!(
        ts.contains(".escapeHatch(\"aws\", escapeHatch.awsScp({"),
        "{ts}"
    );
    assert!(ts.contains(r#"Sid: "DenyLargeInstances","#), "{ts}");
    assert!(
        ts.contains(r#""ec2:InstanceType": ["t3.micro", "t3.small"]"#),
        "{ts}"
    );

    // The statement reaches the spec verbatim.
    let spec = import_aws_policy_spec(&inputs, Some(&schema_pack()), &ImportOptions::default());
    assert_eq!(
        spec.policies[0].escape_hatches.get(&poly_ir::Cloud::Aws),
        Some(&EscapeHatch::AwsScp {
            statements: vec![statement]
        })
    );

    // Compiles cleanly; the legacy exclusion merges with the org break-glass principal.
    let out = assert_compiles(&inputs, &ImportOptions::default());
    let bundle = out.bundle.unwrap();
    let doc: Value = serde_json::from_str(&bundle.aws.scps[0].document_json).unwrap();
    let stmt = doc["Statement"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["Sid"] == "DenyLargeInstances")
        .expect("escape-hatch statement survives with its Sid");
    assert_eq!(
        stmt["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!(["arn:aws:iam::*:role/LegacyAdmin", BREAK_GLASS])
    );
    assert_eq!(stmt["Resource"], "arn:aws:ec2:*:*:instance/*");
}

#[test]
fn non_break_glass_exclusion_is_not_lifted() {
    // Lifting would drop the `LegacyAdmin` exception or widen it org-wide; keep it verbatim.
    let report = import(&[scp(
        "regions.json",
        &[json!({
            "Sid": "DenyOutsideEu",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {
                "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1"] },
                "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/LegacyAdmin" }
            }
        })],
    )]);
    assert!(matches!(
        report.policies[0].mapping,
        ImportMappingKind::EscapeHatch { .. }
    ));
}

#[test]
fn unrecognized_rcp_deny_becomes_aws_rcp_escape_hatch() {
    let inputs = [rcp(
        "rcp-custom.json",
        &[json!({
            "Effect": "Deny",
            "Principal": "*",
            "Action": "sts:AssumeRole",
            "Resource": "*",
            "Condition": { "StringNotEqualsIfExists": { "aws:SourceAccount": "111122223333" } }
        })],
    )];
    let report = import(&inputs);
    assert_eq!(
        mappings(&report),
        vec![(
            "rcp-custom-statement-1".to_owned(),
            ImportMappingKind::EscapeHatch {
                kind: "aws_rcp".to_owned()
            }
        )]
    );
    assert!(has(&report, FindingKind::MissingSid));
    assert!(report.generated_ts.contains("escapeHatch.awsRcp({"));
    assert_eq!(report.policies[0].source_sid, "#1");
    assert_compiles(&inputs, &ImportOptions::default());
}

// ---------------------------------------------------------------------------
// Skips, invalid input, and ID disambiguation
// ---------------------------------------------------------------------------

#[test]
fn full_aws_access_allow_is_skipped_with_info() {
    let report = import(&[scp(
        "FullAWSAccess.json",
        &[json!({ "Effect": "Allow", "Action": "*", "Resource": "*" })],
    )]);
    assert_eq!(kinds(&report), vec![FindingKind::FullAwsAccessAllow]);
    assert_eq!(report.findings[0].severity, FindingSeverity::Info);
    assert!(report.policies.is_empty());
    assert!(!report.has_errors && !report.has_warnings);
    assert_eq!(report.documents[0].deny_count, 0);
    let ts = &report.generated_ts;
    assert!(
        ts.contains(r#"import { defineOrg, definePolicySet } from "@poly/dsl";"#),
        "{ts}"
    );
    assert!(ts.contains("  policies: [],\n"), "{ts}");
    assert!(!ts.contains("policy("));
}

#[test]
fn rcp_full_aws_access_allow_with_principal_star_is_skipped_with_info() {
    let report = import(&[rcp(
        "RCPFullAWSAccess.json",
        &[json!({ "Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*" })],
    )]);
    assert_eq!(kinds(&report), vec![FindingKind::FullAwsAccessAllow]);
    assert!(!report.has_errors);
}

#[test]
fn restricted_allow_list_fails_closed_with_error() {
    let cases = [
        json!({ "Sid": "AllowList", "Effect": "Allow", "Action": ["ec2:*", "s3:*"], "Resource": "*" }),
        json!({ "Sid": "AllowScoped", "Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::only-this/*" }),
        json!({ "Sid": "AllowNotAction", "Effect": "Allow", "NotAction": "iam:*", "Resource": "*" }),
        json!({ "Sid": "AllowNotResource", "Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::x" }),
        json!({ "Sid": "AllowNoResource", "Effect": "Allow", "Action": "*" }),
        json!({
            "Sid": "AllowConditional", "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": { "StringEquals": { "aws:RequestedRegion": "us-east-1" } }
        }),
    ];
    for stmt in cases {
        let label = stmt["Sid"].as_str().unwrap().to_owned();
        let report = import(&[scp("allow-list.json", &[stmt])]);
        assert_eq!(
            kinds(&report),
            vec![FindingKind::UnsupportedAllowList],
            "{label}"
        );
        let f = &report.findings[0];
        assert_eq!(f.severity, FindingSeverity::Error, "{label}");
        assert_eq!(f.kind.as_str(), "unsupported_allow_list");
        assert!(
            f.message.contains("widening access"),
            "{label}: {}",
            f.message
        );
        assert!(report.has_errors, "{label}");
        assert!(report.policies.is_empty(), "{label}");
    }

    // An empty `Condition` block is still the plain `FullAWSAccess` passthrough.
    let report = import(&[scp(
        "full.json",
        &[json!({ "Effect": "Allow", "Action": ["*"], "Resource": ["*"], "Condition": {} })],
    )]);
    assert_eq!(kinds(&report), vec![FindingKind::FullAwsAccessAllow]);
    assert!(!report.has_errors);
}

#[test]
fn narrower_not_action_region_deny_stays_verbatim_escape_hatch() {
    let narrow_sets: [Vec<String>; 3] = [
        vec!["iam:*".to_owned()],
        vec!["s3:*".to_owned()],
        // A superset of the global prefixes is not an exact match either.
        global_not_actions()
            .into_iter()
            .chain(["s3:*".to_owned()])
            .collect(),
    ];
    for not_action in narrow_sets {
        let input = scp(
            "regions-narrow.json",
            &[json!({
                "Sid": "DenyOutsideApproved",
                "Effect": "Deny",
                "NotAction": not_action,
                "Resource": "*",
                "Condition": {
                    "StringNotEquals": { "aws:RequestedRegion": "us-west-2" },
                    "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                }
            })],
        );
        let report = import(std::slice::from_ref(&input));
        assert_eq!(
            mappings(&report),
            vec![(
                "deny-outside-approved".to_owned(),
                ImportMappingKind::EscapeHatch {
                    kind: "aws_scp".to_owned()
                }
            )],
            "{not_action:?}"
        );
        assert!(
            !report.generated_ts.contains("restrictRegions"),
            "{}",
            report.generated_ts
        );
    }

    // Without a SchemaPack there is nothing to compare against: stay conservative.
    let exact = scp(
        "regions-global.json",
        &[json!({
            "Sid": "DenyOutsideApproved",
            "Effect": "Deny",
            "NotAction": global_not_actions(),
            "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": "us-west-2" } }
        })],
    );
    let report = import_aws_policies(&[exact], None, &ImportOptions::default());
    assert_eq!(
        mappings(&report),
        vec![(
            "deny-outside-approved".to_owned(),
            ImportMappingKind::EscapeHatch {
                kind: "aws_scp".to_owned()
            }
        )]
    );
}

#[test]
fn document_names_cannot_break_out_of_generated_comments() {
    let names = [
        "evil\u{2028}export const pwned = 1;.json",
        "evil\u{2029}export const pwned = 2;.json",
        "evil\nexport const pwned = 3;.json",
        "evil\r\u{85}export const pwned = 4;.json",
    ];
    let inputs: Vec<AwsImportInput> = names
        .iter()
        .map(|n| {
            scp(
                n,
                &[json!({ "Effect": "Allow", "Action": "*", "Resource": "*" })],
            )
        })
        .collect();
    let ts = import(&inputs).generated_ts;
    for ch in ['\u{2028}', '\u{2029}', '\u{85}', '\r'] {
        assert!(!ts.contains(ch), "{ch:?} leaked into generated TS");
    }
    // Every line that mentions the payload is still inside a `//` comment.
    for line in ts.split(['\n', '\r', '\u{2028}', '\u{2029}', '\u{85}']) {
        if line.contains("pwned") {
            assert!(
                line.starts_with("//   - evil "),
                "escaped comment: {line:?}"
            );
        }
    }
    assert!(
        ts.contains("//   - evil export const pwned = 1;.json (SCP)\n"),
        "{ts}"
    );
}

#[test]
fn invalid_json_reports_invalid_document_without_panicking() {
    let bad = AwsImportInput {
        name: "broken.json".to_owned(),
        document_json: "{ \"Statement\": [ { \"Effect\": ".to_owned(),
        is_rcp: false,
    };
    let missing = AwsImportInput {
        name: "empty.json".to_owned(),
        document_json: "{\"Version\":\"2012-10-17\"}".to_owned(),
        is_rcp: false,
    };
    let odd = scp(
        "odd.json",
        &[
            json!("not-a-statement"),
            json!({ "Sid": "NoEffect", "Action": "s3:*", "Resource": "*" }),
            json!({ "Sid": "Both", "Effect": "Deny", "Action": "s3:*", "NotAction": "ec2:*", "Resource": "*" }),
            json!({ "Sid": "BadCond", "Effect": "Deny", "Action": "s3:*", "Resource": "*", "Condition": "nope" }),
        ],
    );
    let report = import(&[bad, missing, odd]);
    let invalid = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::InvalidDocument)
        .count();
    assert_eq!(invalid, 6, "{:#?}", report.findings);
    assert!(report.has_errors);
    assert!(report.policies.is_empty());
    assert_eq!(report.documents[0].compact_bytes, 0);
    assert_eq!(report.documents[2].statement_count, 4);
}

#[test]
fn duplicate_policy_ids_are_disambiguated_deterministically() {
    let region_doc = |name: &str| {
        scp(
            name,
            &[
                json!({
                    "Sid": "DenyOutsideUs",
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {
                        "StringNotEquals": { "aws:RequestedRegion": ["us-east-1"] },
                        "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                    }
                }),
                json!({
                    "Sid": "DenyGpu",
                    "Effect": "Deny",
                    "Action": "ec2:RunInstances",
                    "Resource": "*",
                    "Condition": {
                        "StringLike": { "ec2:InstanceType": "p4*" },
                        "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                    }
                }),
            ],
        )
    };
    let inputs = [
        region_doc("a.json"),
        region_doc("b.json"),
        region_doc("c.json"),
    ];
    let report = import(&inputs);
    let ids: Vec<&str> = report.policies.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "restrict-regions",
            "deny-gpu",
            "restrict-regions-2",
            "deny-gpu-2",
            "restrict-regions-3",
            "deny-gpu-3",
        ]
    );
    assert_eq!(import(&inputs), report, "import is deterministic");
    assert_compiles(&inputs, &ImportOptions::default());
}

#[test]
fn target_scope_kind_and_break_glass_options_shape_the_org() {
    let opts = ImportOptions {
        target_scope: "workloads".to_owned(),
        target_id: "ou-ab12-cdef3456".to_owned(),
        aws_org_id: None,
        break_glass_arns: vec![
            "arn:aws:iam::*:role/Emergency".to_owned(),
            BREAK_GLASS.to_owned(),
        ],
    };
    let inputs = [scp(
        "audit.json",
        &[json!({
            "Sid": "ProtectTrail",
            "Effect": "Deny",
            "Action": "cloudtrail:StopLogging",
            "Resource": "*",
            "Condition": { "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/Emergency" } }
        })],
    )];
    let report = import_aws_policies(&inputs, Some(&schema_pack()), &opts);
    let ts = &report.generated_ts;
    assert!(
        ts.contains("    workloads: {\n      aws: [{ kind: \"ou\", id: \"ou-ab12-cdef3456\" }],\n"),
        "{ts}"
    );
    assert!(ts.contains(".in(org.scopes.workloads)"), "{ts}");
    assert!(ts.contains(r#"awsPrincipalArns: ["arn:aws:iam::*:role/Emergency", "arn:aws:iam::*:role/OrgBreakGlass*"]"#), "{ts}");
    assert!(!ts.contains("awsOrgId"), "{ts}");
    assert_eq!(
        report.policies[0].mapping,
        portable("protect_audit_logging")
    );
    assert_compiles(&inputs, &opts);

    let account = ImportOptions {
        target_id: "123456789012".to_owned(),
        ..ImportOptions::default()
    };
    let ts = import_aws_policies(&inputs, Some(&schema_pack()), &account).generated_ts;
    assert!(
        ts.contains(r#"aws: [{ kind: "account", id: "123456789012" }]"#),
        "{ts}"
    );
}

// ---------------------------------------------------------------------------
// Everything at once + formatters
// ---------------------------------------------------------------------------

fn kitchen_sink() -> Vec<AwsImportInput> {
    vec![
        scp(
            "legacy-guardrails.json",
            &[
                json!({ "Sid": "FullAccess", "Effect": "Allow", "Action": "*", "Resource": "*" }),
                json!({
                    "Sid": "DenyOutsideApproved",
                    "Effect": "Deny",
                    "NotAction": global_not_actions(),
                    "Resource": "*",
                    "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["us-east-1", "eu-west-1"] } }
                }),
                json!({
                    "Sid": "ProtectAudit",
                    "Effect": "Deny",
                    "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"],
                    "Resource": "*"
                }),
                json!({
                    "Effect": "Deny",
                    "Action": "s3:MakeCoffee",
                    "Resource": "*",
                    "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
                }),
            ],
        ),
        rcp(
            "legacy-perimeter.json",
            &[json!({
                "Sid": "EnforceOrgIdentities",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": { "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-a1b2c3d4e5" } }
            })],
        ),
    ]
}

#[test]
fn formatters_and_json_round_trip_are_deterministic() {
    let report = import(&kitchen_sink());
    assert_eq!(import(&kitchen_sink()), report);
    assert!(report.has_errors && report.has_warnings);

    let text = format_import_text(&report);
    assert_eq!(text, format_import_text(&report));
    assert!(
        text.starts_with(
            "poly import: 2 document(s), 4 policy(ies) (3 lifted, 1 escape hatch(es))"
        ),
        "{text}"
    );
    assert!(text.contains("legacy-guardrails.json [SCP]"));
    assert!(text.contains("legacy-perimeter.json [RCP]"));
    assert!(
        text.contains("[error] lockout_risk legacy-guardrails.json#DenyOutsideApproved"),
        "{text}"
    );
    assert!(
        text.contains("[warning] missing_break_glass legacy-guardrails.json#ProtectAudit"),
        "{text}"
    );
    assert!(
        text.contains("[warning] schema_drift legacy-guardrails.json"),
        "{text}"
    );
    assert!(
        text.contains("[info] full_aws_access_allow legacy-guardrails.json#FullAccess"),
        "{text}"
    );
    assert!(
        text.contains(
            "legacy-guardrails-statement-4 <- legacy-guardrails.json `#4`: escape hatch `aws_scp`"
        ),
        "{text}"
    );

    let md = format_import_markdown(&report);
    assert_eq!(md, format_import_markdown(&report));
    assert!(md.starts_with("# Poly AWS import report\n"));
    assert!(md.contains("## Documents\n\n| Document | Type |"));
    assert!(md.contains("| `restrict-regions` | legacy-guardrails.json | DenyOutsideApproved | portable control `restrict_regions` |"), "{md}");
    assert!(md.contains("| error | `lockout_risk` |"), "{md}");

    let json_text = format_import_json(&report);
    let value: Value = serde_json::from_str(&json_text).unwrap();
    assert!(value["generatedTs"].is_string());
    assert_eq!(value["documents"][1]["isRcp"], true);
    assert_eq!(value["findings"][0]["kind"], "full_aws_access_allow");
    assert_eq!(value["findings"][0]["severity"], "info");
    assert_eq!(
        value["policies"][0]["mapping"],
        json!({ "type": "portable_control", "slug": "restrict_regions" })
    );
    assert_eq!(
        value["policies"][2]["mapping"],
        json!({ "type": "escape_hatch", "kind": "aws_scp" })
    );
    let back: ImportReport = serde_json::from_str(&json_text).unwrap();
    assert_eq!(back, report);
    assert_eq!(format_import_json(&back), json_text);
}

#[test]
fn kitchen_sink_generated_ts_shape() {
    let report = import(&kitchen_sink());
    let ts = &report.generated_ts;
    assert!(ts.starts_with("// Generated by `poly import` from legacy AWS Organizations policies:\n//   - legacy-guardrails.json (SCP)\n//   - legacy-perimeter.json (RCP)\n"), "{ts}");
    assert!(ts.contains(r#"import { controls, defineOrg, definePolicySet, escapeHatch, policy } from "@poly/dsl";"#), "{ts}");
    assert!(ts.contains("export const org = defineOrg({\n  awsOrgId: \"o-a1b2c3d4e5\",\n  breakGlass: {\n    awsPrincipalArns: [\"arn:aws:iam::*:role/OrgBreakGlass*\"],\n  },\n  scopes: {\n    root: {\n      aws: [{ kind: \"root\", id: \"r-0000\" }],\n    },\n  },\n});\n"), "{ts}");
    assert!(ts.contains("export default definePolicySet({\n  org,\n  policies: [\n    policy(\"restrict-regions\")\n      .description("), "{ts}");
    assert!(ts.ends_with("  ],\n});\n"), "{ts}");
    assert_eq!(ts.matches("policy(\"").count(), 4);
    assert_eq!(ts.matches(".in(org.scopes.root)").count(), 4);
    assert_eq!(ts.matches(".clouds(\"aws\")").count(), 4);
}

#[test]
fn kitchen_sink_compiles_cleanly() {
    // The `s3:MakeCoffee` escape hatch is SAR drift: the schema gate rejects it, exactly as the
    // audit warned. Everything else in the kitchen sink compiles.
    let mut inputs = kitchen_sink();
    let out = compile_import(&inputs, &ImportOptions::default());
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.is_error() && d.message.contains("s3:MakeCoffee"))
    );

    if let Some(first) = inputs.first_mut() {
        first.document_json = first
            .document_json
            .replace("s3:MakeCoffee", "s3:PutBucketPolicy");
    }
    let report = import(&inputs);
    assert!(!has(&report, FindingKind::SchemaDrift));
    let out = assert_compiles(&inputs, &ImportOptions::default());
    let bundle = out.bundle.unwrap();
    assert!(!bundle.aws.scps.is_empty() && !bundle.aws.rcps.is_empty());
}

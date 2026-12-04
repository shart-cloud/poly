//! Ticket 08: AWS lowering, break-glass injection, coalescing, and sticky SCP packing.
//!
//! Compiles the real Golden 5 specs against the checked-in `schema-pack.v1.json` snapshot and
//! simulates every AWS `ConformanceVector` against the *compiled* bundles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use poly_core::packing::{PackStatement, canonical_json, coalesce_statements};
use poly_core::{CompileOptions, compile};
use poly_ir::{
    AwsPolicyType, AwsScpSlotLock, Cloud, CompileOutput, ConformanceSuite, DiagnosticCode,
    Lockfile, PolicyBundle, PolicySpec, SchemaPack,
};
use poly_sim::evaluate_suite;
use serde_json::{Value, json};

const NOW: &str = "2026-12-02T00:00:00Z";
const BREAK_GLASS: &str = "arn:aws:iam::*:role/OrgBreakGlass*";

/// `(golden dir, spec file, conformance suite)`.
const GOLDENS: [(&str, &str, &str); 5] = [
    ("01-restrict-regions", "spec.json", "restrict_regions"),
    (
        "02-block-public-storage",
        "spec.json",
        "block_public_storage",
    ),
    (
        "03-require-tags-on-create",
        "spec.json",
        "require_tags_on_create",
    ),
    (
        "04-require-cmk-encryption",
        "spec.json",
        "require_cmk_encryption",
    ),
    (
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
        "protect_audit_logging",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = repo_root().join(relative);
    let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn schema_pack() -> SchemaPack {
    load("schemas/snapshots/schema-pack.v1.json")
}

fn golden_spec(dir: &str, file: &str) -> PolicySpec {
    load(&format!("tests/golden/{dir}/{file}"))
}

/// Project a spec onto AWS only so these assertions are isolated from Azure/GCP backends.
fn aws_only(mut spec: PolicySpec) -> PolicySpec {
    spec.policies.retain(|p| p.clouds.contains(&Cloud::Aws));
    for p in &mut spec.policies {
        p.clouds = vec![Cloud::Aws];
        p.escape_hatches.retain(|c, _| *c == Cloud::Aws);
    }
    spec
}

fn compile_with(spec: &PolicySpec, lockfile: &Lockfile, opts: &CompileOptions) -> CompileOutput {
    compile(spec, &schema_pack(), lockfile, NOW, opts)
}

fn compile_default(spec: &PolicySpec) -> CompileOutput {
    compile_with(spec, &Lockfile::default(), &CompileOptions::default())
}

fn assert_clean(out: &CompileOutput, label: &str) -> PolicyBundle {
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(errors.is_empty(), "{label}: unexpected errors {errors:#?}");
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT),
        "{label}: E_SCHEMA_DRIFT present"
    );
    out.bundle
        .clone()
        .unwrap_or_else(|| panic!("{label}: no bundle"))
}

fn parse_statements(document_json: &str) -> Vec<Value> {
    let doc: Value = serde_json::from_str(document_json).unwrap();
    doc["Statement"].as_array().unwrap().clone()
}

// ---------------------------------------------------------------------------
// Golden 5 compile + conformance
// ---------------------------------------------------------------------------

#[test]
fn golden_specs_compile_cleanly_against_real_schema_pack() {
    for (dir, file, _) in GOLDENS {
        let out = compile_default(&golden_spec(dir, file));
        let bundle = assert_clean(&out, &format!("{dir}/{file} (all clouds)"));
        assert!(!bundle.aws.scps.is_empty(), "{dir}: expected AWS SCPs");
    }
}

#[test]
fn compiled_aws_bundles_match_golden_expected_bundles() {
    for (dir, file, _) in GOLDENS {
        let out = compile_default(&aws_only(golden_spec(dir, file)));
        let bundle = assert_clean(&out, dir);
        let expected: PolicyBundle = load(&format!("tests/golden/{dir}/expected-bundle.json"));
        assert_eq!(
            bundle.aws, expected.aws,
            "{dir}: AWS bundle differs from golden"
        );

        let ids = |entries: &[poly_ir::CoverageEntry]| -> BTreeMap<(String, String), Vec<String>> {
            entries
                .iter()
                .filter(|e| e.cloud == Cloud::Aws)
                .map(|e| {
                    (
                        (e.policy_id.clone(), e.scope.clone()),
                        e.artifact_logical_ids.clone(),
                    )
                })
                .collect()
        };
        assert_eq!(
            ids(&bundle.coverage.entries),
            ids(&expected.coverage.entries),
            "{dir}: AWS coverage attribution differs from golden"
        );
    }
}

#[test]
fn all_aws_conformance_vectors_pass_against_compiled_bundles() {
    let mut total = 0usize;
    for (dir, file, control) in GOLDENS {
        let bundle = assert_clean(&compile_default(&aws_only(golden_spec(dir, file))), dir);
        let mut suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
        suite.vectors.retain(|v| v.cloud == Cloud::Aws);
        assert!(!suite.vectors.is_empty(), "{control}: no AWS vectors");

        let report = evaluate_suite(&bundle, &suite);
        assert!(
            report.all_passed(),
            "{control}:\n{}",
            report.failure_report()
        );
        assert_eq!(
            report.passed,
            suite.vectors.len(),
            "{control}: not every AWS vector passed"
        );
        total += report.passed;
    }
    assert_eq!(
        total, 38,
        "expected all 38 AWS conformance vectors to be simulated"
    );
}

#[test]
fn every_compiled_deny_scp_statement_excludes_break_glass() {
    for (dir, file, _) in GOLDENS {
        let bundle = assert_clean(&compile_default(&aws_only(golden_spec(dir, file))), dir);
        for scp in &bundle.aws.scps {
            assert_eq!(scp.byte_len, scp.document_json.len());
            assert!(scp.byte_len <= 5120);
            for stmt in parse_statements(&scp.document_json) {
                if stmt["Effect"] == "Deny" {
                    let arns = &stmt["Condition"]["ArnNotLike"]["aws:PrincipalArn"];
                    assert!(
                        arns.as_array().unwrap().contains(&json!(BREAK_GLASS)),
                        "{dir}: {stmt} lacks break-glass exclusion"
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Budget overflow
// ---------------------------------------------------------------------------

#[test]
fn scp_overflow_fixture_returns_budget_diagnostic_with_byte_breakdown() {
    let spec = golden_spec("05-org-edge-cases", "spec-scp-overflow.json");
    let out = compile_default(&spec);
    assert!(out.bundle.is_none());
    let diag = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED)
        .unwrap_or_else(|| panic!("missing E_AWS_SCP_BUDGET_EXCEEDED: {:#?}", out.diagnostics));
    assert!(diag.is_error());
    assert_eq!(diag.cloud, Some(Cloud::Aws));
    assert_eq!(diag.policy_id.as_deref(), Some("aws-scp-budget-overflow"));
    assert!(
        diag.message.contains("ou-ab12-prod0001"),
        "{}",
        diag.message
    );
    assert!(diag.message.contains("5120 bytes"), "{}", diag.message);
    for n in 1..=48 {
        let sid = format!("`DenyProtectedWorkloadBoundary{n:02}` (aws-scp-budget-overflow): ");
        assert!(diag.message.contains(&sid), "breakdown missing {sid}");
    }
    assert_eq!(
        out.lockfile,
        Lockfile::default(),
        "failed compile must not mutate the lockfile"
    );
}

#[test]
fn single_statement_larger_than_quota_is_a_diagnostic_not_a_panic() {
    let resources: Vec<String> = (0..200)
        .map(|i| format!("arn:aws:s3:::oversized-bucket-name-number-{i:04}/*"))
        .collect();
    let spec = escape_hatch_spec(vec![(
        "huge",
        vec![
            json!({"Sid": "Huge", "Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": resources}),
        ],
    )]);
    let out = compile_default(&spec);
    assert!(out.bundle.is_none());
    let diag = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED)
        .unwrap();
    assert!(diag.message.contains("Huge"), "{}", diag.message);
    assert!(diag.message.contains("on their own"), "{}", diag.message);
}

// ---------------------------------------------------------------------------
// Escape-hatch spec helpers
// ---------------------------------------------------------------------------

fn escape_hatch_spec(policies: Vec<(&str, Vec<Value>)>) -> PolicySpec {
    let policies: Vec<Value> = policies
        .into_iter()
        .map(|(id, statements)| {
            json!({
                "id": id,
                "scopes": ["prod"],
                "clouds": ["aws"],
                "escapeHatches": {"aws": {"kind": "aws_scp", "statements": statements}},
            })
        })
        .collect();
    serde_json::from_value(json!({
        "schemaVersion": "policy-spec.v1",
        "org": {
            "breakGlass": {"awsPrincipalArns": [BREAK_GLASS]},
            "scopes": {
                "root": {"parent": null, "targets": {"aws": [{"kind": "root", "id": "r-ab12"}]}},
                "prod": {"parent": "root", "targets": {"aws": [{"kind": "ou", "id": "ou-ab12-prod0001"}]}}
            }
        },
        "policies": policies,
    }))
    .unwrap()
}

/// A Deny statement whose size is controlled by the number of `Resource` ARNs.
fn sized_statement(sid: &str, resources: usize) -> Value {
    let arns: Vec<String> = (0..resources)
        .map(|i| format!("arn:aws:s3:::{}-bucket-{i:03}/*", sid.to_ascii_lowercase()))
        .collect();
    json!({"Sid": sid, "Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": arns})
}

fn slot_of(lockfile: &Lockfile, target: &str) -> BTreeMap<String, String> {
    lockfile.aws_scp_slots[target]
        .iter()
        .flat_map(|slot| {
            slot.statement_ids
                .iter()
                .map(move |sid| (sid.clone(), slot.slot_id.clone()))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Sticky lockfile packing (ADR 0005)
// ---------------------------------------------------------------------------

#[test]
fn adding_a_policy_keeps_locked_slots_stable_and_repack_rebalances() {
    const TARGET: &str = "ou-ab12-prod0001";
    let base: Vec<Value> = (1..=6)
        .map(|i| sized_statement(&format!("Base{i}"), 30))
        .collect();

    // Compile 1: fresh pack, no lockfile.
    let v1 = compile_default(&escape_hatch_spec(vec![("base", base.clone())]));
    let b1 = assert_clean(&v1, "v1");
    let slots_v1 = slot_of(&v1.lockfile, TARGET);
    assert_eq!(slots_v1.len(), 6);
    assert!(b1.aws.scps.len() >= 2, "fixture must span multiple slots");

    // Compile 2: add a large new policy, re-using the v1 lockfile.
    let spec_v2 = escape_hatch_spec(vec![
        ("base", base.clone()),
        ("added", vec![sized_statement("Added", 45)]),
    ]);
    let v2 = compile_with(&spec_v2, &v1.lockfile, &CompileOptions::default());
    let b2 = assert_clean(&v2, "v2");
    let slots_v2 = slot_of(&v2.lockfile, TARGET);
    for (sid, slot) in &slots_v1 {
        assert_eq!(
            slots_v2.get(sid),
            Some(slot),
            "sticky packing moved `{sid}`"
        );
    }
    // Every pre-existing slot logical ID survives unchanged.
    let ids_v1: BTreeSet<_> = b1.aws.scps.iter().map(|d| d.logical_id.clone()).collect();
    let ids_v2: BTreeSet<_> = b2.aws.scps.iter().map(|d| d.logical_id.clone()).collect();
    assert!(ids_v1.is_subset(&ids_v2), "{ids_v1:?} ⊄ {ids_v2:?}");
    for doc in &b1.aws.scps {
        let same = b2
            .aws
            .scps
            .iter()
            .find(|d| d.logical_id == doc.logical_id)
            .unwrap();
        if !same.statement_ids.contains(&"Added".to_owned()) {
            assert_eq!(
                same.document_json, doc.document_json,
                "untouched slot churned"
            );
        }
    }

    // Recompiling with the v2 lockfile is idempotent.
    let v2b = compile_with(&spec_v2, &v2.lockfile, &CompileOptions::default());
    assert_eq!(v2b.bundle, v2.bundle);
    assert_eq!(v2b.lockfile, v2.lockfile);

    // `--repack` ignores pins and rebalances first-fit-decreasing from scratch.
    let repack = CompileOptions {
        repack: true,
        ..CompileOptions::default()
    };
    let v3 = compile_with(&spec_v2, &v2.lockfile, &repack);
    let b3 = assert_clean(&v3, "repack");
    let slots_v3 = slot_of(&v3.lockfile, TARGET);
    assert_eq!(slots_v3.len(), 7);
    assert!(
        slots_v1
            .iter()
            .any(|(sid, slot)| slots_v3.get(sid) != Some(slot)),
        "fixture should make repack observably rebalance"
    );
    assert!(b3.aws.scps.len() <= b2.aws.scps.len());
    let fresh = compile_default(&spec_v2);
    assert_eq!(
        fresh.bundle, v3.bundle,
        "repack equals a lockfile-free compile"
    );
    for doc in b3.aws.scps.iter().chain(&b2.aws.scps) {
        assert_eq!(doc.byte_len, doc.document_json.len());
        assert!(doc.byte_len <= 5120);
    }
}

#[test]
fn foreign_or_stale_lock_entries_are_ignored_safely() {
    let spec = escape_hatch_spec(vec![("base", vec![sized_statement("Only", 3)])]);
    let mut lockfile = Lockfile::default();
    lockfile.aws_scp_slots.insert(
        "ou-ab12-prod0001".to_owned(),
        vec![
            AwsScpSlotLock {
                slot_id: "garbage".to_owned(),
                statement_ids: vec!["Only".to_owned()],
            },
            AwsScpSlotLock {
                slot_id: "aws_scp_ou_ab12_prod0001_slot_3".to_owned(),
                statement_ids: vec!["Removed".to_owned(), "Only".to_owned()],
            },
        ],
    );
    let out = compile_with(&spec, &lockfile, &CompileOptions::default());
    let bundle = assert_clean(&out, "stale lock");
    assert_eq!(bundle.aws.scps.len(), 1);
    assert_eq!(
        bundle.aws.scps[0].logical_id,
        "aws_scp_ou_ab12_prod0001_slot_3"
    );
    assert_eq!(bundle.aws.scps[0].statement_ids, vec!["Only".to_owned()]);
    assert_eq!(
        bundle.aws.attachments[0].logical_id,
        "aws_attach_ou_ab12_prod0001_scp_3"
    );
}

#[test]
fn locked_fragmentation_overflow_suggests_repack() {
    // 8 statements of ~1.2KB, fresh-packed into 2 full-ish slots, then pinned 1-per-slot.
    let stmts: Vec<Value> = (1..=8)
        .map(|i| sized_statement(&format!("Frag{i}"), 25))
        .collect();
    let spec = escape_hatch_spec(vec![("frag", stmts)]);
    let mut lockfile = Lockfile::default();
    lockfile.aws_scp_slots.insert(
        "ou-ab12-prod0001".to_owned(),
        (0..8)
            .map(|i| AwsScpSlotLock {
                slot_id: format!("aws_scp_ou_ab12_prod0001_slot_{i}"),
                statement_ids: vec![format!("Frag{}", i + 1)],
            })
            .collect(),
    );
    let out = compile_with(&spec, &lockfile, &CompileOptions::default());
    let diag = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED)
        .unwrap_or_else(|| panic!("{:#?}", out.diagnostics));
    assert!(
        diag.remediation
            .as_deref()
            .unwrap_or_default()
            .contains("--repack")
    );

    let repacked = compile_with(
        &spec,
        &lockfile,
        &CompileOptions {
            repack: true,
            ..CompileOptions::default()
        },
    );
    let bundle = assert_clean(&repacked, "repack after fragmentation");
    assert!(bundle.aws.scps.len() <= 4);
}

// ---------------------------------------------------------------------------
// Coalescing
// ---------------------------------------------------------------------------

fn pack_stmt(sid: &str, policy: &str, body: Value) -> PackStatement {
    PackStatement {
        sid: sid.to_owned(),
        body: body.as_object().unwrap().clone(),
        source_policy_ids: BTreeSet::from([policy.to_owned()]),
    }
}

#[test]
fn coalescing_merges_identical_condition_statements_and_saves_bytes() {
    let cond = json!({"ArnNotLike": {"aws:PrincipalArn": [BREAK_GLASS]}});
    let a = pack_stmt(
        "A",
        "p1",
        json!({"Effect": "Deny", "Action": ["s3:PutBucketAcl", "s3:DeleteBucket"], "Resource": "*", "Condition": cond}),
    );
    let b = pack_stmt(
        "B",
        "p2",
        json!({"Effect": "Deny", "Action": ["s3:DeleteBucket", "s3:PutBucketPolicy"], "Resource": "*", "Condition": cond}),
    );
    let other_cond = pack_stmt(
        "C",
        "p3",
        json!({"Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": "*", "Condition": {"Null": {"aws:RequestTag/x": "true"}}}),
    );
    let not_action_1 = pack_stmt(
        "D",
        "p4",
        json!({"Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*"}),
    );
    let not_action_2 = pack_stmt(
        "E",
        "p5",
        json!({"Effect": "Deny", "NotAction": ["sts:*"], "Resource": "*"}),
    );
    let not_action_dup = pack_stmt(
        "F",
        "p6",
        json!({"Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*"}),
    );

    let input = vec![
        a.clone(),
        b.clone(),
        other_cond,
        not_action_1,
        not_action_2,
        not_action_dup,
    ];
    let before: usize = input
        .iter()
        .map(PackStatement::to_canonical_json)
        .map(|s| s.len())
        .sum();
    let out = coalesce_statements(input);
    let after: usize = out
        .iter()
        .map(PackStatement::to_canonical_json)
        .map(|s| s.len())
        .sum();

    let sids: Vec<&str> = out.iter().map(|s| s.sid.as_str()).collect();
    assert_eq!(
        sids,
        ["A", "C", "D", "E"],
        "A+B merge, D+F dedupe, differing NotAction kept apart"
    );
    assert_eq!(
        out[0].body["Action"],
        json!(["s3:DeleteBucket", "s3:PutBucketAcl", "s3:PutBucketPolicy"])
    );
    assert_eq!(
        out[0].source_policy_ids,
        BTreeSet::from(["p1".to_owned(), "p2".to_owned()])
    );
    assert_eq!(
        out[2].source_policy_ids,
        BTreeSet::from(["p4".to_owned(), "p6".to_owned()])
    );
    assert!(
        after < before,
        "coalescing must save bytes ({after} >= {before})"
    );
    assert_eq!(
        canonical_json(&Value::Object(out[0].body.clone())),
        format!(
            "{{\"Action\":[\"s3:DeleteBucket\",\"s3:PutBucketAcl\",\"s3:PutBucketPolicy\"],\"Condition\":{{\"ArnNotLike\":{{\"aws:PrincipalArn\":[\"{BREAK_GLASS}\"]}}}},\"Effect\":\"Deny\",\"Resource\":\"*\"}}"
        )
    );
}

#[test]
fn compile_coalesces_cross_policy_statements_on_the_same_target() {
    let spec = escape_hatch_spec(vec![
        (
            "deny-delete",
            vec![
                json!({"Sid": "DenyDelete", "Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}),
            ],
        ),
        (
            "deny-policy",
            vec![
                json!({"Sid": "DenyPolicy", "Effect": "Deny", "Action": ["s3:PutBucketPolicy", "s3:DeleteBucket"], "Resource": "*",
                         "Condition": {"ArnNotLike": {"aws:PrincipalArn": BREAK_GLASS}}}),
            ],
        ),
    ]);
    let out = compile_default(&spec);
    let bundle = assert_clean(&out, "coalesce compile");
    assert_eq!(bundle.aws.scps.len(), 1);
    let scp = &bundle.aws.scps[0];
    assert_eq!(scp.statement_ids, vec!["DenyDelete".to_owned()]);
    assert_eq!(
        scp.source_policy_ids,
        vec!["deny-delete".to_owned(), "deny-policy".to_owned()]
    );
    assert_eq!(
        scp.document_json,
        format!(
            "{{\"Statement\":[{{\"Action\":[\"s3:DeleteBucket\",\"s3:PutBucketPolicy\"],\"Condition\":{{\"ArnNotLike\":{{\"aws:PrincipalArn\":[\"{BREAK_GLASS}\"]}}}},\"Effect\":\"Deny\",\"Resource\":\"*\",\"Sid\":\"DenyDelete\"}}],\"Version\":\"2012-10-17\"}}"
        )
    );
    // Both policies are attributed to the shared slot.
    for policy in ["deny-delete", "deny-policy"] {
        let entry = out
            .coverage
            .entries
            .iter()
            .find(|e| e.policy_id == policy)
            .unwrap();
        assert_eq!(
            entry.artifact_logical_ids,
            vec![
                "aws_scp_ou_ab12_prod0001_slot_0".to_owned(),
                "aws_attach_ou_ab12_prod0001_scp_0".to_owned()
            ]
        );
    }
}

#[test]
fn colliding_sids_across_policies_are_disambiguated() {
    let spec = escape_hatch_spec(vec![
        (
            "first",
            vec![
                json!({"Sid": "Same", "Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": "arn:aws:s3:::a"}),
            ],
        ),
        (
            "second",
            vec![
                json!({"Sid": "Same", "Effect": "Deny", "Action": ["s3:DeleteBucket"], "Resource": "arn:aws:s3:::b"}),
            ],
        ),
    ]);
    let bundle = assert_clean(&compile_default(&spec), "sid collision");
    assert_eq!(
        bundle.aws.scps[0].statement_ids,
        vec!["Same".to_owned(), "SameSecond".to_owned()]
    );
}

// ---------------------------------------------------------------------------
// Waivers and RCP escape hatches
// ---------------------------------------------------------------------------

#[test]
fn principal_and_ou_waivers_keep_break_glass_on_after_waiver_statements() {
    let mut spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    spec.policies[0].waivers.push(
        serde_json::from_value(json!({
            "id": "wv-principal", "principal": "arn:aws:iam::222233334444:role/Rotator",
            "owner": "secops@example.com", "reason": "rotation", "expiresAt": "2027-01-01T00:00:00Z"
        }))
        .unwrap(),
    );
    let bundle = assert_clean(&compile_default(&spec), "two waivers");
    let scp = &bundle.aws.scps[0];
    assert_eq!(
        scp.statement_ids,
        vec![
            "ProtectAuditLoggingAndOrg".to_owned(),
            "ProtectAuditLoggingAndOrgAfterWaiverWvSandboxAuditTest".to_owned(),
            "ProtectAuditLoggingAndOrgAfterWaiverWvPrincipal".to_owned(),
        ]
    );
    let stmts = parse_statements(&scp.document_json);
    // Main statement excludes both waivers plus break-glass.
    assert_eq!(
        stmts[0]["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!([BREAK_GLASS, "arn:aws:iam::222233334444:role/Rotator"])
    );
    assert_eq!(
        stmts[0]["Condition"]["StringNotLike"]["aws:PrincipalOrgPaths"],
        json!(["o-org1234567/r-ab12/ou-ab12-sand0002/*"])
    );
    // OU after-waiver still honours the other (active) principal waiver.
    assert_eq!(
        stmts[1]["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!([BREAK_GLASS, "arn:aws:iam::222233334444:role/Rotator"])
    );
    // Principal after-waiver keeps break-glass and the OU exclusion.
    assert_eq!(
        stmts[2]["Condition"]["ArnLike"]["aws:PrincipalArn"],
        json!(["arn:aws:iam::222233334444:role/Rotator"])
    );
    assert_eq!(
        stmts[2]["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!([BREAK_GLASS])
    );
    assert_eq!(
        stmts[2]["Condition"]["DateGreaterThan"]["aws:CurrentTime"],
        json!("2027-01-01T00:00:00Z")
    );
}

#[test]
fn audit_log_sink_alone_denies_cloudwatch_logs_tampering_with_break_glass() {
    let mut spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    spec.policies[0].intent = Some(poly_ir::ControlIntent::ProtectAuditLogging {
        targets: vec![poly_ir::AuditTarget::AuditLogSink],
    });
    spec.policies[0].waivers.clear();
    let bundle = assert_clean(&compile_default(&spec), "audit_log_sink only");

    assert_eq!(bundle.aws.scps.len(), 1);
    let scp = &bundle.aws.scps[0];
    assert_eq!(scp.statement_ids, vec!["ProtectAuditLogging".to_owned()]);
    assert_eq!(scp.byte_len, scp.document_json.len());
    let stmts = parse_statements(&scp.document_json);
    assert_eq!(stmts.len(), 1);
    assert_eq!(stmts[0]["Effect"], "Deny");
    assert_eq!(
        stmts[0]["Action"],
        json!(["logs:DeleteLogGroup", "logs:DeleteRetentionPolicy"])
    );
    assert_eq!(
        stmts[0]["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!([BREAK_GLASS])
    );

    let mut suite: ConformanceSuite = load("conformance/protect_audit_logging.json");
    suite.vectors.retain(|v| {
        v.id == "aws-deny-delete-log-group" || v.id == "aws-allow-break-glass-delete-log-group"
    });
    assert_eq!(suite.vectors.len(), 2);
    let report = evaluate_suite(&bundle, &suite);
    assert!(report.all_passed(), "{}", report.failure_report());
    assert_eq!(report.passed, 2);
}

#[test]
fn rcp_escape_hatch_is_packed_into_rcp_slots_without_scp_injection() {
    let mut spec = escape_hatch_spec(vec![]);
    spec.policies.push(serde_json::from_value(json!({
        "id": "rcp-tls", "scopes": ["root"], "clouds": ["aws"],
        "escapeHatches": {"aws": {"kind": "aws_rcp", "statements": [{
            "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"],
            "Resource": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}
        }]}}
    })).unwrap());
    let bundle = assert_clean(&compile_default(&spec), "rcp hatch");
    assert!(bundle.aws.scps.is_empty());
    assert_eq!(bundle.aws.rcps.len(), 1);
    let rcp = &bundle.aws.rcps[0];
    assert_eq!(rcp.policy_type, AwsPolicyType::ResourceControlPolicy);
    assert_eq!(rcp.logical_id, "aws_rcp_r_ab12_slot_0");
    assert_eq!(rcp.name, "poly-rcp-r-ab12-0");
    assert!(!rcp.document_json.contains("ArnNotLike"));
    assert_eq!(
        bundle.aws.attachments[0].logical_id,
        "aws_attach_r_ab12_rcp_0"
    );
}

#[test]
fn unmappable_aws_intent_parameters_fail_closed() {
    let mut spec = aws_only(golden_spec("03-require-tags-on-create", "spec.json"));
    if let Some(poly_ir::ControlIntent::RequireTagsOnCreate { resource_types, .. }) =
        &mut spec.policies[0].intent
    {
        resource_types.push("quantum_widget".to_owned());
    }
    let out = compile_default(&spec);
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL
                && d.message.contains("quantum_widget"))
    );
}

// ---------------------------------------------------------------------------
// v0.2 preventive controls (Wave 2B)
// ---------------------------------------------------------------------------

const ORG_ID: &str = "o-org1234567";
const SANDBOX_WAIVER_EXPIRY: &str = "2027-06-01T00:00:00Z";

/// Golden 05 org (root / prod / sandbox) with one root-scoped AWS policy carrying `intent`
/// and the sandbox-OU waiver (`expiresAt` 2027-06-01) the v0.2 conformance vectors assume.
fn v02_spec(id: &str, intent: Value) -> PolicySpec {
    v02_spec_with_waivers(
        id,
        intent,
        json!([{
            "id": "wv-sandbox", "scope": "sandbox", "principal": null,
            "owner": "secops@example.com", "reason": "Sandbox demo exception",
            "expiresAt": SANDBOX_WAIVER_EXPIRY
        }]),
    )
}

fn v02_spec_with_waivers(id: &str, intent: Value, waivers: Value) -> PolicySpec {
    let mut spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    spec.policies = vec![
        serde_json::from_value(json!({
            "id": id, "scopes": ["root"], "clouds": ["aws"], "mode": "enforce",
            "onPartial": "allow_with_warning", "onUnsupported": "error",
            "intent": intent, "waivers": waivers,
        }))
        .unwrap(),
    ];
    spec
}

/// `(control slug, intent)` specs that exercise every AWS vector in the v0.2 suites.
fn v02_controls() -> Vec<(&'static str, Value)> {
    vec![
        (
            "require_tls_in_transit",
            json!({"kind": "require_tls_in_transit", "services": ["object_storage"],
                   "minTlsVersion": "1.2", "enforceRcp": true}),
        ),
        (
            "block_public_network",
            json!({"kind": "block_public_network", "targets": ["internet_gateway", "compute_vm"]}),
        ),
        (
            "restrict_static_credentials",
            json!({"kind": "restrict_static_credentials", "blockRootUsage": true,
                   "blockLongLivedKeys": true, "blockStorageSharedKeys": false}),
        ),
        (
            "restrict_services",
            json!({"kind": "restrict_services", "deniedServices": ["rds"]}),
        ),
        (
            "enforce_data_perimeter",
            json!({"kind": "enforce_data_perimeter"}),
        ),
    ]
}

fn compile_v02(control: &str, intent: Value) -> PolicyBundle {
    let out = compile_default(&v02_spec(&control.replace('_', "-"), intent));
    assert_clean(&out, control)
}

fn scp_statements(bundle: &PolicyBundle) -> Vec<Value> {
    bundle
        .aws
        .scps
        .iter()
        .flat_map(|d| parse_statements(&d.document_json))
        .collect()
}

fn rcp_statements(bundle: &PolicyBundle) -> Vec<Value> {
    bundle
        .aws
        .rcps
        .iter()
        .flat_map(|d| parse_statements(&d.document_json))
        .collect()
}

fn stmt<'a>(stmts: &'a [Value], sid: &str) -> &'a Value {
    stmts
        .iter()
        .find(|s| s["Sid"] == sid)
        .unwrap_or_else(|| panic!("missing statement `{sid}` in {stmts:#?}"))
}

/// Ad-hoc AWS vector against `r-ab12 / <ou>`.
fn aws_vector(
    id: &str,
    ou: &str,
    expected: &str,
    principal: &str,
    action: &str,
    context: Value,
    rcp: bool,
) -> poly_ir::ConformanceVector {
    serde_json::from_value(json!({
        "id": id, "description": id, "cloud": "aws",
        "targetPath": ["r-ab12", ou], "nowUtc": NOW, "expected": expected,
        "input": {
            "kind": "aws_api_call", "principalArn": principal, "action": action,
            "resource": "*", "context": context, "isRcpCheck": rcp
        }
    }))
    .unwrap()
}

fn assert_vectors(bundle: &PolicyBundle, label: &str, vectors: Vec<poly_ir::ConformanceVector>) {
    let n = vectors.len();
    let suite = ConformanceSuite {
        schema_version: "conformance.v1".to_owned(),
        control: label.to_owned(),
        vectors,
    };
    let report = evaluate_suite(bundle, &suite);
    assert!(report.all_passed(), "{label}:\n{}", report.failure_report());
    assert_eq!(report.passed, n, "{label}");
}

fn has_diag(out: &CompileOutput, code: DiagnosticCode, needle: &str) -> bool {
    out.diagnostics
        .iter()
        .any(|d| d.code == code && d.message.contains(needle))
}

#[test]
fn v02_controls_compile_cleanly_against_real_schema_pack() {
    for (control, intent) in v02_controls() {
        let bundle = compile_v02(control, intent);
        for doc in bundle.aws.scps.iter().chain(&bundle.aws.rcps) {
            assert_eq!(doc.byte_len, doc.document_json.len(), "{control}");
            assert!(doc.byte_len <= 5120, "{control}: {} bytes", doc.byte_len);
        }
        for s in scp_statements(&bundle) {
            if s["Effect"] == "Deny" {
                assert!(
                    s["Condition"]["ArnNotLike"]["aws:PrincipalArn"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(BREAK_GLASS)),
                    "{control}: {s} lacks break-glass exclusion"
                );
            }
        }
        for s in rcp_statements(&bundle) {
            assert_eq!(s["Principal"], "*", "{control}: {s}");
            assert_eq!(s["Effect"], "Deny", "{control}: {s}");
            assert!(s["Condition"].get("ArnNotLike").is_none(), "{control}: {s}");
        }
    }
}

#[test]
fn all_v02_aws_conformance_vectors_pass_against_compiled_bundles() {
    let mut total = 0usize;
    for (control, intent) in v02_controls() {
        let bundle = compile_v02(control, intent);
        let mut suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
        suite.vectors.retain(|v| v.cloud == Cloud::Aws);
        assert!(!suite.vectors.is_empty(), "{control}: no AWS vectors");
        let report = evaluate_suite(&bundle, &suite);
        assert!(
            report.all_passed(),
            "{control}:\n{}",
            report.failure_report()
        );
        assert_eq!(report.passed, suite.vectors.len(), "{control}");
        total += report.passed;
    }
    assert_eq!(
        total, 34,
        "expected all 34 v0.2 AWS vectors to be simulated"
    );
}

#[test]
fn require_tls_lowers_secure_transport_min_version_and_rcp() {
    let (control, intent) = &v02_controls()[0];
    let bundle = compile_v02(control, intent.clone());
    let scps = scp_statements(&bundle);
    let main = stmt(&scps, "RequireTlsInTransit");
    assert_eq!(main["Action"], json!(["s3:*"]));
    assert_eq!(main["Resource"], "*");
    assert_eq!(
        main["Condition"]["Bool"],
        json!({"aws:SecureTransport": "false"})
    );
    let min = stmt(&scps, "RequireS3MinTlsVersion");
    assert_eq!(min["Action"], json!(["s3:*"]));
    assert_eq!(
        min["Condition"]["NumericLessThan"],
        json!({"s3:TlsVersion": "1.2"})
    );
    // Sandbox OU waiver expands both SCP statements into `*AfterWaiver` pairs.
    let ids: Vec<&str> = scps.iter().filter_map(|s| s["Sid"].as_str()).collect();
    assert!(ids.contains(&"RequireTlsInTransitAfterWaiver"), "{ids:?}");
    assert!(
        ids.contains(&"RequireS3MinTlsVersionAfterWaiver"),
        "{ids:?}"
    );
    let after = stmt(&scps, "RequireTlsInTransitAfterWaiver");
    assert_eq!(
        after["Condition"]["DateGreaterThan"]["aws:CurrentTime"],
        SANDBOX_WAIVER_EXPIRY
    );

    let rcps = rcp_statements(&bundle);
    assert_eq!(rcps.len(), 1);
    assert_eq!(
        rcps[0],
        json!({"Sid": "RequireTlsInTransitRcp", "Effect": "Deny", "Principal": "*",
               "Action": ["s3:*"], "Resource": "*",
               "Condition": {"Bool": {"aws:SecureTransport": "false"}}})
    );
    // Calls without `s3:TlsVersion` are unaffected by the minimum-version statement.
    assert_vectors(
        &bundle,
        "tls-no-version-key",
        vec![aws_vector(
            "allow-tls-without-version-key",
            "ou-ab12-prod0001",
            "allow",
            "arn:aws:iam::111122223333:role/AppDeployer",
            "s3:GetObject",
            json!({"aws:SecureTransport": true}),
            false,
        )],
    );
}

#[test]
fn require_tls_min_version_1_3_denies_tls_1_2() {
    let bundle = compile_v02(
        "require_tls_in_transit",
        json!({"kind": "require_tls_in_transit", "services": ["object_storage"], "minTlsVersion": "1.3"}),
    );
    let scps = scp_statements(&bundle);
    assert_eq!(
        stmt(&scps, "RequireS3MinTlsVersion")["Condition"]["NumericLessThan"],
        json!({"s3:TlsVersion": "1.3"})
    );
    assert!(bundle.aws.rcps.is_empty(), "enforceRcp defaults to false");
    let p = "arn:aws:iam::111122223333:role/AppDeployer";
    let ou = "ou-ab12-prod0001";
    assert_vectors(
        &bundle,
        "tls-1.3",
        vec![
            aws_vector(
                "deny-1-2",
                ou,
                "deny",
                p,
                "s3:PutObject",
                json!({"aws:SecureTransport": true, "s3:TlsVersion": 1.2}),
                false,
            ),
            aws_vector(
                "allow-1-3",
                ou,
                "allow",
                p,
                "s3:PutObject",
                json!({"aws:SecureTransport": true, "s3:TlsVersion": 1.3}),
                false,
            ),
            aws_vector(
                "break-glass-1-0",
                ou,
                "allow",
                "arn:aws:iam::111122223333:role/OrgBreakGlassAdmin",
                "s3:PutObject",
                json!({"aws:SecureTransport": true, "s3:TlsVersion": 1.0}),
                false,
            ),
        ],
    );
}

#[test]
fn require_tls_api_scope_denies_all_actions_and_rcp_covers_rcp_services() {
    let bundle = compile_v02(
        "require_tls_in_transit",
        json!({"kind": "require_tls_in_transit", "services": ["api", "object_storage", "database"],
               "enforceRcp": true}),
    );
    let scps = scp_statements(&bundle);
    assert_eq!(stmt(&scps, "RequireTlsInTransit")["Action"], json!(["*"]));
    let rcps = rcp_statements(&bundle);
    assert_eq!(
        stmt(&rcps, "RequireTlsInTransitRcp")["Action"],
        json!(["kms:*", "s3:*", "sts:*"])
    );
    let p = "arn:aws:iam::111122223333:role/AppDeployer";
    assert_vectors(
        &bundle,
        "tls-api",
        vec![
            aws_vector(
                "deny-ec2-plaintext",
                "ou-ab12-prod0001",
                "deny",
                p,
                "ec2:RunInstances",
                json!({"aws:SecureTransport": false}),
                false,
            ),
            aws_vector(
                "rcp-deny-kms-plaintext",
                "ou-ab12-prod0001",
                "deny",
                p,
                "kms:Decrypt",
                json!({"aws:SecureTransport": false}),
                true,
            ),
        ],
    );
}

#[test]
fn require_tls_database_only_warns_that_rcp_cannot_cover_rds() {
    let spec = v02_spec(
        "tls-db",
        json!({"kind": "require_tls_in_transit", "services": ["database"],
               "minTlsVersion": "1.2", "enforceRcp": true}),
    );
    let out = compile_default(&spec);
    let bundle = assert_clean(&out, "tls-db");
    let scps = scp_statements(&bundle);
    assert_eq!(
        stmt(&scps, "RequireTlsInTransit")["Action"],
        json!(["rds:*"])
    );
    assert!(scps.iter().all(|s| s["Sid"] != "RequireS3MinTlsVersion"));
    assert!(bundle.aws.rcps.is_empty());
    assert!(has_diag(
        &out,
        DiagnosticCode::W_PARTIAL_ENFORCEMENT,
        "RDS is not an AWS RCP-supported service"
    ));
    assert!(has_diag(
        &out,
        DiagnosticCode::W_PARTIAL_ENFORCEMENT,
        "`minTlsVersion`"
    ));
}

#[test]
fn block_public_network_lowers_igw_and_eip_actions() {
    let bundle = compile_v02(
        "block_public_network",
        json!({"kind": "block_public_network", "targets": ["compute_vm", "internet_gateway"]}),
    );
    let scps = scp_statements(&bundle);
    assert_eq!(
        stmt(&scps, "BlockPublicNetwork")["Action"],
        json!([
            "ec2:AllocateAddress",
            "ec2:AssociateAddress",
            "ec2:AttachInternetGateway",
            "ec2:CreateInternetGateway"
        ])
    );
    let igw_only = compile_v02(
        "block_public_network",
        json!({"kind": "block_public_network", "targets": ["internet_gateway"]}),
    );
    assert_eq!(
        stmt(&scp_statements(&igw_only), "BlockPublicNetwork")["Action"],
        json!(["ec2:AttachInternetGateway", "ec2:CreateInternetGateway"])
    );
}

#[test]
fn block_public_network_database_target_is_partial_or_unsupported() {
    let mixed = compile_default(&v02_spec(
        "net-mixed",
        json!({"kind": "block_public_network", "targets": ["database", "compute_vm"]}),
    ));
    let bundle = assert_clean(&mixed, "net-mixed");
    assert_eq!(
        stmt(&scp_statements(&bundle), "BlockPublicNetwork")["Action"],
        json!(["ec2:AllocateAddress", "ec2:AssociateAddress"])
    );
    assert!(has_diag(
        &mixed,
        DiagnosticCode::W_PARTIAL_ENFORCEMENT,
        "PubliclyAccessible"
    ));

    let db_only = compile_default(&v02_spec(
        "net-db",
        json!({"kind": "block_public_network", "targets": ["database"]}),
    ));
    assert!(db_only.bundle.is_none());
    assert!(
        db_only
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.is_error())
    );
}

#[test]
fn restrict_static_credentials_root_deny_merges_arn_like_with_break_glass() {
    let (control, intent) = &v02_controls()[2];
    let bundle = compile_v02(control, intent.clone());
    let scps = scp_statements(&bundle);
    let root = stmt(&scps, "DenyRootUserUsage");
    assert_eq!(root["Action"], json!(["*"]));
    assert_eq!(
        root["Condition"]["ArnLike"],
        json!({"aws:PrincipalArn": "arn:aws:iam::*:root"})
    );
    assert_eq!(
        root["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
        json!([BREAK_GLASS])
    );
    assert_eq!(
        root["Condition"]["StringNotLike"]["aws:PrincipalOrgPaths"],
        json!([format!("{ORG_ID}/r-ab12/ou-ab12-sand0002/*")])
    );
    let keys = stmt(&scps, "DenyLongLivedAccessKeys");
    assert_eq!(keys["Action"], json!(["iam:CreateAccessKey"]));

    let root_only = compile_v02(
        control,
        json!({"kind": "restrict_static_credentials", "blockRootUsage": true,
               "blockLongLivedKeys": false, "blockStorageSharedKeys": false}),
    );
    let ids: Vec<String> = scp_statements(&root_only)
        .iter()
        .filter_map(|s| s["Sid"].as_str().map(str::to_owned))
        .collect();
    assert!(
        ids.iter().all(|s| s.starts_with("DenyRootUserUsage")),
        "{ids:?}"
    );
}

#[test]
fn restrict_static_credentials_without_aws_flags_fails_closed() {
    let out = compile_default(&v02_spec(
        "shared-keys-only",
        json!({"kind": "restrict_static_credentials", "blockRootUsage": false,
               "blockLongLivedKeys": false, "blockStorageSharedKeys": true}),
    ));
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.is_error())
    );
}

#[test]
fn root_usage_deny_with_principal_waiver_fails_closed_not_panics() {
    // A principal waiver needs `ArnLike aws:PrincipalArn` on its AfterWaiver statement, which
    // the root-usage deny already constrains; the conjunction is inexpressible -> diagnostic.
    let out = compile_default(&v02_spec_with_waivers(
        "root-waiver",
        json!({"kind": "restrict_static_credentials", "blockRootUsage": true,
               "blockLongLivedKeys": false, "blockStorageSharedKeys": false}),
        json!([{"id": "wv-rotator", "principal": "arn:aws:iam::222233334444:role/Rotator",
                "owner": "secops@example.com", "reason": "rotation",
                "expiresAt": "2027-01-01T00:00:00Z"}]),
    ));
    assert!(out.bundle.is_none());
    assert!(has_diag(
        &out,
        DiagnosticCode::E_INVALID_SPEC,
        "DenyRootUserUsage"
    ));
}

#[test]
fn restrict_services_deny_list_resolves_canonical_and_native_prefixes() {
    let bundle = compile_v02(
        "restrict_services",
        json!({"kind": "restrict_services",
               "deniedServices": ["relational_database", "RDS", "Microsoft.Sql/servers", "kms"]}),
    );
    let scps = scp_statements(&bundle);
    let s = stmt(&scps, "DenyRestrictedServices");
    assert_eq!(s["Action"], json!(["kms:*", "rds:*"]));
    assert!(s.get("NotAction").is_none());
}

#[test]
fn restrict_services_allow_list_denies_everything_else() {
    let bundle = compile_v02(
        "restrict_services",
        json!({"kind": "restrict_services", "allowedServices": ["object_storage", "sts", "iam"]}),
    );
    let scps = scp_statements(&bundle);
    let s = stmt(&scps, "DenyNonAllowedServices");
    assert_eq!(s["NotAction"], json!(["iam:*", "s3:*", "sts:*"]));
    assert!(s.get("Action").is_none());
    assert_eq!(s["Resource"], "*");
    let p = "arn:aws:iam::111122223333:role/AppDeployer";
    let ou = "ou-ab12-prod0001";
    let ctx = json!({"aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-prod0001/111122223333"});
    assert_vectors(
        &bundle,
        "allow-list",
        vec![
            aws_vector(
                "deny-ec2",
                ou,
                "deny",
                p,
                "ec2:RunInstances",
                ctx.clone(),
                false,
            ),
            aws_vector(
                "deny-rds",
                ou,
                "deny",
                p,
                "rds:CreateDBInstance",
                ctx.clone(),
                false,
            ),
            aws_vector(
                "allow-s3",
                ou,
                "allow",
                p,
                "s3:GetObject",
                ctx.clone(),
                false,
            ),
            aws_vector(
                "allow-sts",
                ou,
                "allow",
                p,
                "sts:AssumeRole",
                ctx.clone(),
                false,
            ),
            aws_vector(
                "break-glass-ec2",
                ou,
                "allow",
                "arn:aws:iam::111122223333:role/OrgBreakGlassAdmin",
                "ec2:RunInstances",
                ctx,
                false,
            ),
        ],
    );
}

#[test]
fn restrict_services_unknown_prefix_fails_closed_with_schema_drift() {
    let out = compile_default(&v02_spec(
        "unknown-svc",
        json!({"kind": "restrict_services", "deniedServices": ["rds", "quantumdb"]}),
    ));
    assert!(out.bundle.is_none());
    let d = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
        .unwrap_or_else(|| panic!("{:#?}", out.diagnostics));
    assert!(d.is_error());
    assert!(d.message.contains("quantumdb"), "{}", d.message);
    assert!(
        d.message.contains("Service Authorization Reference"),
        "{}",
        d.message
    );
    assert_eq!(out.lockfile, Lockfile::default());
}

#[test]
fn restrict_services_with_no_aws_identifiers_is_invalid_spec() {
    let out = compile_default(&v02_spec(
        "azure-only-names",
        json!({"kind": "restrict_services",
               "allowedServices": ["Microsoft.Sql/servers", "sqladmin.googleapis.com"]}),
    ));
    assert!(out.bundle.is_none());
    assert!(has_diag(
        &out,
        DiagnosticCode::E_INVALID_SPEC,
        "resolves to no AWS IAM service prefixes"
    ));
}

#[test]
fn enforce_data_perimeter_defaults_to_org_aws_org_id_and_all_rcp_services() {
    let (control, intent) = &v02_controls()[4];
    let bundle = compile_v02(control, intent.clone());
    assert!(bundle.aws.scps.is_empty(), "data perimeter is RCP-only");
    let rcps = rcp_statements(&bundle);
    assert_eq!(rcps.len(), 2);
    assert_eq!(
        stmt(&rcps, "EnforceDataPerimeterOrgIdentity"),
        &json!({"Sid": "EnforceDataPerimeterOrgIdentity", "Effect": "Deny", "Principal": "*",
        "Action": ["kms:*", "s3:*", "sts:AssumeRole"], "Resource": "*",
        "Condition": {
            "BoolIfExists": {"aws:PrincipalIsAWSService": "false"},
            "StringNotEqualsIfExists": {"aws:PrincipalOrgID": ORG_ID}
        }})
    );
    assert_eq!(
        stmt(&rcps, "EnforceDataPerimeterSecureTransport")["Condition"],
        json!({"Bool": {"aws:SecureTransport": "false"}})
    );
    // Attached at the root target as an RCP.
    assert!(
        bundle
            .aws
            .rcps
            .iter()
            .all(|d| d.policy_type == AwsPolicyType::ResourceControlPolicy)
    );
    assert!(
        bundle
            .aws
            .attachments
            .iter()
            .any(|a| a.target_id == "r-ab12"
                && a.policy_type == AwsPolicyType::ResourceControlPolicy)
    );
}

#[test]
fn enforce_data_perimeter_explicit_orgs_services_and_no_transport() {
    let bundle = compile_v02(
        "enforce_data_perimeter",
        json!({"kind": "enforce_data_perimeter",
               "allowedOrgIds": ["o-partner9999", ORG_ID], "services": ["object_storage"],
               "requireSecureTransport": false}),
    );
    let rcps = rcp_statements(&bundle);
    assert_eq!(rcps.len(), 1);
    let s = stmt(&rcps, "EnforceDataPerimeterOrgIdentity");
    assert_eq!(s["Action"], json!(["s3:*"]));
    assert_eq!(
        s["Condition"]["StringNotEqualsIfExists"]["aws:PrincipalOrgID"],
        json!([ORG_ID, "o-partner9999"])
    );
    let p = "arn:aws:iam::999988887777:role/Partner";
    assert_vectors(
        &bundle,
        "perimeter-partner",
        vec![
            aws_vector(
                "partner-allowed",
                "ou-ab12-prod0001",
                "allow",
                p,
                "s3:GetObject",
                json!({"aws:PrincipalOrgID": "o-partner9999", "aws:PrincipalIsAWSService": false}),
                true,
            ),
            aws_vector(
                "external-denied",
                "ou-ab12-prod0001",
                "deny",
                p,
                "s3:GetObject",
                json!({"aws:PrincipalOrgID": "o-evil0000", "aws:PrincipalIsAWSService": false}),
                true,
            ),
            aws_vector(
                "kms-not-in-perimeter",
                "ou-ab12-prod0001",
                "allow",
                p,
                "kms:Decrypt",
                json!({"aws:PrincipalOrgID": "o-evil0000", "aws:PrincipalIsAWSService": false}),
                true,
            ),
            aws_vector(
                "plaintext-not-enforced",
                "ou-ab12-prod0001",
                "allow",
                p,
                "s3:GetObject",
                json!({"aws:PrincipalOrgID": ORG_ID, "aws:SecureTransport": false}),
                true,
            ),
        ],
    );
}

#[test]
fn enforce_data_perimeter_non_rcp_service_fails_closed_with_schema_drift() {
    let out = compile_default(&v02_spec(
        "perimeter-rds",
        json!({"kind": "enforce_data_perimeter", "services": ["rds"]}),
    ));
    assert!(out.bundle.is_none());
    assert!(has_diag(
        &out,
        DiagnosticCode::E_SCHEMA_DRIFT,
        "RCP-supported"
    ));
}

// ---------------------------------------------------------------------------
// v0.3.0 blockers: STS federation, home-org union, EC2 multi-resource scoping
// ---------------------------------------------------------------------------

/// Ad-hoc AWS vector against `r-ab12 / ou-ab12-prod0001` on an explicit `resource` ARN.
fn aws_vector_on(
    id: &str,
    expected: &str,
    action: &str,
    resource: &str,
    context: Value,
    rcp: bool,
) -> poly_ir::ConformanceVector {
    serde_json::from_value(json!({
        "id": id, "description": id, "cloud": "aws",
        "targetPath": ["r-ab12", "ou-ab12-prod0001"], "nowUtc": NOW, "expected": expected,
        "input": {
            "kind": "aws_api_call",
            "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
            "action": action, "resource": resource, "context": context, "isRcpCheck": rcp
        }
    }))
    .unwrap()
}

fn all_actions(stmts: &[Value]) -> Vec<String> {
    stmts
        .iter()
        .flat_map(|s| s["Action"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_str().map(str::to_owned))
        .collect()
}

#[test]
fn enforce_data_perimeter_never_emits_sts_wildcard_and_spares_federation() {
    let default = compile_v02(
        "enforce_data_perimeter",
        json!({"kind": "enforce_data_perimeter"}),
    );
    let explicit_sts = compile_v02(
        "enforce_data_perimeter",
        json!({"kind": "enforce_data_perimeter", "services": ["sts", "s3"]}),
    );
    for bundle in [&default, &explicit_sts] {
        let rcps = rcp_statements(bundle);
        let actions = all_actions(&rcps);
        assert!(!actions.iter().any(|a| a == "sts:*"), "{actions:?}");
        assert!(actions.iter().any(|a| a == "sts:AssumeRole"), "{actions:?}");
        assert!(
            !actions
                .iter()
                .any(|a| a.starts_with("sts:") && a != "sts:AssumeRole"),
            "{actions:?}"
        );
        let unauthenticated =
            json!({"aws:PrincipalIsAWSService": false, "aws:SecureTransport": true});
        assert_vectors(
            bundle,
            "perimeter-sts",
            vec![
                aws_vector_on(
                    "oidc-web-identity-allowed",
                    "allow",
                    "sts:AssumeRoleWithWebIdentity",
                    "arn:aws:iam::111122223333:role/GitHubActionsDeploy",
                    unauthenticated.clone(),
                    true,
                ),
                aws_vector_on(
                    "saml-federation-allowed",
                    "allow",
                    "sts:AssumeRoleWithSAML",
                    "arn:aws:iam::111122223333:role/AWSReservedSSO_Admin",
                    unauthenticated,
                    true,
                ),
                aws_vector_on(
                    "external-assume-role-denied",
                    "deny",
                    "sts:AssumeRole",
                    "arn:aws:iam::111122223333:role/CrossAccountAdmin",
                    json!({"aws:PrincipalOrgID": "o-external999",
                           "aws:PrincipalIsAWSService": false, "aws:SecureTransport": true}),
                    true,
                ),
                aws_vector_on(
                    "same-org-assume-role-allowed",
                    "allow",
                    "sts:AssumeRole",
                    "arn:aws:iam::111122223333:role/CrossAccountAdmin",
                    json!({"aws:PrincipalOrgID": ORG_ID,
                           "aws:PrincipalIsAWSService": false, "aws:SecureTransport": true}),
                    true,
                ),
            ],
        );
    }
}

#[test]
fn enforce_data_perimeter_always_unions_home_org_into_allowed_org_ids() {
    let bundle = compile_v02(
        "enforce_data_perimeter",
        json!({"kind": "enforce_data_perimeter",
               "allowedOrgIds": ["o-partner9999"], "services": ["object_storage"]}),
    );
    let rcps = rcp_statements(&bundle);
    assert_eq!(
        stmt(&rcps, "EnforceDataPerimeterOrgIdentity")["Condition"]["StringNotEqualsIfExists"]["aws:PrincipalOrgID"],
        json!([ORG_ID, "o-partner9999"])
    );
    let ctx = |org: &str| json!({"aws:PrincipalOrgID": org, "aws:PrincipalIsAWSService": false});
    assert_vectors(
        &bundle,
        "perimeter-home-org",
        vec![
            aws_vector_on(
                "home-org-allowed",
                "allow",
                "s3:GetObject",
                "*",
                ctx(ORG_ID),
                true,
            ),
            aws_vector_on(
                "partner-allowed",
                "allow",
                "s3:GetObject",
                "*",
                ctx("o-partner9999"),
                true,
            ),
            aws_vector_on(
                "external-denied",
                "deny",
                "s3:GetObject",
                "*",
                ctx("o-evil0000"),
                true,
            ),
        ],
    );
}

const EC2_INSTANCE_ARN: &str = "arn:aws:ec2:us-east-1:111122223333:instance/*";
const EC2_VOLUME_ARN: &str = "arn:aws:ec2:us-east-1:111122223333:volume/*";
/// Resources `ec2:RunInstances` also authorizes that never carry request tags / `ec2:Encrypted`.
const EC2_LAUNCH_SIDE_RESOURCES: [&str; 4] = [
    "arn:aws:ec2:us-east-1:111122223333:subnet/subnet-12345",
    "arn:aws:ec2:us-east-1:111122223333:security-group/sg-12345",
    "arn:aws:ec2:us-east-1::image/ami-12345",
    "arn:aws:ec2:us-east-1:111122223333:network-interface/*",
];

#[test]
fn require_tags_scopes_run_instances_to_instance_and_volume_resources() {
    let bundle = assert_clean(
        &compile_default(&aws_only(golden_spec(
            "03-require-tags-on-create",
            "spec.json",
        ))),
        "03",
    );
    let scps = scp_statements(&bundle);
    for s in &scps {
        let acts = s["Action"].as_array().unwrap();
        if acts.contains(&json!("ec2:RunInstances")) {
            assert_eq!(
                s["Resource"],
                json!(["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:volume/*"]),
                "{s}"
            );
        }
    }
    let ec2 = stmt(&scps, "RequireTagOwnerOnEc2Create");
    assert_eq!(
        ec2["Action"],
        json!(["ec2:CreateVolume", "ec2:RunInstances"])
    );
    assert_eq!(
        ec2["Condition"]["Null"],
        json!({"aws:RequestTag/owner": "true"})
    );
    let other = stmt(&scps, "RequireTagOwnerOnCreate");
    assert_eq!(other["Action"], json!(["s3:CreateBucket"]));
    assert_eq!(other["Resource"], "*");

    let mut vectors = vec![
        aws_vector_on(
            "untagged-instance-denied",
            "deny",
            "ec2:RunInstances",
            EC2_INSTANCE_ARN,
            json!({}),
            false,
        ),
        aws_vector_on(
            "untagged-volume-denied",
            "deny",
            "ec2:RunInstances",
            EC2_VOLUME_ARN,
            json!({}),
            false,
        ),
        aws_vector_on(
            "tagged-instance-allowed",
            "allow",
            "ec2:RunInstances",
            EC2_INSTANCE_ARN,
            json!({"aws:RequestTag/owner": "team", "aws:RequestTag/env": "prod"}),
            false,
        ),
        aws_vector_on(
            "untagged-bucket-denied",
            "deny",
            "s3:CreateBucket",
            "arn:aws:s3:::b",
            json!({}),
            false,
        ),
    ];
    for (i, arn) in EC2_LAUNCH_SIDE_RESOURCES.iter().enumerate() {
        vectors.push(aws_vector_on(
            &format!("launch-side-resource-{i}-allowed"),
            "allow",
            "ec2:RunInstances",
            arn,
            json!({}),
            false,
        ));
    }
    assert_vectors(&bundle, "tags-ec2-scoping", vectors);
}

#[test]
fn require_cmk_scopes_ebs_encryption_to_volumes_with_bool() {
    let bundle = assert_clean(
        &compile_default(&aws_only(golden_spec(
            "04-require-cmk-encryption",
            "spec.json",
        ))),
        "04",
    );
    let scps = scp_statements(&bundle);
    let ebs = stmt(&scps, "RequireEbsEncryption");
    assert_eq!(
        ebs["Action"],
        json!(["ec2:CreateVolume", "ec2:RunInstances"])
    );
    assert_eq!(ebs["Resource"], "arn:aws:ec2:*:*:volume/*");
    assert_eq!(ebs["Condition"]["Bool"], json!({"ec2:Encrypted": "false"}));
    assert!(ebs["Condition"].get("BoolIfExists").is_none(), "{ebs}");
    for s in &scps {
        let acts = s["Action"].as_array().unwrap();
        if acts.contains(&json!("ec2:RunInstances")) {
            assert_ne!(s["Resource"], "*", "{s}");
        }
    }

    let mut vectors = vec![
        aws_vector_on(
            "unencrypted-launch-volume-denied",
            "deny",
            "ec2:RunInstances",
            EC2_VOLUME_ARN,
            json!({"ec2:Encrypted": false}),
            false,
        ),
        aws_vector_on(
            "encrypted-launch-volume-allowed",
            "allow",
            "ec2:RunInstances",
            EC2_VOLUME_ARN,
            json!({"ec2:Encrypted": true}),
            false,
        ),
        aws_vector_on(
            "launch-instance-allowed",
            "allow",
            "ec2:RunInstances",
            EC2_INSTANCE_ARN,
            json!({}),
            false,
        ),
    ];
    for (i, arn) in EC2_LAUNCH_SIDE_RESOURCES.iter().enumerate() {
        vectors.push(aws_vector_on(
            &format!("launch-side-resource-{i}-allowed"),
            "allow",
            "ec2:RunInstances",
            arn,
            json!({}),
            false,
        ));
    }
    assert_vectors(&bundle, "cmk-ec2-scoping", vectors);
}

// ---------------------------------------------------------------------------
// v0.4-03: break-glass role protection, S3 grant headers, waiver honesty, balanced packing
// ---------------------------------------------------------------------------

/// Ad-hoc AWS SCP vector with an explicit `resource` ARN.
fn aws_resource_vector(
    id: &str,
    ou: &str,
    expected: &str,
    principal: &str,
    action: &str,
    resource: &str,
) -> poly_ir::ConformanceVector {
    serde_json::from_value(json!({
        "id": id, "description": id, "cloud": "aws",
        "targetPath": ["r-ab12", ou], "nowUtc": NOW, "expected": expected,
        "input": {
            "kind": "aws_api_call", "principalArn": principal, "action": action,
            "resource": resource, "context": {}, "isRcpCheck": false
        }
    }))
    .unwrap()
}

fn statements_with_sid(bundle: &PolicyBundle, sid: &str) -> Vec<(String, Value)> {
    bundle
        .aws
        .scps
        .iter()
        .flat_map(|d| {
            parse_statements(&d.document_json)
                .into_iter()
                .map(move |s| (d.logical_id.clone(), s))
        })
        .filter(|(_, s)| s["Sid"] == sid)
        .collect()
}

#[test]
fn protect_break_glass_roles_is_opt_in_and_zero_churn_by_default() {
    let spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    assert!(!spec.org.break_glass.protect_aws_role_creation);
    let bundle = assert_clean(&compile_default(&spec), "default");
    assert!(statements_with_sid(&bundle, "ProtectBreakGlassRoles").is_empty());
    assert!(!scp_statements(&bundle).iter().any(|s| {
        s["Action"]
            .as_array()
            .is_some_and(|a| a.contains(&json!("iam:CreateRole")))
    }));
    // The serialized spec omits the flag when false (no golden churn).
    let raw = serde_json::to_value(&spec.org.break_glass).unwrap();
    assert!(raw.get("protectAwsRoleCreation").is_none(), "{raw}");
}

#[test]
fn protect_break_glass_roles_denies_non_break_glass_role_mutation_on_top_most_targets() {
    let mut spec = escape_hatch_spec(vec![("base", vec![sized_statement("Base", 2)])]);
    spec.org.break_glass.protect_aws_role_creation = true;
    let bundle = assert_clean(&compile_default(&spec), "protect");

    // Only the top-most compiled scope (`prod`) gets the guard; SCPs inherit below it.
    let found = statements_with_sid(&bundle, "ProtectBreakGlassRoles");
    assert_eq!(found.len(), 1, "{found:#?}");
    let (slot, stmt) = &found[0];
    assert!(slot.starts_with("aws_scp_ou_ab12_prod0001_slot_"), "{slot}");
    assert_eq!(stmt["Effect"], "Deny");
    assert_eq!(stmt["Resource"], json!([BREAK_GLASS]));
    assert_eq!(
        stmt["Condition"],
        json!({"ArnNotLike": {"aws:PrincipalArn": [BREAK_GLASS]}})
    );
    let actions: BTreeSet<&str> = stmt["Action"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for action in [
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:PutRolePolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:DeleteRole",
        "iam:DeleteRolePolicy",
        "iam:DetachRolePolicy",
    ] {
        assert!(actions.contains(action), "missing {action}");
        schema_pack().validate_aws_action(action, false).unwrap();
    }

    let ou = "ou-ab12-prod0001";
    let dev = "arn:aws:iam::111122223333:role/Developer";
    let admin = "arn:aws:iam::111122223333:role/OrgBreakGlassAdmin";
    let lookalike = "arn:aws:iam::111122223333:role/OrgBreakGlassEvil";
    assert_vectors(
        &bundle,
        "protect_break_glass_roles",
        vec![
            aws_resource_vector(
                "dev-mints-lookalike",
                ou,
                "deny",
                dev,
                "iam:CreateRole",
                lookalike,
            ),
            aws_resource_vector(
                "dev-attaches-to-bg",
                ou,
                "deny",
                dev,
                "iam:AttachRolePolicy",
                admin,
            ),
            aws_resource_vector(
                "dev-edits-trust",
                ou,
                "deny",
                dev,
                "iam:UpdateAssumeRolePolicy",
                admin,
            ),
            aws_resource_vector(
                "dev-creates-app-role",
                ou,
                "allow",
                dev,
                "iam:CreateRole",
                "arn:aws:iam::111122223333:role/AppRole",
            ),
            aws_resource_vector(
                "bg-rotates-bg",
                ou,
                "allow",
                admin,
                "iam:PutRolePolicy",
                admin,
            ),
        ],
    );
}

#[test]
fn s3_grant_headers_are_denied_one_header_per_statement() {
    let bundle = assert_clean(
        &compile_default(&aws_only(golden_spec(
            "02-block-public-storage",
            "spec.json",
        ))),
        "02",
    );
    let pack = schema_pack();
    let headers = [
        (
            "DenyS3PublicGrantFullControl",
            "s3:x-amz-grant-full-control",
        ),
        ("DenyS3PublicGrantRead", "s3:x-amz-grant-read"),
        ("DenyS3PublicGrantReadAcp", "s3:x-amz-grant-read-acp"),
        ("DenyS3PublicGrantWrite", "s3:x-amz-grant-write"),
        ("DenyS3PublicGrantWriteAcp", "s3:x-amz-grant-write-acp"),
    ];
    let stmts = scp_statements(&bundle);
    for (sid, key) in headers {
        pack.validate_aws_condition_key(key, false).unwrap();
        let s = stmt(&stmts, sid);
        assert_eq!(s["Effect"], "Deny");
        assert_eq!(
            s["Action"],
            json!(["s3:PutBucketAcl", "s3:PutObject", "s3:PutObjectAcl"])
        );
        // No AND-trap: exactly one grant header per statement.
        let like = s["Condition"]["StringLike"].as_object().unwrap();
        let grant_keys: Vec<&String> = like.keys().filter(|k| k.contains("x-amz-grant")).collect();
        assert_eq!(grant_keys, vec![key], "{sid}");
        assert_eq!(like[key], json!(["*AllUsers*", "*AuthenticatedUsers*"]));
        assert_eq!(
            s["Condition"]["ArnNotLike"]["aws:PrincipalArn"],
            json!([BREAK_GLASS])
        );
    }

    let ou = "ou-ab12-prod0001";
    let dev = "arn:aws:iam::111122223333:role/AppDeployer";
    let all_users = "uri=\"http://acs.amazonaws.com/groups/global/AllUsers\"";
    let mut vectors = Vec::new();
    for (_, key) in headers {
        let short = key.trim_start_matches("s3:");
        vectors.push(aws_vector(
            &format!("deny-only-{short}"),
            ou,
            "deny",
            dev,
            "s3:PutObjectAcl",
            json!({ key: all_users }),
            false,
        ));
    }
    vectors.extend([
        aws_vector(
            "deny-authenticated-users-read-on-put-object",
            ou,
            "deny",
            dev,
            "s3:PutObject",
            json!({"s3:x-amz-grant-read":
                "uri=\"http://acs.amazonaws.com/groups/global/AuthenticatedUsers\""}),
            false,
        ),
        aws_vector(
            "allow-private-canonical-grant",
            ou,
            "allow",
            dev,
            "s3:PutBucketAcl",
            json!({"s3:x-amz-grant-read": "id=\"79a59df900b949e55d96a1e698fbaced\""}),
            false,
        ),
        aws_vector(
            "break-glass-public-grant",
            ou,
            "allow",
            "arn:aws:iam::111122223333:role/OrgBreakGlassAdmin",
            "s3:PutBucketAcl",
            json!({"s3:x-amz-grant-read": all_users}),
            false,
        ),
    ]);
    assert_vectors(&bundle, "s3_grant_headers", vectors);
}

fn waiver_warnings(out: &CompileOutput) -> Vec<&poly_ir::Diagnostic> {
    out.diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE)
        .collect()
}

#[test]
fn rcp_waivers_warn_not_enforceable_once_per_policy_and_waiver() {
    // Golden 02: the sandbox scope waiver relaxes the SCPs but never the org-perimeter RCP.
    let out = compile_default(&aws_only(golden_spec(
        "02-block-public-storage",
        "spec.json",
    )));
    assert_clean(&out, "02");
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    let w = warnings[0];
    assert_eq!(w.cloud, Some(Cloud::Aws));
    assert_eq!(w.scope.as_deref(), Some("sandbox"));
    assert!(
        w.message.contains("wv-sandbox-demo") && w.message.contains("EnforceS3OrgPerimeter"),
        "{}",
        w.message
    );

    // Principal waiver on an RCP-only policy bound to two scopes: still exactly one warning.
    let mut spec = escape_hatch_spec(vec![]);
    spec.policies.push(
        serde_json::from_value(json!({
            "id": "rcp-tls", "scopes": ["root", "prod"], "clouds": ["aws"],
            "escapeHatches": {"aws": {"kind": "aws_rcp", "statements": [{
                "Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*",
                "Action": ["s3:*"], "Resource": "*",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}}
            }]}},
            "waivers": [{
                "id": "wv-legacy", "principal": "arn:aws:iam::111122223333:role/Legacy",
                "owner": "sec@example.com", "reason": "legacy client",
                "expiresAt": "2027-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    );
    let out = compile_default(&spec);
    assert_clean(&out, "rcp principal waiver");
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert!(warnings[0].message.contains("DenyInsecureTransport"));
    assert_eq!(warnings[0].policy_id.as_deref(), Some("rcp-tls"));
}

#[test]
fn scp_only_waivers_and_scopes_without_aws_targets() {
    // SCP-only policy with an OU waiver: fully enforceable, no warning.
    let out = compile_default(&aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    )));
    assert_clean(&out, "05");
    assert!(waiver_warnings(&out).is_empty(), "{:#?}", out.diagnostics);

    // A waived scope that binds no AWS targets has nothing to exempt on AWS.
    let mut spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    spec.org.scopes.insert(
        "gcp-lab".to_owned(),
        serde_json::from_value(json!({
            "parent": "root",
            "targets": {"gcp": [{"kind": "folder", "id": "folders/555"}]}
        }))
        .unwrap(),
    );
    spec.policies[0].waivers = vec![
        serde_json::from_value(json!({
            "id": "wv-gcp-lab", "scope": "gcp-lab", "owner": "sec@example.com",
            "reason": "lab", "expiresAt": "2027-01-01T00:00:00Z"
        }))
        .unwrap(),
    ];
    let out = compile_default(&spec);
    assert_clean(&out, "gcp-only scope waiver");
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert!(
        warnings[0].message.contains("binds no AWS targets"),
        "{}",
        warnings[0].message
    );
}

fn utilization_pct(bundle: &PolicyBundle) -> Vec<usize> {
    bundle
        .aws
        .scps
        .iter()
        .map(|d| d.byte_len * 100 / 5120)
        .collect()
}

#[test]
fn balanced_packing_spreads_a_near_full_slot_evenly() {
    const TARGET: &str = "ou-ab12-prod0001";
    let stmts: Vec<Value> = (1..=4)
        .map(|i| sized_statement(&format!("Base{i}"), 30))
        .collect();
    let spec = escape_hatch_spec(vec![("base", stmts)]);

    // Default sticky FFD fills one near-full slot.
    let ffd = compile_default(&spec);
    let ffd_bundle = assert_clean(&ffd, "ffd");
    assert_eq!(ffd_bundle.aws.scps.len(), 1);
    assert!(
        utilization_pct(&ffd_bundle)[0] >= 85,
        "{:?}",
        utilization_pct(&ffd_bundle)
    );

    let balance = CompileOptions {
        balance_aws_scps: true,
        ..CompileOptions::default()
    };
    let bal = compile_with(&spec, &Lockfile::default(), &balance);
    let bal_bundle = assert_clean(&bal, "balanced");
    assert_eq!(bal_bundle.aws.scps.len(), 2);
    let pcts = utilization_pct(&bal_bundle);
    assert!(pcts.iter().all(|&p| p <= 80), "{pcts:?}");
    let spread = pcts.iter().max().unwrap() - pcts.iter().min().unwrap();
    assert!(spread <= 5, "slots should be near-even: {pcts:?}");
    let sids: BTreeSet<String> = slot_of(&bal.lockfile, TARGET).into_keys().collect();
    assert_eq!(sids.len(), 4, "every statement placed exactly once");

    // Deterministic + lockfile-stable: recompiling with the balanced lockfile is a no-op,
    // with or without `--balance`.
    let again = compile_with(&spec, &bal.lockfile, &balance);
    assert_eq!(again.bundle, bal.bundle);
    assert_eq!(again.lockfile, bal.lockfile);
    let sticky = compile_with(&spec, &bal.lockfile, &CompileOptions::default());
    assert_eq!(sticky.bundle, bal.bundle);
    assert_eq!(sticky.lockfile, bal.lockfile);

    // A balanced FFD lockfile is re-spread when its slots exceed the target.
    let rebalanced = compile_with(&spec, &ffd.lockfile, &balance);
    assert_eq!(rebalanced.bundle, bal.bundle);
}

#[test]
fn balanced_packing_keeps_small_bundles_and_respects_max_slots() {
    // Already-healthy bundles are unchanged by `--balance`.
    let spec = aws_only(golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    let balance = CompileOptions {
        balance_aws_scps: true,
        ..CompileOptions::default()
    };
    assert_eq!(
        compile_with(&spec, &Lockfile::default(), &balance).bundle,
        compile_default(&spec).bundle
    );

    // When FFD already needs every allowed slot, balancing evens them out within the cap.
    let stmts: Vec<Value> = (1..=6)
        .map(|i| sized_statement(&format!("Base{i}"), 30))
        .collect();
    let spec = escape_hatch_spec(vec![("base", stmts)]);
    let capped = CompileOptions {
        balance_aws_scps: true,
        max_scps_per_target: Some(2),
        ..CompileOptions::default()
    };
    let bundle = assert_clean(
        &compile_with(&spec, &Lockfile::default(), &capped),
        "capped",
    );
    assert_eq!(bundle.aws.scps.len(), 2);
    let pcts = utilization_pct(&bundle);
    assert!(pcts.iter().all(|&p| p <= 80), "{pcts:?}");
    assert_eq!(bundle.aws.scps[0].statement_ids.len(), 3);
    assert_eq!(bundle.aws.scps[1].statement_ids.len(), 3);
}

// ---------------------------------------------------------------------------
// v0.7 preventive controls: protect_kms_keys, require_imdsv2, harden_compute_runtime
// ---------------------------------------------------------------------------

/// `(control slug, intent)` specs that exercise every AWS vector in the v0.7 suites.
fn v07_controls() -> Vec<(&'static str, Value)> {
    vec![
        (
            "protect_kms_keys",
            json!({"kind": "protect_kms_keys", "protectKeyPolicy": true}),
        ),
        (
            "require_imdsv2",
            json!({"kind": "require_imdsv2", "maxHopLimit": 2}),
        ),
        (
            "harden_compute_runtime",
            json!({"kind": "harden_compute_runtime"}),
        ),
    ]
}

fn sids(bundle: &PolicyBundle) -> Vec<String> {
    scp_statements(bundle)
        .iter()
        .filter_map(|s| s["Sid"].as_str().map(str::to_owned))
        .collect()
}

fn assert_compile_error(spec: &PolicySpec, code: DiagnosticCode, needle: &str) {
    let out = compile_default(spec);
    assert!(out.bundle.is_none(), "{needle}: must fail closed");
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == code && d.is_error() && d.message.contains(needle)),
        "{needle}: expected {code:?}: {:#?}",
        out.diagnostics
    );
}

#[test]
fn v07_controls_compile_cleanly_with_break_glass_and_waiver_exclusions() {
    for (control, intent) in v07_controls() {
        let bundle = compile_v02(control, intent);
        assert!(bundle.aws.rcps.is_empty(), "{control}: SCP-only control");
        let stmts = scp_statements(&bundle);
        assert!(!stmts.is_empty(), "{control}");
        for s in &stmts {
            assert_eq!(s["Effect"], "Deny", "{control}: {s}");
            assert!(
                s["Condition"]["ArnNotLike"]["aws:PrincipalArn"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(BREAK_GLASS)),
                "{control}: {s} lacks break-glass exclusion"
            );
        }
        // Every main statement has a sandbox-waiver `AfterWaiver` twin.
        let ids = sids(&bundle);
        for id in ids.iter().filter(|s| !s.contains("AfterWaiver")) {
            assert!(
                ids.iter()
                    .any(|other| other.starts_with(id.as_str()) && other.contains("AfterWaiver")),
                "{control}: `{id}` has no AfterWaiver statement in {ids:?}"
            );
        }
    }
}

#[test]
fn all_v07_aws_conformance_vectors_pass_against_compiled_bundles() {
    let mut total = 0usize;
    for (control, intent) in v07_controls() {
        let bundle = compile_v02(control, intent);
        let mut suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
        suite.vectors.retain(|v| v.cloud == Cloud::Aws);
        assert!(!suite.vectors.is_empty(), "{control}: no AWS vectors");
        let report = evaluate_suite(&bundle, &suite);
        assert!(
            report.all_passed(),
            "{control}:\n{}",
            report.failure_report()
        );
        assert_eq!(report.passed, suite.vectors.len(), "{control}");
        total += report.passed;
    }
    assert_eq!(
        total, 34,
        "expected all 34 v0.7 AWS vectors to be simulated"
    );
}

#[test]
fn v07_controls_compile_together_in_one_spec() {
    let mut spec = v02_spec("placeholder", json!({"kind": "protect_kms_keys"}));
    let template = spec.policies[0].clone();
    spec.policies = v07_controls()
        .into_iter()
        .map(|(control, intent)| {
            let mut p = template.clone();
            p.id = control.replace('_', "-");
            p.intent = Some(serde_json::from_value(intent).unwrap());
            p
        })
        .collect();
    let out = compile_default(&spec);
    let bundle = assert_clean(&out, "v07 combined");
    // Unconditional `Resource: "*"` denies with identical exclusions coalesce across policies,
    // so assert on the denied action set rather than on Sids.
    let actions: BTreeSet<String> = scp_statements(&bundle)
        .iter()
        .flat_map(|s| s["Action"].as_array().cloned().unwrap_or_default())
        .filter_map(|a| a.as_str().map(str::to_owned))
        .collect();
    for action in [
        "kms:ScheduleKeyDeletion",
        "kms:DeleteImportedKeyMaterial",
        "kms:DisableKey",
        "kms:DisableKeyRotation",
        "kms:PutKeyPolicy",
        "ec2:RunInstances",
        "ec2:ModifyInstanceMetadataDefaults",
        "ec2:ModifyInstanceMetadataOptions",
        "ec2:CreateDefaultVpc",
        "ec2:DisableSnapshotBlockPublicAccess",
        "ec2:DisableEbsEncryptionByDefault",
    ] {
        assert!(actions.contains(action), "missing {action} in {actions:?}");
    }
    for sid in ["DenyImdsHopLimitExceeded", "DenyImdsHopLimitRaised"] {
        assert!(sids(&bundle).iter().any(|s| s == sid), "missing {sid}");
    }
    for (control, _) in v07_controls() {
        let mut suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
        suite.vectors.retain(|v| v.cloud == Cloud::Aws);
        let report = evaluate_suite(&bundle, &suite);
        assert!(
            report.all_passed(),
            "{control}:\n{}",
            report.failure_report()
        );
    }
}

#[test]
fn protect_kms_keys_denies_destruction_and_optionally_key_policy() {
    let bundle = compile_v02(
        "protect_kms_keys",
        json!({"kind": "protect_kms_keys", "protectKeyPolicy": true}),
    );
    let scps = scp_statements(&bundle);
    let main = stmt(&scps, "DenyKmsKeyDestruction");
    assert_eq!(
        main["Action"],
        json!([
            "kms:DeleteImportedKeyMaterial",
            "kms:DisableKey",
            "kms:DisableKeyRotation",
            "kms:PutKeyPolicy",
            "kms:ScheduleKeyDeletion"
        ])
    );
    assert_eq!(main["Resource"], "*");
    assert_eq!(
        main["Condition"]["StringNotLike"]["aws:PrincipalOrgPaths"],
        json!([format!("{ORG_ID}/r-ab12/ou-ab12-sand0002/*")])
    );
    let after = stmt(&scps, "DenyKmsKeyDestructionAfterWaiver");
    assert_eq!(
        after["Condition"]["DateGreaterThan"]["aws:CurrentTime"],
        SANDBOX_WAIVER_EXPIRY
    );

    let default = compile_v02("protect_kms_keys", json!({"kind": "protect_kms_keys"}));
    let scps = scp_statements(&default);
    assert_eq!(
        stmt(&scps, "DenyKmsKeyDestruction")["Action"],
        json!([
            "kms:DeleteImportedKeyMaterial",
            "kms:DisableKey",
            "kms:DisableKeyRotation",
            "kms:ScheduleKeyDeletion"
        ])
    );
    let put_policy = aws_vector(
        "put-key-policy-allowed-by-default",
        "ou-ab12-prod0001",
        "allow",
        "arn:aws:iam::111122223333:role/AppDeployer",
        "kms:PutKeyPolicy",
        json!({}),
        false,
    );
    assert_vectors(&default, "kms default", vec![put_policy]);
}

#[test]
fn require_imdsv2_scopes_run_instances_to_instance_arns_and_gates_hop_limit() {
    let bundle = compile_v02(
        "require_imdsv2",
        json!({"kind": "require_imdsv2", "maxHopLimit": 2}),
    );
    let scps = scp_statements(&bundle);
    let run = stmt(&scps, "DenyImdsV1RunInstances");
    assert_eq!(run["Action"], json!(["ec2:RunInstances"]));
    assert_eq!(run["Resource"], "arn:aws:ec2:*:*:instance/*");
    assert_eq!(
        run["Condition"]["StringNotEquals"],
        json!({"ec2:MetadataHttpTokens": "required"})
    );
    let modify_actions = json!([
        "ec2:ModifyInstanceMetadataDefaults",
        "ec2:ModifyInstanceMetadataOptions"
    ]);
    // Post-launch changes are gated on the *requested* value (`ec2:Attribute/HttpTokens`), and
    // only when the call sets it, so unrelated option changes and remediation stay allowed.
    let modify = stmt(&scps, "DenyImdsV1ModifyOptions");
    assert_eq!(modify["Action"], modify_actions);
    assert_eq!(modify["Resource"], "*");
    assert_eq!(
        modify["Condition"]["StringNotEquals"],
        json!({"ec2:Attribute/HttpTokens": "required"})
    );
    assert_eq!(
        modify["Condition"]["Null"],
        json!({"ec2:Attribute/HttpTokens": "false"})
    );
    let raised = stmt(&scps, "DenyImdsHopLimitRaised");
    assert_eq!(raised["Action"], modify_actions);
    assert_eq!(raised["Resource"], "*");
    assert_eq!(
        raised["Condition"]["NumericGreaterThan"],
        json!({"ec2:Attribute/HttpPutResponseHopLimit": "2"})
    );
    assert_eq!(
        raised["Condition"]["Null"],
        json!({"ec2:Attribute/HttpPutResponseHopLimit": "false"})
    );
    let hop = stmt(&scps, "DenyImdsHopLimitExceeded");
    assert_eq!(hop["Action"], json!(["ec2:RunInstances"]));
    assert_eq!(hop["Resource"], "arn:aws:ec2:*:*:instance/*");
    assert_eq!(
        hop["Condition"]["NumericGreaterThan"],
        json!({"ec2:MetadataHttpPutResponseHopLimit": "2"})
    );

    // Without `maxHopLimit` only the two token statements (plus waiver twins) are emitted.
    let no_hop = compile_v02("require_imdsv2", json!({"kind": "require_imdsv2"}));
    let ids = sids(&no_hop);
    assert!(
        ids.iter().all(|s| !s.starts_with("DenyImdsHopLimit")),
        "{ids:?}"
    );
    // Any hop limit is accepted when no maximum is configured.
    let hop_8 = aws_vector(
        "hop-8-unrestricted",
        "ou-ab12-prod0001",
        "allow",
        "arn:aws:iam::111122223333:role/AppDeployer",
        "ec2:RunInstances",
        json!({"ec2:MetadataHttpTokens": "required", "ec2:MetadataHttpPutResponseHopLimit": 8}),
        false,
    );
    let mut instance_hop_8 = hop_8.clone();
    if let poly_ir::SimInput::AwsApiCall { resource, .. } = &mut instance_hop_8.input {
        *resource = "arn:aws:ec2:us-east-1:111122223333:instance/*".to_owned();
    }
    assert_vectors(&no_hop, "imdsv2 no hop", vec![instance_hop_8.clone()]);
    instance_hop_8.expected = poly_ir::ExpectedDecision::Deny;
    assert_vectors(&bundle, "imdsv2 hop 2", vec![instance_hop_8]);
}

#[test]
fn require_imdsv2_rejects_hop_limits_outside_aws_range() {
    for (hop, ok) in [(0, false), (1, true), (64, true), (65, false)] {
        let spec = v02_spec(
            "imds",
            json!({"kind": "require_imdsv2", "maxHopLimit": hop}),
        );
        if ok {
            assert_clean(&compile_default(&spec), &format!("hop {hop}"));
        } else {
            assert_compile_error(&spec, DiagnosticCode::E_INVALID_SPEC, "maxHopLimit");
        }
    }
}

#[test]
fn harden_compute_runtime_emits_only_enabled_aws_statements() {
    // The two unconditional `Resource: "*"` denies share their exclusions and are coalesced
    // by the packer under the first Sid, so assert on the denied action sets.
    let denied = |intent: Value| -> (BTreeSet<String>, Vec<String>) {
        let bundle = compile_v02("harden_compute_runtime", intent);
        let stmts = scp_statements(&bundle);
        for s in &stmts {
            assert_eq!(s["Resource"], "*", "{s}");
        }
        let actions = stmts
            .iter()
            .flat_map(|s| s["Action"].as_array().cloned().unwrap_or_default())
            .filter_map(|a| a.as_str().map(str::to_owned))
            .collect();
        (actions, sids(&bundle))
    };
    let set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_owned()).collect() };

    let (all, ids) = denied(json!({"kind": "harden_compute_runtime"}));
    assert_eq!(
        all,
        set(&[
            "ec2:CreateDefaultVpc",
            "ec2:DisableEbsEncryptionByDefault",
            "ec2:DisableSnapshotBlockPublicAccess"
        ])
    );
    assert!(ids.iter().any(|s| s == "DenyCreateDefaultVpc"), "{ids:?}");

    let (vpc_only, ids) = denied(json!({"kind": "harden_compute_runtime",
        "blockDefaultVpc": true, "blockPublicSnapshots": false, "requireShieldedVm": false}));
    assert_eq!(vpc_only, set(&["ec2:CreateDefaultVpc"]));
    assert!(
        ids.iter().all(|s| s.starts_with("DenyCreateDefaultVpc")),
        "{ids:?}"
    );

    let (snapshots_only, ids) = denied(json!({"kind": "harden_compute_runtime",
        "blockDefaultVpc": false, "blockPublicSnapshots": true, "requireShieldedVm": false}));
    assert_eq!(
        snapshots_only,
        set(&[
            "ec2:DisableEbsEncryptionByDefault",
            "ec2:DisableSnapshotBlockPublicAccess"
        ])
    );
    assert!(
        ids.iter()
            .all(|s| s.starts_with("DenyDisableSnapshotAndEbsDefaults")),
        "{ids:?}"
    );
}

#[test]
fn harden_compute_runtime_shielded_vm_only_fails_closed_on_aws() {
    let out = compile_default(&v02_spec(
        "shielded-only",
        json!({"kind": "harden_compute_runtime", "blockDefaultVpc": false,
               "blockPublicSnapshots": false, "requireShieldedVm": true}),
    ));
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.is_error()),
        "{:#?}",
        out.diagnostics
    );
    assert_compile_error(
        &v02_spec(
            "all-off",
            json!({"kind": "harden_compute_runtime", "blockDefaultVpc": false,
                   "blockPublicSnapshots": false, "requireShieldedVm": false}),
        ),
        DiagnosticCode::E_INVALID_SPEC,
        "harden_compute_runtime",
    );
}

#[test]
fn v07_controls_fail_closed_with_schema_drift_when_catalog_lacks_actions_or_keys() {
    let cases: [(&str, Value, &str, Option<&str>); 4] = [
        (
            "kms",
            json!({"kind": "protect_kms_keys"}),
            "kms:DisableKeyRotation",
            None,
        ),
        (
            "imds",
            json!({"kind": "require_imdsv2", "maxHopLimit": 1}),
            "ec2:ModifyInstanceMetadataOptions",
            Some("ec2:MetadataHttpPutResponseHopLimit"),
        ),
        (
            "imds-defaults",
            json!({"kind": "require_imdsv2"}),
            "ec2:ModifyInstanceMetadataDefaults",
            Some("ec2:Attribute/${AttributeName}"),
        ),
        (
            "harden",
            json!({"kind": "harden_compute_runtime"}),
            "ec2:CreateDefaultVpc",
            None,
        ),
    ];
    for (id, intent, action, key) in cases {
        let service = action.split(':').next().unwrap();
        let mut pack = schema_pack();
        pack.aws
            .services
            .get_mut(service)
            .unwrap()
            .actions
            .remove(action);
        let out = compile(
            &v02_spec(id, intent.clone()),
            &pack,
            &Lockfile::default(),
            NOW,
            &CompileOptions::default(),
        );
        assert!(
            out.bundle.is_none(),
            "{id}: must fail closed without {action}"
        );
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.message.contains(action)),
            "{id}: {:#?}",
            out.diagnostics
        );
        if let Some(key) = key {
            let mut pack = schema_pack();
            pack.aws
                .services
                .get_mut(service)
                .unwrap()
                .condition_keys
                .remove(key);
            let out = compile(
                &v02_spec(id, intent),
                &pack,
                &Lockfile::default(),
                NOW,
                &CompileOptions::default(),
            );
            assert!(
                out.diagnostics
                    .iter()
                    .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT
                        && d.message.contains(key.split("${").next().unwrap_or(key))),
                "{id}: {:#?}",
                out.diagnostics
            );
        }
    }
}

//! Ticket 08: AWS lowering, break-glass injection, coalescing, and sticky SCP packing.
//!
//! Compiles the real Golden 5 specs against the checked-in `schema-pack.v1.json` snapshot and
//! simulates every AWS `ConformanceVector` against the *compiled* bundles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use polyscript_core::packing::{PackStatement, canonical_json, coalesce_statements};
use polyscript_core::{CompileOptions, compile};
use polyscript_ir::{
    AwsPolicyType, AwsScpSlotLock, Cloud, CompileOutput, ConformanceSuite, DiagnosticCode,
    Lockfile, PolicyBundle, PolicySpec, SchemaPack,
};
use polyscript_sim::evaluate_suite;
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

        let ids =
            |entries: &[polyscript_ir::CoverageEntry]| -> BTreeMap<(String, String), Vec<String>> {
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
        total, 35,
        "expected all 35 AWS conformance vectors to be simulated"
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
    spec.policies[0].intent = Some(polyscript_ir::ControlIntent::ProtectAuditLogging {
        targets: vec![polyscript_ir::AuditTarget::AuditLogSink],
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
    assert_eq!(rcp.name, "polyscript-rcp-r-ab12-0");
    assert!(!rcp.document_json.contains("ArnNotLike"));
    assert_eq!(
        bundle.aws.attachments[0].logical_id,
        "aws_attach_r_ab12_rcp_0"
    );
}

#[test]
fn unmappable_aws_intent_parameters_fail_closed() {
    let mut spec = aws_only(golden_spec("03-require-tags-on-create", "spec.json"));
    if let Some(polyscript_ir::ControlIntent::RequireTagsOnCreate { resource_types, .. }) =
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

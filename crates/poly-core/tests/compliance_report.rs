//! Ticket v0.10-01: compliance evidence matrix, Markdown / CSV / OSCAL 1.1.2 / SARIF 2.1.0.
//!
//! Compiles real Golden specs against the checked-in `schema-pack.v1.json` snapshot, simulates
//! the real conformance suites against the compiled bundles, and checks every output format.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use poly_core::check::{CheckOptions, check_spec_and_bundle};
use poly_core::drift::{
    DriftFinding, DriftKind, DriftOptions, DriftResourceKind, DriftSeverity, LiveOrgSnapshot,
    detect_drift,
};
use poly_core::report::{
    ComplianceEvidenceReport, EVIDENCE_CSV_HEADER, EVIDENCE_REPORT_VERSION, PolicyAssessment,
    SuiteOutcome, UNMAPPED_FRAMEWORK_ID, WaiverState, build_evidence_report, diagnostic_code_str,
    format_evidence_csv, format_evidence_markdown, format_evidence_oscal_json, format_sarif_json,
};
use poly_core::{CompileOptions, compile};
use poly_ir::{
    Cloud, CompileOutput, ConformanceSuite, CoverageStatus, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, Lockfile, PolicySpec, SchemaPack, SourceSpan,
};
use poly_sim::evaluate_suite;
use serde_json::Value;

const NOW: &str = "2026-12-02T00:00:00Z";

const SPECS: [&str; 4] = [
    "tests/golden/01-restrict-regions/spec.json",
    "tests/golden/02-block-public-storage/spec.json",
    "tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json",
    "tests/v07-controls/spec-soc2-and-v07.json",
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

fn compile_spec(spec: &PolicySpec) -> CompileOutput {
    compile(
        spec,
        &schema_pack(),
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    )
}

/// Simulate the real `conformance/<slug>.json` suite for every control slug used by `spec`.
fn suites_for(spec: &PolicySpec, out: &CompileOutput) -> Vec<SuiteOutcome> {
    let bundle = out.bundle.as_ref().expect("bundle");
    let slugs: BTreeSet<&str> = spec
        .policies
        .iter()
        .filter_map(|p| p.intent.as_ref().map(|i| i.slug()))
        .collect();
    slugs
        .into_iter()
        .map(|slug| {
            let suite: ConformanceSuite = load(&format!("conformance/{slug}.json"));
            let r = evaluate_suite(bundle, &suite);
            SuiteOutcome {
                control: r.control,
                total: r.total,
                passed: r.passed,
                failed: r.failed,
                errors: r.errors,
            }
        })
        .collect()
}

struct Case {
    spec: PolicySpec,
    out: CompileOutput,
    suites: Vec<SuiteOutcome>,
    report: ComplianceEvidenceReport,
}

fn case(path: &str) -> Case {
    case_from(load(path), path)
}

fn case_from(spec: PolicySpec, label: &str) -> Case {
    let out = compile_spec(&spec);
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(errors.is_empty(), "{label}: unexpected errors {errors:#?}");
    let suites = suites_for(&spec, &out);
    let report = build_evidence_report(&spec, &out, &suites);
    Case {
        spec,
        out,
        suites,
        report,
    }
}

fn parse(json: &str) -> Value {
    serde_json::from_str(json).expect("valid JSON")
}

/// Every logical ID in the bundle mapped to the cloud-side name the report should resolve.
fn bundle_logical_ids(out: &CompileOutput) -> BTreeSet<String> {
    let b = out.bundle.as_ref().unwrap();
    let mut ids = BTreeSet::new();
    ids.extend(b.aws.scps.iter().map(|d| d.logical_id.clone()));
    ids.extend(b.aws.rcps.iter().map(|d| d.logical_id.clone()));
    ids.extend(b.aws.attachments.iter().map(|d| d.logical_id.clone()));
    ids.extend(
        b.azure
            .custom_definitions
            .iter()
            .map(|d| d.logical_id.clone()),
    );
    ids.extend(b.azure.initiatives.iter().map(|d| d.logical_id.clone()));
    ids.extend(b.azure.assignments.iter().map(|d| d.logical_id.clone()));
    ids.extend(b.azure.exemptions.iter().map(|d| d.logical_id.clone()));
    ids.extend(
        b.gcp
            .custom_constraints
            .iter()
            .map(|d| d.logical_id.clone()),
    );
    ids.extend(b.gcp.org_policies.iter().map(|d| d.logical_id.clone()));
    ids
}

// ---------------------------------------------------------------------------
// Evidence model
// ---------------------------------------------------------------------------

#[test]
fn every_framework_tag_maps_to_its_policies_artifacts_waivers_and_conformance() {
    for path in SPECS {
        let c = case(path);
        let r = &c.report;
        assert_eq!(r.schema_version, EVIDENCE_REPORT_VERSION);
        assert_eq!(r.generated_at_utc, NOW);
        assert_eq!(
            r.schema_pack_digest.as_deref(),
            Some(
                c.out
                    .bundle
                    .as_ref()
                    .unwrap()
                    .schema_lock
                    .digest_sha256
                    .as_str()
            )
        );

        // Expected framework -> policy IDs straight from the spec.
        let mut expected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in &c.spec.policies {
            for fw in &p.metadata.frameworks {
                expected.entry(fw.clone()).or_default().insert(p.id.clone());
            }
        }
        let actual: BTreeMap<String, BTreeSet<String>> = r
            .frameworks
            .iter()
            .map(|f| {
                (
                    f.framework_id.clone(),
                    f.policies.iter().map(|p| p.policy_id.clone()).collect(),
                )
            })
            .collect();
        assert_eq!(actual, expected, "{path}: framework -> policy mapping");
        assert_eq!(r.summary.frameworks_count, expected.len());
        assert!(r.unmapped_policies.is_empty(), "{path}");

        let fw_ids: Vec<&str> = r
            .frameworks
            .iter()
            .map(|f| f.framework_id.as_str())
            .collect();
        let mut sorted = fw_ids.clone();
        sorted.sort_unstable();
        assert_eq!(fw_ids, sorted, "{path}: frameworks sorted");

        let known_ids = bundle_logical_ids(&c.out);
        for fw in &r.frameworks {
            let pids: Vec<&str> = fw.policies.iter().map(|p| p.policy_id.as_str()).collect();
            let mut sorted = pids.clone();
            sorted.sort_unstable();
            assert_eq!(
                pids, sorted,
                "{path}: policies sorted in {}",
                fw.framework_id
            );

            for pe in &fw.policies {
                let pol = c
                    .spec
                    .policies
                    .iter()
                    .find(|p| p.id == pe.policy_id)
                    .unwrap();
                assert_eq!(pe.description, pol.description);
                assert_eq!(pe.owner, pol.metadata.owner);
                assert_eq!(pe.scopes, pol.scopes);

                // One CloudEvidence per coverage entry, carrying its exact artifact IDs.
                let entries: Vec<_> = c
                    .out
                    .coverage
                    .entries
                    .iter()
                    .filter(|e| e.policy_id == pe.policy_id)
                    .collect();
                assert_eq!(pe.clouds.len(), entries.len(), "{path}: {}", pe.policy_id);
                for e in entries {
                    let ce = pe
                        .clouds
                        .iter()
                        .find(|ce| ce.cloud == e.cloud && ce.scope == e.scope)
                        .unwrap();
                    assert_eq!(ce.status, e.status);
                    assert_eq!(ce.fidelity, e.fidelity);
                    assert_eq!(ce.artifact_logical_ids, e.artifact_logical_ids);
                    for id in &ce.artifact_logical_ids {
                        assert!(known_ids.contains(id), "{path}: dangling artifact {id}");
                    }
                    if e.status == CoverageStatus::Enforced {
                        assert!(
                            !ce.cloud_resource_names.is_empty(),
                            "{path}: {} {:?} enforced without resolved cloud names",
                            pe.policy_id,
                            e.cloud
                        );
                    }
                }

                // Waivers mirror the spec and are active at NOW.
                let ids: Vec<&str> = pe.waivers.iter().map(|w| w.id.as_str()).collect();
                let spec_ids: Vec<&str> = pol.waivers.iter().map(|w| w.id.as_str()).collect();
                assert_eq!(ids, spec_ids);
                assert!(pe.waivers.iter().all(|w| w.state == WaiverState::Active));

                // Conformance proof is the real simulated suite for the control slug.
                let slug = pol.intent.as_ref().map(|i| i.slug());
                assert_eq!(pe.control_slug.as_deref(), slug);
                let proof = pe.conformance.as_ref().expect("conformance proof");
                let suite = c
                    .suites
                    .iter()
                    .find(|s| Some(s.control.as_str()) == slug)
                    .unwrap();
                assert_eq!(proof.suite_control, suite.control);
                assert_eq!(
                    (proof.total, proof.passed, proof.failed),
                    (suite.total, suite.passed, suite.failed)
                );
                assert!(proof.total > 0, "{path}: {proof:?}");
                assert_eq!(proof.errors, suite.errors);
                if path.starts_with("tests/golden/") {
                    // Golden bundles pass their full suites (see `core_pipeline.rs`).
                    assert!(proof.is_clean(), "{path}: {proof:?}");
                }
            }
        }

        // Summary.
        let s = &r.summary;
        assert_eq!(s.policies_count, c.spec.policies.len());
        assert_eq!(s.coverage_entries, c.out.coverage.entries.len());
        assert_eq!(
            s.enforced_entries + s.partial_entries + s.skipped_entries + s.failed_entries,
            s.coverage_entries
        );
        let spec_waivers: usize = c.spec.policies.iter().map(|p| p.waivers.len()).sum();
        assert_eq!(s.active_waivers_count, spec_waivers);
        assert_eq!(
            s.conformance_total,
            c.suites.iter().map(|x| x.total).sum::<usize>()
        );
        assert_eq!(
            s.conformance_passed,
            c.suites.iter().map(|x| x.passed).sum::<usize>()
        );
        assert_eq!(
            s.conformance_failed,
            c.suites.iter().map(|x| x.failed).sum::<usize>()
        );
        assert_eq!(
            s.conformance_passed + s.conformance_failed,
            s.conformance_total
        );
        if path.starts_with("tests/golden/") {
            assert_eq!(s.conformance_failed, 0, "{path}");
        }
    }
}

#[test]
fn golden_01_regions_resolve_cloud_names_per_cloud() {
    let c = case(SPECS[0]);
    let geo = c
        .report
        .frameworks
        .iter()
        .find(|f| f.framework_id == "FINOS-CCC-GEO-01")
        .unwrap();
    let ids: Vec<&str> = geo.policies.iter().map(|p| p.policy_id.as_str()).collect();
    assert_eq!(
        ids,
        ["restrict-regions-global", "restrict-regions-prod-us-eu"]
    );

    let global = &geo.policies[0];
    assert_eq!(global.owner.as_deref(), Some("cloud-sec@example.com"));
    assert_eq!(global.control_slug.as_deref(), Some("restrict_regions"));
    assert_eq!(global.waivers[0].id, "wv-sandbox-regions");
    assert_eq!(global.waivers[0].scope.as_deref(), Some("sandbox"));
    let clouds: Vec<Cloud> = global.clouds.iter().map(|c| c.cloud).collect();
    assert_eq!(clouds, [Cloud::Aws, Cloud::Azure, Cloud::Gcp]);

    let aws = &global.clouds[0];
    assert!(
        aws.cloud_resource_names
            .iter()
            .any(|n| n.starts_with("SCP ")),
        "{:?}",
        aws.cloud_resource_names
    );
    let azure = &global.clouds[1];
    assert!(
        azure
            .cloud_resource_names
            .iter()
            .any(|n| n.starts_with("assignment ") && n.contains(" @ ")),
        "{:?}",
        azure.cloud_resource_names
    );
    let gcp = &global.clouds[2];
    assert!(
        gcp.cloud_resource_names
            .iter()
            .any(|n| n.ends_with(" @ organizations/123456789")),
        "{:?}",
        gcp.cloud_resource_names
    );

    let gdpr = c
        .report
        .frameworks
        .iter()
        .find(|f| f.framework_id == "GDPR-ART-44")
        .unwrap();
    assert_eq!(gdpr.policies.len(), 1);
    assert_eq!(gdpr.policies[0].clouds.len(), 1);
    assert_eq!(gdpr.policies[0].clouds[0].cloud, Cloud::Gcp);
    assert_eq!(gdpr.policies[0].clouds[0].scope, "prod");
}

#[test]
fn v07_soc2_controls_group_policies_and_waivers() {
    let c = case(SPECS[3]);
    let r = &c.report;
    let by_fw: BTreeMap<&str, Vec<&str>> = r
        .frameworks
        .iter()
        .map(|f| {
            (
                f.framework_id.as_str(),
                f.policies.iter().map(|p| p.policy_id.as_str()).collect(),
            )
        })
        .collect();
    assert_eq!(by_fw["SOC2-CC6.1"], ["v07-protect-kms-keys"]);
    assert_eq!(
        by_fw["SOC2-CC6.6"],
        ["v07-harden-compute-runtime", "v07-require-imdsv2"]
    );
    assert_eq!(by_fw["SOC2-CC8.1"], ["v07-payments-require-tags"]);
    assert_eq!(by_fw["CIS-v3"].len(), 3);

    let kms = &r
        .frameworks
        .iter()
        .find(|f| f.framework_id == "SOC2-CC6.1")
        .unwrap()
        .policies[0];
    assert_eq!(kms.waivers.len(), 1);
    assert_eq!(kms.waivers[0].id, "waive-sandbox-kms");
    assert_eq!(kms.waivers[0].owner, "platform-security");
    assert_eq!(kms.waivers[0].expires_at, "2027-06-01T00:00:00Z");
    assert_eq!(r.summary.active_waivers_count, 1);

    let payments = &r
        .frameworks
        .iter()
        .find(|f| f.framework_id == "SOC2-CC8.1")
        .unwrap()
        .policies[0];
    assert_eq!(payments.clouds.len(), 1);
    assert_eq!(payments.clouds[0].cloud, Cloud::Azure);
    assert_eq!(payments.clouds[0].scope, "payments");
    assert_eq!(
        payments.conformance.as_ref().unwrap().suite_control,
        "require_tags_on_create"
    );
}

/// Golden 02 extended with a HIPAA control, hostile free text, and an unmapped policy.
fn hostile_case() -> Case {
    let mut spec: PolicySpec = load(SPECS[1]);
    let mut extra = spec.policies[0].clone();
    extra.id = "zz-unmapped-copy".to_owned();
    extra.metadata.frameworks.clear();
    extra.waivers.clear();
    extra.source_span = None;
    // Scope the copy to `prod` so the sandbox-waiver conformance vectors stay meaningful.
    extra.scopes = vec!["prod".to_owned()];
    let pol = &mut spec.policies[0];
    pol.metadata
        .frameworks
        .push("HIPAA-164.312(a)(2)(iv)".to_owned());
    pol.metadata.owner = Some("=HYPERLINK(\"evil\"), team | ops\nline2".to_owned());
    pol.description = "Block <public> | *storage*".to_owned();
    spec.policies.push(extra);
    case_from(spec, "hostile golden 02")
}

#[test]
fn unmapped_policies_are_grouped_not_dropped() {
    let c = hostile_case();
    let r = &c.report;
    assert_eq!(r.unmapped_policies, ["zz-unmapped-copy"]);
    let last = r.frameworks.last().unwrap();
    assert_eq!(last.framework_id, UNMAPPED_FRAMEWORK_ID);
    assert_eq!(last.policies[0].policy_id, "zz-unmapped-copy");
    assert_eq!(r.summary.frameworks_count, r.frameworks.len() - 1);
    assert!(
        r.frameworks
            .iter()
            .any(|f| f.framework_id == "HIPAA-164.312(a)(2)(iv)")
    );
}

#[test]
fn failed_conformance_marks_policy_not_satisfied() {
    let c = case(SPECS[1]);
    let mut suites = c.suites.clone();
    suites[0].passed -= 1;
    suites[0].failed += 1;
    let r = build_evidence_report(&c.spec, &c.out, &suites);
    let pe = &r.frameworks[0].policies[0];
    assert_eq!(pe.assessment(), PolicyAssessment::NotSatisfied);
    assert_eq!(r.summary.conformance_failed, 1);
    let md = format_evidence_markdown(&r);
    assert!(md.contains("FAIL block\\_public\\_storage"), "{md}");

    let no_suites = build_evidence_report(&c.spec, &c.out, &[]);
    assert!(no_suites.frameworks[0].policies[0].conformance.is_none());
    assert_eq!(no_suites.summary.conformance_total, 0);
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

#[test]
fn markdown_has_summary_and_escaped_traceability_matrix() {
    let c = hostile_case();
    let md = format_evidence_markdown(&c.report);
    assert!(md.starts_with("# Compliance Evidence Report\n"));
    assert!(md.contains("## Executive Summary"));
    assert!(md.contains(&format!(
        "| Policies | {} |",
        c.report.summary.policies_count
    )));
    assert!(md.contains(
        "| Framework ID | Policy | Cloud | Scope | Status / Fidelity | Deployed Artifacts \
         | Waivers | Conformance Proof |"
    ));
    assert!(md.contains("### HIPAA-164.312(a)(2)(iv)"));
    assert!(md.contains("### FINOS-CCC-OBJ-01"));
    assert!(md.contains("## Unmapped Policies"));

    // Hostile owner: pipe and newline cannot break the table; HTML is neutralized.
    assert!(md.contains("team \\| ops<br>line2"), "{md}");
    assert!(!md.contains("team | ops"));

    // Every matrix row has exactly 8 cells (9 unescaped pipes).
    for line in md
        .lines()
        .filter(|l| l.starts_with("| ") && l.contains("block-public-storage"))
    {
        let unescaped = line
            .char_indices()
            .filter(|&(i, ch)| ch == '|' && (i == 0 || line.as_bytes()[i - 1] != b'\\'))
            .count();
        assert_eq!(unescaped, 9, "{line}");
        assert!(line.contains("wv-sandbox-demo (active"), "{line}");
        let proof = c.report.frameworks[0].policies[0]
            .conformance
            .clone()
            .unwrap();
        let verdict = if proof.is_clean() { "PASS" } else { "FAIL" };
        assert!(
            line.contains(&format!(
                "{verdict} block\\_public\\_storage: {}/{} passed, {} failed",
                proof.passed, proof.total, proof.failed
            )),
            "{line}"
        );
    }
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

/// Minimal RFC 4180 parser for round-trip checks.
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => quoted = false,
                c => cell.push(c),
            }
            continue;
        }
        match ch {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' => {
                assert_eq!(chars.next(), Some('\n'), "bare CR outside quotes");
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            '\n' => panic!("bare LF outside quotes"),
            c => cell.push(c),
        }
    }
    assert!(cell.is_empty() && row.is_empty(), "trailing CRLF required");
    rows
}

#[test]
fn csv_is_rfc4180_with_formula_neutralization() {
    let c = hostile_case();
    let csv = format_evidence_csv(&c.report);
    assert!(csv.starts_with(&format!("{EVIDENCE_CSV_HEADER}\r\n")));
    let rows = parse_csv(&csv);
    let header = &rows[0];
    assert_eq!(header.len(), 12);
    assert_eq!(header.join(","), EVIDENCE_CSV_HEADER);
    assert!(rows.iter().all(|r| r.len() == 12));

    // One row per (framework, policy, coverage tuple).
    let expected_rows: usize = c
        .report
        .frameworks
        .iter()
        .flat_map(|f| f.policies.iter())
        .map(|p| p.clouds.len().max(1))
        .sum();
    assert_eq!(rows.len() - 1, expected_rows);

    let hipaa: Vec<&Vec<String>> = rows
        .iter()
        .filter(|r| r[0] == "HIPAA-164.312(a)(2)(iv)")
        .collect();
    assert_eq!(hipaa.len(), 3);
    for r in &hipaa {
        assert_eq!(r[1], "block-public-storage");
        assert_eq!(r[2], "block_public_storage");
        // Formula neutralized, but the quote / comma / newline content survives round-trip.
        assert_eq!(r[3], "'=HYPERLINK(\"evil\"), team | ops\nline2");
        assert_eq!(r[6], "enforced");
        assert!(!r[8].is_empty(), "artifacts");
        assert_eq!(r[9], "wv-sandbox-demo (active)");
        let passed: usize = r[10].parse().unwrap();
        let total: usize = r[11].parse().unwrap();
        assert!(total > 0 && passed <= total);
    }
    let clouds: Vec<&str> = hipaa.iter().map(|r| r[4].as_str()).collect();
    assert_eq!(clouds, ["aws", "azure", "gcp"]);

    // Raw text: the owner cell is quoted and inner quotes doubled.
    assert!(csv.contains("\"'=HYPERLINK(\"\"evil\"\"), team | ops\nline2\""));
    // Normal IDs are untouched.
    assert!(csv.contains("\r\nFINOS-CCC-OBJ-01,block-public-storage,block_public_storage,"));
}

// ---------------------------------------------------------------------------
// OSCAL
// ---------------------------------------------------------------------------

fn is_uuid_v4_or_v5(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 36
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && s.chars()
            .enumerate()
            .all(|(i, ch)| [8, 13, 18, 23].contains(&i) || ch.is_ascii_hexdigit())
        && matches!(b[14], b'4' | b'5')
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

fn collect_uuids(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                if k == "uuid" {
                    out.push(val.as_str().unwrap().to_owned());
                }
                collect_uuids(val, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_uuids(x, out)),
        _ => {}
    }
}

#[test]
fn oscal_assessment_results_are_valid_and_deterministic() {
    let c = hostile_case();
    let text = format_evidence_oscal_json(&c.report);
    let doc = parse(&text);
    let ar = &doc["assessment-results"];
    assert_eq!(ar["metadata"]["oscal-version"], "1.1.2");
    assert_eq!(ar["metadata"]["version"], EVIDENCE_REPORT_VERSION);
    assert_eq!(ar["metadata"]["last-modified"], NOW);
    assert!(ar["metadata"]["title"].as_str().unwrap().contains("Poly"));
    assert!(ar["import-ap"]["href"].is_string());

    let mut uuids = Vec::new();
    collect_uuids(&doc, &mut uuids);
    assert!(uuids.len() > 3);
    for u in &uuids {
        assert!(is_uuid_v4_or_v5(u), "bad uuid {u}");
    }
    let unique: BTreeSet<&String> = uuids.iter().collect();
    assert_eq!(unique.len(), uuids.len(), "uuids unique");

    let results = ar["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let res = &results[0];
    assert_eq!(res["start"], NOW);
    let controls: Vec<&str> = res["reviewed-controls"]["control-selections"][0]["include-controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["control-id"].as_str().unwrap())
        .collect();
    assert_eq!(
        controls,
        [
            "CIS-AWS-2.1.5",
            "CIS-AZURE-3.7",
            "CIS-GCP-5.1",
            "FINOS-CCC-OBJ-01",
            "HIPAA-164.312.a.2.iv"
        ]
    );

    // Observations: 3 coverage tuples per policy (2 policies) + 1 shared conformance suite.
    let observations = res["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 7);
    let obs_uuids: BTreeSet<&str> = observations
        .iter()
        .map(|o| o["uuid"].as_str().unwrap())
        .collect();
    for o in observations {
        assert!(o["methods"].as_array().is_some_and(|m| !m.is_empty()));
        assert_eq!(o["collected"], NOW);
    }

    // Findings: one per (mapped framework, policy); all observations resolve.
    let findings = res["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 5);
    let assessments: BTreeMap<(String, String), PolicyAssessment> = c
        .report
        .frameworks
        .iter()
        .flat_map(|fw| {
            fw.policies.iter().map(|p| {
                (
                    (fw.framework_id.clone(), p.policy_id.clone()),
                    p.assessment(),
                )
            })
        })
        .collect();
    for f in findings {
        assert_eq!(f["target"]["type"], "objective-id");
        let prop = |name: &str| {
            f["props"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == name)
                .map(|p| p["value"].as_str().unwrap().to_owned())
                .unwrap()
        };
        let assessment = assessments[&(prop("framework-id"), prop("policy-id"))];
        assert_eq!(prop("assessment"), assessment.as_str());
        // Fail-closed: only fully satisfied evidence is reported as `satisfied`.
        let state = if assessment == PolicyAssessment::Satisfied {
            "satisfied"
        } else {
            "not-satisfied"
        };
        assert_eq!(f["target"]["status"]["state"], state);
        let target = f["target"]["target-id"].as_str().unwrap();
        assert!(controls.contains(&target));
        for rel in f["related-observations"].as_array().unwrap() {
            assert!(obs_uuids.contains(rel["observation-uuid"].as_str().unwrap()));
        }
    }
    let hipaa = findings
        .iter()
        .find(|f| f["target"]["target-id"] == "HIPAA-164.312.a.2.iv")
        .unwrap();
    assert!(
        hipaa["props"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "framework-id" && p["value"] == "HIPAA-164.312(a)(2)(iv)")
    );

    // Deterministic UUIDs: same input, same document; different input, different UUIDs.
    assert_eq!(text, format_evidence_oscal_json(&c.report));
    let other = format_evidence_oscal_json(&case(SPECS[1]).report);
    assert_ne!(parse(&other)["assessment-results"]["uuid"], ar["uuid"]);
}

// ---------------------------------------------------------------------------
// SARIF
// ---------------------------------------------------------------------------

fn sarif_rules_and_results(text: &str) -> (Vec<String>, Vec<Value>) {
    let doc = parse(text);
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(
        doc["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let run = &doc["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "poly");
    assert_eq!(
        driver["informationUri"],
        "https://github.com/shart-cloud/poly"
    );
    let rules: Vec<String> = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_owned())
        .collect();
    let results = run["results"].as_array().unwrap().clone();
    (rules, results)
}

#[test]
fn sarif_covers_compile_check_and_drift_with_matching_rules() {
    let c = case(SPECS[2]);
    let bundle = c.out.bundle.as_ref().unwrap();
    let mut out = c.out.clone();

    // A compile diagnostic with an explicit span and one relying on the policy's span.
    out.diagnostics.push(Diagnostic {
        code: DiagnosticCode::W_PARTIAL_ENFORCEMENT,
        severity: DiagnosticSeverity::Warning,
        policy_id: Some("protect-audit-logging".to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: Some("root".to_owned()),
        source_span: Some(SourceSpan {
            file: "policies\\custom.ts".to_owned(),
            line: 42,
            col: 7,
        }),
        message: "synthetic partial".to_owned(),
        remediation: Some("accept the gap".to_owned()),
    });
    out.diagnostics.push(Diagnostic {
        code: DiagnosticCode::E_SCHEMA_DRIFT,
        severity: DiagnosticSeverity::Error,
        policy_id: Some("protect-audit-logging".to_owned()),
        cloud: Some(Cloud::Aws),
        scope: None,
        source_span: None,
        message: "synthetic drift".to_owned(),
        remediation: None,
    });
    out.diagnostics.push(Diagnostic {
        code: DiagnosticCode::E_INVALID_SPEC,
        severity: DiagnosticSeverity::Info,
        policy_id: None,
        cloud: None,
        scope: None,
        source_span: None,
        message: "synthetic info".to_owned(),
        remediation: None,
    });

    // Real `poly check` (wide forecast window -> W_WAIVER_EXPIRING_SOON) plus a duplicate of a
    // compile diagnostic that must be emitted only once.
    let mut check = check_spec_and_bundle(
        &c.spec,
        Some(bundle),
        &schema_pack(),
        NOW,
        &CheckOptions {
            warn_expiring_days: 365,
            warn_budget_pct: 85,
        },
    );
    assert!(
        check
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W_WAIVER_EXPIRING_SOON)
    );
    check
        .diagnostics
        .push(out.diagnostics[out.diagnostics.len() - 2].clone());

    // Real drift against an empty snapshot (everything missing) plus synthetic warning/info.
    let mut drift = detect_drift(
        bundle,
        &LiveOrgSnapshot::default(),
        &DriftOptions::default(),
    );
    assert!(!drift.findings.is_empty());
    drift.findings.push(DriftFinding {
        cloud: Cloud::Azure,
        resource_kind: DriftResourceKind::AzureExemption,
        logical_id: None,
        name: "shadow-exemption @ mg-root".to_owned(),
        kind: DriftKind::ExemptionDrifted,
        severity: DriftSeverity::Warning,
        summary: "exemption added outside bundle".to_owned(),
        details: vec!["expiresOn: - -> 2030-01-01".to_owned()],
    });
    drift.findings.push(DriftFinding {
        cloud: Cloud::Gcp,
        resource_kind: DriftResourceKind::GcpOrgPolicy,
        logical_id: None,
        name: "constraints/compute.vmExternalIpAccess @ folders/1".to_owned(),
        kind: DriftKind::UnmanagedInCloud,
        severity: DriftSeverity::Info,
        summary: "unmanaged org policy".to_owned(),
        details: Vec::new(),
    });

    let text = format_sarif_json(&c.spec, &out, Some(&check), Some(&drift));
    let (rules, results) = sarif_rules_and_results(&text);

    // Rules: sorted, unique, and cover every ruleId; ruleIndex points at the right rule.
    let mut sorted = rules.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(rules, sorted);
    for r in &results {
        let id = r["ruleId"].as_str().unwrap();
        let idx = usize::try_from(r["ruleIndex"].as_u64().unwrap()).unwrap();
        assert_eq!(rules[idx], id);
    }

    // Counts: compile + unique check + drift.
    let check_unique = check
        .diagnostics
        .iter()
        .filter(|d| !out.diagnostics.contains(d))
        .count();
    assert_eq!(
        results.len(),
        out.diagnostics.len() + check_unique + drift.findings.len()
    );
    let by_source = |s: &str| {
        results
            .iter()
            .filter(|r| r["properties"]["source"] == s)
            .count()
    };
    assert_eq!(by_source("compile"), out.diagnostics.len());
    assert_eq!(by_source("check"), check_unique);
    assert_eq!(by_source("drift"), drift.findings.len());
    let synthetic_drift = results
        .iter()
        .filter(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .starts_with("synthetic drift")
        })
        .count();
    assert_eq!(
        synthetic_drift, 1,
        "duplicate check diagnostic deduplicated"
    );

    // Levels and rule IDs.
    for d in &out.diagnostics {
        let r = results
            .iter()
            .find(|r| {
                r["message"]["text"]
                    .as_str()
                    .unwrap()
                    .starts_with(&d.message)
            })
            .unwrap();
        assert_eq!(r["ruleId"], diagnostic_code_str(d.code));
        let level = match d.severity {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "note",
        };
        assert_eq!(r["level"], level);
    }
    assert!(rules.contains(&"W_WAIVER_EXPIRING_SOON".to_owned()));
    for (kind, level) in [
        ("DRIFT_MISSING_IN_CLOUD", "error"),
        ("DRIFT_EXEMPTION_DRIFTED", "warning"),
        ("DRIFT_UNMANAGED_IN_CLOUD", "note"),
    ] {
        assert!(rules.contains(&kind.to_owned()), "{kind}");
        assert!(
            results
                .iter()
                .any(|r| r["ruleId"] == kind && r["level"] == level),
            "{kind}"
        );
    }

    // sourceSpan -> physicalLocation.
    let explicit = results
        .iter()
        .find(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .starts_with("synthetic partial")
        })
        .unwrap();
    let loc = &explicit["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], "policies/custom.ts");
    assert_eq!(loc["region"]["startLine"], 42);
    assert_eq!(loc["region"]["startColumn"], 7);
    assert!(
        explicit["message"]["text"]
            .as_str()
            .unwrap()
            .contains("Remediation: accept the gap")
    );

    let policy_span = c.spec.policies[0].source_span.clone().unwrap();
    let inherited = results
        .iter()
        .find(|r| {
            r["message"]["text"]
                .as_str()
                .unwrap()
                .starts_with("synthetic drift")
        })
        .unwrap();
    let loc = &inherited["locations"][0]["physicalLocation"];
    assert_eq!(loc["artifactLocation"]["uri"], policy_span.file.as_str());
    assert_eq!(loc["region"]["startLine"], policy_span.line);

    // Real missing-in-cloud drift resolves back to the policy source span.
    let missing = results
        .iter()
        .find(|r| r["ruleId"] == "DRIFT_MISSING_IN_CLOUD")
        .unwrap();
    assert_eq!(
        missing["locations"][0]["physicalLocation"]["region"]["startLine"],
        policy_span.line
    );
    assert_eq!(
        missing["properties"]["policyIds"][0],
        "protect-audit-logging"
    );

    // No location without a span; every result has a fingerprint.
    let info = results
        .iter()
        .find(|r| r["message"]["text"] == "synthetic info")
        .unwrap();
    assert!(info.get("locations").is_none());
    assert!(
        results
            .iter()
            .all(|r| r["partialFingerprints"]["polyFingerprint/v1"].is_string())
    );
}

#[test]
fn sarif_compile_only_is_valid_for_every_spec() {
    for path in SPECS {
        let c = case(path);
        let text = format_sarif_json(&c.spec, &c.out, None, None);
        let (rules, results) = sarif_rules_and_results(&text);
        assert_eq!(results.len(), c.out.diagnostics.len(), "{path}");
        let ids: BTreeSet<String> = results
            .iter()
            .map(|r| r["ruleId"].as_str().unwrap().to_owned())
            .collect();
        let rule_set: BTreeSet<String> = rules.into_iter().collect();
        assert_eq!(ids, rule_set, "{path}: rules exactly cover results");
    }
}

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

#[test]
fn all_formats_are_byte_identical_across_runs() {
    for path in SPECS {
        let a = case(path);
        let b = case(path);
        assert_eq!(a.report, b.report, "{path}");
        assert_eq!(
            format_evidence_markdown(&a.report),
            format_evidence_markdown(&b.report)
        );
        assert_eq!(
            format_evidence_csv(&a.report),
            format_evidence_csv(&b.report)
        );
        assert_eq!(
            format_evidence_oscal_json(&a.report),
            format_evidence_oscal_json(&b.report)
        );
        let bundle = a.out.bundle.as_ref().unwrap();
        let drift = detect_drift(
            bundle,
            &LiveOrgSnapshot::default(),
            &DriftOptions::default(),
        );
        let check = check_spec_and_bundle(
            &a.spec,
            Some(bundle),
            &schema_pack(),
            NOW,
            &CheckOptions::default(),
        );
        assert_eq!(
            format_sarif_json(&a.spec, &a.out, Some(&check), Some(&drift)),
            format_sarif_json(&b.spec, &b.out, Some(&check), Some(&drift))
        );
        // JSON round-trip of the evidence model is lossless.
        let json = serde_json::to_string(&a.report).unwrap();
        let back: ComplianceEvidenceReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back, a.report);
    }
}

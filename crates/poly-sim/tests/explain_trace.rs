//! `poly_sim::explain`: step-by-step evaluation traces over the Golden bundles.
//!
//! Covers AWS SCP / RCP denies and break-glass allows, Azure assignment denies and
//! active / expired exemptions, GCP managed and custom (CEL) constraints, plus the
//! determinism and fidelity of the text / Markdown / JSON renderings.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use poly_ir::{Cloud, ConformanceSuite, ConformanceVector, ExpectedDecision, PolicyBundle};
use poly_sim::{
    EvaluationExplanation, ExplanationStep, evaluate_vector, explain_vector,
    format_explanation_markdown, format_explanation_text,
};

/// `(conformance suite, golden bundle directory)` pairs (same as the conformance oracle).
const PAIRS: [(&str, &str); 5] = [
    ("restrict_regions", "01-restrict-regions"),
    ("block_public_storage", "02-block-public-storage"),
    ("require_tags_on_create", "03-require-tags-on-create"),
    ("require_cmk_encryption", "04-require-cmk-encryption"),
    ("protect_audit_logging", "05-org-edge-cases"),
];

const OUTCOMES: [&str; 6] = [
    "deny",
    "exempt",
    "not_matched",
    "pass",
    "skipped",
    "unsimulated",
];

const KINDS: [&str; 7] = [
    "aws_scp",
    "aws_rcp",
    "azure_assignment",
    "azure_exemption",
    "gcp_org_policy",
    "gcp_custom_constraint",
    "simulator",
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn golden(dir: &str) -> PolicyBundle {
    load_json(&format!("tests/golden/{dir}/expected-bundle.json"))
}

fn suite(control: &str) -> ConformanceSuite {
    load_json(&format!("conformance/{control}.json"))
}

fn vector_of(control: &str, id: &str) -> ConformanceVector {
    suite(control)
        .vectors
        .into_iter()
        .find(|v| v.id == id)
        .unwrap_or_else(|| panic!("vector `{id}` missing from `{control}`"))
}

fn explain(control: &str, dir: &str, id: &str) -> EvaluationExplanation {
    let exp = explain_vector(&golden(dir), &vector_of(control, id));
    assert!(exp.passed, "{}", format_explanation_text(&exp));
    exp
}

fn steps_with<'a>(exp: &'a EvaluationExplanation, outcome: &str) -> Vec<&'a ExplanationStep> {
    exp.steps.iter().filter(|s| s.outcome == outcome).collect()
}

fn step<'a>(exp: &'a EvaluationExplanation, artifact_id: &str) -> &'a ExplanationStep {
    exp.steps
        .iter()
        .find(|s| s.artifact_id == artifact_id)
        .unwrap_or_else(|| panic!("no step for `{artifact_id}`:\n{exp:#?}"))
}

// ---------------------------------------------------------------------------
// AWS
// ---------------------------------------------------------------------------

#[test]
fn aws_scp_deny_names_policy_and_sid() {
    let exp = explain(
        "restrict_regions",
        "01-restrict-regions",
        "aws-deny-disallowed-region",
    );
    assert_eq!(exp.cloud, Cloud::Aws);
    assert_eq!(exp.decision, ExpectedDecision::Deny);
    assert_eq!(
        exp.summary,
        "DENIED by aws_scp_r_ab12_slot_0:RestrictRegionsGlobal, \
         aws_scp_ou_ab12_prod0001_slot_0:RestrictRegionsProdUsEu"
    );
    let root = step(&exp, "aws_scp_r_ab12_slot_0:RestrictRegionsGlobal");
    assert_eq!(root.artifact_kind, "aws_scp");
    assert_eq!(root.outcome, "deny");
    assert!(
        root.detail.contains("SCP \"poly-r-ab12-0\""),
        "{}",
        root.detail
    );
    assert!(
        root.detail.contains("attached at r-ab12"),
        "{}",
        root.detail
    );
    assert!(root.detail.contains("ap-southeast-1"), "{}", root.detail);
    // The post-waiver statement is evaluated but its DateGreaterThan does not hold yet.
    let after = step(
        &exp,
        "aws_scp_r_ab12_slot_0:RestrictRegionsGlobalAfterWaiver",
    );
    assert_eq!(after.outcome, "not_matched");
    assert!(after.detail.contains("DateGreaterThan"), "{}", after.detail);
    assert_eq!(
        exp.matched_artifacts,
        vec![
            "aws:aws_scp_r_ab12_slot_0#RestrictRegionsGlobal@r-ab12".to_owned(),
            "aws:aws_scp_ou_ab12_prod0001_slot_0#RestrictRegionsProdUsEu@ou-ab12-prod0001"
                .to_owned(),
        ]
    );
    // Evaluation order: root level before the OU level.
    let ids: Vec<&str> = exp.steps.iter().map(|s| s.artifact_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "aws_scp_r_ab12_slot_0:RestrictRegionsGlobal",
            "aws_scp_r_ab12_slot_0:RestrictRegionsGlobalAfterWaiver",
            "aws_scp_ou_ab12_prod0001_slot_0:RestrictRegionsProdUsEu",
        ]
    );
}

#[test]
fn aws_break_glass_allow_explains_principal_exclusion() {
    let exp = explain(
        "protect_audit_logging",
        "05-org-edge-cases",
        "aws-allow-break-glass-update-trail",
    );
    assert_eq!(exp.decision, ExpectedDecision::Allow);
    assert!(exp.matched_artifacts.is_empty());
    assert!(steps_with(&exp, "deny").is_empty(), "{exp:#?}");
    assert!(
        exp.summary.starts_with("ALLOWED (no matching deny"),
        "{}",
        exp.summary
    );
    assert!(!exp.steps.is_empty());
    assert!(exp.steps.iter().all(|s| s.artifact_kind == "aws_scp"));
    assert!(
        exp.steps
            .iter()
            .any(|s| s.outcome == "not_matched" && s.detail.contains("OrgBreakGlass")),
        "{exp:#?}"
    );
}

#[test]
fn aws_rcp_deny_uses_rcp_documents_only() {
    let exp = explain(
        "block_public_storage",
        "02-block-public-storage",
        "aws-rcp-deny-external-org-s3-access",
    );
    assert_eq!(exp.decision, ExpectedDecision::Deny);
    assert_eq!(
        exp.summary,
        "DENIED by aws_rcp_r_ab12_slot_0:EnforceS3OrgPerimeter"
    );
    assert!(
        exp.steps.iter().all(|s| s.artifact_kind == "aws_rcp"),
        "{exp:#?}"
    );
    let deny = step(&exp, "aws_rcp_r_ab12_slot_0:EnforceS3OrgPerimeter");
    assert_eq!(deny.outcome, "deny");
    assert!(
        deny.detail.contains("RCP \"poly-rcp-r-ab12-0\""),
        "{}",
        deny.detail
    );
    assert!(
        deny.detail.contains("aws:PrincipalOrgID"),
        "{}",
        deny.detail
    );
}

// ---------------------------------------------------------------------------
// Azure
// ---------------------------------------------------------------------------

#[test]
fn azure_assignment_deny_names_assignment_and_definition() {
    let exp = explain(
        "restrict_regions",
        "01-restrict-regions",
        "azure-deny-disallowed-location",
    );
    assert_eq!(exp.decision, ExpectedDecision::Deny);
    assert_eq!(
        exp.summary,
        "DENIED by az_assign_mg_prod_restrict_regions_prod_us_eu, \
         az_assign_mg_root_restrict_regions_global"
    );
    let prod = step(&exp, "az_assign_mg_prod_restrict_regions_prod_us_eu");
    assert_eq!(prod.artifact_kind, "azure_assignment");
    assert_eq!(prod.outcome, "deny");
    assert!(
        prod.detail.contains("\"Allowed locations (prod)\""),
        "{}",
        prod.detail
    );
    assert!(prod.detail.contains("at mg-prod"), "{}", prod.detail);
    assert!(prod.detail.contains("effect Deny"), "{}", prod.detail);
}

#[test]
fn azure_active_exemption_allows_with_expiry_detail() {
    let exp = explain(
        "block_public_storage",
        "02-block-public-storage",
        "azure-allow-sandbox-exemption-before-expiry",
    );
    assert_eq!(exp.decision, ExpectedDecision::Allow);
    assert_eq!(
        exp.summary,
        "ALLOWED (no matching deny; exempted by az_exempt_wv_sandbox_demo)"
    );
    let exemption = step(&exp, "az_exempt_wv_sandbox_demo");
    assert_eq!(
        exemption.step, 1,
        "exemptions are checked before the assignment"
    );
    assert_eq!(exemption.artifact_kind, "azure_exemption");
    assert_eq!(exemption.outcome, "exempt");
    assert!(exemption.detail.contains("expiresOn 2027-06-01T00:00:00Z"));
    assert!(exemption.detail.contains("at mg-sandbox"));
    assert!(exemption.detail.contains("active at 2026-12-02T00:00:00Z"));
    let assignment = step(&exp, "az_assign_mg_root_block_public_storage");
    assert_eq!(assignment.outcome, "exempt");
}

#[test]
fn azure_expired_exemption_grants_nothing_and_denies() {
    let exp = explain(
        "block_public_storage",
        "02-block-public-storage",
        "azure-deny-sandbox-exemption-after-expiry",
    );
    assert_eq!(exp.decision, ExpectedDecision::Deny);
    assert_eq!(
        exp.summary,
        "DENIED by az_assign_mg_root_block_public_storage"
    );
    let exemption = step(&exp, "az_exempt_wv_sandbox_demo");
    assert_eq!(exemption.outcome, "skipped");
    assert!(exemption.detail.contains("EXPIRED at 2027-06-02T00:00:00Z"));
    assert!(exemption.detail.contains("grants nothing"));
    assert_eq!(
        step(&exp, "az_assign_mg_root_block_public_storage").outcome,
        "deny"
    );
}

#[test]
fn azure_do_not_enforce_assignment_is_skipped() {
    let mut bundle = golden("01-restrict-regions");
    for assignment in &mut bundle.azure.assignments {
        assignment.enforcement_mode = poly_ir::AzureEnforcementMode::DoNotEnforce;
    }
    let vector = vector_of("restrict_regions", "azure-deny-disallowed-location");
    let exp = explain_vector(&bundle, &vector);
    assert_eq!(exp.decision, ExpectedDecision::Allow);
    assert!(!exp.passed);
    assert!(exp.steps.iter().all(|s| s.outcome == "skipped"), "{exp:#?}");
    assert!(exp.steps[0].detail.contains("DoNotEnforce"));
}

// ---------------------------------------------------------------------------
// GCP
// ---------------------------------------------------------------------------

#[test]
fn gcp_managed_org_policy_deny_and_shadowed_parent() {
    let exp = explain(
        "restrict_regions",
        "01-restrict-regions",
        "gcp-deny-excluded-by-prod-intersection",
    );
    assert_eq!(
        exp.summary,
        "DENIED by gcp_orgpol_folders_987654321_gcp_resource_locations"
    );
    let folder = step(&exp, "gcp_orgpol_folders_987654321_gcp_resource_locations");
    assert_eq!(folder.step, 1, "most specific policy is explained first");
    assert_eq!(folder.artifact_kind, "gcp_org_policy");
    assert_eq!(folder.outcome, "deny");
    assert!(
        folder
            .detail
            .contains("constraints/gcp.resourceLocations at folders/987654321")
    );
    assert!(
        folder.detail.contains("`us-west2` DENIED"),
        "{}",
        folder.detail
    );
    let org = step(
        &exp,
        "gcp_orgpol_organizations_123456789_gcp_resource_locations",
    );
    assert_eq!(org.outcome, "skipped");
    assert!(org.detail.contains("not part of the effective policy"));
}

#[test]
fn gcp_custom_cel_constraint_deny_shows_cel_and_action() {
    let exp = explain(
        "require_cmk_encryption",
        "04-require-cmk-encryption",
        "gcp-deny-bucket-without-cmek",
    );
    assert_eq!(exp.decision, ExpectedDecision::Deny);
    let custom = step(
        &exp,
        "gcp_orgpol_folders_987654321_custom_require_cmk_storage_bucket",
    );
    assert_eq!(custom.artifact_kind, "gcp_custom_constraint");
    assert_eq!(custom.outcome, "deny");
    assert!(
        custom
            .detail
            .contains("custom.requireCmkStorageBucket at folders/987654321")
    );
    assert!(
        custom
            .detail
            .contains("custom constraint gcp_cc_require_cmk_encryption")
    );
    assert!(custom.detail.contains("DENY when `"), "{}", custom.detail);
    assert!(
        custom.detail.contains("defaultKmsKeyName"),
        "{}",
        custom.detail
    );
    assert!(custom.detail.contains("=> true"), "{}", custom.detail);
    assert_eq!(
        exp.summary,
        "DENIED by gcp_orgpol_folders_987654321_custom_require_cmk_storage_bucket"
    );

    let allow = explain(
        "require_cmk_encryption",
        "04-require-cmk-encryption",
        "gcp-allow-bucket-with-cmek",
    );
    assert_eq!(allow.steps.len(), 1);
    assert_eq!(allow.steps[0].outcome, "pass");
    assert!(
        allow.steps[0].detail.contains("=> false"),
        "{}",
        allow.steps[0].detail
    );
}

// ---------------------------------------------------------------------------
// Fail-closed & fidelity
// ---------------------------------------------------------------------------

#[test]
fn unsimulated_vector_level_problem_becomes_simulator_step() {
    let mut vector = vector_of("restrict_regions", "aws-deny-disallowed-region");
    vector.now_utc = "not-a-time".to_owned();
    let exp = explain_vector(&golden("01-restrict-regions"), &vector);
    assert!(!exp.passed);
    assert_eq!(exp.unsimulated.len(), 1);
    let last = exp.steps.last().expect("simulator step");
    assert_eq!(last.artifact_kind, "simulator");
    assert_eq!(last.outcome, "unsimulated");
    assert!(last.detail.contains("nowUtc"), "{}", last.detail);
    assert!(
        exp.summary
            .contains("[UNSIMULATED: 1 construct(s); vector fails closed]")
    );
}

#[test]
fn unparseable_scp_document_is_attributed_to_its_artifact() {
    let mut bundle = golden("01-restrict-regions");
    bundle.aws.scps[0].document_json = "{not json".to_owned();
    let broken = bundle.aws.scps[0].logical_id.clone();
    let vector = vector_of("restrict_regions", "aws-deny-disallowed-region");
    let exp = explain_vector(&bundle, &vector);
    assert!(!exp.passed);
    let doc = step(&exp, &broken);
    assert_eq!(doc.outcome, "unsimulated");
    assert!(
        exp.steps.iter().all(|s| s.artifact_kind != "simulator"),
        "the unsimulated reason is attributed to the SCP step: {exp:#?}"
    );
}

/// Every Golden vector: explanation agrees with the simulator, steps are well-formed, and
/// every deny decision is attributed to at least one `deny` step.
#[test]
fn every_golden_vector_explanation_is_faithful_to_the_simulator() {
    let mut explained = 0;
    for (control, dir) in PAIRS {
        let bundle = golden(dir);
        for vector in suite(control).vectors {
            let sim = evaluate_vector(&bundle, &vector);
            let exp = explain_vector(&bundle, &vector);
            let text = format_explanation_text(&exp);
            assert_eq!(exp.decision, sim.decision, "{text}");
            assert_eq!(exp.passed, sim.passed, "{text}");
            assert!(exp.passed, "{text}");
            assert_eq!(exp.matched_artifacts, sim.matched_artifacts);
            assert_eq!(exp.unsimulated, sim.unsimulated);
            assert_eq!(exp.vector_id, vector.id);
            assert_eq!(exp.target_path, vector.target_path);
            for (index, step) in exp.steps.iter().enumerate() {
                assert_eq!(step.step, index + 1, "{text}");
                assert!(OUTCOMES.contains(&step.outcome.as_str()), "{text}");
                assert!(KINDS.contains(&step.artifact_kind.as_str()), "{text}");
                assert_ne!(step.artifact_kind, "simulator", "{text}");
                assert!(!step.detail.is_empty(), "{text}");
            }
            let denies = steps_with(&exp, "deny");
            match exp.decision {
                ExpectedDecision::Deny => {
                    assert!(!denies.is_empty(), "deny not attributed:\n{text}");
                    assert!(exp.summary.starts_with("DENIED by "), "{text}");
                    for d in denies {
                        assert!(exp.summary.contains(&d.artifact_id), "{text}");
                    }
                }
                ExpectedDecision::Allow => {
                    assert!(denies.is_empty(), "{text}");
                    assert!(exp.summary.starts_with("ALLOWED ("), "{text}");
                }
            }
            explained += 1;
        }
    }
    assert_eq!(
        explained, 69,
        "all Golden conformance vectors are explained"
    );
}

// ---------------------------------------------------------------------------
// Rendering determinism
// ---------------------------------------------------------------------------

#[test]
fn text_markdown_and_json_are_deterministic() {
    for (control, dir) in PAIRS {
        let bundle = golden(dir);
        for vector in suite(control).vectors {
            let a = explain_vector(&bundle, &vector);
            let b = explain_vector(&bundle.clone(), &vector.clone());
            assert_eq!(a, b);
            assert_eq!(format_explanation_text(&a), format_explanation_text(&b));
            assert_eq!(
                format_explanation_markdown(&a),
                format_explanation_markdown(&b)
            );
            assert_eq!(
                serde_json::to_string(&a).unwrap(),
                serde_json::to_string(&b).unwrap()
            );
        }
    }
}

#[test]
fn text_rendering_is_exact() {
    let exp = explain(
        "restrict_regions",
        "01-restrict-regions",
        "gcp-deny-excluded-by-prod-intersection",
    );
    let expected = "\
Vector: gcp-deny-excluded-by-prod-intersection
Description: Deny GCP bucket in us-west2 on prod folder after intersection with data-residency policy
Cloud: gcp
Now (UTC): 2026-12-02T00:00:00Z
Target path: organizations/123456789 > folders/987654321
Decision: deny (expected deny) => PASS
Summary: DENIED by gcp_orgpol_folders_987654321_gcp_resource_locations
Steps:
  1. [deny] gcp_org_policy gcp_orgpol_folders_987654321_gcp_resource_locations: org policy on constraints/gcp.resourceLocations at folders/987654321: location `us-west2` DENIED — not in allowedValues [in:europe-west1-locations, in:us-east1-locations]
  2. [skipped] gcp_org_policy gcp_orgpol_organizations_123456789_gcp_resource_locations: org policy on constraints/gcp.resourceLocations at organizations/123456789: not part of the effective policy (a more specific policy does not inherit it)
Matched artifacts:
  - gcp:gcp_orgpol_folders_987654321_gcp_resource_locations#constraints/gcp.resourceLocations
";
    assert_eq!(format_explanation_text(&exp), expected);
}

#[test]
fn markdown_rendering_has_table_and_escapes_cells() {
    let mut exp = explain(
        "block_public_storage",
        "02-block-public-storage",
        "azure-allow-sandbox-exemption-before-expiry",
    );
    let md = format_explanation_markdown(&exp);
    assert!(md.starts_with("### `azure-allow-sandbox-exemption-before-expiry`\n\n"));
    assert!(
        md.contains("**PASS** ALLOWED (no matching deny; exempted by az_exempt_wv_sandbox_demo)")
    );
    assert!(
        md.contains(
            "| # | Outcome | Kind | Artifact | Detail |\n| --- | --- | --- | --- | --- |\n"
        )
    );
    assert!(md.contains("| 1 | exempt | `azure_exemption` | `az_exempt_wv_sandbox_demo` | "));
    assert!(md.ends_with('\n'));

    exp.steps[0].detail = "a | b\nc".to_owned();
    let md = format_explanation_markdown(&exp);
    assert!(md.contains("| a \\| b c |"), "{md}");
    // Every table row keeps exactly five columns (6 unescaped pipes).
    for line in md.lines().filter(|l| l.starts_with("| 1 ")) {
        assert_eq!(line.replace("\\|", "").matches('|').count(), 6, "{line}");
    }
}

#[test]
fn json_uses_camel_case_contract() {
    let exp = explain(
        "block_public_storage",
        "02-block-public-storage",
        "aws-rcp-deny-external-org-s3-access",
    );
    let value: Value = serde_json::to_value(&exp).unwrap();
    let object = value.as_object().unwrap();
    let keys: Vec<&str> = object.keys().map(String::as_str).collect();
    for key in [
        "vectorId",
        "description",
        "cloud",
        "nowUtc",
        "targetPath",
        "decision",
        "expected",
        "passed",
        "summary",
        "matchedArtifacts",
        "unsimulated",
        "steps",
    ] {
        assert!(keys.contains(&key), "missing `{key}` in {keys:?}");
    }
    assert_eq!(value["cloud"], json!("aws"));
    assert_eq!(value["decision"], json!("deny"));
    assert_eq!(value["expected"], json!("deny"));
    assert_eq!(
        value["steps"][0],
        json!({
            "step": 1,
            "artifactId": "aws_rcp_r_ab12_slot_0:EnforceS3OrgPerimeter",
            "artifactKind": "aws_rcp",
            "outcome": "deny",
            "detail": exp.steps[0].detail,
        })
    );
}

//! GCP lowering, Managed Constraint Conflict Merger & Custom CEL tests (Ticket 10).
//!
//! Compiles the real Golden 5 specs against the checked-in `schema-pack.v1.json` and runs every
//! GCP conformance vector through `poly-sim` against the **compiled** bundles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use poly_core::{CompileOptions, compile};
use poly_ir::{
    Cloud, CompileOutput, ConformanceSuite, CoverageStatus, DiagnosticCode, ExpectedDecision,
    GcpBundle, Lockfile, PolicyBundle, PolicySpec, SchemaPack,
};
use poly_sim::evaluate_suite;

const NOW: &str = "2026-12-02T00:00:00Z";

/// `(conformance suite, golden dir, spec file)`.
const GOLDENS: [(&str, &str, &str); 5] = [
    ("restrict_regions", "01-restrict-regions", "spec.json"),
    (
        "block_public_storage",
        "02-block-public-storage",
        "spec.json",
    ),
    (
        "require_tags_on_create",
        "03-require-tags-on-create",
        "spec.json",
    ),
    (
        "require_cmk_encryption",
        "04-require-cmk-encryption",
        "spec.json",
    ),
    (
        "protect_audit_logging",
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn schema_pack() -> SchemaPack {
    load_json("schemas/snapshots/schema-pack.v1.json")
}

fn golden_spec(dir: &str, file: &str) -> PolicySpec {
    load_json(&format!("tests/golden/{dir}/{file}"))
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

fn assert_clean(out: &CompileOutput, label: &str) -> PolicyBundle {
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(
        errors.is_empty(),
        "{label}: unexpected error diagnostics: {errors:#?}"
    );
    assert!(
        !out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT),
        "{label}: unexpected E_SCHEMA_DRIFT"
    );
    out.bundle
        .clone()
        .unwrap_or_else(|| panic!("{label}: no bundle emitted"))
}

fn gcp_suite(control: &str) -> ConformanceSuite {
    let mut suite: ConformanceSuite = load_json(&format!("conformance/{control}.json"));
    suite.vectors.retain(|v| v.cloud == Cloud::Gcp);
    suite
}

#[test]
fn golden_specs_compile_cleanly_and_pass_every_gcp_conformance_vector() {
    let mut total = 0usize;
    let mut passed = 0usize;
    for (control, dir, file) in GOLDENS {
        let bundle = assert_clean(&compile_spec(&golden_spec(dir, file)), dir);
        let report = evaluate_suite(&bundle, &gcp_suite(control));
        assert!(report.errors.is_empty(), "{control}: {:?}", report.errors);
        assert!(
            report.all_passed(),
            "{control}:\n{}",
            report.failure_report()
        );
        total += report.total;
        passed += report.passed;
    }
    // 3 restrict_regions + 4 block_public_storage + 0 tags + 2 cmk + 7 audit logging.
    assert_eq!(total, 16, "every GCP conformance vector is exercised");
    assert_eq!(passed, total, "100% of GCP conformance vectors pass");
}

#[test]
fn compiled_gcp_sections_match_golden_expected_bundles() {
    for (_, dir, file) in GOLDENS {
        let bundle = assert_clean(&compile_spec(&golden_spec(dir, file)), dir);
        let expected: Value = load_json(&format!("tests/golden/{dir}/expected-bundle.json"));
        let expected_gcp: GcpBundle = serde_json::from_value(expected["gcp"].clone()).unwrap();
        assert_eq!(
            bundle.gcp, expected_gcp,
            "{dir}: GCP bundle section drifted from golden"
        );

        let expected_entries = expected["coverage"]["entries"].as_array().unwrap();
        for entry in bundle
            .coverage
            .entries
            .iter()
            .filter(|e| e.cloud == Cloud::Gcp)
        {
            let golden = expected_entries
                .iter()
                .find(|g| {
                    g["cloud"] == "gcp"
                        && g["policyId"] == entry.policy_id
                        && g["scope"] == entry.scope
                })
                .unwrap_or_else(|| panic!("{dir}: no golden coverage for {}", entry.policy_id));
            let ids: Vec<String> =
                serde_json::from_value(golden["artifactLogicalIds"].clone()).unwrap();
            assert_eq!(
                entry.artifact_logical_ids, ids,
                "{dir}: attribution for {}",
                entry.policy_id
            );
        }
    }
}

#[test]
fn golden_01_prod_folder_region_intersection_is_deterministic() {
    let bundle = assert_clean(
        &compile_spec(&golden_spec("01-restrict-regions", "spec.json")),
        "01",
    );
    let prod = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == "folders/987654321")
        .expect("prod folder resourceLocations policy");
    assert_eq!(prod.constraint_name, "constraints/gcp.resourceLocations");
    // [us-east-1, us-west-2, eu-west-1] ∩ [us-east-1, eu-west-1, ap-southeast-1]
    assert_eq!(prod.rules.len(), 1);
    assert_eq!(
        prod.rules[0].allowed_values,
        ["in:europe-west1-locations", "in:us-east1-locations"]
    );
    assert_eq!(
        prod.source_policy_ids,
        [
            "restrict-regions-prod-data-residency",
            "restrict-regions-prod-us-eu"
        ]
    );

    // Policy order in the spec never changes the merged output.
    let mut reversed = golden_spec("01-restrict-regions", "spec.json");
    reversed.policies.reverse();
    let again = assert_clean(&compile_spec(&reversed), "01 reversed");
    assert_eq!(
        again.gcp, bundle.gcp,
        "GCP merge is independent of policy order"
    );
}

#[test]
fn empty_region_intersection_fails_with_gcp_constraint_conflict() {
    let out = compile_spec(&golden_spec("05-org-edge-cases", "spec-gcp-conflict.json"));
    assert!(out.bundle.is_none(), "conflicting spec emits no bundle");
    let conflict = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT)
        .expect("E_GCP_CONSTRAINT_CONFLICT diagnostic");
    assert!(conflict.is_error());
    assert_eq!(conflict.cloud, Some(Cloud::Gcp));
    for needle in [
        "gcp-us-only",
        "gcp-eu-only",
        "folders/987654321",
        "in:us-east1-locations",
        "in:europe-west1-locations",
    ] {
        assert!(
            conflict.message.contains(needle),
            "message names `{needle}`: {}",
            conflict.message
        );
    }
}

fn gcp_only_spec(policies: Value) -> PolicySpec {
    serde_json::from_value(json!({
        "schemaVersion": "policy-spec.v1",
        "org": {
            "breakGlass": {
                "gcpPrincipals": ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"]
            },
            "scopes": {
                "root": { "targets": { "gcp": [{ "kind": "organization", "id": "organizations/123456789" }] } },
                "prod": { "parent": "root", "targets": { "gcp": [{ "kind": "folder", "id": "folders/987654321" }] } },
                "sandbox": { "parent": "root", "targets": { "gcp": [{ "kind": "project", "id": "projects/sandbox-1" }] } }
            }
        },
        "policies": policies
    }))
    .expect("valid GCP-only PolicySpec")
}

fn org_policy_hatch(id: &str, enforce: bool) -> Value {
    json!({
        "id": id, "scopes": ["prod"], "clouds": ["gcp"],
        "escapeHatches": { "gcp": {
            "kind": "gcp_org_policy",
            "constraint": "constraints/storage.uniformBucketLevelAccess",
            "enforce": enforce
        } }
    })
}

#[test]
fn contradictory_boolean_constraints_conflict_and_identical_ones_merge() {
    let out = compile_spec(&gcp_only_spec(json!([
        org_policy_hatch("ubla-on", true),
        org_policy_hatch("ubla-off", false)
    ])));
    assert!(out.bundle.is_none());
    let conflict = out
        .diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT)
        .expect("boolean conflict");
    assert!(conflict.message.contains("ubla-on") && conflict.message.contains("ubla-off"));

    let out = compile_spec(&gcp_only_spec(json!([
        org_policy_hatch("ubla-a", true),
        org_policy_hatch("ubla-b", true)
    ])));
    let bundle = assert_clean(&out, "identical booleans");
    assert_eq!(bundle.gcp.org_policies.len(), 1);
    let op = &bundle.gcp.org_policies[0];
    assert_eq!(op.source_policy_ids, ["ubla-a", "ubla-b"]);
    assert_eq!(op.rules.len(), 1);
    assert_eq!(op.rules[0].enforce, Some(true));
}

#[test]
fn require_cmk_database_scope_emits_cloud_sql_custom_constraint() {
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "cmk-all", "scopes": ["prod"], "clouds": ["gcp"],
        "intent": { "kind": "require_cmk_encryption", "scopes": ["object_storage", "database", "secrets"] }
    }])));
    let bundle = assert_clean(&out, "cmk database");
    let names: Vec<&str> = bundle
        .gcp
        .custom_constraints
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(
        names,
        [
            "organizations/123456789/customConstraints/custom.requireCmkSqlInstance",
            "organizations/123456789/customConstraints/custom.requireCmkStorageBucket",
        ]
    );
    let sql = &bundle.gcp.custom_constraints[0];
    assert_eq!(sql.parent_org, "organizations/123456789");
    assert_eq!(sql.resource_types, ["sqladmin.googleapis.com/Instance"]);
    assert_eq!(sql.method_types, ["CREATE", "UPDATE"]);
    assert_eq!(
        sql.condition_cel,
        "!has(resource.diskEncryptionConfiguration.kmsKeyName) || resource.diskEncryptionConfiguration.kmsKeyName == ''"
    );
    let entry = bundle
        .coverage
        .entries
        .iter()
        .find(|e| e.policy_id == "cmk-all")
        .unwrap();
    assert_eq!(entry.status, CoverageStatus::Enforced);
    assert_eq!(
        entry.artifact_logical_ids.len(),
        4,
        "{:?}",
        entry.artifact_logical_ids
    );
}

#[test]
fn require_cmk_without_gcp_supported_scope_fails_closed() {
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "cmk-block-only", "scopes": ["prod"], "clouds": ["gcp"],
        "intent": { "kind": "require_cmk_encryption", "scopes": ["block_storage"] }
    }])));
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL)
    );
}

fn cel_hatch(id: &str, resource_type: &str, cel: &str) -> Value {
    json!({
        "id": id, "scopes": ["prod"], "clouds": ["gcp"],
        "escapeHatches": { "gcp": {
            "kind": "gcp_cel",
            "resourceTypes": [resource_type],
            "methodTypes": ["CREATE", "UPDATE"],
            "conditionCel": cel,
            "actionType": "DENY"
        } }
    })
}

#[test]
fn gcp_cel_escape_hatch_lowers_to_custom_constraint() {
    let out = compile_spec(&gcp_only_spec(json!([cel_hatch(
        "deny-public-sql-ip",
        "sqladmin.googleapis.com/Instance",
        "resource.settings.ipConfiguration.ipv4Enabled == true"
    )])));
    let bundle = assert_clean(&out, "gcp_cel");
    assert_eq!(bundle.gcp.custom_constraints.len(), 1);
    let cc = &bundle.gcp.custom_constraints[0];
    assert_eq!(cc.logical_id, "gcp_cc_deny_public_sql_ip");
    assert_eq!(
        cc.name,
        "organizations/123456789/customConstraints/custom.denyPublicSqlIp"
    );
    let op = &bundle.gcp.org_policies[0];
    assert_eq!(op.constraint_name, "custom.denyPublicSqlIp");
    assert_eq!(op.parent_target, "folders/987654321");
    assert_eq!(op.rules[0].enforce, Some(true));
}

#[test]
fn gcp_cel_with_invalid_syntax_fails_with_schema_drift() {
    let out = compile_spec(&gcp_only_spec(json!([cel_hatch(
        "broken-cel",
        "storage.googleapis.com/Bucket",
        "!has(resource.encryption.defaultKmsKeyName"
    )])));
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
    );
}

#[test]
fn gcp_cel_with_unknown_field_or_resource_fails_with_schema_drift() {
    for (resource_type, cel) in [
        (
            "storage.googleapis.com/Bucket",
            "resource.softDeletePolicy.retentionDurationSeconds == 0",
        ),
        (
            "compute.googleapis.com/Instance",
            "resource.name.startsWith('x')",
        ),
    ] {
        let out = compile_spec(&gcp_only_spec(json!([cel_hatch(
            "bad-cel",
            resource_type,
            cel
        )])));
        assert!(out.bundle.is_none(), "{resource_type}: {cel}");
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT),
            "{resource_type}: {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn unknown_managed_constraint_escape_hatch_fails_with_schema_drift() {
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "bogus", "scopes": ["prod"], "clouds": ["gcp"],
        "escapeHatches": { "gcp": { "kind": "gcp_org_policy", "constraint": "constraints/made.upConstraint", "enforce": true } }
    }])));
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
    );
}

#[test]
fn scope_waiver_on_child_project_emits_conditional_override() {
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "pap", "scopes": ["root"], "clouds": ["gcp"],
        "intent": { "kind": "block_public_storage", "storageTypes": ["object"] },
        "waivers": [{
            "id": "wv", "scope": "sandbox", "owner": "sec@example.com",
            "reason": "demo", "expiresAt": "2027-01-15T00:00:00Z"
        }]
    }])));
    let bundle = assert_clean(&out, "waiver");
    let ovr = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == "projects/sandbox-1")
        .expect("override on waived project");
    assert_eq!(ovr.rules.len(), 2);
    assert_eq!(ovr.rules[0].enforce, Some(false));
    assert_eq!(
        ovr.rules[0].condition_cel.as_deref(),
        Some("request.time < timestamp('2027-01-15T00:00:00Z')")
    );
    assert_eq!(ovr.rules[1].enforce, Some(true));
    assert_eq!(ovr.rules[1].condition_cel, None);
    // No override for the unwaived prod folder.
    assert!(
        !bundle
            .gcp
            .org_policies
            .iter()
            .any(|p| p.parent_target == "folders/987654321")
    );
}

#[test]
fn unwaived_policy_on_same_target_is_never_relaxed_by_another_policys_waiver() {
    let out = compile_spec(&gcp_only_spec(json!([
        {
            "id": "pap-root", "scopes": ["root"], "clouds": ["gcp"],
            "intent": { "kind": "block_public_storage", "storageTypes": ["object"] },
            "waivers": [{
                "id": "wv", "scope": "sandbox", "owner": "sec@example.com",
                "reason": "demo", "expiresAt": "2027-01-15T00:00:00Z"
            }]
        },
        {
            "id": "pap-sandbox", "scopes": ["sandbox"], "clouds": ["gcp"],
            "intent": { "kind": "block_public_storage", "storageTypes": ["object"] }
        }
    ])));
    let bundle = assert_clean(&out, "mixed waiver");
    let sandbox = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == "projects/sandbox-1")
        .unwrap();
    assert_eq!(sandbox.source_policy_ids, ["pap-root", "pap-sandbox"]);
    assert_eq!(
        sandbox.rules.len(),
        1,
        "unwaived contribution keeps enforcement unconditional"
    );
    assert_eq!(sandbox.rules[0].enforce, Some(true));
}

#[test]
fn require_tags_on_gcp_stays_unsupported_without_escape_hatch() {
    let out = compile_spec(&golden_spec(
        "03-require-tags-on-create",
        "spec-fail-closed.json",
    ));
    assert!(out.bundle.is_none());
    assert!(out.diagnostics.iter().any(|d| {
        d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.cloud == Some(Cloud::Gcp)
    }));
}

// ---------------------------------------------------------------------------
// Hierarchy region guard (`constraints/gcp.resourceLocations`, ticket v0.2-02)
// ---------------------------------------------------------------------------

const ORG: &str = "organizations/123456789";
const PROD_FOLDER: &str = "folders/987654321";
const ENV_FOLDER: &str = "folders/555000111";
const APP_PROJECT: &str = "projects/app-1";

/// `root (org) -> prod (folder)` and `root -> env (folder) -> app (project)`.
fn hierarchy_spec(policies: Value) -> PolicySpec {
    serde_json::from_value(json!({
        "schemaVersion": "policy-spec.v1",
        "org": {
            "breakGlass": {
                "gcpPrincipals": ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"]
            },
            "scopes": {
                "root": { "targets": { "gcp": [{ "kind": "organization", "id": ORG }] } },
                "prod": { "parent": "root", "targets": { "gcp": [{ "kind": "folder", "id": PROD_FOLDER }] } },
                "env": { "parent": "root", "targets": { "gcp": [{ "kind": "folder", "id": ENV_FOLDER }] } },
                "app": { "parent": "env", "targets": { "gcp": [{ "kind": "project", "id": APP_PROJECT }] } }
            }
        },
        "policies": policies
    }))
    .expect("valid GCP hierarchy PolicySpec")
}

fn restrict_regions(id: &str, scope: &str, regions: &[&str]) -> Value {
    json!({
        "id": id, "scopes": [scope], "clouds": ["gcp"],
        "intent": { "kind": "restrict_regions", "regions": regions }
    })
}

fn allowed_on(bundle: &PolicyBundle, target: &str) -> Vec<String> {
    let op = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| {
            p.parent_target == target && p.constraint_name == "constraints/gcp.resourceLocations"
        })
        .unwrap_or_else(|| panic!("resourceLocations policy on {target}"));
    assert_eq!(op.rules.len(), 1);
    op.rules[0].allowed_values.clone()
}

fn region_conflicts(out: &CompileOutput) -> Vec<&poly_ir::Diagnostic> {
    out.diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT)
        .collect()
}

#[test]
fn child_narrowing_ancestor_regions_is_kept_cleanly() {
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions(
            "root-regions",
            "root",
            &["us-east-1", "us-west-2", "eu-west-1"]
        ),
        restrict_regions("prod-regions", "prod", &["us-east-1", "eu-west-1"])
    ])));
    let bundle = assert_clean(&out, "narrowing");
    assert!(region_conflicts(&out).is_empty());
    assert_eq!(
        allowed_on(&bundle, ORG),
        [
            "in:europe-west1-locations",
            "in:us-east1-locations",
            "in:us-west2-locations"
        ]
    );
    assert_eq!(
        allowed_on(&bundle, PROD_FOLDER),
        ["in:europe-west1-locations", "in:us-east1-locations"]
    );
}

#[test]
fn child_attempting_to_widen_is_clamped_to_ancestor_intersection() {
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions("root-regions", "root", &["us-east-1", "eu-west-1"]),
        restrict_regions("prod-regions", "prod", &["us-east-1", "ap-southeast-1"])
    ])));
    let bundle = assert_clean(&out, "widening");
    assert!(region_conflicts(&out).is_empty());
    let prod = allowed_on(&bundle, PROD_FOLDER);
    assert_eq!(prod, ["in:us-east1-locations"]);
    assert!(
        !prod.iter().any(|v| v.contains("asia-southeast1")),
        "child never widens past its ancestor: {prod:?}"
    );
    let op = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == PROD_FOLDER)
        .unwrap();
    assert_eq!(op.source_policy_ids, ["prod-regions"]);

    // Policy order never changes the clamped output.
    let reversed = hierarchy_spec(json!([
        restrict_regions("prod-regions", "prod", &["us-east-1", "ap-southeast-1"]),
        restrict_regions("root-regions", "root", &["us-east-1", "eu-west-1"])
    ]));
    let again = assert_clean(&compile_spec(&reversed), "widening reversed");
    assert_eq!(again.gcp, bundle.gcp);
}

#[test]
fn disjoint_child_fails_closed_with_gcp_constraint_conflict() {
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions("root-regions", "root", &["us-east-1"]),
        restrict_regions("prod-regions", "prod", &["ap-southeast-1"])
    ])));
    assert!(out.bundle.is_none(), "disjoint child emits no bundle");
    let conflicts = region_conflicts(&out);
    assert_eq!(conflicts.len(), 1, "{conflicts:#?}");
    let conflict = conflicts[0];
    assert!(conflict.is_error());
    assert_eq!(conflict.cloud, Some(Cloud::Gcp));
    assert_eq!(conflict.policy_id.as_deref(), Some("prod-regions"));
    assert_eq!(conflict.scope.as_deref(), Some("prod"));
    for needle in [
        "prod-regions",
        "root-regions",
        "`prod`",
        "`root`",
        PROD_FOLDER,
        "in:asia-southeast1-locations",
        "in:us-east1-locations",
    ] {
        assert!(
            conflict.message.contains(needle),
            "message names `{needle}`: {}",
            conflict.message
        );
    }
}

#[test]
fn three_level_hierarchy_clamps_transitively() {
    // root=[us-east-1, us-west-2, eu-west-1]; env widens with ap-southeast-1 (clamped to
    // [us-east-1, eu-west-1]); app asks for [us-west-2, eu-west-1, ap-southeast-1] and must be
    // clamped against env's *effective* allowlist, not root's: only europe-west1 survives.
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions(
            "app-regions",
            "app",
            &["us-west-2", "eu-west-1", "ap-southeast-1"]
        ),
        restrict_regions(
            "env-regions",
            "env",
            &["us-east-1", "eu-west-1", "ap-southeast-1"]
        ),
        restrict_regions(
            "root-regions",
            "root",
            &["us-east-1", "us-west-2", "eu-west-1"]
        )
    ])));
    let bundle = assert_clean(&out, "3-level");
    assert_eq!(
        allowed_on(&bundle, ENV_FOLDER),
        ["in:europe-west1-locations", "in:us-east1-locations"]
    );
    assert_eq!(
        allowed_on(&bundle, APP_PROJECT),
        ["in:europe-west1-locations"]
    );

    // Skipping a non-enforcing middle scope still clamps against the nearest enforcing ancestor.
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions("root-regions", "root", &["us-east-1", "eu-west-1"]),
        restrict_regions("app-regions", "app", &["eu-west-1", "ap-southeast-1"])
    ])));
    let bundle = assert_clean(&out, "3-level skip");
    assert_eq!(
        allowed_on(&bundle, APP_PROJECT),
        ["in:europe-west1-locations"]
    );

    // A grandchild disjoint from the transitively clamped middle scope fails closed.
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions("root-regions", "root", &["us-east-1", "eu-west-1"]),
        restrict_regions("env-regions", "env", &["us-east-1", "ap-southeast-1"]),
        restrict_regions("app-regions", "app", &["eu-west-1"])
    ])));
    assert!(out.bundle.is_none());
    let conflicts = region_conflicts(&out);
    assert_eq!(conflicts.len(), 1, "{conflicts:#?}");
    assert_eq!(conflicts[0].scope.as_deref(), Some("app"));
    assert!(
        conflicts[0].message.contains("`env`"),
        "{}",
        conflicts[0].message
    );
}

#[test]
fn deny_only_child_inherits_ancestor_allowlist_instead_of_replacing_it() {
    let out = compile_spec(&hierarchy_spec(json!([
        restrict_regions("root-regions", "root", &["us-east-1", "eu-west-1"]),
        {
            "id": "prod-deny", "scopes": ["prod"], "clouds": ["gcp"],
            "escapeHatches": { "gcp": {
                "kind": "gcp_org_policy",
                "constraint": "constraints/gcp.resourceLocations",
                "deniedValues": ["in:asia-southeast1-locations"]
            } }
        }
    ])));
    let bundle = assert_clean(&out, "deny-only child");
    let op = bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == PROD_FOLDER)
        .unwrap();
    assert_eq!(
        op.rules[0].allowed_values,
        ["in:europe-west1-locations", "in:us-east1-locations"]
    );
    // GCP forbids allowedValues + deniedValues on one rule; the deny list folds into the allowlist.
    assert!(op.rules[0].denied_values.is_empty());
}

// ---------------------------------------------------------------------------
// v0.2 Track 2 preventive controls (Wave 2B GCP lowering)
// ---------------------------------------------------------------------------

const VM_EXTERNAL_IP: &str = "constraints/compute.vmExternalIpAccess";
const SQL_PUBLIC_IP: &str = "constraints/sql.restrictPublicIp";
const SA_KEY_CREATION: &str = "constraints/iam.disableServiceAccountKeyCreation";
const SERVICE_USAGE: &str = "constraints/gcp.restrictServiceUsage";
const MEMBER_DOMAINS: &str = "constraints/iam.allowedPolicyMemberDomains";
const SANDBOX_PROJECT: &str = "projects/sandbox-1";

fn intent_policy(id: &str, scope: &str, intent: Value) -> Value {
    json!({ "id": id, "scopes": [scope], "clouds": ["gcp"], "intent": intent })
}

fn org_policy<'a>(
    bundle: &'a PolicyBundle,
    target: &str,
    constraint: &str,
) -> &'a poly_ir::GcpOrgPolicy {
    bundle
        .gcp
        .org_policies
        .iter()
        .find(|p| p.parent_target == target && p.constraint_name == constraint)
        .unwrap_or_else(|| panic!("{constraint} on {target}: {:#?}", bundle.gcp.org_policies))
}

fn conflicts(out: &CompileOutput) -> Vec<&poly_ir::Diagnostic> {
    out.diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT)
        .collect()
}

fn assert_fails_with(out: &CompileOutput, code: DiagnosticCode, label: &str) {
    assert!(out.bundle.is_none(), "{label}: no bundle on failure");
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == code && d.cloud == Some(Cloud::Gcp) && d.is_error()),
        "{label}: expected {code:?}: {:#?}",
        out.diagnostics
    );
}

fn assert_single_rule(op: &poly_ir::GcpOrgPolicy) -> &poly_ir::GcpOrgPolicyRule {
    assert_eq!(op.rules.len(), 1, "{op:#?}");
    assert!(!op.inherit_from_parent && !op.reset);
    let rule = &op.rules[0];
    assert_eq!(rule.condition_cel, None);
    assert_eq!(rule.allow_all, None);
    rule
}

#[test]
fn require_tls_database_lowers_cloud_sql_require_ssl_cel_and_passes_gcp_vectors() {
    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "tls-db",
        "prod",
        json!({ "kind": "require_tls_in_transit", "services": ["database", "object_storage"], "minTlsVersion": "1.2" })
    )])));
    let bundle = assert_clean(&out, "tls database");

    assert_eq!(bundle.gcp.custom_constraints.len(), 1);
    let cc = &bundle.gcp.custom_constraints[0];
    assert_eq!(cc.logical_id, "gcp_cc_tls_db");
    assert_eq!(
        cc.name,
        "organizations/123456789/customConstraints/custom.requireSslCloudSql"
    );
    assert_eq!(cc.parent_org, ORG);
    assert_eq!(cc.display_name, "Require SSL/TLS on Cloud SQL Instances");
    assert_eq!(cc.resource_types, ["sqladmin.googleapis.com/Instance"]);
    assert_eq!(cc.method_types, ["CREATE", "UPDATE"]);
    assert_eq!(
        cc.condition_cel,
        "!has(resource.settings.ipConfiguration.requireSsl) || resource.settings.ipConfiguration.requireSsl == false"
    );
    assert_eq!(cc.action_type, poly_ir::GcpActionType::Deny);
    assert_eq!(cc.source_policy_id, "tls-db");

    let op = org_policy(&bundle, PROD_FOLDER, "custom.requireSslCloudSql");
    assert_eq!(assert_single_rule(op).enforce, Some(true));
    assert_eq!(op.source_policy_ids, ["tls-db"]);

    let suite = gcp_suite("require_tls_in_transit");
    assert_eq!(suite.vectors.len(), 2, "GCP TLS vectors");
    for vector in &suite.vectors {
        let result = poly_sim::evaluate_vector(&bundle, vector);
        assert!(
            result.passed,
            "{}: expected {:?}, got {:?}\n{:#?}",
            vector.id, result.expected, result.decision, result.trace
        );
    }
    let report = evaluate_suite(&bundle, &suite);
    assert!(report.all_passed(), "{}", report.failure_report());
}

#[test]
fn require_tls_without_database_fails_closed() {
    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "tls-storage",
        "prod",
        json!({ "kind": "require_tls_in_transit", "services": ["object_storage", "api"] })
    )])));
    assert_fails_with(&out, DiagnosticCode::E_UNSUPPORTED_CONTROL, "tls storage");
}

#[test]
fn block_public_network_lowers_vm_deny_all_and_sql_restrict_public_ip() {
    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "no-public-net",
        "prod",
        json!({ "kind": "block_public_network", "targets": ["compute_vm", "database"] })
    )])));
    let bundle = assert_clean(&out, "block public network");
    assert!(bundle.gcp.custom_constraints.is_empty());
    assert_eq!(bundle.gcp.org_policies.len(), 2);

    let vm = org_policy(&bundle, PROD_FOLDER, VM_EXTERNAL_IP);
    assert_eq!(
        vm.logical_id,
        "gcp_orgpol_folders_987654321_compute_vm_external_ip_access"
    );
    let rule = assert_single_rule(vm);
    assert_eq!(rule.deny_all, Some(true));
    assert_eq!(rule.enforce, None);
    assert!(
        rule.allowed_values.is_empty() && rule.denied_values.is_empty(),
        "GCP rejects values alongside denyAll: {rule:#?}"
    );

    let sql = org_policy(&bundle, PROD_FOLDER, SQL_PUBLIC_IP);
    let rule = assert_single_rule(sql);
    assert_eq!(rule.enforce, Some(true));
    assert_eq!(rule.deny_all, None);

    let entry = bundle
        .coverage
        .entries
        .iter()
        .find(|e| e.policy_id == "no-public-net" && e.cloud == Cloud::Gcp)
        .unwrap();
    assert_eq!(entry.status, CoverageStatus::Enforced);
    assert_eq!(
        entry.artifact_logical_ids,
        [
            "gcp_orgpol_folders_987654321_compute_vm_external_ip_access",
            "gcp_orgpol_folders_987654321_sql_restrict_public_ip"
        ]
    );
}

#[test]
fn block_public_network_single_targets_and_unsupported_target() {
    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "no-vm-ip",
        "prod",
        json!({ "kind": "block_public_network", "targets": ["compute_vm", "internet_gateway"] })
    )])));
    let bundle = assert_clean(&out, "vm + igw");
    assert_eq!(bundle.gcp.org_policies.len(), 1);
    assert_eq!(bundle.gcp.org_policies[0].constraint_name, VM_EXTERNAL_IP);

    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "no-sql-ip",
        "prod",
        json!({ "kind": "block_public_network", "targets": ["database"] })
    )])));
    let bundle = assert_clean(&out, "database only");
    assert_eq!(bundle.gcp.org_policies.len(), 1);
    assert_eq!(bundle.gcp.org_policies[0].constraint_name, SQL_PUBLIC_IP);

    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "no-igw",
        "prod",
        json!({ "kind": "block_public_network", "targets": ["internet_gateway"] })
    )])));
    assert_fails_with(&out, DiagnosticCode::E_UNSUPPORTED_CONTROL, "igw only");
}

fn vm_ip_hatch(id: &str, allowed: &[&str], denied: &[&str]) -> Value {
    json!({
        "id": id, "scopes": ["prod"], "clouds": ["gcp"],
        "escapeHatches": { "gcp": {
            "kind": "gcp_org_policy",
            "constraint": VM_EXTERNAL_IP,
            "allowedValues": allowed,
            "deniedValues": denied
        } }
    })
}

#[test]
fn vm_external_ip_deny_all_merges_with_deny_lists_and_conflicts_with_allowlists() {
    let block = |id: &str| {
        intent_policy(
            id,
            "prod",
            json!({ "kind": "block_public_network", "targets": ["compute_vm"] }),
        )
    };

    // denyAll + denyAll -> denyAll.
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([block("vm-a"), block("vm-b")]))),
        "denyAll + denyAll",
    );
    let op = org_policy(&bundle, PROD_FOLDER, VM_EXTERNAL_IP);
    assert_eq!(op.source_policy_ids, ["vm-a", "vm-b"]);
    assert_eq!(assert_single_rule(op).deny_all, Some(true));

    // denyAll + denylist -> denyAll (no values alongside denyAll).
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([
            block("vm-block"),
            vm_ip_hatch(
                "vm-deny-one",
                &[],
                &["projects/prod-app/zones/us-east1-b/instances/bastion"]
            )
        ]))),
        "denyAll + denylist",
    );
    let op = org_policy(&bundle, PROD_FOLDER, VM_EXTERNAL_IP);
    assert_eq!(op.source_policy_ids, ["vm-block", "vm-deny-one"]);
    let rule = assert_single_rule(op);
    assert_eq!(rule.deny_all, Some(true));
    assert!(rule.allowed_values.is_empty() && rule.denied_values.is_empty());

    // denyAll + escape-hatch allowlist -> contradictory, in either policy order.
    for policies in [
        json!([
            block("vm-block"),
            vm_ip_hatch(
                "vm-allow-bastion",
                &["projects/prod-app/zones/us-east1-b/instances/bastion"],
                &[]
            )
        ]),
        json!([
            vm_ip_hatch(
                "vm-allow-bastion",
                &["projects/prod-app/zones/us-east1-b/instances/bastion"],
                &[]
            ),
            block("vm-block")
        ]),
    ] {
        let out = compile_spec(&gcp_only_spec(policies));
        assert!(out.bundle.is_none());
        let found = conflicts(&out);
        assert_eq!(found.len(), 1, "{found:#?}");
        let msg = &found[0].message;
        for needle in [
            "vm-block",
            "vm-allow-bastion",
            VM_EXTERNAL_IP,
            PROD_FOLDER,
            "denyAll",
            "projects/prod-app/zones/us-east1-b/instances/bastion",
        ] {
            assert!(msg.contains(needle), "message names `{needle}`: {msg}");
        }
    }
}

#[test]
fn restrict_static_credentials_lowers_service_account_key_creation_constraint() {
    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "no-sa-keys",
        "prod",
        json!({ "kind": "restrict_static_credentials" })
    )])));
    let bundle = assert_clean(&out, "static credentials");
    assert_eq!(bundle.gcp.org_policies.len(), 1);
    let op = org_policy(&bundle, PROD_FOLDER, SA_KEY_CREATION);
    let rule = assert_single_rule(op);
    assert_eq!(rule.enforce, Some(true));
    assert!(rule.allowed_values.is_empty() && rule.denied_values.is_empty());
    assert_eq!(op.source_policy_ids, ["no-sa-keys"]);

    let out = compile_spec(&gcp_only_spec(json!([intent_policy(
        "root-only",
        "prod",
        json!({
            "kind": "restrict_static_credentials",
            "blockRootUsage": true,
            "blockLongLivedKeys": false,
            "blockStorageSharedKeys": true
        })
    )])));
    assert_fails_with(
        &out,
        DiagnosticCode::E_UNSUPPORTED_CONTROL,
        "no long-lived keys",
    );
}

fn waiver(scope: &str, expires_at: &str) -> Value {
    json!({
        "id": format!("wv-{scope}"), "scope": scope, "owner": "sec@example.com",
        "reason": "migration window", "expiresAt": expires_at
    })
}

fn assert_waiver_override(op: &poly_ir::GcpOrgPolicy, expires_at: &str) {
    assert_eq!(op.rules.len(), 2, "{op:#?}");
    assert_eq!(op.rules[0].enforce, Some(false));
    assert_eq!(
        op.rules[0].condition_cel.as_deref(),
        Some(format!("request.time < timestamp('{expires_at}')").as_str())
    );
    assert_eq!(op.rules[1].enforce, Some(true));
    assert_eq!(op.rules[1].condition_cel, None);
}

#[test]
fn time_bound_waivers_relax_boolean_constraints_but_never_deny_all_lists() {
    let expiry = "2027-06-01T00:00:00Z";
    let out = compile_spec(&gcp_only_spec(json!([
        {
            "id": "no-public-net", "scopes": ["root"], "clouds": ["gcp"],
            "intent": { "kind": "block_public_network", "targets": ["compute_vm", "database"] },
            "waivers": [waiver("sandbox", expiry)]
        },
        {
            "id": "no-sa-keys", "scopes": ["root"], "clouds": ["gcp"],
            "intent": { "kind": "restrict_static_credentials" },
            "waivers": [waiver("sandbox", expiry)]
        }
    ])));
    let bundle = assert_clean(&out, "waivers");

    // Org-level enforcement stays unconditional.
    for constraint in [SQL_PUBLIC_IP, SA_KEY_CREATION] {
        assert_eq!(
            assert_single_rule(org_policy(&bundle, ORG, constraint)).enforce,
            Some(true)
        );
    }
    assert_eq!(
        assert_single_rule(org_policy(&bundle, ORG, VM_EXTERNAL_IP)).deny_all,
        Some(true)
    );

    // Waived sandbox project gets conditional overrides on boolean constraints only.
    assert_waiver_override(org_policy(&bundle, SANDBOX_PROJECT, SQL_PUBLIC_IP), expiry);
    assert_waiver_override(
        org_policy(&bundle, SANDBOX_PROJECT, SA_KEY_CREATION),
        expiry,
    );
    assert!(
        !bundle
            .gcp
            .org_policies
            .iter()
            .any(|p| p.parent_target == SANDBOX_PROJECT && p.constraint_name == VM_EXTERNAL_IP),
        "list denyAll cannot express a time-bound exemption: stays fail-closed"
    );
    // The unwaived prod folder receives no override.
    assert!(
        !bundle
            .gcp
            .org_policies
            .iter()
            .any(|p| p.parent_target == PROD_FOLDER)
    );

    // An expired waiver never silently relaxes anything: the compile fails closed.
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "no-sa-keys", "scopes": ["root"], "clouds": ["gcp"],
        "intent": { "kind": "restrict_static_credentials" },
        "waivers": [waiver("sandbox", "2026-01-01T00:00:00Z")]
    }])));
    assert!(out.bundle.is_none(), "expired waiver emits no bundle");
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_WAIVER_EXPIRED && d.is_error()),
        "{:#?}",
        out.diagnostics
    );
}

#[test]
fn waiver_on_policy_scope_itself_relaxes_its_own_binding() {
    let expiry = "2027-06-01T00:00:00Z";
    let out = compile_spec(&gcp_only_spec(json!([{
        "id": "no-sql-ip", "scopes": ["prod"], "clouds": ["gcp"],
        "intent": { "kind": "block_public_network", "targets": ["database"] },
        "waivers": [waiver("prod", expiry)]
    }])));
    let bundle = assert_clean(&out, "self waiver");
    assert_waiver_override(org_policy(&bundle, PROD_FOLDER, SQL_PUBLIC_IP), expiry);
}

fn restrict_services(id: &str, field: &str, services: &[&str]) -> Value {
    intent_policy(
        id,
        "prod",
        json!({ "kind": "restrict_services", field: services }),
    )
}

#[test]
fn restrict_services_lowers_deny_and_allow_lists_on_restrict_service_usage() {
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([restrict_services(
            "deny-sql",
            "deniedServices",
            &["relational_database", "rds", "Microsoft.Sql/servers"]
        )]))),
        "deny services",
    );
    let rule = assert_single_rule(org_policy(&bundle, PROD_FOLDER, SERVICE_USAGE));
    assert_eq!(rule.denied_values, ["sqladmin.googleapis.com"]);
    assert!(rule.allowed_values.is_empty());
    assert_eq!(rule.deny_all, None);
    assert_eq!(rule.enforce, None);

    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([restrict_services(
            "allow-core",
            "allowedServices",
            &["object_storage", "kms", "compute.googleapis.com"]
        )]))),
        "allow services",
    );
    let rule = assert_single_rule(org_policy(&bundle, PROD_FOLDER, SERVICE_USAGE));
    assert_eq!(
        rule.allowed_values,
        [
            "cloudkms.googleapis.com",
            "compute.googleapis.com",
            "storage.googleapis.com"
        ]
    );
    assert!(rule.denied_values.is_empty());
}

#[test]
fn restrict_services_allowlists_intersect_denylists_union_and_disjoint_conflicts() {
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([
            restrict_services(
                "allow-a",
                "allowedServices",
                &["object_storage", "kms", "compute"]
            ),
            restrict_services("allow-b", "allowedServices", &["kms", "compute", "logs"]),
            restrict_services("deny-a", "deniedServices", &["relational_database"]),
            restrict_services("deny-b", "deniedServices", &["iam.googleapis.com"])
        ]))),
        "service merge",
    );
    let op = org_policy(&bundle, PROD_FOLDER, SERVICE_USAGE);
    assert_eq!(
        op.source_policy_ids,
        ["allow-a", "allow-b", "deny-a", "deny-b"]
    );
    let rule = assert_single_rule(op);
    assert_eq!(
        rule.allowed_values,
        ["cloudkms.googleapis.com", "compute.googleapis.com"]
    );
    // Denied services are folded into the allowlist (`allowed - denied`), never emitted alongside it.
    assert!(rule.denied_values.is_empty());

    let out = compile_spec(&gcp_only_spec(json!([
        restrict_services("allow-storage", "allowedServices", &["object_storage"]),
        restrict_services("allow-sql", "allowedServices", &["relational_database"])
    ])));
    assert!(out.bundle.is_none());
    let found = conflicts(&out);
    assert_eq!(found.len(), 1, "{found:#?}");
    for needle in [
        "allow-storage",
        "allow-sql",
        SERVICE_USAGE,
        PROD_FOLDER,
        "storage.googleapis.com",
        "sqladmin.googleapis.com",
    ] {
        assert!(
            found[0].message.contains(needle),
            "message names `{needle}`: {}",
            found[0].message
        );
    }
}

#[test]
fn restrict_services_with_no_gcp_identifiers_fails_closed() {
    let out = compile_spec(&gcp_only_spec(json!([restrict_services(
        "aws-only-names",
        "deniedServices",
        &["rds", "Microsoft.Sql/servers"]
    )])));
    assert_fails_with(&out, DiagnosticCode::E_INVALID_SPEC, "no GCP services");
}

fn perimeter(id: &str, scope: &str, domains: &[&str]) -> Value {
    intent_policy(
        id,
        scope,
        json!({ "kind": "enforce_data_perimeter", "allowedDomains": domains }),
    )
}

#[test]
fn enforce_data_perimeter_lowers_allowed_policy_member_domains() {
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([perimeter(
            "perimeter",
            "root",
            &["C03abc123", "C01zzz999", "C03abc123"]
        )]))),
        "perimeter",
    );
    assert_eq!(bundle.gcp.org_policies.len(), 1);
    let op = org_policy(&bundle, ORG, MEMBER_DOMAINS);
    assert_eq!(
        op.logical_id,
        "gcp_orgpol_organizations_123456789_iam_allowed_policy_member_domains"
    );
    let rule = assert_single_rule(op);
    assert_eq!(rule.allowed_values, ["C01zzz999", "C03abc123"]);
    assert!(rule.denied_values.is_empty());
    assert_eq!(rule.deny_all, None);
    assert_eq!(rule.enforce, None);
}

#[test]
fn enforce_data_perimeter_allowlists_intersect_and_disjoint_sets_conflict() {
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([
            perimeter("perimeter-a", "prod", &["C03abc123", "C01zzz999"]),
            perimeter("perimeter-b", "prod", &["C03abc123", "C05partner"])
        ]))),
        "perimeter intersection",
    );
    let op = org_policy(&bundle, PROD_FOLDER, MEMBER_DOMAINS);
    assert_eq!(op.source_policy_ids, ["perimeter-a", "perimeter-b"]);
    assert_eq!(assert_single_rule(op).allowed_values, ["C03abc123"]);

    let out = compile_spec(&gcp_only_spec(json!([
        perimeter("perimeter-a", "prod", &["C03abc123"]),
        perimeter("perimeter-b", "prod", &["C05partner"])
    ])));
    assert!(out.bundle.is_none());
    let found = conflicts(&out);
    assert_eq!(found.len(), 1, "{found:#?}");
    for needle in [
        "perimeter-a",
        "perimeter-b",
        MEMBER_DOMAINS,
        "C03abc123",
        "C05partner",
    ] {
        assert!(
            found[0].message.contains(needle),
            "message names `{needle}`: {}",
            found[0].message
        );
    }
}

#[test]
fn all_five_v02_controls_compile_together_against_live_schema_pack() {
    let spec = gcp_only_spec(json!([
        intent_policy(
            "tls",
            "prod",
            json!({ "kind": "require_tls_in_transit", "services": ["database"] })
        ),
        intent_policy(
            "net",
            "prod",
            json!({ "kind": "block_public_network", "targets": ["compute_vm", "database"] })
        ),
        intent_policy(
            "creds",
            "prod",
            json!({ "kind": "restrict_static_credentials" })
        ),
        restrict_services("svc", "deniedServices", &["relational_database"]),
        perimeter("perim", "prod", &["C03abc123"])
    ]));
    let out = compile_spec(&spec);
    let bundle = assert_clean(&out, "all five");
    let constraints: Vec<&str> = bundle
        .gcp
        .org_policies
        .iter()
        .map(|p| p.constraint_name.as_str())
        .collect();
    assert_eq!(
        constraints,
        [
            VM_EXTERNAL_IP,
            "custom.requireSslCloudSql",
            SERVICE_USAGE,
            MEMBER_DOMAINS,
            SA_KEY_CREATION,
            SQL_PUBLIC_IP
        ]
    );
    for entry in bundle
        .coverage
        .entries
        .iter()
        .filter(|e| e.cloud == Cloud::Gcp)
    {
        assert!(
            !entry.artifact_logical_ids.is_empty(),
            "{} has attributed artifacts",
            entry.policy_id
        );
    }

    // Policy order never changes the merged output.
    let mut reversed = spec;
    reversed.policies.reverse();
    let again = assert_clean(&compile_spec(&reversed), "all five reversed");
    assert_eq!(again.gcp, bundle.gcp);
}

// ---------------------------------------------------------------------------
// v0.3 blockers: list normalization, ancestor clamping for every list constraint
// ---------------------------------------------------------------------------

fn service_usage_vector(target_path: &[&str], service: &str) -> poly_ir::ConformanceVector {
    serde_json::from_value(json!({
        "id": format!("svc-{service}"),
        "description": "service usage probe",
        "cloud": "gcp",
        "targetPath": target_path,
        "nowUtc": NOW,
        "expected": "deny",
        "input": {
            "kind": "gcp_resource_op",
            "resourceType": "serviceusage.googleapis.com/Service",
            "method": "CREATE",
            "resource": {
                "name": format!("projects/prod-app/services/{service}"),
                "service": service
            }
        }
    }))
    .unwrap()
}

fn simulated(bundle: &PolicyBundle, target_path: &[&str], service: &str) -> ExpectedDecision {
    let result = poly_sim::evaluate_vector(bundle, &service_usage_vector(target_path, service));
    assert!(result.unsimulated.is_empty(), "{:?}", result.unsimulated);
    result.decision
}

fn assert_no_rule_sets_both_value_lists(bundle: &PolicyBundle) {
    for op in &bundle.gcp.org_policies {
        for rule in &op.rules {
            assert!(
                rule.allowed_values.is_empty() || rule.denied_values.is_empty(),
                "GCP forbids allowedValues + deniedValues on one rule: {op:#?}"
            );
        }
    }
}

#[test]
fn child_service_deny_list_keeps_ancestor_denials() {
    let out = compile_spec(&gcp_only_spec(json!([
        intent_policy(
            "org-deny-compute",
            "root",
            json!({ "kind": "restrict_services", "deniedServices": ["compute.googleapis.com"] })
        ),
        restrict_services(
            "prod-deny-sql",
            "deniedServices",
            &["sqladmin.googleapis.com"]
        )
    ])));
    let bundle = assert_clean(&out, "nested deny lists");
    let org_rule = assert_single_rule(org_policy(&bundle, ORG, SERVICE_USAGE));
    assert_eq!(org_rule.denied_values, ["compute.googleapis.com"]);
    let prod = org_policy(&bundle, PROD_FOLDER, SERVICE_USAGE);
    assert_eq!(prod.source_policy_ids, ["prod-deny-sql"]);
    let prod_rule = assert_single_rule(prod);
    assert_eq!(
        prod_rule.denied_values,
        ["compute.googleapis.com", "sqladmin.googleapis.com"]
    );
    assert!(prod_rule.allowed_values.is_empty());

    // The child folder replaces its parent (`inheritFromParent: false`), so the org denial must
    // be carried into the child rule to stay enforced there.
    let prod_path = [ORG, PROD_FOLDER];
    assert_eq!(
        simulated(&bundle, &prod_path, "compute.googleapis.com"),
        ExpectedDecision::Deny
    );
    assert_eq!(
        simulated(&bundle, &prod_path, "sqladmin.googleapis.com"),
        ExpectedDecision::Deny
    );
    assert_eq!(
        simulated(&bundle, &prod_path, "storage.googleapis.com"),
        ExpectedDecision::Allow
    );
    // Sibling project without its own policy inherits the org denial natively.
    assert_eq!(
        simulated(&bundle, &[ORG, SANDBOX_PROJECT], "sqladmin.googleapis.com"),
        ExpectedDecision::Allow
    );
}

#[test]
fn child_member_domains_cannot_widen_past_ancestor_allowlist() {
    let out = compile_spec(&gcp_only_spec(json!([
        perimeter("org-perimeter", "root", &["C03abc123", "C0partner"]),
        perimeter("prod-perimeter", "prod", &["C03abc123", "C0evil"])
    ])));
    let bundle = assert_clean(&out, "member domains widening");
    assert_eq!(
        assert_single_rule(org_policy(&bundle, ORG, MEMBER_DOMAINS)).allowed_values,
        ["C03abc123", "C0partner"]
    );
    let prod = assert_single_rule(org_policy(&bundle, PROD_FOLDER, MEMBER_DOMAINS));
    assert_eq!(prod.allowed_values, ["C03abc123"]);

    // A child perimeter disjoint from its ancestor fails closed.
    let out = compile_spec(&gcp_only_spec(json!([
        perimeter("org-perimeter", "root", &["C03abc123"]),
        perimeter("prod-perimeter", "prod", &["C0evil"])
    ])));
    assert!(out.bundle.is_none());
    let found = conflicts(&out);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].scope.as_deref(), Some("prod"));
    for needle in [MEMBER_DOMAINS, "org-perimeter", "prod-perimeter", "C0evil"] {
        assert!(found[0].message.contains(needle), "{}", found[0].message);
    }
}

#[test]
fn ancestor_deny_all_forces_child_deny_all_and_rejects_child_allowlists() {
    let block = json!({ "kind": "block_public_network", "targets": ["compute_vm"] });
    let out = compile_spec(&gcp_only_spec(json!([
        intent_policy("org-block-vm-ip", "root", block.clone()),
        vm_ip_hatch("prod-deny-one", &[], &["projects/p/zones/z/instances/a"])
    ])));
    let bundle = assert_clean(&out, "denyAll ancestor + child deny list");
    let rule = assert_single_rule(org_policy(&bundle, PROD_FOLDER, VM_EXTERNAL_IP));
    assert_eq!(rule.deny_all, Some(true));
    assert!(rule.allowed_values.is_empty() && rule.denied_values.is_empty());

    let out = compile_spec(&gcp_only_spec(json!([
        intent_policy("org-block-vm-ip", "root", block),
        vm_ip_hatch(
            "prod-allow-bastion",
            &["projects/p/zones/z/instances/bastion"],
            &[]
        )
    ])));
    assert!(out.bundle.is_none());
    let found = conflicts(&out);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].message.contains("denyAll"), "{}", found[0].message);
    assert!(found[0].message.contains("prod-allow-bastion"));
}

#[test]
fn mixed_allow_and_deny_services_normalize_to_allowlist_or_conflict() {
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([
            restrict_services("allow-core", "allowedServices", &["compute", "kms", "logs"]),
            restrict_services("deny-kms", "deniedServices", &["kms"])
        ]))),
        "allow minus deny",
    );
    assert_no_rule_sets_both_value_lists(&bundle);
    let rule = assert_single_rule(org_policy(&bundle, PROD_FOLDER, SERVICE_USAGE));
    assert!(rule.denied_values.is_empty());
    assert!(
        !rule
            .allowed_values
            .iter()
            .any(|v| v == "cloudkms.googleapis.com"),
        "{rule:?}"
    );
    assert!(
        rule.allowed_values
            .iter()
            .any(|v| v == "compute.googleapis.com")
    );

    // Deny list subtracting the whole allowlist is contradictory.
    let out = compile_spec(&gcp_only_spec(json!([
        restrict_services(
            "allow-compute",
            "allowedServices",
            &["compute.googleapis.com"]
        ),
        restrict_services(
            "deny-compute",
            "deniedServices",
            &["compute.googleapis.com"]
        )
    ])));
    assert!(out.bundle.is_none());
    let found = conflicts(&out);
    assert_eq!(found.len(), 1, "{found:#?}");
    for needle in [
        "allow-compute",
        "deny-compute",
        SERVICE_USAGE,
        "compute.googleapis.com",
    ] {
        assert!(found[0].message.contains(needle), "{}", found[0].message);
    }

    // A single escape hatch carrying both lists is normalized too.
    let bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([vm_ip_hatch(
            "vm-mixed",
            &[
                "projects/p/zones/z/instances/a",
                "projects/p/zones/z/instances/b"
            ],
            &["projects/p/zones/z/instances/b"]
        )]))),
        "single mixed hatch",
    );
    assert_no_rule_sets_both_value_lists(&bundle);
    let rule = assert_single_rule(org_policy(&bundle, PROD_FOLDER, VM_EXTERNAL_IP));
    assert_eq!(rule.allowed_values, ["projects/p/zones/z/instances/a"]);
}

#[test]
fn schema_gate_rejects_rules_with_both_allowed_and_denied_values() {
    let mut bundle = assert_clean(
        &compile_spec(&gcp_only_spec(json!([restrict_services(
            "allow-core",
            "allowedServices",
            &["compute.googleapis.com"]
        )]))),
        "allowlist",
    );
    bundle.gcp.org_policies[0].rules[0].denied_values = vec!["iam.googleapis.com".to_owned()];
    let diags = poly_core::validate_bundle_against_schemas(&bundle, &schema_pack());
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT
                && d.message.contains("allowedValues")
                && d.message.contains("deniedValues")),
        "{diags:#?}"
    );
}

#[test]
fn protect_audit_log_sink_cel_matches_parent_qualified_sink_names() {
    let bundle = assert_clean(
        &compile_spec(&golden_spec(
            "05-org-edge-cases",
            "spec-break-glass-and-waivers.json",
        )),
        "05",
    );
    let cc = bundle
        .gcp
        .custom_constraints
        .iter()
        .find(|c| c.name.ends_with("custom.protectAuditLogSink"))
        .expect("protectAuditLogSink constraint");
    assert!(
        cc.condition_cel
            .contains("resource.name.contains('/sinks/org-audit-')"),
        "{}",
        cc.condition_cel
    );
}

// ---------------------------------------------------------------------------
// Waiver honesty (v0.4-03): `W_WAIVER_NOT_ENFORCEABLE`
// ---------------------------------------------------------------------------

fn waiver_warnings(out: &CompileOutput) -> Vec<&poly_ir::Diagnostic> {
    out.diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE)
        .collect()
}

#[test]
fn gcp_principal_only_waiver_warns_once_and_stays_fail_closed() {
    let principal = "user:alice@example.com";
    let spec = gcp_only_spec(json!([{
        "id": "ubla", "scopes": ["root", "prod"], "clouds": ["gcp"],
        "escapeHatches": { "gcp": {
            "kind": "gcp_org_policy",
            "constraint": "constraints/storage.uniformBucketLevelAccess",
            "enforce": true
        } },
        "waivers": [{
            "id": "wv-alice", "principal": principal, "owner": "sec@example.com",
            "reason": "migration", "expiresAt": "2027-01-01T00:00:00Z"
        }]
    }]));
    let out = compile_spec(&spec);
    let bundle = assert_clean(&out, "principal waiver");
    let warnings = waiver_warnings(&out);
    assert_eq!(
        warnings.len(),
        1,
        "one warning per (policy, waiver): {warnings:#?}"
    );
    let w = warnings[0];
    assert_eq!(w.severity, poly_ir::DiagnosticSeverity::Warning);
    assert_eq!(w.cloud, Some(Cloud::Gcp));
    assert_eq!(w.policy_id.as_deref(), Some("ubla"));
    assert!(
        w.message.contains("wv-alice") && w.message.contains(principal),
        "{}",
        w.message
    );
    assert!(w.remediation.is_some());
    // Fail-closed: no conditional `enforce: false` override is emitted for the principal.
    assert!(
        bundle
            .gcp
            .org_policies
            .iter()
            .flat_map(|p| &p.rules)
            .all(|r| r.enforce == Some(true) && r.condition_cel.is_none()),
        "{:#?}",
        bundle.gcp.org_policies
    );
}

#[test]
fn gcp_scope_waiver_on_list_constraint_warns_but_boolean_scope_waiver_does_not() {
    // `gcp.resourceLocations` is a list constraint: no time-bound exemption is expressible.
    let out = compile_spec(&golden_spec("01-restrict-regions", "spec.json"));
    assert_clean(&out, "01");
    let warnings: Vec<_> = waiver_warnings(&out)
        .into_iter()
        .filter(|d| d.cloud == Some(Cloud::Gcp))
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:#?}");
    assert!(
        warnings[0].message.contains("wv-sandbox-regions")
            && warnings[0]
                .message
                .contains("constraints/gcp.resourceLocations"),
        "{}",
        warnings[0].message
    );
    assert_eq!(warnings[0].scope.as_deref(), Some("sandbox"));

    // Boolean / custom constraints honour scope waivers natively: no warning.
    let out = compile_spec(&golden_spec(
        "05-org-edge-cases",
        "spec-break-glass-and-waivers.json",
    ));
    assert_clean(&out, "05");
    assert!(
        !waiver_warnings(&out)
            .iter()
            .any(|d| d.cloud == Some(Cloud::Gcp)),
        "{:#?}",
        out.diagnostics
    );
}

// ---------------------------------------------------------------------------
// v0.7 controls: protect_kms_keys, require_imdsv2, harden_compute_runtime
// ---------------------------------------------------------------------------

const KMS_DISABLE_BEFORE_DESTROY: &str = "constraints/cloudkms.disableBeforeDestroy";
const SKIP_DEFAULT_NETWORK: &str = "constraints/compute.skipDefaultNetworkCreation";
const REQUIRE_SHIELDED_VM: &str = "constraints/compute.requireShieldedVm";
const DISABLE_SERIAL_PORT: &str = "constraints/compute.disableSerialPortAccess";
const SANDBOX_FOLDER: &str = "folders/111222333";
const V07_WAIVER_EXPIRY: &str = "2027-06-01T00:00:00Z";

/// Golden-05-shaped GCP org (sandbox bound to `folders/111222333`, as the v0.7 vectors assume).
fn v07_spec(policies: Value) -> PolicySpec {
    serde_json::from_value(json!({
        "schemaVersion": "policy-spec.v1",
        "org": {
            "breakGlass": {
                "gcpPrincipals": ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"]
            },
            "scopes": {
                "root": { "targets": { "gcp": [{ "kind": "organization", "id": ORG }] } },
                "prod": { "parent": "root", "targets": { "gcp": [{ "kind": "folder", "id": PROD_FOLDER }] } },
                "sandbox": { "parent": "root", "targets": { "gcp": [{ "kind": "folder", "id": SANDBOX_FOLDER }] } }
            }
        },
        "policies": policies
    }))
    .expect("valid v0.7 GCP PolicySpec")
}

fn v07_policy(id: &str, intent: Value) -> Value {
    json!({
        "id": id, "scopes": ["root"], "clouds": ["gcp"], "intent": intent,
        "onPartial": "allow_with_warning",
        "waivers": [waiver("sandbox", V07_WAIVER_EXPIRY)]
    })
}

fn assert_gcp_vectors(bundle: &PolicyBundle, control: &str, expected: usize) {
    let suite = gcp_suite(control);
    assert_eq!(suite.vectors.len(), expected, "{control}: GCP vector count");
    let report = evaluate_suite(bundle, &suite);
    assert!(
        report.all_passed(),
        "{control}:\n{}",
        report.failure_report()
    );
    assert_eq!(report.passed, expected, "{control}");
}

#[test]
fn protect_kms_keys_enforces_disable_before_destroy_with_sandbox_waiver() {
    let out = compile_spec(&v07_spec(json!([v07_policy(
        "kms",
        json!({ "kind": "protect_kms_keys", "protectKeyPolicy": true })
    )])));
    // disableBeforeDestroy forces a two-step destroy but cannot block DisableKey: ADR 0004
    // classifies GCP `protect_kms_keys` as PreventivePartial, so `onPartial` must allow it.
    assert!(
        out.diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT
                && d.message.contains("does not block disabling keys")
        }),
        "{:#?}",
        out.diagnostics
    );
    let bundle = assert_clean(&out, "kms");
    assert_eq!(
        assert_single_rule(org_policy(&bundle, ORG, KMS_DISABLE_BEFORE_DESTROY)).enforce,
        Some(true)
    );
    assert_waiver_override(
        org_policy(&bundle, SANDBOX_FOLDER, KMS_DISABLE_BEFORE_DESTROY),
        V07_WAIVER_EXPIRY,
    );
    assert!(bundle.gcp.custom_constraints.is_empty());
    assert_gcp_vectors(&bundle, "protect_kms_keys", 4);
}

#[test]
fn harden_compute_runtime_enforces_network_shielded_vm_and_serial_port_constraints() {
    let out = compile_spec(&v07_spec(json!([v07_policy(
        "harden",
        json!({ "kind": "harden_compute_runtime" })
    )])));
    let bundle = assert_clean(&out, "harden");
    for constraint in [
        SKIP_DEFAULT_NETWORK,
        REQUIRE_SHIELDED_VM,
        DISABLE_SERIAL_PORT,
    ] {
        let op = org_policy(&bundle, ORG, constraint);
        assert_eq!(assert_single_rule(op).enforce, Some(true), "{constraint}");
        assert_eq!(op.source_policy_ids, ["harden"]);
        assert_waiver_override(
            org_policy(&bundle, SANDBOX_FOLDER, constraint),
            V07_WAIVER_EXPIRY,
        );
    }
    assert_eq!(bundle.gcp.org_policies.len(), 6, "{:#?}", bundle.gcp);
    // `blockPublicSnapshots` has no GCP constraint: Pass 3 reports partial coverage.
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT && d.cloud == Some(Cloud::Gcp)),
        "{:#?}",
        out.diagnostics
    );
    assert_gcp_vectors(&bundle, "harden_compute_runtime", 8);
}

#[test]
fn harden_compute_runtime_emits_only_enabled_gcp_constraints() {
    let constraints = |intent: Value| -> BTreeSet<String> {
        let out = compile_spec(&v07_spec(json!([intent_policy("harden", "prod", intent)])));
        assert_clean(&out, "harden subset")
            .gcp
            .org_policies
            .iter()
            .map(|p| p.constraint_name.clone())
            .collect()
    };
    assert_eq!(
        constraints(
            json!({ "kind": "harden_compute_runtime", "blockDefaultVpc": true,
                            "blockPublicSnapshots": false, "requireShieldedVm": false })
        ),
        BTreeSet::from([SKIP_DEFAULT_NETWORK.to_owned()])
    );
    assert_eq!(
        constraints(
            json!({ "kind": "harden_compute_runtime", "blockDefaultVpc": false,
                            "blockPublicSnapshots": false, "requireShieldedVm": true })
        ),
        BTreeSet::from([
            REQUIRE_SHIELDED_VM.to_owned(),
            DISABLE_SERIAL_PORT.to_owned()
        ])
    );
    // Snapshots-only has nothing GCP can enforce: fail closed.
    let out = compile_spec(&v07_spec(json!([intent_policy(
        "harden",
        "prod",
        json!({ "kind": "harden_compute_runtime", "blockDefaultVpc": false,
                "blockPublicSnapshots": true, "requireShieldedVm": false })
    )])));
    assert_fails_with(
        &out,
        DiagnosticCode::E_UNSUPPORTED_CONTROL,
        "snapshots only",
    );
}

#[test]
fn require_imdsv2_is_unsupported_on_gcp() {
    let out = compile_spec(&v07_spec(json!([intent_policy(
        "imds",
        "prod",
        json!({ "kind": "require_imdsv2", "maxHopLimit": 1 })
    )])));
    assert_fails_with(&out, DiagnosticCode::E_UNSUPPORTED_CONTROL, "imdsv2");
}

#[test]
fn v07_controls_compile_together_and_pass_every_gcp_vector() {
    let out = compile_spec(&v07_spec(json!([
        v07_policy("kms", json!({ "kind": "protect_kms_keys" })),
        v07_policy("harden", json!({ "kind": "harden_compute_runtime" }))
    ])));
    let bundle = assert_clean(&out, "v07 combined");
    assert_eq!(bundle.gcp.org_policies.len(), 8, "{:#?}", bundle.gcp);
    assert_gcp_vectors(&bundle, "protect_kms_keys", 4);
    assert_gcp_vectors(&bundle, "harden_compute_runtime", 8);
}

#[test]
fn v07_managed_constraints_missing_from_schema_pack_fail_with_schema_drift() {
    for (constraint, intent) in [
        (
            KMS_DISABLE_BEFORE_DESTROY,
            json!({ "kind": "protect_kms_keys" }),
        ),
        (
            SKIP_DEFAULT_NETWORK,
            json!({ "kind": "harden_compute_runtime" }),
        ),
        (
            DISABLE_SERIAL_PORT,
            json!({ "kind": "harden_compute_runtime" }),
        ),
    ] {
        let mut pack = schema_pack();
        pack.gcp.managed_constraints.remove(constraint);
        let out = compile(
            &v07_spec(json!([intent_policy("p", "prod", intent)])),
            &pack,
            &Lockfile::default(),
            NOW,
            &CompileOptions::default(),
        );
        assert_fails_with(&out, DiagnosticCode::E_SCHEMA_DRIFT, constraint);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.message.contains(constraint)),
            "{constraint}: {:#?}",
            out.diagnostics
        );
    }
}

// ---------------------------------------------------------------------------
// v0.9-02: explicit (conditional) `gcp_org_policy` escape-hatch rules
// ---------------------------------------------------------------------------

const SANDBOX_TAG_CEL: &str = "resource.matchTag('123456789/env', 'sandbox')";
const WINDOW_CEL: &str = "request.time < timestamp('2027-01-01T00:00:00Z')";

fn rules_hatch(id: &str, scope: &str, constraint: &str, rules: Value) -> Value {
    json!({
        "id": id, "scopes": [scope], "clouds": ["gcp"],
        "escapeHatches": { "gcp": {
            "kind": "gcp_org_policy",
            "constraint": constraint,
            "rules": rules
        } }
    })
}

fn tag_exempt_rules() -> Value {
    json!([
        { "enforce": false, "conditionCel": SANDBOX_TAG_CEL },
        { "enforce": false, "conditionCel": WINDOW_CEL },
        { "enforce": true }
    ])
}

#[test]
fn explicit_conditional_rules_lower_verbatim_in_order() {
    let out = compile_spec(&gcp_only_spec(json!([
        rules_hatch(
            "serial-port",
            "prod",
            DISABLE_SERIAL_PORT,
            tag_exempt_rules()
        ),
        rules_hatch(
            "ext-ip",
            "sandbox",
            "constraints/compute.vmExternalIpAccess",
            json!([
                { "allowAll": true, "conditionCel": "resource.hasTagKey('123456789/public')" },
                { "denyAll": true }
            ])
        ),
    ])));
    let bundle = assert_clean(&out, "explicit rules");

    let serial = org_policy(&bundle, "folders/987654321", DISABLE_SERIAL_PORT);
    assert_eq!(serial.source_policy_ids, ["serial-port"]);
    assert!(!serial.inherit_from_parent && !serial.reset);
    let conds: Vec<Option<&str>> = serial
        .rules
        .iter()
        .map(|r| r.condition_cel.as_deref())
        .collect();
    assert_eq!(conds, [Some(SANDBOX_TAG_CEL), Some(WINDOW_CEL), None]);
    let enforce: Vec<Option<bool>> = serial.rules.iter().map(|r| r.enforce).collect();
    assert_eq!(enforce, [Some(false), Some(false), Some(true)]);

    let ext_ip = org_policy(
        &bundle,
        "projects/sandbox-1",
        "constraints/compute.vmExternalIpAccess",
    );
    assert_eq!(ext_ip.rules.len(), 2);
    assert_eq!(ext_ip.rules[0].allow_all, Some(true));
    assert_eq!(
        ext_ip.rules[0].condition_cel.as_deref(),
        Some("resource.hasTagKey('123456789/public')")
    );
    assert_eq!(ext_ip.rules[1].deny_all, Some(true));
    assert_eq!(ext_ip.rules[1].condition_cel, None);

    // Deterministic: compiling twice yields byte-identical GCP sections.
    let again = assert_clean(
        &compile_spec(&gcp_only_spec(json!([
            rules_hatch(
                "serial-port",
                "prod",
                DISABLE_SERIAL_PORT,
                tag_exempt_rules()
            ),
            rules_hatch(
                "ext-ip",
                "sandbox",
                "constraints/compute.vmExternalIpAccess",
                json!([
                    { "allowAll": true, "conditionCel": "resource.hasTagKey('123456789/public')" },
                    { "denyAll": true }
                ])
            ),
        ]))),
        "explicit rules (again)",
    );
    assert_eq!(bundle.gcp, again.gcp);
}

#[test]
fn shorthand_without_rules_is_unchanged() {
    // `rules` omitted (the pre-v0.9 wire shape) keeps the exact shorthand lowering.
    let out = compile_spec(&gcp_only_spec(json!([org_policy_hatch("ubla", true)])));
    let bundle = assert_clean(&out, "shorthand");
    let op = org_policy(
        &bundle,
        "folders/987654321",
        "constraints/storage.uniformBucketLevelAccess",
    );
    assert_eq!(assert_single_rule(op).enforce, Some(true));
}

#[test]
fn explicit_rules_combined_with_shorthand_fail_with_invalid_spec() {
    for (label, extra) in [
        ("enforce", json!({ "enforce": true })),
        (
            "allowedValues",
            json!({ "allowedValues": ["in:us-locations"] }),
        ),
        (
            "deniedValues",
            json!({ "deniedValues": ["in:asia-locations"] }),
        ),
    ] {
        let mut pol = rules_hatch("mixed", "prod", DISABLE_SERIAL_PORT, tag_exempt_rules());
        let hatch = pol["escapeHatches"]["gcp"].as_object_mut().unwrap();
        for (k, v) in extra.as_object().unwrap() {
            hatch.insert(k.clone(), v.clone());
        }
        let out = compile_spec(&gcp_only_spec(json!([pol])));
        assert_fails_with(&out, DiagnosticCode::E_INVALID_SPEC, label);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message.contains("sets both `rules` and the")),
            "{label}: {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn malformed_explicit_rules_fail_with_invalid_spec() {
    let cases = [
        (
            "no default rule",
            json!([{ "enforce": false, "conditionCel": SANDBOX_TAG_CEL }]),
            "0 unconditional rules",
        ),
        (
            "two default rules",
            json!([{ "enforce": true }, { "enforce": false }]),
            "2 unconditional rules",
        ),
        (
            "blank condition",
            json!([{ "enforce": false, "conditionCel": "  " }, { "enforce": true }]),
            "blank `conditionCel`",
        ),
        (
            "two effects",
            json!([{ "enforce": true, "denyAll": true }]),
            "exactly one of",
        ),
        ("no effect", json!([{}]), "exactly one of"),
    ];
    for (label, rules, needle) in cases {
        let out = compile_spec(&gcp_only_spec(json!([rules_hatch(
            "bad",
            "prod",
            DISABLE_SERIAL_PORT,
            rules
        )])));
        assert_fails_with(&out, DiagnosticCode::E_INVALID_SPEC, label);
        assert!(
            out.diagnostics.iter().any(|d| d.message.contains(needle)),
            "{label}: {:#?}",
            out.diagnostics
        );
    }
    let out = compile_spec(&gcp_only_spec(json!([rules_hatch(
        "empty-constraint",
        "prod",
        " ",
        tag_exempt_rules()
    )])));
    assert_fails_with(&out, DiagnosticCode::E_INVALID_SPEC, "empty constraint");
}

#[test]
fn explicit_rules_are_schema_gated() {
    // Invalid condition CEL.
    let out = compile_spec(&gcp_only_spec(json!([rules_hatch(
        "bad-cel",
        "prod",
        DISABLE_SERIAL_PORT,
        json!([
            { "enforce": false, "conditionCel": "resource.matchTag('a/b', " },
            { "enforce": true }
        ])
    )])));
    assert_fails_with(&out, DiagnosticCode::E_SCHEMA_DRIFT, "invalid CEL");
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.message.contains("invalid CEL condition on rule 0")),
        "{:#?}",
        out.diagnostics
    );
    // Unknown managed constraint.
    let out = compile_spec(&gcp_only_spec(json!([rules_hatch(
        "bogus",
        "prod",
        "constraints/made.upConstraint",
        tag_exempt_rules()
    )])));
    assert_fails_with(&out, DiagnosticCode::E_SCHEMA_DRIFT, "unknown constraint");
}

#[test]
fn explicit_rules_conflict_with_other_rules_but_identical_ones_merge() {
    // Explicit rules vs. a shorthand boolean on the same (target, constraint).
    let mut shorthand = org_policy_hatch("serial-bool", true);
    shorthand["escapeHatches"]["gcp"]["constraint"] = json!(DISABLE_SERIAL_PORT);
    let out = compile_spec(&gcp_only_spec(json!([
        rules_hatch(
            "serial-rules",
            "prod",
            DISABLE_SERIAL_PORT,
            tag_exempt_rules()
        ),
        shorthand,
    ])));
    assert_fails_with(
        &out,
        DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT,
        "explicit vs boolean",
    );
    assert!(
        conflicts(&out)
            .iter()
            .any(|d| d.message.contains("explicit `rules` cannot be merged")),
        "{:#?}",
        out.diagnostics
    );

    // Two different explicit rule sets.
    let out = compile_spec(&gcp_only_spec(json!([
        rules_hatch("a", "prod", DISABLE_SERIAL_PORT, tag_exempt_rules()),
        rules_hatch(
            "b",
            "prod",
            DISABLE_SERIAL_PORT,
            json!([{ "enforce": false, "conditionCel": WINDOW_CEL }, { "enforce": true }])
        ),
    ])));
    assert_fails_with(
        &out,
        DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT,
        "different explicit",
    );

    // Identical explicit rule sets merge into one org policy.
    let out = compile_spec(&gcp_only_spec(json!([
        rules_hatch("a", "prod", DISABLE_SERIAL_PORT, tag_exempt_rules()),
        rules_hatch("b", "prod", DISABLE_SERIAL_PORT, tag_exempt_rules()),
    ])));
    let bundle = assert_clean(&out, "identical explicit");
    let op = org_policy(&bundle, "folders/987654321", DISABLE_SERIAL_PORT);
    assert_eq!(op.source_policy_ids, ["a", "b"]);
    assert_eq!(op.rules.len(), 3);
}

#[test]
fn waivers_on_explicit_rules_are_reported_not_enforceable() {
    let mut pol = rules_hatch(
        "serial-rules",
        "root",
        DISABLE_SERIAL_PORT,
        tag_exempt_rules(),
    );
    pol["waivers"] = json!([waiver("root", "2027-06-01T00:00:00Z")]);
    let out = compile_spec(&gcp_only_spec(json!([pol])));
    let bundle = assert_clean(&out, "explicit + waiver");
    let op = org_policy(&bundle, "organizations/123456789", DISABLE_SERIAL_PORT);
    assert_eq!(
        op.rules.len(),
        3,
        "explicit rules are never rewritten by waivers"
    );
    assert!(
        out.diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE
                && d.message.contains("explicit `rules`")
        }),
        "{:#?}",
        out.diagnostics
    );
}

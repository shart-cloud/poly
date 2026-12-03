//! GCP lowering, Managed Constraint Conflict Merger & Custom CEL tests (Ticket 10).
//!
//! Compiles the real Golden 5 specs against the checked-in `schema-pack.v1.json` and runs every
//! GCP conformance vector through `polyscript-sim` against the **compiled** bundles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use polyscript_core::{CompileOptions, compile};
use polyscript_ir::{
    Cloud, CompileOutput, ConformanceSuite, CoverageStatus, DiagnosticCode, GcpBundle, Lockfile,
    PolicyBundle, PolicySpec, SchemaPack,
};
use polyscript_sim::evaluate_suite;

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
    // 3 restrict_regions + 4 block_public_storage + 0 tags + 2 cmk + 5 audit logging.
    assert_eq!(total, 14, "every GCP conformance vector is exercised");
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

fn region_conflicts(out: &CompileOutput) -> Vec<&polyscript_ir::Diagnostic> {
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
    assert_eq!(op.rules[0].denied_values, ["in:asia-southeast1-locations"]);
}

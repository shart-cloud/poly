//! Azure lowering, Initiative bundling, exemption, and conformance tests (ticket `09`).
//!
//! Golden specs are compiled through `poly_core::compile` against the checked-in live
//! `SchemaPack` snapshot, and every Azure `ConformanceVector` is simulated by `poly-sim`
//! against the *actually compiled* bundle.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use poly_core::{CompileOptions, compile};
use poly_ir::{
    AzureAssignment, AzurePolicyRef, AzureTarget, AzureTargetKind, BreakGlassConfig, Cloud,
    CloudTargets, CompileOutput, ConformanceSuite, ControlIntent, DiagnosticCode, EncryptionScope,
    EnforcementMode, EscapeHatch, Lockfile, OrgGraph, PartialPolicyBehavior, PolicyBundle,
    PolicyDefinition, PolicyMetadata, PolicySpec, PublicNetworkTarget, SchemaPack, ScopeNode,
    StorageType, TagConstraint, TlsService, UnsupportedPolicyBehavior, Waiver,
};
use poly_sim::{evaluate_suite, evaluate_vector};
use serde::de::DeserializeOwned;
use serde_json::json;

const NOW: &str = "2026-12-02T00:00:00Z";

fn repo_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn load<T: DeserializeOwned>(rel: &str) -> T {
    let path = repo_path(rel);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

fn schema_pack() -> SchemaPack {
    load("schemas/snapshots/schema-pack.v1.json")
}

fn compile_with(spec: &PolicySpec, pack: &SchemaPack) -> CompileOutput {
    compile(
        spec,
        pack,
        &Lockfile::default(),
        NOW,
        &CompileOptions::default(),
    )
}

fn bundle_of(out: &CompileOutput, label: &str) -> PolicyBundle {
    let errors: Vec<_> = out.diagnostics.iter().filter(|d| d.is_error()).collect();
    assert!(
        errors.is_empty(),
        "{label}: unexpected error diagnostics: {errors:#?}"
    );
    out.bundle
        .clone()
        .unwrap_or_else(|| panic!("{label}: compile produced no bundle"))
}

fn assert_no_drift(out: &CompileOutput, label: &str) {
    let drift: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
        .collect();
    assert!(drift.is_empty(), "{label}: E_SCHEMA_DRIFT: {drift:#?}");
}

fn assert_assignment_names_capped(assignments: &[AzureAssignment]) {
    for a in assignments {
        assert!(
            a.name.len() <= 24,
            "assignment `{}` name `{}` exceeds 24 chars",
            a.logical_id,
            a.name
        );
        assert!(
            a.name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "assignment name `{}` is lowercase alphanumeric/hyphen",
            a.name
        );
    }
}

/// `(golden spec, conformance suite)` pairs.
const GOLDEN: &[(&str, &str)] = &[
    (
        "tests/golden/01-restrict-regions/spec.json",
        "restrict_regions",
    ),
    (
        "tests/golden/02-block-public-storage/spec.json",
        "block_public_storage",
    ),
    (
        "tests/golden/03-require-tags-on-create/spec.json",
        "require_tags_on_create",
    ),
    (
        "tests/golden/04-require-cmk-encryption/spec.json",
        "require_cmk_encryption",
    ),
    (
        "tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json",
        "protect_audit_logging",
    ),
];

#[test]
fn golden_specs_compile_without_errors_or_drift() {
    let pack = schema_pack();
    for (spec_path, _) in GOLDEN {
        let spec: PolicySpec = load(spec_path);
        let out = compile_with(&spec, &pack);
        assert_no_drift(&out, spec_path);
        let bundle = bundle_of(&out, spec_path);
        assert!(
            !bundle.azure.assignments.is_empty(),
            "{spec_path}: Azure assignments emitted"
        );
        assert_assignment_names_capped(&bundle.azure.assignments);
        // Every enforced Azure coverage entry is attributed to emitted artifacts.
        for entry in out
            .coverage
            .entries
            .iter()
            .filter(|e| e.cloud == Cloud::Azure)
        {
            assert!(
                !entry.artifact_logical_ids.is_empty(),
                "{spec_path}: Azure coverage for {}@{} has no artifacts",
                entry.policy_id,
                entry.scope
            );
        }
    }
}

#[test]
fn compiled_golden_bundles_pass_every_azure_conformance_vector() {
    let pack = schema_pack();
    let mut passed = 0usize;
    let mut total = 0usize;
    let mut failures = String::new();
    for (spec_path, control) in GOLDEN {
        let spec: PolicySpec = load(spec_path);
        let bundle = bundle_of(&compile_with(&spec, &pack), spec_path);
        let suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
        let report = evaluate_suite(&bundle, &suite);
        assert!(report.errors.is_empty(), "{control}: {:?}", report.errors);
        for result in report.results.iter().filter(|r| r.cloud == Cloud::Azure) {
            total += 1;
            if result.passed {
                passed += 1;
            } else {
                failures.push_str(&result.failure_report());
            }
        }
    }
    assert_eq!(
        total, 15,
        "expected 15 Azure conformance vectors across the Golden 5"
    );
    assert_eq!(passed, total, "Azure conformance failures:\n{failures}");
}

#[test]
fn golden_shapes_match_expected_azure_artifacts() {
    let pack = schema_pack();

    // 01: built-in Allowed locations resolved by catalog key with Azure location names.
    let spec: PolicySpec = load(GOLDEN[0].0);
    let b = bundle_of(&compile_with(&spec, &pack), "01");
    let prod = b
        .azure
        .assignments
        .iter()
        .find(|a| a.scope_id == "mg-prod")
        .unwrap_or_else(|| panic!("mg-prod assignment"));
    assert_eq!(
        prod.policy_ref,
        AzurePolicyRef::Builtin {
            definition_id: pack.azure.builtins["allowed_locations"]
                .definition_id
                .clone(),
            guid: pack.azure.builtins["allowed_locations"].guid.clone(),
        }
    );
    assert_eq!(
        prod.parameter_values["listOfAllowedLocations"],
        json!({ "value": ["eastus", "westeurope", "westus2"] })
    );
    assert_eq!(prod.parameter_values["effect"], json!({ "value": "Deny" }));

    // 03: two tags -> one Initiative on mg-prod assigned once.
    let spec: PolicySpec = load(GOLDEN[2].0);
    let b = bundle_of(&compile_with(&spec, &pack), "03");
    assert_eq!(b.azure.initiatives.len(), 1);
    let init = &b.azure.initiatives[0];
    assert_eq!(init.logical_id, "az_init_mg_prod_default");
    let refs: Vec<&str> = init
        .members
        .iter()
        .map(|m| m.reference_id.as_str())
        .collect();
    assert_eq!(
        refs,
        ["require_tags_on_create_env", "require_tags_on_create_owner"]
    );
    assert_eq!(b.azure.assignments.len(), 1);
    assert_eq!(
        b.azure.assignments[0].policy_ref,
        AzurePolicyRef::Initiative {
            logical_id: "az_init_mg_prod_default".to_owned()
        }
    );

    // 04: custom CMK definition stored at the root MG, assigned at mg-prod.
    let spec: PolicySpec = load(GOLDEN[3].0);
    let b = bundle_of(&compile_with(&spec, &pack), "04");
    assert_eq!(b.azure.custom_definitions.len(), 1);
    assert_eq!(b.azure.custom_definitions[0].management_group_id, "mg-root");
    assert_eq!(b.azure.assignments[0].scope_id, "mg-prod");

    // 05: protect_audit_logging custom def + sandbox exemption linked to its assignment.
    let spec: PolicySpec = load(GOLDEN[4].0);
    let b = bundle_of(&compile_with(&spec, &pack), "05");
    assert_eq!(b.azure.exemptions.len(), 1);
    let ex = &b.azure.exemptions[0];
    assert_eq!(ex.scope_id, "mg-sandbox");
    assert_eq!(ex.category, "Waiver");
    assert_eq!(ex.expires_on, "2027-03-01T00:00:00Z");
    assert_eq!(ex.waiver_id, "wv-sandbox-audit-test");
    assert!(
        b.azure
            .assignments
            .iter()
            .any(|a| a.logical_id == ex.assignment_logical_id && a.scope_id == "mg-root")
    );
}

// ---------------------------------------------------------------------------
// Synthetic specs
// ---------------------------------------------------------------------------

fn mg(id: &str) -> CloudTargets {
    CloudTargets {
        azure: vec![AzureTarget {
            kind: AzureTargetKind::ManagementGroup,
            id: id.to_owned(),
        }],
        ..CloudTargets::default()
    }
}

fn org() -> OrgGraph {
    let mut scopes = BTreeMap::new();
    scopes.insert(
        "root".to_owned(),
        ScopeNode {
            parent: None,
            targets: mg("mg-root"),
        },
    );
    scopes.insert(
        "prod".to_owned(),
        ScopeNode {
            parent: Some("root".to_owned()),
            targets: mg("mg-prod"),
        },
    );
    scopes.insert(
        "sandbox".to_owned(),
        ScopeNode {
            parent: Some("root".to_owned()),
            targets: mg("mg-sandbox"),
        },
    );
    OrgGraph {
        aws_org_id: None,
        break_glass: BreakGlassConfig {
            azure_principal_ids: vec!["11111111-2222-3333-4444-555555555555".to_owned()],
            ..BreakGlassConfig::default()
        },
        scopes,
    }
}

fn policy(id: &str, scopes: &[&str], intent: ControlIntent) -> PolicyDefinition {
    PolicyDefinition {
        id: id.to_owned(),
        description: String::new(),
        metadata: PolicyMetadata::default(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        clouds: vec![Cloud::Azure],
        mode: EnforcementMode::Enforce,
        on_partial: PartialPolicyBehavior::AllowWithWarning,
        on_unsupported: UnsupportedPolicyBehavior::Error,
        intent: Some(intent),
        escape_hatches: BTreeMap::new(),
        waivers: Vec::new(),
        source_span: None,
    }
}

fn spec(policies: Vec<PolicyDefinition>) -> PolicySpec {
    PolicySpec {
        schema_version: poly_ir::POLICY_SPEC_VERSION.to_owned(),
        org: org(),
        policies,
    }
}

fn regions() -> ControlIntent {
    ControlIntent::RestrictRegions {
        regions: vec!["us-east-1".to_owned(), "eu-west-1".to_owned()],
        exempt_global_services: true,
    }
}

fn public_storage() -> ControlIntent {
    ControlIntent::BlockPublicStorage {
        storage_types: vec![StorageType::Object],
        require_org_perimeter_rcp: false,
    }
}

fn cmk() -> ControlIntent {
    ControlIntent::RequireCmkEncryption {
        scopes: vec![EncryptionScope::ObjectStorage],
        kms_key_pattern: None,
    }
}

/// Tags over every resource type (`resourceTypes: []`): the built-in tag policies.
fn tags(entries: &[(&str, Option<&[&str]>)]) -> ControlIntent {
    tags_on(&[], entries)
}

/// Tags scoped to `resource_types`: custom `Indexed` definitions filtered by ARM `type`.
fn tags_on(resource_types: &[&str], entries: &[(&str, Option<&[&str]>)]) -> ControlIntent {
    ControlIntent::RequireTagsOnCreate {
        required_tags: entries
            .iter()
            .map(|(k, v)| {
                (
                    (*k).to_owned(),
                    TagConstraint {
                        allowed_values: v
                            .map(|vals| vals.iter().map(|s| (*s).to_owned()).collect()),
                    },
                )
            })
            .collect(),
        resource_types: resource_types.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn arm_vector(
    id: &str,
    path: &[&str],
    now: &str,
    expected: &str,
    resource_type: &str,
    location: &str,
    properties: serde_json::Value,
    tags: serde_json::Value,
) -> poly_ir::ConformanceVector {
    serde_json::from_value(json!({
        "id": id,
        "description": id,
        "cloud": "azure",
        "targetPath": path,
        "nowUtc": now,
        "expected": expected,
        "input": {
            "kind": "azure_arm_resource",
            "resourceType": resource_type,
            "location": location,
            "properties": properties,
            "tags": tags
        }
    }))
    .unwrap_or_else(|e| panic!("vector {id}: {e}"))
}

fn assert_vector(bundle: &PolicyBundle, vector: &poly_ir::ConformanceVector) {
    let result = evaluate_vector(bundle, vector);
    assert!(result.passed, "{}", result.failure_report());
}

#[test]
fn multi_policy_same_scope_bundles_into_one_initiative() {
    let pack = schema_pack();
    let s = spec(vec![
        policy("regions", &["root"], regions()),
        policy("public-storage", &["root"], public_storage()),
        policy("cmk", &["root"], cmk()),
        policy(
            "tags",
            &["root"],
            tags(&[
                ("cost-center", Some(&["a", "b", "c"][..])),
                ("env", Some(&["prod"][..])),
                ("owner", None),
                ("team", Some(&[][..])),
            ]),
        ),
    ]);
    let out = compile_with(&s, &pack);
    assert_no_drift(&out, "multi");
    let b = bundle_of(&out, "multi");
    let az = &b.azure;

    assert_eq!(az.initiatives.len(), 1, "{az:#?}");
    assert_eq!(
        az.assignments.len(),
        1,
        "a single assignment for the whole scope"
    );
    let init = &az.initiatives[0];
    assert_eq!(init.logical_id, "az_init_mg_root_default");
    assert_eq!(init.members.len(), 7);
    assert_eq!(
        init.source_policy_ids,
        ["cmk", "public-storage", "regions", "tags"]
    );
    let refs: BTreeSet<&str> = init
        .members
        .iter()
        .map(|m| m.reference_id.as_str())
        .collect();
    assert_eq!(refs.len(), init.members.len(), "reference IDs are unique");

    // Tag lowering choices.
    let guid_of = |key: &str| pack.azure.builtins[key].guid.clone();
    let member = |r: &str| {
        init.members
            .iter()
            .find(|m| m.reference_id == r)
            .unwrap_or_else(|| panic!("member {r}"))
    };
    assert!(matches!(&member("tags_env").policy_ref,
        AzurePolicyRef::Builtin { guid, .. } if *guid == guid_of("require_tag_and_value_deny")));
    assert!(matches!(&member("tags_owner").policy_ref,
        AzurePolicyRef::Builtin { guid, .. } if *guid == guid_of("require_tag_deny")));
    assert!(matches!(&member("tags_team").policy_ref,
        AzurePolicyRef::Builtin { guid, .. } if *guid == guid_of("require_tag_deny")));
    assert!(matches!(
        &member("tags_cost_center").policy_ref,
        AzurePolicyRef::Custom { .. }
    ));

    // Custom definitions: CMK + multi-value tag only, all at root.
    let defs: Vec<&str> = az
        .custom_definitions
        .iter()
        .map(|d| d.logical_id.as_str())
        .collect();
    assert_eq!(defs, ["az_def_cmk", "az_def_tags_cost_center"]);
    assert_assignment_names_capped(&az.assignments);

    // Attribution covers every policy and points at the initiative + shared assignment.
    for pid in ["cmk", "public-storage", "regions", "tags"] {
        let entry = out
            .coverage
            .entries
            .iter()
            .find(|e| e.policy_id == pid && e.cloud == Cloud::Azure)
            .unwrap_or_else(|| panic!("coverage {pid}"));
        assert!(entry.artifact_logical_ids.contains(&init.logical_id));
        assert!(
            entry
                .artifact_logical_ids
                .contains(&az.assignments[0].logical_id)
        );
    }

    // Behavior through the simulator.
    let ok_tags = json!({"cost-center": "b", "env": "prod", "owner": "x", "team": "y"});
    let root = ["mg-root"];
    assert_vector(
        &b,
        &arm_vector(
            "ok",
            &root,
            NOW,
            "allow",
            "Microsoft.Compute/virtualMachines",
            "eastus",
            json!({}),
            ok_tags.clone(),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "bad-cc",
            &root,
            NOW,
            "deny",
            "Microsoft.Compute/virtualMachines",
            "eastus",
            json!({}),
            json!({"cost-center": "z", "env": "prod", "owner": "x", "team": "y"}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "no-cc",
            &root,
            NOW,
            "deny",
            "Microsoft.Compute/virtualMachines",
            "eastus",
            json!({}),
            json!({"env": "prod", "owner": "x", "team": "y"}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "bad-loc",
            &root,
            NOW,
            "deny",
            "Microsoft.Compute/virtualMachines",
            "japaneast",
            json!({}),
            ok_tags.clone(),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "platform-keys",
            &root,
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({"publicNetworkAccess": "Disabled", "encryption": {"keySource": "Microsoft.Storage"}}),
            ok_tags.clone(),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "good-storage",
            &root,
            NOW,
            "allow",
            "Microsoft.Storage/storageAccounts",
            "westeurope",
            json!({"publicNetworkAccess": "Disabled", "encryption": {"keySource": "Microsoft.Keyvault"}}),
            ok_tags,
        ),
    );
}

#[test]
fn custom_definitions_deduplicate_across_scopes() {
    let pack = schema_pack();
    let s = spec(vec![policy("cmk", &["prod", "sandbox"], cmk())]);
    let b = bundle_of(&compile_with(&s, &pack), "dedup");
    assert_eq!(b.azure.custom_definitions.len(), 1);
    assert_eq!(b.azure.custom_definitions[0].management_group_id, "mg-root");
    assert_eq!(
        b.azure.initiatives.len(),
        0,
        "single member per scope is assigned directly"
    );
    let scopes: Vec<&str> = b
        .azure
        .assignments
        .iter()
        .map(|a| a.scope_id.as_str())
        .collect();
    assert_eq!(scopes, ["mg-prod", "mg-sandbox"]);
    assert!(b.azure.assignments.iter().all(|a| a.policy_ref
        == AzurePolicyRef::Custom {
            logical_id: "az_def_cmk".to_owned()
        }));
}

#[test]
fn waivered_policy_shares_initiative_with_member_scoped_exemption() {
    let pack = schema_pack();
    let mut waived = policy("public-storage", &["root"], public_storage());
    waived.waivers.push(Waiver {
        id: "wv-demo".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: None,
        owner: "sec@example.com".to_owned(),
        reason: "demo bucket".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    // Principal-only waivers have no Azure equivalent and must not exempt anything.
    waived.waivers.push(Waiver {
        id: "wv-principal".to_owned(),
        scope: None,
        principal: Some("arn:aws:iam::1:role/x".to_owned()),
        owner: "sec@example.com".to_owned(),
        reason: "aws only".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let s = spec(vec![
        waived,
        policy("regions", &["root"], regions()),
        policy("cmk", &["root"], cmk()),
    ]);
    let out = compile_with(&s, &pack);
    let b = bundle_of(&out, "waiver");
    let az = &b.azure;

    // The waivered policy shares the scope's single Initiative + assignment with its siblings.
    assert_eq!(az.initiatives.len(), 1);
    let init = &az.initiatives[0];
    assert_eq!(init.source_policy_ids, ["cmk", "public-storage", "regions"]);
    assert_eq!(az.assignments.len(), 1);
    let storage_assign = &az.assignments[0];
    assert_eq!(
        storage_assign.policy_ref,
        AzurePolicyRef::Initiative {
            logical_id: init.logical_id.clone()
        }
    );

    // The exemption is scoped to the waived policy's Initiative member only.
    assert_eq!(az.exemptions.len(), 1);
    let ex = &az.exemptions[0];
    assert_eq!(ex.assignment_logical_id, storage_assign.logical_id);
    assert_eq!(ex.policy_definition_reference_ids, ["public_storage"]);
    assert_eq!(ex.scope_id, "mg-sandbox");
    assert_eq!(ex.expires_on, "2027-06-01T00:00:00Z");
    assert_eq!(ex.category, "Waiver");
    assert_eq!(ex.description, "demo bucket (owner: sec@example.com)");
    assert!(ex.name.len() <= 64);

    let entry = out
        .coverage
        .entries
        .iter()
        .find(|e| e.policy_id == "public-storage")
        .unwrap_or_else(|| panic!("coverage"));
    assert_eq!(
        entry.artifact_logical_ids,
        [
            init.logical_id.clone(),
            storage_assign.logical_id.clone(),
            ex.logical_id.clone()
        ]
    );

    let public = json!({"publicNetworkAccess": "Enabled",
                        "encryption": {"keySource": "Microsoft.Keyvault"}});
    let sandbox = ["mg-root", "mg-sandbox"];
    let st = "Microsoft.Storage/storageAccounts";
    // Before expiry: exempted in sandbox, still denied in prod.
    assert_vector(
        &b,
        &arm_vector(
            "before",
            &sandbox,
            NOW,
            "allow",
            st,
            "eastus",
            public.clone(),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "prod",
            &["mg-root", "mg-prod"],
            NOW,
            "deny",
            st,
            "eastus",
            public.clone(),
            json!({}),
        ),
    );
    // After expiry: the exemption grants nothing.
    assert_vector(
        &b,
        &arm_vector(
            "after",
            &sandbox,
            "2027-06-02T00:00:00Z",
            "deny",
            st,
            "eastus",
            public.clone(),
            json!({}),
        ),
    );
    // The waiver does not leak to sibling members of the SAME Initiative in the sandbox.
    assert_vector(
        &b,
        &arm_vector(
            "cmk-still-enforced",
            &sandbox,
            NOW,
            "deny",
            st,
            "eastus",
            json!({"publicNetworkAccess": "Disabled", "encryption": {"keySource": "Microsoft.Storage"}}),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "regions-still-enforced",
            &sandbox,
            NOW,
            "deny",
            st,
            "japaneast",
            public,
            json!({}),
        ),
    );
}

#[test]
fn waivered_and_unwaivered_siblings_bundle_into_one_initiative_and_assignment() {
    let pack = schema_pack();
    let mut waived = policy("cmk", &["root"], cmk());
    waived.waivers.push(Waiver {
        id: "wv-cmk".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: None,
        owner: "sec@example.com".to_owned(),
        reason: "migration".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let s = spec(vec![
        waived,
        policy("public-storage", &["root"], public_storage()),
    ]);
    let out = compile_with(&s, &pack);
    assert_no_drift(&out, "siblings");
    let b = bundle_of(&out, "siblings");
    let az = &b.azure;

    assert_eq!(az.initiatives.len(), 1, "{az:#?}");
    assert_eq!(az.assignments.len(), 1, "{az:#?}");
    let init = &az.initiatives[0];
    let refs: Vec<&str> = init
        .members
        .iter()
        .map(|m| m.reference_id.as_str())
        .collect();
    assert_eq!(refs, ["cmk", "public_storage"]);
    assert_eq!(az.exemptions.len(), 1);
    let ex = &az.exemptions[0];
    assert_eq!(ex.assignment_logical_id, az.assignments[0].logical_id);
    assert_eq!(ex.scope_id, "mg-sandbox");
    assert_eq!(
        ex.policy_definition_reference_ids,
        ["cmk"],
        "only the waived policy's member is exempted"
    );

    let st = "Microsoft.Storage/storageAccounts";
    let sandbox = ["mg-root", "mg-sandbox"];
    let platform_keys_private = json!({"publicNetworkAccess": "Disabled", "encryption": {"keySource": "Microsoft.Storage"}});
    let cmk_public = json!({"publicNetworkAccess": "Enabled", "encryption": {"keySource": "Microsoft.Keyvault"}});
    // Waived member (CMK) is exempted in the sandbox before expiry...
    assert_vector(
        &b,
        &arm_vector(
            "cmk-waived",
            &sandbox,
            NOW,
            "allow",
            st,
            "eastus",
            platform_keys_private.clone(),
            json!({}),
        ),
    );
    // ...but the unwaived sibling in the SAME Initiative still denies there.
    assert_vector(
        &b,
        &arm_vector(
            "sibling-denies",
            &sandbox,
            NOW,
            "deny",
            st,
            "eastus",
            cmk_public,
            json!({}),
        ),
    );
    // Outside the waiver scope, and after expiry, the waived member denies again.
    assert_vector(
        &b,
        &arm_vector(
            "cmk-prod",
            &["mg-root", "mg-prod"],
            NOW,
            "deny",
            st,
            "eastus",
            platform_keys_private.clone(),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "cmk-expired",
            &sandbox,
            "2027-06-02T00:00:00Z",
            "deny",
            st,
            "eastus",
            platform_keys_private,
            json!({}),
        ),
    );
}

#[test]
fn waivered_multi_tag_policy_exempts_all_its_initiative_members() {
    let pack = schema_pack();
    let mut p = policy(
        "tags",
        &["root"],
        tags(&[("env", Some(&["prod"][..])), ("owner", None)]),
    );
    p.waivers.push(Waiver {
        id: "wv-tags".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: None,
        owner: "o".to_owned(),
        reason: "r".to_owned(),
        expires_at: "2027-01-01T00:00:00Z".to_owned(),
    });
    let b = bundle_of(&compile_with(&spec(vec![p]), &pack), "tags-waiver");
    assert_eq!(b.azure.initiatives.len(), 1);
    assert_eq!(b.azure.initiatives[0].logical_id, "az_init_mg_root_default");
    assert_eq!(b.azure.assignments.len(), 1);
    assert_eq!(b.azure.exemptions.len(), 1);
    assert_eq!(
        b.azure.exemptions[0].assignment_logical_id,
        b.azure.assignments[0].logical_id
    );
    assert_eq!(
        b.azure.exemptions[0].policy_definition_reference_ids,
        ["tags_env", "tags_owner"]
    );
}

#[test]
fn missing_builtin_key_is_schema_drift_not_panic() {
    for (key, intent) in [
        ("allowed_locations", regions()),
        ("storage_public_network_access_deny", public_storage()),
        ("require_tag_deny", tags(&[("owner", None)])),
        (
            "require_tag_and_value_deny",
            tags(&[("env", Some(&["prod"][..]))]),
        ),
    ] {
        let mut pack = schema_pack();
        pack.azure.builtins.remove(key);
        let out = compile_with(&spec(vec![policy("p", &["root"], intent)]), &pack);
        assert!(out.bundle.is_none(), "{key}: drift blocks the bundle");
        let drift: Vec<_> = out
            .diagnostics
            .iter()
            .filter(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.cloud == Some(Cloud::Azure))
            .collect();
        assert_eq!(drift.len(), 1, "{key}: {:#?}", out.diagnostics);
        assert!(drift[0].message.contains(key));
        assert_eq!(drift[0].policy_id.as_deref(), Some("p"));
    }

    // An undeclared parameter on a present built-in is also drift.
    let mut pack = schema_pack();
    if let Some(b) = pack.azure.builtins.get_mut("allowed_locations") {
        b.parameters.remove("listOfAllowedLocations");
    }
    let out = compile_with(&spec(vec![policy("p", &["root"], regions())]), &pack);
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT
                && d.message.contains("listOfAllowedLocations"))
    );
}

#[test]
fn long_management_group_scopes_and_policy_ids_cap_names_at_24_chars() {
    let pack = schema_pack();
    let mut s = spec(Vec::new());
    let mgs = [
        "00000000-1111-2222-3333-444444444444",
        "00000000-1111-2222-3333-555555555555",
    ];
    s.org.scopes.insert(
        "mgs".to_owned(),
        ScopeNode {
            parent: Some("prod".to_owned()),
            targets: CloudTargets {
                azure: mgs
                    .iter()
                    .map(|id| AzureTarget {
                        kind: AzureTargetKind::ManagementGroup,
                        id: (*id).to_owned(),
                    })
                    .collect(),
                ..CloudTargets::default()
            },
        },
    );
    let mut a = policy(
        "a-very-long-policy-identifier-for-regions",
        &["mgs"],
        regions(),
    );
    a.waivers.push(Waiver {
        id: "wv-x".to_owned(),
        scope: Some("mgs".to_owned()),
        principal: None,
        owner: "o".to_owned(),
        reason: "r".to_owned(),
        expires_at: "2027-01-01T00:00:00Z".to_owned(),
    });
    let b_ = policy(
        "a-very-long-policy-identifier-for-storage",
        &["mgs"],
        public_storage(),
    );
    s.policies = vec![a, b_];
    let out = compile_with(&s, &pack);
    assert_no_drift(&out, "long");
    let b = bundle_of(&out, "long");
    // Both policies share one Initiative assignment per subscription.
    assert_eq!(b.azure.assignments.len(), 2);
    assert_eq!(b.azure.initiatives.len(), 2);
    assert_assignment_names_capped(&b.azure.assignments);
    let names: BTreeSet<(&str, &str)> = b
        .azure
        .assignments
        .iter()
        .map(|a| (a.scope_id.as_str(), a.name.as_str()))
        .collect();
    assert_eq!(names.len(), 2, "names are unique per scope");
    // Deterministic across compiles.
    let again = bundle_of(&compile_with(&s, &pack), "long-again");
    assert_eq!(again.azure, b.azure);
    // Each subscription exempts itself from its own assignment, for the waived member only.
    assert_eq!(b.azure.exemptions.len(), 2);
    assert!(b.azure.exemptions.iter().all(
        |e| e.policy_definition_reference_ids == ["a_very_long_policy_identifier_for_regions"]
    ));
}

#[test]
fn azure_policy_escape_hatch_emits_custom_definition_and_assignment() {
    let pack = schema_pack();
    let mut p = policy("https-only", &["prod"], public_storage());
    p.intent = None;
    p.escape_hatches.insert(
        Cloud::Azure,
        EscapeHatch::AzurePolicy {
            mode: "Indexed".to_owned(),
            policy_rule: json!({
                "if": {"allOf": [
                    {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
                    {"field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
                     "notEquals": "[parameters('want')]"}
                ]},
                "then": {"effect": "Deny"}
            }),
            parameters: BTreeMap::from([(
                "want".to_owned(),
                json!({"type": "Boolean", "defaultValue": true}),
            )]),
        },
    );
    let b = bundle_of(&compile_with(&spec(vec![p]), &pack), "hatch");
    assert_eq!(b.azure.custom_definitions.len(), 1);
    let def = &b.azure.custom_definitions[0];
    assert_eq!(def.logical_id, "az_def_https_only");
    assert_eq!(def.mode, "Indexed");
    assert_eq!(b.azure.assignments.len(), 1);
    assert_eq!(
        b.azure.assignments[0].policy_ref,
        AzurePolicyRef::Custom {
            logical_id: def.logical_id.clone()
        }
    );
    let st = "Microsoft.Storage/storageAccounts";
    let prod = ["mg-root", "mg-prod"];
    assert_vector(
        &b,
        &arm_vector(
            "https",
            &prod,
            NOW,
            "allow",
            st,
            "eastus",
            json!({"supportsHttpsTrafficOnly": true}),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "http",
            &prod,
            NOW,
            "deny",
            st,
            "eastus",
            json!({"supportsHttpsTrafficOnly": false}),
            json!({}),
        ),
    );

    // An escape hatch referencing an unknown ARM alias is rejected by the schema gate.
    let mut bad = policy("bad-hatch", &["prod"], public_storage());
    bad.intent = None;
    bad.escape_hatches.insert(
        Cloud::Azure,
        EscapeHatch::AzurePolicy {
            mode: "All".to_owned(),
            policy_rule: json!({
                "if": {"field": "Microsoft.Storage/storageAccounts/madeUpAlias", "equals": true},
                "then": {"effect": "Deny"}
            }),
            parameters: BTreeMap::new(),
        },
    );
    let out = compile_with(&spec(vec![bad]), &pack);
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT)
    );
}

// ---------------------------------------------------------------------------
// v0.2 controls (Wave 2B)
// ---------------------------------------------------------------------------

fn tls(min: Option<&str>) -> ControlIntent {
    ControlIntent::RequireTlsInTransit {
        services: vec![TlsService::ObjectStorage],
        min_tls_version: min.map(str::to_owned),
        enforce_rcp: false,
    }
}

fn public_network(targets: &[PublicNetworkTarget]) -> ControlIntent {
    ControlIntent::BlockPublicNetwork {
        targets: targets.to_vec(),
    }
}

fn static_credentials() -> ControlIntent {
    ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: true,
        block_storage_shared_keys: true,
    }
}

fn services(denied: &[&str], allowed: &[&str]) -> ControlIntent {
    ControlIntent::RestrictServices {
        denied_services: denied.iter().map(|s| (*s).to_owned()).collect(),
        allowed_services: allowed.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn perimeter(service_filter: &[&str]) -> ControlIntent {
    ControlIntent::EnforceDataPerimeter {
        allowed_org_ids: Vec::new(),
        allowed_domains: Vec::new(),
        services: service_filter.iter().map(|s| (*s).to_owned()).collect(),
        require_secure_transport: true,
    }
}

/// Compile `intent` at `prod`, asserting a clean, drift-free bundle with capped names.
fn compile_clean(label: &str, policies: Vec<PolicyDefinition>) -> (CompileOutput, PolicyBundle) {
    let out = compile_with(&spec(policies), &schema_pack());
    assert_no_drift(&out, label);
    let b = bundle_of(&out, label);
    assert_assignment_names_capped(&b.azure.assignments);
    for e in out
        .coverage
        .entries
        .iter()
        .filter(|e| e.cloud == Cloud::Azure)
    {
        assert!(
            !e.artifact_logical_ids.is_empty(),
            "{label}: coverage {}@{} unattributed",
            e.policy_id,
            e.scope
        );
    }
    (out, b)
}

/// Run every Azure vector of `conformance/<control>.json` against `bundle`.
fn assert_azure_suite(bundle: &PolicyBundle, control: &str, expected_vectors: usize) {
    let suite: ConformanceSuite = load(&format!("conformance/{control}.json"));
    let mut count = 0usize;
    for vector in suite.vectors.iter().filter(|v| v.cloud == Cloud::Azure) {
        assert_vector(bundle, vector);
        count += 1;
    }
    assert_eq!(count, expected_vectors, "{control}: Azure vector count");
}

fn only_custom_def(b: &PolicyBundle) -> &poly_ir::AzureCustomDefinition {
    assert_eq!(b.azure.custom_definitions.len(), 1, "{:#?}", b.azure);
    &b.azure.custom_definitions[0]
}

fn assert_unsupported(label: &str, intent: ControlIntent) {
    let out = compile_with(&spec(vec![policy("p", &["prod"], intent)]), &schema_pack());
    assert!(out.bundle.is_none(), "{label}: must fail closed");
    assert!(
        out.diagnostics.iter().any(|d| d.is_error()
            && matches!(
                d.code,
                DiagnosticCode::E_UNSUPPORTED_CONTROL | DiagnosticCode::E_INVALID_SPEC
            )
            && d.cloud == Some(Cloud::Azure)),
        "{label}: {:#?}",
        out.diagnostics
    );
}

#[test]
fn require_tls_in_transit_lowers_to_custom_deny_and_passes_vectors() {
    let (_, b) = compile_clean("tls", vec![policy("tls", &["prod"], tls(Some("1.2")))]);
    let def = only_custom_def(&b);
    assert_eq!(def.logical_id, "az_def_tls");
    assert_eq!(def.mode, "Indexed");
    assert_eq!(def.management_group_id, "mg-root");
    assert_eq!(
        def.policy_rule,
        json!({
            "if": {"allOf": [
                {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
                {"anyOf": [
                    {"field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
                     "notEquals": true},
                    {"field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
                     "notIn": ["TLS1_2", "TLS1_3"]}
                ]}
            ]},
            "then": {"effect": "Deny"}
        })
    );
    assert!(
        def.description
            .contains("404c3081-a854-4457-ae30-26a93ef643f9")
    );
    assert_eq!(b.azure.assignments.len(), 1);
    assert_eq!(b.azure.assignments[0].scope_id, "mg-prod");
    assert_azure_suite(&b, "require_tls_in_transit", 3);

    // TLS 1.3 floor: TLS1_2 is now denied.
    let (_, b13) = compile_clean("tls13", vec![policy("tls", &["prod"], tls(Some("1.3")))]);
    let prod = ["mg-root", "mg-prod"];
    let st = "Microsoft.Storage/storageAccounts";
    for (id, version, expected) in [("t12", "TLS1_2", "deny"), ("t13", "TLS1_3", "allow")] {
        assert_vector(
            &b13,
            &arm_vector(
                id,
                &prod,
                NOW,
                expected,
                st,
                "eastus",
                json!({"supportsHttpsTrafficOnly": true, "minimumTlsVersion": version}),
                json!({}),
            ),
        );
    }

    // No floor: only HTTPS-only is checked.
    let (_, b_none) = compile_clean("tls-none", vec![policy("tls", &["prod"], tls(None))]);
    assert_eq!(
        only_custom_def(&b_none).policy_rule["if"]["allOf"][1],
        json!({"field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
               "notEquals": true})
    );
    for (id, props, expected) in [
        (
            "old-tls-ok",
            json!({"supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_0"}),
            "allow",
        ),
        ("http", json!({"supportsHttpsTrafficOnly": false}), "deny"),
        ("omitted", json!({}), "deny"),
    ] {
        assert_vector(
            &b_none,
            &arm_vector(id, &prod, NOW, expected, st, "eastus", props, json!({})),
        );
    }
    // Other resource types are out of scope.
    assert_vector(
        &b,
        &arm_vector(
            "vm",
            &prod,
            NOW,
            "allow",
            "Microsoft.Compute/virtualMachines",
            "eastus",
            json!({}),
            json!({}),
        ),
    );
}

#[test]
fn require_tls_without_object_storage_fails_closed() {
    assert_unsupported(
        "tls-db-only",
        ControlIntent::RequireTlsInTransit {
            services: vec![TlsService::Database],
            min_tls_version: None,
            enforce_rcp: false,
        },
    );
}

#[test]
fn restrict_static_credentials_denies_storage_shared_keys() {
    let (out, b) = compile_clean(
        "creds",
        vec![policy("creds", &["prod"], static_credentials())],
    );
    let def = only_custom_def(&b);
    assert_eq!(def.mode, "Indexed");
    assert_eq!(
        def.policy_rule,
        json!({
            "if": {"allOf": [
                {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
                {"field": "Microsoft.Storage/storageAccounts/allowSharedKeyAccess",
                 "notEquals": false}
            ]},
            "then": {"effect": "Deny"}
        })
    );
    // blockRootUsage / blockLongLivedKeys have no Azure equivalent: Partial, with a warning.
    assert!(
        out.diagnostics
            .iter()
            .all(|d| !d.is_error() || d.cloud != Some(Cloud::Azure))
    );
    assert_azure_suite(&b, "restrict_static_credentials", 2);
    // Omitted `allowSharedKeyAccess` defaults to `true` in ARM: deny.
    assert_vector(
        &b,
        &arm_vector(
            "omitted",
            &["mg-root", "mg-prod"],
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({}),
            json!({}),
        ),
    );
}

#[test]
fn restrict_static_credentials_without_storage_shared_keys_is_not_lowered_on_azure() {
    let intent = ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: true,
        block_storage_shared_keys: false,
    };
    assert_unsupported("creds-no-shared-keys", intent);
}

#[test]
fn restrict_services_deny_list_passes_vectors() {
    let (_, b) = compile_clean(
        "svc-deny",
        vec![policy(
            "svc",
            &["prod"],
            services(&["relational_database", "rds"], &[]),
        )],
    );
    let def = only_custom_def(&b);
    assert_eq!(def.mode, "All");
    assert_eq!(
        def.policy_rule,
        json!({
            "if": {"field": "type", "in": ["Microsoft.Sql/servers"]},
            "then": {"effect": "Deny"}
        })
    );
    assert_azure_suite(&b, "restrict_services", 2);
}

#[test]
fn restrict_services_allow_list_and_wildcards() {
    let (_, b) = compile_clean(
        "svc-allow",
        vec![policy(
            "svc",
            &["prod"],
            services(
                &[],
                &["object_storage", "iam", "Microsoft.Network/virtualNetworks"],
            ),
        )],
    );
    let def = only_custom_def(&b);
    // v0.4: allow-lists are `Indexed` so `not(type in allowed)` never denies untaggable
    // control-plane resources (resource groups, policy/role assignments, locks, deployments).
    assert_eq!(def.mode, "Indexed");
    assert_eq!(
        def.policy_rule,
        json!({
            "if": {"not": {"anyOf": [
                {"field": "type", "like": "Microsoft.Authorization/*"},
                {"field": "type", "equals": "Microsoft.Network/virtualNetworks"},
                {"field": "type", "equals": "Microsoft.Storage/storageAccounts"}
            ]}},
            "then": {"effect": "Deny"}
        })
    );
    let prod = ["mg-root", "mg-prod"];
    for (id, rt, expected) in [
        ("storage", "Microsoft.Storage/storageAccounts", "allow"),
        (
            "role-assignment",
            "Microsoft.Authorization/roleAssignments",
            "allow",
        ),
        ("vnet", "Microsoft.Network/virtualNetworks", "allow"),
        ("sql", "Microsoft.Sql/servers", "deny"),
        ("vm", "Microsoft.Compute/virtualMachines", "deny"),
    ] {
        assert_vector(
            &b,
            &arm_vector(id, &prod, NOW, expected, rt, "eastus", json!({}), json!({})),
        );
    }

    // Wildcards in deny-list mode (deny-lists stay `All` so non-indexed types are still blocked).
    let (_, b) = compile_clean(
        "svc-deny-wild",
        vec![policy("svc", &["prod"], services(&["iam"], &[]))],
    );
    assert_eq!(only_custom_def(&b).mode, "All");
    assert_eq!(
        only_custom_def(&b).policy_rule["if"],
        json!({"anyOf": [{"field": "type", "like": "Microsoft.Authorization/*"}]})
    );
    for (id, rt, expected) in [
        (
            "policy",
            "Microsoft.Authorization/policyAssignments",
            "deny",
        ),
        ("storage", "Microsoft.Storage/storageAccounts", "allow"),
    ] {
        assert_vector(
            &b,
            &arm_vector(id, &prod, NOW, expected, rt, "eastus", json!({}), json!({})),
        );
    }
}

#[test]
fn restrict_services_with_no_azure_resolution_fails_closed() {
    let out = compile_with(
        &spec(vec![policy(
            "svc",
            &["prod"],
            services(&["rds", "sqladmin.googleapis.com"], &[]),
        )]),
        &schema_pack(),
    );
    assert!(out.bundle.is_none());
    let errs: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_INVALID_SPEC && d.cloud == Some(Cloud::Azure))
        .collect();
    assert_eq!(errs.len(), 1, "{:#?}", out.diagnostics);
    assert_eq!(errs[0].policy_id.as_deref(), Some("svc"));
}

#[test]
fn enforce_data_perimeter_denies_public_storage_and_passes_vectors() {
    let (_, b) = compile_clean("perim", vec![policy("perim", &["prod"], perimeter(&[]))]);
    let def = only_custom_def(&b);
    assert_eq!(def.mode, "Indexed");
    assert_eq!(
        def.policy_rule,
        json!({
            "if": {"allOf": [
                {"field": "type", "equals": "Microsoft.Storage/storageAccounts"},
                {"anyOf": [
                    {"field": "Microsoft.Storage/storageAccounts/publicNetworkAccess",
                     "notEquals": "Disabled"},
                    {"field": "Microsoft.Storage/storageAccounts/allowBlobPublicAccess",
                     "notEquals": false}
                ]}
            ]},
            "then": {"effect": "Deny"}
        })
    );
    assert_azure_suite(&b, "enforce_data_perimeter", 2);
    assert_vector(
        &b,
        &arm_vector(
            "public-blob",
            &["mg-root", "mg-prod"],
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({"publicNetworkAccess": "Disabled", "allowBlobPublicAccess": true}),
            json!({}),
        ),
    );

    // The `services` filter (RCP service prefixes) does not narrow the Azure Storage perimeter.
    for filter in [&["s3", "kms"][..], &["Microsoft.KeyVault/vaults"][..]] {
        let (_, b) = compile_clean(
            "perim-filter",
            vec![policy("perim", &["prod"], perimeter(filter))],
        );
        assert_eq!(only_custom_def(&b).logical_id, "az_def_perim");
    }
}

#[test]
fn block_public_network_resolves_live_builtin_and_bundles_with_exemptions() {
    let pack = schema_pack();
    let builtin = &pack.azure.builtins["network_public_ip_nic_deny"];
    assert_eq!(builtin.guid, "83a86a26-fd1f-447c-b59d-e51f44264114");

    // Alone: a direct assignment of the built-in with no parameters.
    let (_, b) = compile_clean(
        "pubnet",
        vec![policy(
            "pubnet",
            &["prod"],
            public_network(&[PublicNetworkTarget::ComputeVm]),
        )],
    );
    assert!(b.azure.custom_definitions.is_empty());
    assert!(b.azure.initiatives.is_empty());
    assert_eq!(b.azure.assignments.len(), 1);
    let a = &b.azure.assignments[0];
    assert_eq!(
        a.policy_ref,
        AzurePolicyRef::Builtin {
            definition_id: builtin.definition_id.clone(),
            guid: builtin.guid.clone(),
        }
    );
    assert!(a.parameter_values.is_empty());
    // Needs the `poly-sim` hook for the NIC built-in GUID.
    assert_azure_suite(&b, "block_public_network", 2);

    // Combined with other v0.2 controls on one scope + a sandbox waiver: one Initiative,
    // one assignment, and a member-scoped exemption.
    let mut waived = policy(
        "pubnet",
        &["root"],
        public_network(&[
            PublicNetworkTarget::ComputeVm,
            PublicNetworkTarget::Database,
        ]),
    );
    waived.waivers.push(Waiver {
        id: "wv-sbx".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: None,
        owner: "net@example.com".to_owned(),
        reason: "jump host".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let (out, b) = compile_clean(
        "pubnet-bundle",
        vec![
            waived,
            policy("tls", &["root"], tls(Some("1.2"))),
            policy("creds", &["root"], static_credentials()),
            policy("svc", &["root"], services(&["relational_database"], &[])),
            policy("perim", &["root"], perimeter(&[])),
        ],
    );
    let az = &b.azure;
    assert_eq!(az.initiatives.len(), 1);
    let init = &az.initiatives[0];
    assert_eq!(
        init.source_policy_ids,
        ["creds", "perim", "pubnet", "svc", "tls"]
    );
    assert_eq!(init.members.len(), 5);
    let nic = init
        .members
        .iter()
        .find(|m| m.reference_id == "pubnet")
        .unwrap_or_else(|| panic!("pubnet member"));
    assert!(matches!(&nic.policy_ref,
        AzurePolicyRef::Builtin { guid, .. } if *guid == "83a86a26-fd1f-447c-b59d-e51f44264114"));
    assert!(nic.parameter_values.is_empty());
    assert_eq!(az.custom_definitions.len(), 4);
    assert!(
        az.custom_definitions
            .iter()
            .all(|d| d.management_group_id == "mg-root")
    );

    assert_eq!(az.assignments.len(), 1);
    let assign = &az.assignments[0];
    assert_eq!(assign.scope_id, "mg-root");
    assert!(assign.name.len() <= 24);
    assert_eq!(
        assign.policy_ref,
        AzurePolicyRef::Initiative {
            logical_id: init.logical_id.clone()
        }
    );

    assert_eq!(az.exemptions.len(), 1);
    let ex = &az.exemptions[0];
    assert_eq!(ex.assignment_logical_id, assign.logical_id);
    assert_eq!(ex.policy_definition_reference_ids, ["pubnet"]);
    assert_eq!(ex.scope_id, "mg-sandbox");
    assert_eq!(ex.expires_on, "2027-06-01T00:00:00Z");

    let entry = out
        .coverage
        .entries
        .iter()
        .find(|e| e.policy_id == "pubnet" && e.cloud == Cloud::Azure)
        .unwrap_or_else(|| panic!("pubnet coverage"));
    assert!(entry.artifact_logical_ids.contains(&ex.logical_id));

    // The NIC built-in member is exempted in the sandbox until expiry, enforced in prod.
    let nic_props = json!({"ipConfigurations": [{"name": "ipconfig1",
        "publicIpAddress": {"id": "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/pip"}}]});
    for (id, path, now, expected) in [
        ("nic-sbx-waived", ["mg-root", "mg-sandbox"], NOW, "allow"),
        (
            "nic-sbx-expired",
            ["mg-root", "mg-sandbox"],
            "2027-06-02T00:00:00Z",
            "deny",
        ),
        ("nic-prod", ["mg-root", "mg-prod"], NOW, "deny"),
    ] {
        assert_vector(
            &b,
            &arm_vector(
                id,
                &path,
                now,
                expected,
                "Microsoft.Network/networkInterfaces",
                "eastus",
                nic_props.clone(),
                json!({}),
            ),
        );
    }

    // The sibling custom members stay enforced in the waived sandbox.
    assert_vector(
        &b,
        &arm_vector(
            "sbx-shared-key",
            &["mg-root", "mg-sandbox"],
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({"supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_2",
                   "allowSharedKeyAccess": true, "publicNetworkAccess": "Disabled",
                   "allowBlobPublicAccess": false}),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "sbx-good-storage",
            &["mg-root", "mg-sandbox"],
            NOW,
            "allow",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({"supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_2",
                   "allowSharedKeyAccess": false, "publicNetworkAccess": "Disabled",
                   "allowBlobPublicAccess": false}),
            json!({}),
        ),
    );
}

#[test]
fn block_public_network_without_compute_vm_fails_closed() {
    assert_unsupported(
        "pubnet-db",
        public_network(&[PublicNetworkTarget::Database]),
    );
}

#[test]
fn missing_nic_builtin_is_schema_drift() {
    let mut pack = schema_pack();
    pack.azure.builtins.remove("network_public_ip_nic_deny");
    let out = compile_with(
        &spec(vec![policy(
            "p",
            &["root"],
            public_network(&[PublicNetworkTarget::ComputeVm]),
        )]),
        &pack,
    );
    assert!(out.bundle.is_none());
    let drift: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.cloud == Some(Cloud::Azure))
        .collect();
    assert_eq!(drift.len(), 1, "{:#?}", out.diagnostics);
    assert!(drift[0].message.contains("network_public_ip_nic_deny"));
}

#[test]
fn v02_custom_definitions_use_only_live_aliases() {
    let pack = schema_pack();
    let (_, b) = compile_clean(
        "aliases",
        vec![
            policy("tls", &["prod"], tls(Some("1.3"))),
            policy("creds", &["prod"], static_credentials()),
            policy("svc", &["prod"], services(&[], &["iam", "object_storage"])),
            policy("perim", &["prod"], perimeter(&[])),
        ],
    );
    fn fields(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(m) => {
                if let Some(f) = m.get("field").and_then(serde_json::Value::as_str) {
                    out.insert(f.to_owned());
                }
                m.values().for_each(|c| fields(c, out));
            }
            serde_json::Value::Array(a) => a.iter().for_each(|c| fields(c, out)),
            _ => {}
        }
    }
    let mut used = BTreeSet::new();
    for def in &b.azure.custom_definitions {
        fields(&def.policy_rule, &mut used);
    }
    assert_eq!(used.len(), 6, "{used:?}");
    for alias in &used {
        assert!(
            pack.azure.aliases.contains(alias),
            "alias `{alias}` not in live pack"
        );
    }
}

// ---------------------------------------------------------------------------
// v0.4-02: Azure subscription scopes, scoped tags, waiver honesty
// ---------------------------------------------------------------------------

const SUB_PROD: &str = "00000000-1111-2222-3333-444444444444";
const SUB_DEV: &str = "00000000-1111-2222-3333-555555555555";

fn sub(id: &str) -> AzureTarget {
    AzureTarget {
        kind: AzureTargetKind::Subscription,
        id: id.to_owned(),
    }
}

/// `org()` with `prod` bound to a subscription instead of `mg-prod`.
fn subscription_org() -> OrgGraph {
    let mut o = org();
    if let Some(prod) = o.scopes.get_mut("prod") {
        prod.targets.azure = vec![sub(SUB_PROD)];
    }
    o
}

fn compile_org(org: OrgGraph, policies: Vec<PolicyDefinition>) -> CompileOutput {
    let s = PolicySpec {
        schema_version: poly_ir::POLICY_SPEC_VERSION.to_owned(),
        org,
        policies,
    };
    compile_with(&s, &schema_pack())
}

fn scope_waiver(id: &str, scope: &str) -> Waiver {
    Waiver {
        id: id.to_owned(),
        scope: Some(scope.to_owned()),
        principal: None,
        owner: "sec@example.com".to_owned(),
        reason: "migration".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    }
}

fn waiver_warnings(out: &CompileOutput) -> Vec<&poly_ir::Diagnostic> {
    out.diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE)
        .collect()
}

#[test]
fn subscription_targets_lower_to_subscription_scoped_assignments() {
    let out = compile_org(
        subscription_org(),
        vec![policy("regions", &["prod"], regions())],
    );
    assert_no_drift(&out, "sub-direct");
    let b = bundle_of(&out, "sub-direct");
    assert_eq!(b.azure.assignments.len(), 1);
    let a = &b.azure.assignments[0];
    assert_eq!(a.scope_kind, AzureTargetKind::Subscription);
    assert_eq!(a.scope_id, SUB_PROD);
    assert_eq!(
        a.logical_id,
        "az_assign_sub_00000000_1111_2222_3333_444444444444_regions"
    );
    assert!(a.display_name.contains(&format!("subscription {SUB_PROD}")));
    assert_assignment_names_capped(&b.azure.assignments);

    // The bundle JSON carries `scopeKind` only for subscription-scoped artifacts.
    let json = serde_json::to_value(&b.azure).unwrap_or_default();
    assert_eq!(json["assignments"][0]["scopeKind"], "subscription");

    // Conformance: the subscription assignment denies outside the allowed locations.
    let path = ["mg-root", SUB_PROD];
    assert_vector(
        &b,
        &arm_vector(
            "in",
            &path,
            NOW,
            "allow",
            "Microsoft.Storage/storageAccounts",
            "eastus",
            json!({}),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "out",
            &path,
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "japaneast",
            json!({}),
            json!({}),
        ),
    );
}

#[test]
fn subscription_initiatives_and_custom_definitions_carry_scope_kind() {
    // Root MG exists: custom definitions stay at the root MG, Initiative + assignment at the sub.
    let out = compile_org(
        subscription_org(),
        vec![
            policy("regions", &["prod"], regions()),
            policy("cmk", &["prod"], cmk()),
        ],
    );
    let b = bundle_of(&out, "sub-init");
    assert_eq!(b.azure.initiatives.len(), 1);
    let init = &b.azure.initiatives[0];
    assert_eq!(init.scope_kind, AzureTargetKind::Subscription);
    assert_eq!(init.management_group_id, SUB_PROD);
    assert_eq!(
        init.logical_id,
        "az_init_sub_00000000_1111_2222_3333_444444444444_default"
    );
    assert_eq!(
        b.azure.assignments[0].scope_kind,
        AzureTargetKind::Subscription
    );
    let def = only_custom_def(&b);
    assert_eq!(def.scope_kind, AzureTargetKind::ManagementGroup);
    assert_eq!(def.management_group_id, "mg-root");
    let json = serde_json::to_value(&b.azure).unwrap_or_default();
    assert!(json["customDefinitions"][0].get("scopeKind").is_none());
    assert_eq!(json["initiatives"][0]["scopeKind"], "subscription");

    // No root MG: custom definitions live at the subscription itself.
    let mut o = org();
    o.scopes.retain(|k, _| k == "prod");
    if let Some(prod) = o.scopes.get_mut("prod") {
        prod.parent = None;
        prod.targets.azure = vec![sub(SUB_PROD)];
    }
    let out = compile_org(o, vec![policy("cmk", &["prod"], cmk())]);
    let b = bundle_of(&out, "sub-home");
    let def = only_custom_def(&b);
    assert_eq!(def.scope_kind, AzureTargetKind::Subscription);
    assert_eq!(def.management_group_id, SUB_PROD);
    assert_eq!(
        def.logical_id,
        "az_def_cmk_sub_00000000_1111_2222_3333_444444444444"
    );
    assert_eq!(
        b.azure.assignments[0].scope_kind,
        AzureTargetKind::Subscription
    );
}

#[test]
fn management_group_bundles_stay_byte_identical_without_scope_kind() {
    let (_, b) = compile_clean(
        "mg-only",
        vec![
            policy("regions", &["prod"], regions()),
            policy("cmk", &["prod"], cmk()),
        ],
    );
    let raw = serde_json::to_string(&b.azure).unwrap_or_default();
    assert!(!raw.contains("scopeKind"), "{raw}");
}

#[test]
fn subscription_and_management_group_with_same_id_do_not_collide() {
    let mut o = org();
    if let Some(sandbox) = o.scopes.get_mut("sandbox") {
        // A subscription whose id equals the prod Management Group id.
        sandbox.targets.azure = vec![sub("mg-prod")];
    }
    let out = compile_org(o, vec![policy("regions", &["prod", "sandbox"], regions())]);
    let b = bundle_of(&out, "same-id");
    let ids: BTreeSet<&str> = b
        .azure
        .assignments
        .iter()
        .map(|a| a.logical_id.as_str())
        .collect();
    assert_eq!(
        ids,
        BTreeSet::from(["az_assign_mg_prod_regions", "az_assign_sub_mg_prod_regions"])
    );
    let kinds: BTreeSet<(&str, bool)> = b
        .azure
        .assignments
        .iter()
        .map(|a| {
            (
                a.scope_id.as_str(),
                a.scope_kind == AzureTargetKind::Subscription,
            )
        })
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([("mg-prod", false), ("mg-prod", true)])
    );
}

#[test]
fn pass1_rejects_path_style_subscription_ids_and_normalized_collisions() {
    let mut o = org();
    if let Some(prod) = o.scopes.get_mut("prod") {
        prod.targets.azure = vec![sub(&format!("/subscriptions/{SUB_PROD}"))];
    }
    let out = compile_org(o, vec![policy("regions", &["prod"], regions())]);
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC
                && d.message.contains("bare ids without `/`")),
        "{:#?}",
        out.diagnostics
    );

    // MG `sub_x` and subscription `x` both normalize to logical-id key `sub_x`.
    let mut o = org();
    if let Some(prod) = o.scopes.get_mut("prod") {
        prod.targets.azure = vec![AzureTarget {
            kind: AzureTargetKind::ManagementGroup,
            id: "sub_x".to_owned(),
        }];
    }
    if let Some(sandbox) = o.scopes.get_mut("sandbox") {
        sandbox.targets.azure = vec![sub("x")];
    }
    let out = compile_org(o, vec![policy("regions", &["prod"], regions())]);
    assert!(out.bundle.is_none());
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::E_INVALID_SPEC
                && d.message.contains("subscription:x")),
        "{:#?}",
        out.diagnostics
    );
}

#[test]
fn subscription_exemption_under_management_group_assignment() {
    let mut o = org();
    if let Some(sandbox) = o.scopes.get_mut("sandbox") {
        sandbox.targets.azure = vec![sub(SUB_DEV)];
    }
    let mut p = policy("regions", &["root"], regions());
    p.waivers.push(scope_waiver("wv-dev", "sandbox"));
    let out = compile_org(o, vec![p]);
    let b = bundle_of(&out, "sub-exempt");
    assert!(waiver_warnings(&out).is_empty(), "{:#?}", out.diagnostics);
    assert_eq!(b.azure.assignments.len(), 1);
    let a = &b.azure.assignments[0];
    assert_eq!(a.scope_kind, AzureTargetKind::ManagementGroup);
    assert_eq!(a.scope_id, "mg-root");
    assert_eq!(b.azure.exemptions.len(), 1);
    let ex = &b.azure.exemptions[0];
    assert_eq!(ex.scope_kind, AzureTargetKind::Subscription);
    assert_eq!(ex.scope_id, SUB_DEV);
    assert_eq!(ex.assignment_logical_id, a.logical_id);
    assert_eq!(
        ex.logical_id,
        "az_exempt_regions_wv_dev_sub_00000000_1111_2222_3333_555555555555_mg_root"
    );
    // The exempted subscription is allowed outside the region list; root stays enforced.
    assert_vector(
        &b,
        &arm_vector(
            "dev",
            &["mg-root", SUB_DEV],
            NOW,
            "allow",
            "Microsoft.Storage/storageAccounts",
            "japaneast",
            json!({}),
            json!({}),
        ),
    );
    assert_vector(
        &b,
        &arm_vector(
            "prod",
            &["mg-root", "mg-prod"],
            NOW,
            "deny",
            "Microsoft.Storage/storageAccounts",
            "japaneast",
            json!({}),
            json!({}),
        ),
    );
}

#[test]
fn management_group_waiver_beneath_subscription_assignment_is_not_enforceable() {
    // `prod` is a subscription; its child logical scope binds a Management Group, which ARM
    // can never nest beneath a subscription.
    let mut o = subscription_org();
    o.scopes.insert(
        "prod-team".to_owned(),
        ScopeNode {
            parent: Some("prod".to_owned()),
            targets: mg("mg-team"),
        },
    );
    let mut p = policy("regions", &["prod"], regions());
    p.waivers.push(scope_waiver("wv-team", "prod-team"));
    let out = compile_org(o, vec![p]);
    let b = bundle_of(&out, "mg-under-sub");
    assert!(b.azure.exemptions.is_empty(), "{:#?}", b.azure.exemptions);
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{:#?}", out.diagnostics);
    assert_eq!(warnings[0].severity, poly_ir::DiagnosticSeverity::Warning);
    assert!(warnings[0].message.contains("mg-team"));
    assert!(warnings[0].message.contains(SUB_PROD));
}

#[test]
fn principal_only_waiver_warns_once_and_is_not_lowered() {
    let mut p = policy("regions", &["prod", "sandbox"], regions());
    p.waivers.push(Waiver {
        id: "wv-principal".to_owned(),
        scope: None,
        principal: Some("11111111-aaaa-bbbb-cccc-222222222222".to_owned()),
        owner: "sec@example.com".to_owned(),
        reason: "pipeline identity".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let out = compile_with(&spec(vec![p]), &schema_pack());
    let b = bundle_of(&out, "principal");
    assert!(b.azure.exemptions.is_empty());
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{:#?}", out.diagnostics);
    let w = warnings[0];
    assert_eq!(w.severity, poly_ir::DiagnosticSeverity::Warning);
    assert_eq!(w.cloud, Some(Cloud::Azure));
    assert_eq!(w.policy_id.as_deref(), Some("regions"));
    assert!(w.message.contains("cannot exempt individual principals"));
    assert!(w.message.contains("wv-principal"));

    // Scope waivers never trigger the principal warning.
    let mut p = policy("regions", &["root"], regions());
    p.waivers.push(scope_waiver("wv-scope", "sandbox"));
    let out = compile_with(&spec(vec![p]), &schema_pack());
    assert!(waiver_warnings(&out).is_empty(), "{:#?}", out.diagnostics);
}

#[test]
fn require_tags_with_resource_types_emits_type_scoped_custom_definitions() {
    let (_, b) = compile_clean(
        "tags-scoped",
        vec![policy(
            "tags",
            &["prod"],
            tags_on(
                &["compute_vm", "Microsoft.Web/sites"],
                &[("owner", None), ("env", Some(&["prod", "dev"][..]))],
            ),
        )],
    );
    // Built-ins apply to every resource type, so scoped tags are custom `Indexed` Deny rules.
    assert_eq!(b.azure.custom_definitions.len(), 2);
    let types = json!({"field": "type", "in": ["Microsoft.Compute/virtualMachines", "Microsoft.Web/sites"]});
    let by_tag = |tag: &str| {
        b.azure
            .custom_definitions
            .iter()
            .find(|d| d.logical_id == format!("az_def_tags_{tag}"))
            .unwrap_or_else(|| panic!("custom def for {tag}: {:#?}", b.azure))
    };
    let owner = by_tag("owner");
    assert_eq!(owner.mode, "Indexed");
    assert_eq!(
        owner.policy_rule,
        json!({
            "if": {"allOf": [types, {"field": "tags['owner']", "exists": false}]},
            "then": {"effect": "Deny"}
        })
    );
    let env = by_tag("env");
    assert_eq!(env.mode, "Indexed");
    assert_eq!(
        env.policy_rule,
        json!({
            "if": {"allOf": [types, {"field": "tags['env']", "notIn": ["dev", "prod"]}]},
            "then": {"effect": "Deny"}
        })
    );
    // One Initiative with one member per tag (stable reference ids).
    assert_eq!(b.azure.initiatives.len(), 1);
    let refs: Vec<&str> = b.azure.initiatives[0]
        .members
        .iter()
        .map(|m| m.reference_id.as_str())
        .collect();
    assert_eq!(refs, ["tags_env", "tags_owner"]);

    let prod = ["mg-root", "mg-prod"];
    let vm = "Microsoft.Compute/virtualMachines";
    for (id, rt, tags, expected) in [
        ("vm-ok", vm, json!({"owner": "a", "env": "prod"}), "allow"),
        ("vm-no-owner", vm, json!({"env": "prod"}), "deny"),
        ("vm-bad-env", vm, json!({"owner": "a", "env": "qa"}), "deny"),
        ("site-no-tags", "Microsoft.Web/sites", json!({}), "deny"),
        // Out-of-scope resource types are untouched (the v0.3 built-ins would have denied this).
        (
            "storage-no-tags",
            "Microsoft.Storage/storageAccounts",
            json!({}),
            "allow",
        ),
    ] {
        assert_vector(
            &b,
            &arm_vector(id, &prod, NOW, expected, rt, "eastus", json!({}), tags),
        );
    }

    // Every field in the scoped rules is a live SchemaPack alias (Pass 6 Schema Gate).
    let pack = schema_pack();
    for alias in ["type", "tags['owner']", "tags['env']"] {
        assert!(pack.validate_azure_alias(alias).is_ok(), "{alias}");
    }
}

#[test]
fn require_tags_portable_resource_types_map_to_arm_types() {
    let (_, b) = compile_clean(
        "tags-portable",
        vec![policy(
            "tags",
            &["prod"],
            tags_on(
                &[
                    "ec2_instance",
                    "storage_bucket",
                    "database",
                    "kms_key",
                    "kubernetes_cluster",
                    "network",
                ],
                &[("owner", None)],
            ),
        )],
    );
    assert_eq!(
        only_custom_def(&b).policy_rule["if"]["allOf"][0],
        json!({"field": "type", "in": [
            "Microsoft.Compute/virtualMachines",
            "Microsoft.ContainerService/managedClusters",
            "Microsoft.DBforMySQL/flexibleServers",
            "Microsoft.DBforPostgreSQL/flexibleServers",
            "Microsoft.DocumentDB/databaseAccounts",
            "Microsoft.KeyVault/vaults",
            "Microsoft.Network/virtualNetworks",
            "Microsoft.Sql/servers/databases",
            "Microsoft.Storage/storageAccounts"
        ]})
    );
}

#[test]
fn require_tags_with_unknown_resource_type_fails_closed() {
    let out = compile_with(
        &spec(vec![policy(
            "tags",
            &["prod"],
            tags_on(&["storage_bucket", "quantum_computer"], &[("owner", None)]),
        )]),
        &schema_pack(),
    );
    assert!(out.bundle.is_none());
    let errs: Vec<_> = out
        .diagnostics
        .iter()
        .filter(|d| {
            d.code == DiagnosticCode::E_UNSUPPORTED_CONTROL && d.cloud == Some(Cloud::Azure)
        })
        .collect();
    assert_eq!(errs.len(), 1, "{:#?}", out.diagnostics);
    assert!(errs[0].message.contains("quantum_computer"));
    assert!(!errs[0].message.contains("`storage_bucket`,"));
}

// ---------------------------------------------------------------------------
// v0.7 controls: protect_kms_keys, require_imdsv2, harden_compute_runtime
// ---------------------------------------------------------------------------

const KEYVAULT_DELETION_PROTECTION: &str = "0b60c0b2-2dc2-4e1c-b5c9-abbed971de53";
const COMPUTE_DISK_PUBLIC_NETWORK: &str = "8405fdab-1faf-48aa-b702-999c9c172094";

fn kms_keys() -> ControlIntent {
    ControlIntent::ProtectKmsKeys {
        protect_key_policy: true,
    }
}

fn harden(vpc: bool, snapshots: bool, shielded: bool) -> ControlIntent {
    ControlIntent::HardenComputeRuntime {
        block_default_vpc: vpc,
        block_public_snapshots: snapshots,
        require_shielded_vm: shielded,
    }
}

/// Root-scoped policy with the sandbox waiver (`expiresAt` 2027-06-01) the v0.7 vectors assume.
fn root_policy_with_sandbox_waiver(id: &str, intent: ControlIntent) -> PolicyDefinition {
    let mut p = policy(id, &["root"], intent);
    p.waivers.push(scope_waiver("wv-sandbox", "sandbox"));
    p
}

fn assert_builtin_assignment(b: &PolicyBundle, guid: &str) -> AzureAssignment {
    assert_eq!(b.azure.assignments.len(), 1, "{:#?}", b.azure);
    let a = b.azure.assignments[0].clone();
    match &a.policy_ref {
        AzurePolicyRef::Builtin {
            guid: g,
            definition_id,
        } => {
            assert_eq!(g, guid);
            assert_eq!(
                definition_id,
                &format!("/providers/Microsoft.Authorization/policyDefinitions/{guid}")
            );
        }
        other => panic!("expected built-in {guid}, got {other:?}"),
    }
    assert_eq!(a.scope_id, "mg-root");
    assert_eq!(
        a.parameter_values.get("effect"),
        Some(&json!({"value": "Deny"}))
    );
    assert!(b.azure.custom_definitions.is_empty(), "{:#?}", b.azure);
    a
}

fn assert_sandbox_exemption(b: &PolicyBundle, assignment: &AzureAssignment) {
    assert_eq!(b.azure.exemptions.len(), 1, "{:#?}", b.azure.exemptions);
    let ex = &b.azure.exemptions[0];
    assert_eq!(ex.scope_id, "mg-sandbox");
    assert_eq!(ex.assignment_logical_id, assignment.logical_id);
    assert_eq!(ex.expires_on, "2027-06-01T00:00:00Z");
    assert!(ex.policy_definition_reference_ids.is_empty());
}

#[test]
fn protect_kms_keys_assigns_keyvault_deletion_protection_builtin_and_passes_vectors() {
    let (_, b) = compile_clean(
        "kms",
        vec![root_policy_with_sandbox_waiver("kms", kms_keys())],
    );
    let a = assert_builtin_assignment(&b, KEYVAULT_DELETION_PROTECTION);
    assert_sandbox_exemption(&b, &a);
    assert_azure_suite(&b, "protect_kms_keys", 7);
}

#[test]
fn harden_compute_runtime_assigns_disk_public_network_builtin_and_passes_vectors() {
    let (out, b) = compile_clean(
        "harden",
        vec![root_policy_with_sandbox_waiver(
            "harden",
            harden(true, true, true),
        )],
    );
    let a = assert_builtin_assignment(&b, COMPUTE_DISK_PUBLIC_NETWORK);
    assert_sandbox_exemption(&b, &a);
    assert_azure_suite(&b, "harden_compute_runtime", 7);
    // Default VPC / Shielded VM have no Azure equivalent: Pass 3 reports partial coverage.
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT
                && d.cloud == Some(Cloud::Azure)),
        "{:#?}",
        out.diagnostics
    );

    // Snapshots-only is still partial: the built-in governs managed disks, not standalone
    // snapshots (ADR 0004 honest fidelity).
    let (out, b) = compile_clean(
        "harden-snapshots",
        vec![policy("harden", &["root"], harden(false, true, false))],
    );
    assert_builtin_assignment(&b, COMPUTE_DISK_PUBLIC_NETWORK);
    assert!(
        out.diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::W_PARTIAL_ENFORCEMENT
                && d.cloud == Some(Cloud::Azure)
                && d.message.contains("standalone snapshots")),
        "{:#?}",
        out.diagnostics
    );
}

#[test]
fn v07_controls_share_one_initiative_and_pass_all_azure_vectors() {
    let (_, b) = compile_clean(
        "v07 combined",
        vec![
            root_policy_with_sandbox_waiver("kms", kms_keys()),
            root_policy_with_sandbox_waiver("harden", harden(true, true, true)),
        ],
    );
    assert_eq!(b.azure.initiatives.len(), 1, "{:#?}", b.azure);
    let guids: BTreeSet<String> = b.azure.initiatives[0]
        .members
        .iter()
        .filter_map(|m| match &m.policy_ref {
            AzurePolicyRef::Builtin { guid, .. } => Some(guid.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        guids,
        BTreeSet::from([
            KEYVAULT_DELETION_PROTECTION.to_owned(),
            COMPUTE_DISK_PUBLIC_NETWORK.to_owned()
        ])
    );
    assert_eq!(b.azure.exemptions.len(), 2, "{:#?}", b.azure.exemptions);
    assert_azure_suite(&b, "protect_kms_keys", 7);
    assert_azure_suite(&b, "harden_compute_runtime", 7);
}

#[test]
fn require_imdsv2_and_harden_without_snapshots_fail_closed_on_azure() {
    assert_unsupported(
        "imdsv2",
        ControlIntent::RequireImdsv2 {
            max_hop_limit: Some(1),
        },
    );
    assert_unsupported("harden vpc+shielded", harden(true, false, true));
}

#[test]
fn v07_builtins_missing_from_schema_pack_fail_with_schema_drift() {
    for (key, intent) in [
        ("keyvault_deletion_protection", kms_keys()),
        (
            "compute_disk_public_network_access",
            harden(true, true, true),
        ),
    ] {
        let mut pack = schema_pack();
        pack.azure.builtins.remove(key);
        let out = compile_with(&spec(vec![policy("p", &["prod"], intent)]), &pack);
        assert!(out.bundle.is_none(), "{key}: must fail closed");
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::E_SCHEMA_DRIFT && d.message.contains(key)),
            "{key}: {:#?}",
            out.diagnostics
        );
    }
}

#[test]
fn scope_and_principal_waiver_warns_once_that_exemption_covers_whole_scope() {
    let mut p = policy("kms", &["root", "prod"], kms_keys());
    p.waivers.push(Waiver {
        id: "wv-sandbox-pipeline".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: Some("11111111-aaaa-bbbb-cccc-222222222222".to_owned()),
        owner: "sec@example.com".to_owned(),
        reason: "pipeline key rotation".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let out = compile_with(&spec(vec![p]), &schema_pack());
    let b = bundle_of(&out, "scope+principal");

    // The exemption is still emitted (scope-wide), and the widening is reported exactly once.
    assert_eq!(b.azure.exemptions.len(), 1, "{:#?}", b.azure.exemptions);
    assert_eq!(b.azure.exemptions[0].scope_id, "mg-sandbox");
    let warnings = waiver_warnings(&out);
    assert_eq!(warnings.len(), 1, "{:#?}", out.diagnostics);
    let w = warnings[0];
    assert_eq!(w.severity, poly_ir::DiagnosticSeverity::Warning);
    assert_eq!(w.cloud, Some(Cloud::Azure));
    assert_eq!(w.policy_id.as_deref(), Some("kms"));
    assert_eq!(w.scope.as_deref(), Some("sandbox"));
    assert!(w.message.contains("wv-sandbox-pipeline"), "{}", w.message);
    assert!(
        w.message.contains("11111111-aaaa-bbbb-cccc-222222222222"),
        "{}",
        w.message
    );
    assert!(
        w.message.contains("cannot narrow by principal"),
        "{}",
        w.message
    );
    assert!(
        w.message.contains("every principal in scope `sandbox`"),
        "{}",
        w.message
    );

    // A scope+principal waiver that lands nowhere (scope outside the policy) emits no warning.
    let mut p = policy("kms", &["prod"], kms_keys());
    p.waivers.push(Waiver {
        id: "wv-elsewhere".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: Some("11111111-aaaa-bbbb-cccc-222222222222".to_owned()),
        owner: "sec@example.com".to_owned(),
        reason: "n/a".to_owned(),
        expires_at: "2027-06-01T00:00:00Z".to_owned(),
    });
    let out = compile_with(&spec(vec![p]), &schema_pack());
    assert!(waiver_warnings(&out).is_empty(), "{:#?}", out.diagnostics);
}

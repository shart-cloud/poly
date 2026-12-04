//! Golden-fixture tests for the Terraform emitter (ticket 11).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use poly_emit_tf::{
    EmitError, TerraformOutput, emit_terraform, is_valid_terraform_name, management_group_arm_id,
    short_constraint_name, validate_bundle, write_terraform_dir,
};
use poly_ir::{AzurePolicyRef, PolicyBundle};
use serde_json::Value;

const GOLDEN_NAMES: [&str; 5] = [
    "01-restrict-regions",
    "02-block-public-storage",
    "03-require-tags-on-create",
    "04-require-cmk-encryption",
    "05-org-edge-cases",
];

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden")
}

fn load(name: &str) -> PolicyBundle {
    let path = golden_dir().join(name).join("expected-bundle.json");
    let text = fs::read_to_string(&path).expect("golden bundle readable");
    serde_json::from_str(&text).expect("golden bundle parses as PolicyBundle")
}

fn goldens() -> Vec<(&'static str, PolicyBundle)> {
    GOLDEN_NAMES.iter().map(|n| (*n, load(n))).collect()
}

fn parse(doc: &str) -> Value {
    serde_json::from_str(doc).expect("emitted document is valid JSON")
}

fn resource_names(doc: &Value, resource_type: &str) -> BTreeSet<String> {
    doc["resource"][resource_type]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn ids<'a>(iter: impl Iterator<Item = &'a String>) -> BTreeSet<String> {
    iter.cloned().collect()
}

fn docs(out: &TerraformOutput) -> Vec<Value> {
    out.roots()
        .iter()
        .filter_map(|(_, d)| d.map(parse))
        .collect()
}

/// Walks every string in `value`, collecting live (unescaped) `${...}`
/// interpolation bodies; HCL escapes (`$${`) are skipped like Terraform does.
fn interpolations(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                if rest[..start].ends_with('$') {
                    rest = &rest[start + 2..];
                    continue;
                }
                let after = &rest[start + 2..];
                let end = after.find('}').expect("interpolation is closed");
                out.push(after[..end].to_string());
                rest = &after[end + 1..];
            }
        }
        Value::Array(items) => items.iter().for_each(|v| interpolations(v, out)),
        Value::Object(map) => map.values().for_each(|v| interpolations(v, out)),
        _ => {}
    }
}

#[test]
fn all_goldens_validate_and_emit() {
    for (name, bundle) in goldens() {
        assert_eq!(validate_bundle(&bundle), Ok(()), "{name} validates");
        let out = emit_terraform(&bundle);
        assert!(out.aws_tf_json.is_some(), "{name} has AWS resources");
        assert!(out.azure_tf_json.is_some(), "{name} has Azure resources");
        let gcp_empty =
            bundle.gcp.custom_constraints.is_empty() && bundle.gcp.org_policies.is_empty();
        assert_eq!(out.gcp_tf_json.is_none(), gcp_empty, "{name} GCP presence");
    }
}

#[test]
fn emission_is_byte_deterministic() {
    for (name, bundle) in goldens() {
        let first = emit_terraform(&bundle);
        let second = emit_terraform(&bundle);
        assert_eq!(first, second, "{name} repeated emit is identical");

        // Round-trip the bundle through JSON: still byte-identical.
        let reparsed: PolicyBundle =
            serde_json::from_str(&serde_json::to_string(&bundle).unwrap()).unwrap();
        assert_eq!(first, emit_terraform(&reparsed), "{name} round-trip");

        // Input ordering of bundle vectors must not affect output bytes.
        let mut shuffled = bundle.clone();
        shuffled.aws.scps.reverse();
        shuffled.aws.rcps.reverse();
        shuffled.aws.attachments.reverse();
        shuffled.azure.custom_definitions.reverse();
        shuffled.azure.initiatives.reverse();
        shuffled.azure.assignments.reverse();
        shuffled.azure.exemptions.reverse();
        shuffled.gcp.custom_constraints.reverse();
        shuffled.gcp.org_policies.reverse();
        assert_eq!(first, emit_terraform(&shuffled), "{name} order-independent");
    }
}

#[test]
fn emitted_documents_are_canonical_terraform_json() {
    let allowed_top: BTreeSet<&str> = ["provider", "resource", "terraform"].into();
    for (name, bundle) in goldens() {
        let out = emit_terraform(&bundle);
        for (cloud, text) in out.roots() {
            let Some(text) = text else { continue };
            assert!(text.ends_with("}\n"), "{name}/{cloud} ends with a newline");
            let doc = parse(text);
            let root = doc.as_object().expect("root is an object");
            for key in root.keys() {
                assert!(
                    allowed_top.contains(key.as_str()),
                    "{name}/{cloud} key {key}"
                );
            }
            assert!(doc["terraform"]["required_providers"].is_object());
            let resources = doc["resource"].as_object().expect("resource object");
            assert!(!resources.is_empty(), "{name}/{cloud} has resources");
            for (rtype, instances) in resources {
                let instances = instances.as_object().expect("instances object");
                assert!(!instances.is_empty(), "{name}/{cloud} {rtype} non-empty");
                for (label, body) in instances {
                    assert!(is_valid_terraform_name(label), "{label} is a valid name");
                    assert!(body.is_object(), "{rtype}.{label} body is an object");
                }
            }
            // Pretty-printed canonical form: re-rendering with sorted keys is a no-op.
            assert_eq!(format!("{doc:#}\n"), text, "{name}/{cloud} canonical bytes");
        }
    }
}

#[test]
fn required_providers_are_pinned() {
    let bundle = load("04-require-cmk-encryption");
    let out = emit_terraform(&bundle);
    let aws = parse(out.aws_tf_json.as_deref().unwrap());
    let az = parse(out.azure_tf_json.as_deref().unwrap());
    let gcp = parse(out.gcp_tf_json.as_deref().unwrap());
    let rp = |d: &Value, p: &str| d["terraform"]["required_providers"][p].clone();
    assert_eq!(rp(&aws, "aws")["source"], "hashicorp/aws");
    assert_eq!(rp(&aws, "aws")["version"], "~> 5.0");
    assert_eq!(rp(&az, "azurerm")["source"], "hashicorp/azurerm");
    assert_eq!(rp(&az, "azurerm")["version"], "~> 4.0");
    assert!(az["provider"]["azurerm"]["features"].is_object());
    assert_eq!(rp(&gcp, "google")["source"], "hashicorp/google");
    assert_eq!(rp(&gcp, "google")["version"], "~> 6.0");
}

#[test]
fn resource_addresses_match_stable_logical_ids_one_to_one() {
    for (name, b) in goldens() {
        let out = emit_terraform(&b);
        let empty = Value::Null;
        let aws = out
            .aws_tf_json
            .as_deref()
            .map(parse)
            .unwrap_or(empty.clone());
        let az = out
            .azure_tf_json
            .as_deref()
            .map(parse)
            .unwrap_or(empty.clone());
        let gcp = out.gcp_tf_json.as_deref().map(parse).unwrap_or(empty);

        let expect = [
            (
                &aws,
                "aws_organizations_policy",
                ids(b.aws.scps.iter().chain(&b.aws.rcps).map(|d| &d.logical_id)),
            ),
            (
                &aws,
                "aws_organizations_policy_attachment",
                ids(b.aws.attachments.iter().map(|a| &a.logical_id)),
            ),
            (
                &az,
                "azurerm_policy_definition",
                ids(b.azure.custom_definitions.iter().map(|d| &d.logical_id)),
            ),
            (
                &az,
                "azurerm_management_group_policy_set_definition",
                ids(b.azure.initiatives.iter().map(|i| &i.logical_id)),
            ),
            (
                &az,
                "azurerm_management_group_policy_assignment",
                ids(b.azure.assignments.iter().map(|a| &a.logical_id)),
            ),
            (
                &az,
                "azurerm_management_group_policy_exemption",
                ids(b.azure.exemptions.iter().map(|e| &e.logical_id)),
            ),
            (
                &gcp,
                "google_org_policy_custom_constraint",
                ids(b.gcp.custom_constraints.iter().map(|c| &c.logical_id)),
            ),
            (
                &gcp,
                "google_org_policy_policy",
                ids(b.gcp.org_policies.iter().map(|p| &p.logical_id)),
            ),
        ];
        let mut expected_total = 0;
        for (doc, rtype, expected) in &expect {
            assert_eq!(&resource_names(doc, rtype), expected, "{name} {rtype}");
            expected_total += expected.len();
        }
        // No resource types beyond the eight mapped ones are emitted.
        let emitted_total: usize = docs(&out)
            .iter()
            .flat_map(|d| d["resource"].as_object().unwrap().values())
            .map(|v| v.as_object().unwrap().len())
            .sum();
        assert_eq!(emitted_total, expected_total, "{name} no extra resources");
    }
}

#[test]
fn interpolations_resolve_to_emitted_resources() {
    let mut seen_any = 0;
    for (name, bundle) in goldens() {
        for doc in docs(&emit_terraform(&bundle)) {
            let mut refs = Vec::new();
            interpolations(&doc, &mut refs);
            for r in refs {
                let parts: Vec<&str> = r.split('.').collect();
                assert_eq!(parts.len(), 3, "{name}: `{r}` is <type>.<name>.<attr>");
                assert_eq!(parts[2], "id", "{name}: `{r}` references .id");
                assert!(
                    doc["resource"][parts[0]][parts[1]].is_object(),
                    "{name}: `{r}` resolves inside the same provider root"
                );
                seen_any += 1;
            }
            // depends_on entries resolve too.
            for instances in doc["resource"].as_object().unwrap().values() {
                for body in instances.as_object().unwrap().values() {
                    for dep in body["depends_on"].as_array().into_iter().flatten() {
                        let (t, n) = dep.as_str().unwrap().split_once('.').unwrap();
                        assert!(doc["resource"][t][n].is_object(), "{name}: {dep} resolves");
                    }
                }
            }
        }
    }
    assert!(seen_any >= 10, "goldens exercise interpolations");
}

#[test]
fn aws_mapping_matches_bundle() {
    let bundle = load("02-block-public-storage");
    let doc = parse(emit_terraform(&bundle).aws_tf_json.as_deref().unwrap());
    let policies = &doc["resource"]["aws_organizations_policy"];
    for d in bundle.aws.scps.iter().chain(&bundle.aws.rcps) {
        let p = &policies[&d.logical_id];
        assert_eq!(p["name"], d.name.as_str());
        assert_eq!(p["description"], d.description.as_str());
        assert_eq!(
            p["content"],
            d.document_json.as_str(),
            "content is verbatim"
        );
    }
    assert_eq!(
        policies["aws_scp_r_ab12_slot_0"]["type"],
        "SERVICE_CONTROL_POLICY"
    );
    assert_eq!(
        policies["aws_rcp_r_ab12_slot_0"]["type"],
        "RESOURCE_CONTROL_POLICY"
    );
    let attach = &doc["resource"]["aws_organizations_policy_attachment"];
    assert_eq!(
        attach["aws_attach_r_ab12_rcp_0"]["policy_id"],
        "${aws_organizations_policy.aws_rcp_r_ab12_slot_0.id}"
    );
    assert_eq!(attach["aws_attach_r_ab12_rcp_0"]["target_id"], "r-ab12");
}

#[test]
fn azure_builtin_assignment_and_exemption() {
    let bundle = load("02-block-public-storage");
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let a = &doc["resource"]["azurerm_management_group_policy_assignment"]["az_assign_mg_root_block_public_storage"];
    assert_eq!(
        a["management_group_id"],
        "/providers/Microsoft.Management/managementGroups/mg-root"
    );
    assert_eq!(
        a["policy_definition_id"],
        "/providers/Microsoft.Authorization/policyDefinitions/b2982f36-99f2-4db5-8eff-283140c09693"
    );
    assert_eq!(a["enforce"], true);
    let params: Value = serde_json::from_str(a["parameters"].as_str().unwrap()).unwrap();
    assert_eq!(params, serde_json::json!({"effect": {"value": "Deny"}}));

    let e =
        &doc["resource"]["azurerm_management_group_policy_exemption"]["az_exempt_wv_sandbox_demo"];
    assert_eq!(
        e["management_group_id"],
        "/providers/Microsoft.Management/managementGroups/mg-sandbox"
    );
    assert_eq!(
        e["policy_assignment_id"],
        "${azurerm_management_group_policy_assignment.az_assign_mg_root_block_public_storage.id}"
    );
    assert_eq!(e["exemption_category"], "Waiver");
    assert_eq!(e["expires_on"], "2027-06-01T00:00:00Z");
    assert!(
        e.get("policy_definition_reference_ids").is_none(),
        "whole-assignment exemptions omit policy_definition_reference_ids"
    );
}

#[test]
fn azure_member_scoped_exemption_emits_policy_definition_reference_ids() {
    let mut bundle = load("03-require-tags-on-create");
    let init = &bundle.azure.initiatives[0];
    let member = init.members[0].reference_id.clone();
    let assign = bundle
        .azure
        .assignments
        .iter()
        .find(|a| {
            a.policy_ref
                == AzurePolicyRef::Initiative {
                    logical_id: init.logical_id.clone(),
                }
        })
        .unwrap()
        .logical_id
        .clone();
    bundle.azure.exemptions.push(poly_ir::AzureExemption {
        logical_id: "az_exempt_member".into(),
        name: "ps-exempt-member".into(),
        scope_id: "mg-prod".into(),
        scope_kind: poly_ir::AzureTargetKind::ManagementGroup,
        assignment_logical_id: assign.clone(),
        category: "Waiver".into(),
        expires_on: "2027-06-01T00:00:00Z".into(),
        description: "member waiver".into(),
        waiver_id: "wv-member".into(),
        policy_definition_reference_ids: vec![member.clone()],
    });
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let e = &doc["resource"]["azurerm_management_group_policy_exemption"]["az_exempt_member"];
    assert_eq!(
        e["policy_assignment_id"],
        format!("${{azurerm_management_group_policy_assignment.{assign}.id}}")
    );
    assert_eq!(
        e["policy_definition_reference_ids"],
        serde_json::json!([member])
    );
}

#[test]
fn azure_custom_definition_and_assignment() {
    let bundle = load("04-require-cmk-encryption");
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let src = &bundle.azure.custom_definitions[0];
    let d = &doc["resource"]["azurerm_policy_definition"]["az_def_require_cmk_encryption"];
    assert_eq!(d["policy_type"], "Custom");
    assert_eq!(d["mode"], "Indexed");
    assert_eq!(
        d["management_group_id"],
        "/providers/Microsoft.Management/managementGroups/mg-root"
    );
    let rule: Value = serde_json::from_str(d["policy_rule"].as_str().unwrap()).unwrap();
    assert_eq!(rule, src.policy_rule, "policy_rule round-trips losslessly");
    assert!(d.get("parameters").is_none(), "empty parameters omitted");

    let a = &doc["resource"]["azurerm_management_group_policy_assignment"]["az_assign_mg_prod_require_cmk_encryption"];
    assert_eq!(
        a["policy_definition_id"],
        "${azurerm_policy_definition.az_def_require_cmk_encryption.id}"
    );
    assert!(a.get("parameters").is_none());
}

#[test]
fn azure_initiative_members_and_assignment() {
    let bundle = load("03-require-tags-on-create");
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let s = &doc["resource"]["azurerm_management_group_policy_set_definition"]["az_init_mg_prod_default"];
    assert_eq!(s["policy_type"], "Custom");
    assert_eq!(
        s["management_group_id"],
        "/providers/Microsoft.Management/managementGroups/mg-prod"
    );
    let refs = s["policy_definition_reference"].as_array().unwrap();
    let members = &bundle.azure.initiatives[0].members;
    assert_eq!(
        refs.len(),
        members.len(),
        "member order and count preserved"
    );
    for (r, m) in refs.iter().zip(members) {
        assert_eq!(r["reference_id"], m.reference_id.as_str());
        let AzurePolicyRef::Builtin { definition_id, .. } = &m.policy_ref else {
            panic!("golden 03 members are built-ins");
        };
        assert_eq!(r["policy_definition_id"], definition_id.as_str());
        let pv: Value = serde_json::from_str(r["parameter_values"].as_str().unwrap()).unwrap();
        assert_eq!(pv, serde_json::to_value(&m.parameter_values).unwrap());
    }
    let a = &doc["resource"]["azurerm_management_group_policy_assignment"]["az_assign_mg_prod_init_default"];
    assert_eq!(
        a["policy_definition_id"],
        "${azurerm_management_group_policy_set_definition.az_init_mg_prod_default.id}"
    );
}

#[test]
fn azure_do_not_enforce_and_full_arm_ids() {
    let mut bundle = load("01-restrict-regions");
    bundle.azure.assignments[0].enforcement_mode = poly_ir::AzureEnforcementMode::DoNotEnforce;
    let full = "/providers/Microsoft.Management/managementGroups/mg-prod";
    bundle.azure.assignments[0].scope_id = full.to_string();
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let id = &bundle.azure.assignments[0].logical_id;
    let a = &doc["resource"]["azurerm_management_group_policy_assignment"][id];
    assert_eq!(a["enforce"], false, "DoNotEnforce maps to enforce=false");
    assert_eq!(a["management_group_id"], full, "full ARM id passes through");
    assert_eq!(
        management_group_arm_id("mg-x"),
        "/providers/Microsoft.Management/managementGroups/mg-x"
    );
}

#[test]
fn gcp_managed_constraint_policies() {
    let bundle = load("02-block-public-storage");
    let doc = parse(emit_terraform(&bundle).gcp_tf_json.as_deref().unwrap());
    let policies = &doc["resource"]["google_org_policy_policy"];
    let p = &policies["gcp_orgpol_folders_111222333_storage_public_access_prevention"];
    assert_eq!(
        p["name"],
        "folders/111222333/policies/storage.publicAccessPrevention"
    );
    assert_eq!(p["parent"], "folders/111222333");
    assert_eq!(p["spec"]["inherit_from_parent"], false);
    assert_eq!(p["spec"]["reset"], false);
    let rules = p["spec"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["enforce"], "FALSE");
    assert_eq!(
        rules[0]["condition"]["expression"],
        "request.time < timestamp('2027-06-01T00:00:00Z')"
    );
    assert_eq!(rules[1]["enforce"], "TRUE");
    assert!(rules[1].get("condition").is_none());
    assert!(rules[1].get("values").is_none(), "empty values omitted");
    assert!(
        p.get("depends_on").is_none(),
        "managed constraint has no depends_on"
    );

    let bundle = load("01-restrict-regions");
    let doc = parse(emit_terraform(&bundle).gcp_tf_json.as_deref().unwrap());
    let p = &doc["resource"]["google_org_policy_policy"]["gcp_orgpol_organizations_123456789_gcp_resource_locations"];
    assert_eq!(
        p["name"],
        "organizations/123456789/policies/gcp.resourceLocations"
    );
    let values = &p["spec"]["rules"][0]["values"];
    assert_eq!(
        values["allowed_values"],
        serde_json::json!([
            "in:europe-west1-locations",
            "in:us-east1-locations",
            "in:us-west2-locations"
        ])
    );
    assert!(values.get("denied_values").is_none());
    assert!(p["spec"]["rules"][0].get("enforce").is_none());
}

#[test]
fn gcp_custom_constraints_wire_depends_on() {
    for name in ["04-require-cmk-encryption", "05-org-edge-cases"] {
        let bundle = load(name);
        let doc = parse(emit_terraform(&bundle).gcp_tf_json.as_deref().unwrap());
        for cc in &bundle.gcp.custom_constraints {
            let c = &doc["resource"]["google_org_policy_custom_constraint"][&cc.logical_id];
            assert_eq!(c["name"], short_constraint_name(&cc.name));
            assert!(c["name"].as_str().unwrap().starts_with("custom."));
            assert_eq!(c["parent"], cc.parent_org.as_str());
            assert_eq!(c["condition"], cc.condition_cel.as_str());
            assert_eq!(c["action_type"], "DENY");
            assert_eq!(c["resource_types"], serde_json::json!(cc.resource_types));
            assert_eq!(c["method_types"], serde_json::json!(cc.method_types));
        }
        let mut wired = 0;
        for p in &bundle.gcp.org_policies {
            let body = &doc["resource"]["google_org_policy_policy"][&p.logical_id];
            let short = short_constraint_name(&p.constraint_name);
            let matching: Vec<String> = bundle
                .gcp
                .custom_constraints
                .iter()
                .filter(|cc| short_constraint_name(&cc.name) == short)
                .map(|cc| format!("google_org_policy_custom_constraint.{}", cc.logical_id))
                .collect();
            assert!(
                !matching.is_empty(),
                "{name}: {} uses a custom constraint",
                p.logical_id
            );
            assert_eq!(body["depends_on"], serde_json::json!(matching), "{name}");
            assert_eq!(
                body["name"],
                format!("{}/policies/{short}", p.parent_target).as_str()
            );
            wired += 1;
        }
        assert!(wired >= 1, "{name} wires at least one depends_on");
    }
}

fn expect_error(bundle: &PolicyBundle, pred: impl Fn(&EmitError) -> bool) {
    let errors = validate_bundle(bundle).expect_err("bundle is rejected");
    assert!(errors.iter().any(pred), "unexpected errors: {errors:?}");
}

#[test]
fn validation_rejects_lossy_or_broken_bundles() {
    let mut b = load("02-block-public-storage");
    b.aws.rcps[0].logical_id = b.aws.scps[0].logical_id.clone();
    expect_error(&b, |e| matches!(e, EmitError::DuplicateLogicalId { .. }));

    let mut b = load("02-block-public-storage");
    b.aws.attachments[0].policy_logical_id = "missing".into();
    expect_error(&b, |e| matches!(e, EmitError::DanglingReference { .. }));

    let mut b = load("02-block-public-storage");
    b.aws.attachments[0].policy_type = poly_ir::AwsPolicyType::ResourceControlPolicy;
    expect_error(&b, |e| {
        matches!(e, EmitError::AttachmentTypeMismatch { .. })
    });

    let mut b = load("02-block-public-storage");
    b.azure.exemptions[0].assignment_logical_id = "gone".into();
    expect_error(&b, |e| matches!(e, EmitError::DanglingReference { .. }));

    let mut b = load("03-require-tags-on-create");
    b.azure.initiatives[0].members[0].policy_ref = AzurePolicyRef::Initiative {
        logical_id: "az_init_mg_prod_default".into(),
    };
    expect_error(&b, |e| matches!(e, EmitError::NestedInitiative { .. }));

    let mut b = load("04-require-cmk-encryption");
    b.gcp.org_policies[0].logical_id = "1-bad.id".into();
    expect_error(&b, |e| matches!(e, EmitError::InvalidLogicalId { .. }));

    let mut b = load("01-restrict-regions");
    b.schema_version = "policy-bundle.v0".into();
    expect_error(&b, |e| {
        matches!(e, EmitError::UnsupportedSchemaVersion { .. })
    });
}

#[test]
fn write_terraform_dir_writes_roots_and_removes_stale() {
    let out = std::env::temp_dir().join(format!("poly-emit-tf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);

    let full = load("04-require-cmk-encryption");
    let written = write_terraform_dir(&full, &out).unwrap();
    assert_eq!(
        written,
        vec![
            out.join("aws/main.tf.json"),
            out.join("azure/main.tf.json"),
            out.join("gcp/main.tf.json"),
        ]
    );
    let expected = emit_terraform(&full);
    assert_eq!(
        fs::read_to_string(out.join("gcp/main.tf.json")).unwrap(),
        expected.gcp_tf_json.unwrap()
    );

    // Golden 03 has no GCP resources: the stale GCP root must disappear.
    let no_gcp = load("03-require-tags-on-create");
    let written = write_terraform_dir(&no_gcp, &out).unwrap();
    assert_eq!(written.len(), 2);
    assert!(
        !out.join("gcp/main.tf.json").exists(),
        "stale gcp root removed"
    );

    let mut bad = no_gcp;
    bad.schema_version = "nope".into();
    let err = write_terraform_dir(&bad, &out).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    fs::remove_dir_all(&out).unwrap();
}

/// Dumps every golden's provider roots to `$POLY_TF_OUT/<golden>/` for
/// offline `tofu validate` (hook for `scripts/verify-tf.sh`).
#[test]
#[ignore = "manual: set POLY_TF_OUT and run with --ignored"]
fn dump_goldens_for_tofu_validate() {
    let root = PathBuf::from(std::env::var("POLY_TF_OUT").expect("POLY_TF_OUT set"));
    for (name, bundle) in goldens() {
        write_terraform_dir(&bundle, &root.join(name)).unwrap();
    }
}

/// Emitter-owned reference strings in a document (exact `${...}` values).
fn live_interpolations(doc: &Value) -> Vec<String> {
    let mut refs = Vec::new();
    interpolations(doc, &mut refs);
    refs
}

#[test]
fn aws_policy_text_is_hcl_template_escaped_but_references_are_not() {
    let mut bundle = load("04-require-cmk-encryption");
    let content = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": "*",
            "Resource": [
                "arn:aws:iam::*:user/${aws:username}",
                "${file(\"/etc/passwd\")}",
                "%{if true}x%{endif}",
                "pre-escaped $${keep}"
            ]
        }]
    })
    .to_string();
    bundle.aws.scps[0].document_json = content;
    bundle.aws.scps[0].description = "owner ${var.owner}".into();
    let policy = bundle.aws.scps[0].logical_id.clone();
    let attach = bundle.aws.attachments[0].logical_id.clone();

    let text = emit_terraform(&bundle).aws_tf_json.unwrap();
    let doc = parse(&text);
    let body = &doc["resource"]["aws_organizations_policy"][&policy];
    let emitted = body["content"].as_str().unwrap();
    assert!(emitted.contains("arn:aws:iam::*:user/$${aws:username}"));
    assert!(
        emitted.contains(r#"$${file(\"/etc/passwd\")}"#),
        "{emitted}"
    );
    assert!(emitted.contains("%%{if true}x%%{endif}"));
    assert!(emitted.contains("pre-escaped $$${keep}"), "{emitted}");
    assert_eq!(body["description"], "owner $${var.owner}");
    assert_eq!(
        doc["resource"]["aws_organizations_policy_attachment"][&attach]["policy_id"],
        format!("${{aws_organizations_policy.{policy}.id}}"),
        "resource reference stays a live HCL interpolation"
    );
    assert_eq!(
        live_interpolations(&doc),
        vec![format!("aws_organizations_policy.{policy}.id")],
        "the only live interpolation is the emitter-owned reference"
    );
    assert!(!text.contains('\u{E000}'), "reference marker never leaks");
}

#[test]
fn azure_and_gcp_strings_are_hcl_template_escaped_but_references_are_not() {
    let mut bundle = load("04-require-cmk-encryption");
    let def = &mut bundle.azure.custom_definitions[0];
    def.policy_rule = serde_json::json!({
        "if": {"field": "tags['owner']", "equals": "${aws:username}"},
        "then": {"effect": "%{if true}deny%{endif}"}
    });
    def.description = "desc ${file(\"/etc/passwd\")}".into();
    let def_id = def.logical_id.clone();
    let assign = bundle.azure.assignments[0].logical_id.clone();
    let cc = &mut bundle.gcp.custom_constraints[0];
    cc.condition_cel = "resource.name.startsWith('${prefix}')".into();
    cc.description = "%{for x in y}${x}%{endfor}".into();
    let cc_id = cc.logical_id.clone();

    let out = emit_terraform(&bundle);
    let az = parse(out.azure_tf_json.as_deref().unwrap());
    let d = &az["resource"]["azurerm_policy_definition"][&def_id];
    let rule = d["policy_rule"].as_str().unwrap();
    assert!(rule.contains(r#""equals":"$${aws:username}""#), "{rule}");
    assert!(
        rule.contains(r#""effect":"%%{if true}deny%%{endif}""#),
        "{rule}"
    );
    assert_eq!(d["description"], r#"desc $${file("/etc/passwd")}"#);
    assert_eq!(
        az["resource"]["azurerm_management_group_policy_assignment"][&assign]["policy_definition_id"],
        format!("${{azurerm_policy_definition.{def_id}.id}}"),
        "Azure resource reference stays live"
    );
    assert_eq!(
        live_interpolations(&az),
        vec![format!("azurerm_policy_definition.{def_id}.id")]
    );

    let gcp = parse(out.gcp_tf_json.as_deref().unwrap());
    let c = &gcp["resource"]["google_org_policy_custom_constraint"][&cc_id];
    assert_eq!(c["condition"], "resource.name.startsWith('$${prefix}')");
    assert_eq!(c["description"], "%%{for x in y}$${x}%%{endfor}");
    assert!(
        live_interpolations(&gcp).is_empty(),
        "GCP emits no references"
    );
}

#[test]
fn spoofed_reference_marker_in_policy_text_stays_a_literal() {
    let mut bundle = load("04-require-cmk-encryption");
    let spoof = "{\"\u{E000}poly_hcl_reference\":\"aws_x.y.id\"}";
    bundle.aws.scps[0].document_json = format!("{spoof}${{file(\"/x\")}}");
    let doc = parse(&emit_terraform(&bundle).aws_tf_json.unwrap());
    let policy = &bundle.aws.scps[0].logical_id;
    let content = doc["resource"]["aws_organizations_policy"][policy]["content"]
        .as_str()
        .unwrap();
    assert_eq!(content, format!("{spoof}$${{file(\"/x\")}}"));
}

// ---------------------------------------------------------------------------
// v0.4-02: subscription-scoped Azure artifacts
// ---------------------------------------------------------------------------

const SUB_A: &str = "00000000-1111-2222-3333-444444444444";
const SUB_B: &str = "00000000-1111-2222-3333-555555555555";

/// Golden 04 (MG custom definition + MG assignment) extended with subscription-scoped
/// artifacts: a subscription-homed custom definition, a subscription Initiative + assignment, a
/// member-scoped subscription exemption, and a subscription exemption under the MG assignment.
fn subscription_bundle() -> PolicyBundle {
    use poly_ir::{
        AzureAssignment, AzureCustomDefinition, AzureEnforcementMode, AzureExemption,
        AzureInitiative, AzureInitiativeMember, AzureTargetKind,
    };
    let mut bundle = load("04-require-cmk-encryption");
    let mg_assign = bundle.azure.assignments[0].logical_id.clone();
    let az = &mut bundle.azure;
    az.custom_definitions.push(AzureCustomDefinition {
        logical_id: "az_def_tags_owner_sub_a".into(),
        name: "ps-tags-owner-sub-a".into(),
        display_name: "Require tag `owner` (Deny)".into(),
        description: "subscription-homed custom definition".into(),
        mode: "Indexed".into(),
        management_group_id: SUB_A.into(),
        scope_kind: AzureTargetKind::Subscription,
        policy_rule: serde_json::json!({
            "if": {"allOf": [
                {"field": "type", "in": ["Microsoft.Compute/virtualMachines"]},
                {"field": "tags['owner']", "exists": false}
            ]},
            "then": {"effect": "Deny"}
        }),
        parameters: Default::default(),
        source_policy_id: "tags".into(),
    });
    let builtin = AzurePolicyRef::Builtin {
        definition_id:
            "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c"
                .into(),
        guid: "e56962a6-4747-49cd-b67b-bf8b01975c4c".into(),
    };
    az.initiatives.push(AzureInitiative {
        logical_id: "az_init_sub_a_default".into(),
        name: "ps-init-sub-a-default".into(),
        display_name: format!("Poly Preventive Guardrails (subscription {SUB_A})"),
        description: "subscription Initiative".into(),
        management_group_id: SUB_A.into(),
        scope_kind: AzureTargetKind::Subscription,
        members: vec![
            AzureInitiativeMember {
                reference_id: "regions".into(),
                policy_ref: builtin,
                parameter_values: [(
                    "listOfAllowedLocations".to_string(),
                    serde_json::json!({"value": ["eastus"]}),
                )]
                .into_iter()
                .collect(),
            },
            AzureInitiativeMember {
                reference_id: "tags_owner".into(),
                policy_ref: AzurePolicyRef::Custom {
                    logical_id: "az_def_tags_owner_sub_a".into(),
                },
                parameter_values: Default::default(),
            },
        ],
        source_policy_ids: vec!["regions".into(), "tags".into()],
    });
    az.assignments.push(AzureAssignment {
        logical_id: "az_assign_sub_a_init_default".into(),
        name: "ps-init-sub-a".into(),
        display_name: format!("Poly Preventive Guardrails (subscription {SUB_A})"),
        scope_id: SUB_A.into(),
        scope_kind: AzureTargetKind::Subscription,
        policy_ref: AzurePolicyRef::Initiative {
            logical_id: "az_init_sub_a_default".into(),
        },
        enforcement_mode: AzureEnforcementMode::Default,
        parameter_values: Default::default(),
        source_policy_ids: vec!["regions".into(), "tags".into()],
    });
    let exemption =
        |logical_id: &str, scope: &str, assign: &str, refs: Vec<String>| AzureExemption {
            logical_id: logical_id.into(),
            name: logical_id.replace('_', "-"),
            scope_id: scope.into(),
            scope_kind: AzureTargetKind::Subscription,
            assignment_logical_id: assign.into(),
            category: "Waiver".into(),
            expires_on: "2027-06-01T00:00:00Z".into(),
            description: "migration (owner: sec@example.com)".into(),
            waiver_id: "wv".into(),
            policy_definition_reference_ids: refs,
        };
    az.exemptions.push(exemption(
        "az_exempt_sub_member",
        SUB_A,
        "az_assign_sub_a_init_default",
        vec!["tags_owner".into()],
    ));
    az.exemptions.push(exemption(
        "az_exempt_sub_under_mg",
        &format!("/subscriptions/{SUB_B}"),
        &mg_assign,
        Vec::new(),
    ));
    bundle
}

#[test]
fn azure_subscription_scoped_resources_emit_subscription_resources() {
    let bundle = subscription_bundle();
    validate_bundle(&bundle).unwrap();
    let doc = parse(emit_terraform(&bundle).azure_tf_json.as_deref().unwrap());
    let res = &doc["resource"];

    // Management-Group artifacts are untouched.
    let mg_def = &res["azurerm_policy_definition"]["az_def_require_cmk_encryption"];
    assert_eq!(
        mg_def["management_group_id"],
        "/providers/Microsoft.Management/managementGroups/mg-root"
    );
    assert!(mg_def.get("provider").is_none());

    // Subscription-homed definition: no management_group_id, pinned to the subscription alias.
    let alias = "sub_00000000_1111_2222_3333_444444444444";
    let d = &res["azurerm_policy_definition"]["az_def_tags_owner_sub_a"];
    assert!(d.get("management_group_id").is_none(), "{d:#}");
    assert_eq!(d["provider"], format!("azurerm.{alias}"));
    let providers = doc["provider"]["azurerm"]
        .as_array()
        .expect("aliased providers");
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0], serde_json::json!({"features": {}}));
    assert_eq!(
        providers[1],
        serde_json::json!({"alias": alias, "features": {}, "subscription_id": SUB_A})
    );

    // Subscription Initiative: azurerm_policy_set_definition without management_group_id.
    assert!(
        res["azurerm_management_group_policy_set_definition"]
            .get("az_init_sub_a_default")
            .is_none()
    );
    let s = &res["azurerm_policy_set_definition"]["az_init_sub_a_default"];
    assert!(s.get("management_group_id").is_none(), "{s:#}");
    assert_eq!(s["provider"], format!("azurerm.{alias}"));
    assert_eq!(
        s["policy_definition_reference"][1]["policy_definition_id"],
        "${azurerm_policy_definition.az_def_tags_owner_sub_a.id}"
    );

    // Subscription assignment.
    let a = &res["azurerm_subscription_policy_assignment"]["az_assign_sub_a_init_default"];
    assert_eq!(a["subscription_id"], format!("/subscriptions/{SUB_A}"));
    assert!(a.get("management_group_id").is_none());
    assert_eq!(
        a["policy_definition_id"],
        "${azurerm_policy_set_definition.az_init_sub_a_default.id}"
    );
    assert_eq!(a["enforce"], true);

    // Subscription exemptions reference the right assignment resource type.
    let e = &res["azurerm_subscription_policy_exemption"]["az_exempt_sub_member"];
    assert_eq!(e["subscription_id"], format!("/subscriptions/{SUB_A}"));
    assert_eq!(
        e["policy_assignment_id"],
        "${azurerm_subscription_policy_assignment.az_assign_sub_a_init_default.id}"
    );
    assert_eq!(
        e["policy_definition_reference_ids"],
        serde_json::json!(["tags_owner"])
    );
    let e = &res["azurerm_subscription_policy_exemption"]["az_exempt_sub_under_mg"];
    assert_eq!(
        e["subscription_id"],
        format!("/subscriptions/{SUB_B}"),
        "full ARM subscription ids pass through"
    );
    assert_eq!(
        e["policy_assignment_id"],
        "${azurerm_management_group_policy_assignment.az_assign_mg_prod_require_cmk_encryption.id}"
    );

    // Every interpolation resolves to an emitted resource.
    for addr in live_interpolations(&doc) {
        let parts: Vec<&str> = addr.split('.').collect();
        assert!(
            res[parts[0]].get(parts[1]).is_some(),
            "dangling reference {addr}"
        );
    }
}

#[test]
fn azure_management_group_only_roots_keep_single_provider_object() {
    for (name, bundle) in goldens() {
        if let Some(text) = emit_terraform(&bundle).azure_tf_json {
            let doc = parse(&text);
            assert_eq!(
                doc["provider"]["azurerm"],
                serde_json::json!({"features": {}}),
                "{name}"
            );
            assert!(!text.contains("azurerm_subscription_policy"), "{name}");
        }
    }
}

/// Offline `tofu validate` of the subscription-scoped Azure root against the cached azurerm
/// provider mirror (`.cache/tf-plugins`, hydrated by `make verify-tf`). Skips when `tofu` or the
/// mirror is unavailable so `cargo test` stays hermetic.
#[test]
fn azure_subscription_root_passes_offline_tofu_validate() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plugin_dir = std::env::var_os("POLY_TF_PLUGIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join(".cache/tf-plugins"));
    let tofu = std::env::var("TOFU").unwrap_or_else(|_| "tofu".into());
    let mirror = plugin_dir.join("registry.opentofu.org/hashicorp/azurerm");
    let has_tofu = std::process::Command::new(&tofu)
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !has_tofu || !mirror.is_dir() {
        eprintln!(
            "skipping: `{tofu}` or azurerm mirror {} unavailable",
            mirror.display()
        );
        return;
    }
    let work = std::env::temp_dir().join(format!("poly-emit-tf-sub-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    write_terraform_dir(&subscription_bundle(), &work).unwrap();
    let root = work.join("azure");
    let rc = work.join("tofurc");
    fs::write(&rc, "").unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(&tofu)
            .arg(format!("-chdir={}", root.display()))
            .args(args)
            .env("TF_CLI_CONFIG_FILE", &rc)
            .env("TF_IN_AUTOMATION", "1")
            .env("CHECKPOINT_DISABLE", "1")
            .env_remove("TF_PLUGIN_CACHE_DIR")
            .env_remove("TF_CLI_ARGS")
            .env_remove("TF_CLI_ARGS_init")
            .env_remove("TF_CLI_ARGS_validate")
            .output()
            .unwrap()
    };
    let init = run(&[
        "init",
        "-backend=false",
        "-input=false",
        &format!("-plugin-dir={}", plugin_dir.display()),
    ]);
    assert!(
        init.status.success(),
        "tofu init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let out = run(&["validate", "-json"]);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    fs::remove_dir_all(&work).unwrap();
    assert_eq!(report["valid"], true, "{report:#}");
    assert_eq!(report["error_count"], 0, "{report:#}");
    assert_eq!(report["warning_count"], 0, "{report:#}");
}

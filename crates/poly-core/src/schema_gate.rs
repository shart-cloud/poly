//! Pass 6: Pure Live-Schema Conformance Gate (ADR 0003).
//!
//! Validates every cloud-native object inside a compiled `PolicyBundle` against
//! the active `SchemaPack` and emits `DiagnosticCode::E_SCHEMA_DRIFT` on any mismatch.

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::cel::{
    GCP_CUSTOM_CONSTRAINT_ROOTS, GCP_ORG_POLICY_CONDITION_ROOTS, check_expr, field_path_allowed,
    parse_cel, resource_field_paths,
};
use poly_ir::{
    AwsPolicyDoc, AwsPolicyType, AzurePolicyRef, Cloud, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, PolicyBundle, SchemaPack, aws_condition_key_matches,
};
use serde_json::Value;

fn drift(cloud: Cloud, policy_id: Option<&str>, message: String, remediation: &str) -> Diagnostic {
    Diagnostic {
        code: DiagnosticCode::E_SCHEMA_DRIFT,
        severity: DiagnosticSeverity::Error,
        policy_id: policy_id.map(str::to_owned),
        cloud: Some(cloud),
        scope: None,
        source_span: None,
        message,
        remediation: Some(remediation.to_owned()),
    }
}

/// Validate an entire compiled `PolicyBundle` against `SchemaPack`.
pub fn validate_bundle_against_schemas(
    bundle: &PolicyBundle,
    pack: &SchemaPack,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    validate_aws_bundle(bundle, pack, &mut diags);
    validate_azure_bundle(bundle, pack, &mut diags);
    validate_gcp_bundle(bundle, pack, &mut diags);
    diags
}

// ---------------------------------------------------------------------------
// AWS validation
// ---------------------------------------------------------------------------

fn validate_aws_bundle(bundle: &PolicyBundle, pack: &SchemaPack, diags: &mut Vec<Diagnostic>) {
    for doc in &bundle.aws.scps {
        validate_aws_policy_doc(doc, false, pack, diags);
    }
    for doc in &bundle.aws.rcps {
        validate_aws_policy_doc(doc, true, pack, diags);
    }
}

fn validate_aws_policy_doc(
    doc: &AwsPolicyDoc,
    is_rcp: bool,
    pack: &SchemaPack,
    diags: &mut Vec<Diagnostic>,
) {
    let policy_id = doc.source_policy_ids.first().map(String::as_str);
    let max_bytes = if is_rcp {
        pack.aws.quotas.rcp_max_bytes
    } else {
        pack.aws.quotas.scp_max_bytes
    };
    let kind = if is_rcp { "RCP" } else { "SCP" };

    // `PolicyBundle` may arrive from outside the compiler (CLI `--bundle`, WASM API), so
    // structural corruption and quota overflow are operating errors, never panics.
    let actual_len = doc.document_json.len();
    if doc.byte_len != actual_len {
        diags.push(drift(
            Cloud::Aws,
            policy_id,
            format!(
                "AWS {kind} `{}` declares byteLen {} but documentJson is {actual_len} bytes",
                doc.logical_id, doc.byte_len
            ),
            "Recompile the PolicyBundle; do not hand-edit `documentJson` without updating `byteLen`.",
        ));
    }
    let measured_len = doc.byte_len.max(actual_len);
    if measured_len > max_bytes {
        diags.push(Diagnostic {
            code: DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED,
            severity: DiagnosticSeverity::Error,
            policy_id: policy_id.map(str::to_owned),
            cloud: Some(Cloud::Aws),
            scope: None,
            source_span: None,
            message: format!(
                "AWS {kind} `{}` is {measured_len} bytes, exceeding the {max_bytes}-byte quota",
                doc.logical_id
            ),
            remediation: Some(
                "Recompile so the sticky bin-packer splits statements across slots (`--repack` if needed)."
                    .to_owned(),
            ),
        });
    }
    let expected_type = if is_rcp {
        AwsPolicyType::ResourceControlPolicy
    } else {
        AwsPolicyType::ServiceControlPolicy
    };
    if doc.policy_type != expected_type {
        diags.push(drift(
            Cloud::Aws,
            policy_id,
            format!(
                "AWS policy `{}` is listed under `aws.{}s` but declares policyType {:?}",
                doc.logical_id,
                kind.to_ascii_lowercase(),
                doc.policy_type
            ),
            "Recompile the PolicyBundle; SCPs and RCPs must be listed under their matching bucket.",
        ));
    }

    let parsed: Value = match serde_json::from_str(&doc.document_json) {
        Ok(v) => v,
        Err(e) => {
            diags.push(drift(
                Cloud::Aws,
                policy_id,
                format!("AWS policy `{}` contains invalid JSON: {e}", doc.logical_id),
                "Ensure AWS lowering emits valid IAM JSON policy documents.",
            ));
            return;
        }
    };

    let Some(stmts) = parsed.get("Statement").and_then(Value::as_array) else {
        diags.push(drift(
            Cloud::Aws,
            policy_id,
            format!(
                "AWS policy `{}` is missing a `Statement` array",
                doc.logical_id
            ),
            "Emit a valid IAM policy document with `Version` and `Statement` array.",
        ));
        return;
    };

    for stmt in stmts {
        for field in ["Action", "NotAction"] {
            if let Some(val) = stmt.get(field) {
                for action in extract_string_list(val) {
                    if let Err(msg) = pack.validate_aws_action(&action, is_rcp) {
                        diags.push(drift(
                            Cloud::Aws,
                            policy_id,
                            msg,
                            "Verify action spelling against live AWS SAR via `make schemas-live`.",
                        ));
                    }
                }
            }
        }
        let Some(cond_obj) = stmt.get("Condition").and_then(Value::as_object) else {
            continue;
        };
        let services = statement_services(stmt, is_rcp, pack);
        for key in cond_obj
            .values()
            .filter_map(Value::as_object)
            .flat_map(|m| m.keys())
        {
            if let Err(msg) = pack.validate_aws_condition_key(key, is_rcp) {
                diags.push(drift(
                    Cloud::Aws,
                    policy_id,
                    msg,
                    "Verify condition key against live AWS SAR via `make schemas-live`.",
                ));
                continue;
            }
            let Some(services) = &services else {
                continue;
            };
            if !condition_key_valid_for_services(pack, key, services, is_rcp) {
                let sid = stmt
                    .get("Sid")
                    .and_then(Value::as_str)
                    .unwrap_or("<no Sid>");
                let listed: Vec<&str> = services.iter().map(String::as_str).collect();
                diags.push(drift(
                    Cloud::Aws,
                    policy_id,
                    format!(
                        "AWS {kind} `{}` statement `{sid}` uses condition key `{key}`, which is neither a global condition key nor defined for the statement's service(s) `{}` in active SchemaPack",
                        doc.logical_id,
                        listed.join("`, `")
                    ),
                    "Use a condition key that applies to the statement's actions (see the service's SAR condition keys), or move it to a statement for the owning service.",
                ));
            }
        }
    }
}

/// Lowercased service prefixes named by a statement's `Action`, or `None` when the statement is
/// unrestricted (`NotAction`, `"*"`, missing/odd `Action`) or names a service the active
/// `SchemaPack` does not model; condition keys are then checked against the whole catalog only.
fn statement_services(stmt: &Value, is_rcp: bool, pack: &SchemaPack) -> Option<BTreeSet<String>> {
    if stmt.get("NotAction").is_some() {
        return None;
    }
    let mut services = BTreeSet::new();
    for action in extract_string_list(stmt.get("Action")?) {
        let (prefix, _) = action.split_once(':')?;
        let prefix = prefix.to_ascii_lowercase();
        let modeled = if is_rcp {
            pack.aws.rcp_supported_services.contains_key(&prefix)
        } else {
            pack.aws.services.contains_key(&prefix)
        };
        if !modeled {
            return None;
        }
        services.insert(prefix);
    }
    (!services.is_empty()).then_some(services)
}

/// A condition key is valid for a statement iff it is a global key (SCPs) or is defined by at
/// least one of the statement's services.
fn condition_key_valid_for_services(
    pack: &SchemaPack,
    key: &str,
    services: &BTreeSet<String>,
    is_rcp: bool,
) -> bool {
    let matches_any =
        |keys: &BTreeSet<String>| keys.iter().any(|k| aws_condition_key_matches(k, key));
    if is_rcp {
        return services
            .iter()
            .filter_map(|svc| pack.aws.rcp_supported_services.get(svc))
            .any(|svc| matches_any(&svc.condition_keys));
    }
    matches_any(&pack.aws.global_condition_keys)
        || services
            .iter()
            .filter_map(|svc| pack.aws.services.get(svc))
            .any(|svc| matches_any(&svc.condition_keys))
}

fn extract_string_list(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Azure validation
// ---------------------------------------------------------------------------

fn validate_azure_bundle(bundle: &PolicyBundle, pack: &SchemaPack, diags: &mut Vec<Diagnostic>) {
    for custom in &bundle.azure.custom_definitions {
        let mut aliases = BTreeSet::new();
        collect_arm_fields(&custom.policy_rule, &mut aliases);
        for alias in aliases {
            if let Err(msg) = pack.validate_azure_alias(&alias) {
                diags.push(drift(
                    Cloud::Azure,
                    Some(&custom.source_policy_id),
                    format!("Azure custom definition `{}`: {msg}", custom.logical_id),
                    "Verify the ARM field alias against live Azure metadata via `make schemas-live`.",
                ));
            }
        }
    }

    for init in &bundle.azure.initiatives {
        let policy_id = init.source_policy_ids.first().map(String::as_str);
        for member in &init.members {
            validate_azure_ref(
                &member.policy_ref,
                &member.parameter_values,
                policy_id,
                pack,
                diags,
            );
        }
    }

    for assign in &bundle.azure.assignments {
        let policy_id = assign.source_policy_ids.first().map(String::as_str);
        if assign.name.len() > 24 {
            diags.push(drift(
                Cloud::Azure,
                policy_id,
                format!(
                    "Azure management group policy assignment `{}` has name `{}` ({} chars), exceeding ARM's 24-character limit",
                    assign.logical_id,
                    assign.name,
                    assign.name.len()
                ),
                "Shorten the Azure policy assignment name to <= 24 characters.",
            ));
        }
        validate_azure_ref(
            &assign.policy_ref,
            &assign.parameter_values,
            policy_id,
            pack,
            diags,
        );
    }
}

fn validate_azure_ref(
    policy_ref: &AzurePolicyRef,
    param_values: &BTreeMap<String, Value>,
    policy_id: Option<&str>,
    pack: &SchemaPack,
    diags: &mut Vec<Diagnostic>,
) {
    if let AzurePolicyRef::Builtin { guid, .. } = policy_ref {
        if let Err(msg) = pack.validate_azure_builtin(guid, std::iter::empty()) {
            diags.push(drift(
                Cloud::Azure,
                policy_id,
                msg,
                "Verify the built-in GUID in `schemas/sources.toml` and run `make schemas-live`.",
            ));
            return;
        }
        // One diagnostic per undeclared parameter.
        for param_name in param_values.keys() {
            if let Err(msg) = pack.validate_azure_builtin(guid, [param_name.as_str()]) {
                diags.push(drift(
                    Cloud::Azure,
                    policy_id,
                    msg,
                    "Check supported parameter names in `schemas/snapshots/schema-pack.v1.json`.",
                ));
            }
        }
    }
}

fn collect_arm_fields(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(field)) = map.get("field")
                && !field.is_empty()
                && !field.starts_with('[')
            {
                out.insert(field.clone());
            }
            for v in map.values() {
                collect_arm_fields(v, out);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_arm_fields(v, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// GCP validation
// ---------------------------------------------------------------------------

fn validate_gcp_bundle(bundle: &PolicyBundle, pack: &SchemaPack, diags: &mut Vec<Diagnostic>) {
    let mut declared_custom_names = BTreeSet::new();

    for cc in &bundle.gcp.custom_constraints {
        declared_custom_names.insert(cc.name.clone());
        if let Some(short) = cc.name.rsplit('/').next() {
            declared_custom_names.insert(short.to_owned());
        }

        let referenced_fields = match parse_cel(&cc.condition_cel) {
            Ok(expr) => {
                for err in check_expr(&expr, GCP_CUSTOM_CONSTRAINT_ROOTS) {
                    diags.push(drift(
                        Cloud::Gcp,
                        Some(&cc.source_policy_id),
                        format!("invalid CEL in GCP custom constraint `{}`: {err}", cc.logical_id),
                        "Use only `resource` fields, standard CEL functions, and supported methods (`startsWith`, `endsWith`, `contains`, `matches`, `size`, `exists`, `all`, ...) with correctly typed arguments.",
                    ));
                }
                resource_field_paths(&expr)
            }
            Err(err) => {
                diags.push(drift(
                    Cloud::Gcp,
                    Some(&cc.source_policy_id),
                    format!(
                        "invalid CEL syntax in GCP custom constraint `{}`: {err}",
                        cc.logical_id
                    ),
                    "Fix the CEL expression syntax.",
                ));
                BTreeSet::new()
            }
        };

        for rt in &cc.resource_types {
            if let Err(msg) = pack.validate_gcp_custom_resource(rt, std::iter::empty()) {
                diags.push(drift(
                    Cloud::Gcp,
                    Some(&cc.source_policy_id),
                    msg,
                    "Check GCP Custom Org Policy supported resource types via `make schemas-live`.",
                ));
                continue;
            }
            // One diagnostic per unsupported method.
            for method in &cc.method_types {
                if let Err(msg) = pack.validate_gcp_custom_resource(rt, [method.as_str()]) {
                    diags.push(drift(
                        Cloud::Gcp,
                        Some(&cc.source_policy_id),
                        msg,
                        "Use only supported methodTypes from SchemaPack.",
                    ));
                }
            }
            let Some(schema) = pack.gcp.custom_resources.get(rt) else {
                continue;
            };
            // An empty field list means the SchemaPack does not model this resource's fields.
            if schema.fields.is_empty() {
                continue;
            }
            for field_path in &referenced_fields {
                if !field_path_allowed(&schema.fields, field_path) {
                    diags.push(drift(
                        Cloud::Gcp,
                        Some(&cc.source_policy_id),
                        format!(
                            "GCP CEL expression on `{rt}` references unknown field path `{field_path}`"
                        ),
                        "Verify resource field paths against GCP Custom Org Policy resource schemas.",
                    ));
                }
            }
        }
    }

    for op in &bundle.gcp.org_policies {
        let policy_id = op.source_policy_ids.first().map(String::as_str);
        for (idx, cel) in op
            .rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| r.condition_cel.as_deref().map(|cel| (idx, cel)))
        {
            let errors = match parse_cel(cel) {
                Ok(expr) => check_expr(&expr, GCP_ORG_POLICY_CONDITION_ROOTS),
                Err(err) => vec![err],
            };
            for err in errors {
                diags.push(drift(
                    Cloud::Gcp,
                    policy_id,
                    format!(
                        "invalid CEL condition on rule {idx} of GCP Org Policy `{}`: {err}",
                        op.logical_id
                    ),
                    "Org Policy rule conditions support tag tests (`resource.matchTag`, `resource.matchTagId`, `resource.hasTagKey`, `resource.hasTagKeyId`) and `request.time` comparisons.",
                ));
            }
        }
        if op
            .rules
            .iter()
            .any(|r| !r.allowed_values.is_empty() && !r.denied_values.is_empty())
        {
            diags.push(drift(
                Cloud::Gcp,
                policy_id,
                format!(
                    "GCP Org Policy `{}` sets both `allowedValues` and `deniedValues` on one rule; GCP Org Policy v2 forbids setting both `allowedValues` and `deniedValues` on the same rule",
                    op.logical_id
                ),
                "Fold the deny list into the allowlist (`allowed - denied`) or split the values into separate policies.",
            ));
        }
        let is_managed = pack
            .validate_gcp_managed_constraint(&op.constraint_name)
            .is_ok();
        let is_custom = declared_custom_names.contains(&op.constraint_name)
            || op
                .constraint_name
                .strip_prefix("constraints/")
                .is_some_and(|short| declared_custom_names.contains(short));

        if !is_managed && !is_custom {
            diags.push(drift(
                Cloud::Gcp,
                policy_id,
                format!(
                    "GCP Org Policy `{}` references unknown constraint `{}`",
                    op.logical_id, op.constraint_name
                ),
                "Use a verified managed constraint from SchemaPack or declare a matching CustomConstraint.",
            ));
        }
    }
}

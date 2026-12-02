//! Pass 6: Pure Live-Schema Conformance Gate (ADR 0003).
//!
//! Validates every cloud-native object inside a compiled `PolicyBundle` against
//! the active `SchemaPack` and emits `DiagnosticCode::E_SCHEMA_DRIFT` on any mismatch.

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{
    AwsPolicyDoc, AwsPolicyType, AzurePolicyRef, Cloud, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, PolicyBundle, SchemaPack,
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
pub fn validate_bundle_against_schemas(bundle: &PolicyBundle, pack: &SchemaPack) -> Vec<Diagnostic> {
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
    assert!(
        doc.byte_len == doc.document_json.len(),
        "AWS policy doc byte_len matches document_json.len()"
    );
    assert!(
        doc.byte_len <= max_bytes,
        "packed AWS policy doc fits within quota byte limit"
    );
    assert!(
        (is_rcp && doc.policy_type == AwsPolicyType::ResourceControlPolicy)
            || (!is_rcp && doc.policy_type == AwsPolicyType::ServiceControlPolicy),
        "AWS policy_type matches bucket (scps vs rcps)"
    );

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
            format!("AWS policy `{}` is missing a `Statement` array", doc.logical_id),
            "Emit a valid IAM policy document with `Version` and `Statement` array.",
        ));
        return;
    };

    for stmt in stmts {
        for field in ["Action", "NotAction"] {
            if let Some(val) = stmt.get(field) {
                for action in extract_string_list(val) {
                    if let Err(msg) = check_aws_action(pack, &action, is_rcp) {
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
        if let Some(cond_obj) = stmt.get("Condition").and_then(Value::as_object) {
            for operator_map in cond_obj.values() {
                if let Some(keys_map) = operator_map.as_object() {
                    for key in keys_map.keys() {
                        if let Err(msg) = check_aws_condition_key(pack, key, is_rcp) {
                            diags.push(drift(
                                Cloud::Aws,
                                policy_id,
                                msg,
                                "Verify condition key against live AWS SAR via `make schemas-live`.",
                            ));
                        }
                    }
                }
            }
        }
    }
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

fn aws_key_matches(catalog_key: &str, candidate: &str) -> bool {
    if catalog_key.eq_ignore_ascii_case(candidate) {
        return true;
    }
    if let Some(prefix) = catalog_key.split("${").next()
        && catalog_key.contains("${")
        && !prefix.is_empty()
        && candidate
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
        && candidate.len() > prefix.len()
    {
        return true;
    }
    false
}

fn action_matches_set(actions: &BTreeSet<String>, prefix: &str, raw_op: &str) -> bool {
    let target = format!("{prefix}:{raw_op}");
    if let Some(wild_prefix) = target.strip_suffix('*') {
        let lower_prefix = wild_prefix.to_ascii_lowercase();
        return actions
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with(&lower_prefix));
    }
    actions.iter().any(|a| a.eq_ignore_ascii_case(&target))
}

fn check_aws_action(pack: &SchemaPack, action: &str, is_rcp: bool) -> Result<(), String> {
    if action == "*" && !is_rcp {
        return Ok(());
    }
    let Some((raw_prefix, raw_op)) = action.split_once(':') else {
        return Err(format!("invalid AWS action `{action}` (expected `service:Action`)"));
    };
    let prefix = raw_prefix.to_ascii_lowercase();

    if is_rcp {
        let Some(rcp_svc) = pack.aws.rcp_supported_services.get(&prefix) else {
            return Err(format!(
                "AWS service `{prefix}` is not supported by AWS RCPs in active SchemaPack"
            ));
        };
        if raw_op == "*" || action_matches_set(&rcp_svc.actions, &prefix, raw_op) {
            return Ok(());
        }
        return Err(format!(
            "AWS RCP action `{action}` does not exist in active SchemaPack"
        ));
    }

    let Some(svc) = pack.aws.services.get(&prefix) else {
        if raw_op == "*" && pack.aws.global_service_prefixes.contains(&prefix) {
            return Ok(());
        }
        return Err(format!(
            "AWS service `{prefix}` (from action `{action}`) is missing from active SchemaPack"
        ));
    };

    if raw_op == "*" || action_matches_set(&svc.actions, &prefix, raw_op) {
        return Ok(());
    }
    Err(format!(
        "AWS action `{action}` does not exist in active SchemaPack for service `{prefix}`"
    ))
}

fn check_aws_condition_key(pack: &SchemaPack, key: &str, is_rcp: bool) -> Result<(), String> {
    if !is_rcp
        && pack
            .aws
            .global_condition_keys
            .iter()
            .any(|k| aws_key_matches(k, key))
    {
        return Ok(());
    }
    if is_rcp {
        let ok = pack.aws.rcp_supported_services.values().any(|svc| {
            svc.condition_keys
                .iter()
                .any(|k| aws_key_matches(k, key))
        });
        return if ok {
            Ok(())
        } else {
            Err(format!(
                "AWS RCP condition key `{key}` is not supported in active SchemaPack"
            ))
        };
    }

    let ok = pack.aws.services.values().any(|svc| {
        svc.condition_keys
            .iter()
            .any(|k| aws_key_matches(k, key))
    });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "AWS condition key `{key}` does not exist in active SchemaPack"
        ))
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
            if !azure_alias_valid(pack, &alias) {
                diags.push(drift(
                    Cloud::Azure,
                    Some(&custom.source_policy_id),
                    format!(
                        "Azure custom definition `{}` references unknown ARM alias `{alias}`",
                        custom.logical_id
                    ),
                    "Verify the ARM field alias against live Azure metadata via `make schemas-live`.",
                ));
            }
        }
    }

    for init in &bundle.azure.initiatives {
        let policy_id = init.source_policy_ids.first().map(String::as_str);
        for member in &init.members {
            validate_azure_ref(&member.policy_ref, &member.parameter_values, policy_id, pack, diags);
        }
    }

    for assign in &bundle.azure.assignments {
        let policy_id = assign.source_policy_ids.first().map(String::as_str);
        validate_azure_ref(&assign.policy_ref, &assign.parameter_values, policy_id, pack, diags);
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
        let Some(builtin) = pack
            .azure
            .builtins
            .values()
            .find(|b| b.guid.eq_ignore_ascii_case(guid))
        else {
            diags.push(drift(
                Cloud::Azure,
                policy_id,
                format!("Azure built-in Policy GUID `{guid}` not found in active SchemaPack"),
                "Verify the built-in GUID in `schemas/sources.toml` and run `make schemas-live`.",
            ));
            return;
        };

        for param_name in param_values.keys() {
            if !builtin.parameters.contains(param_name) {
                diags.push(drift(
                    Cloud::Azure,
                    policy_id,
                    format!(
                        "Azure built-in `{}` ({guid}) does not declare parameter `{param_name}`",
                        builtin.display_name
                    ),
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

fn azure_alias_valid(pack: &SchemaPack, alias: &str) -> bool {
    if alias.starts_with("tags['")
        && alias.ends_with("']")
        && pack.azure.aliases.contains("tags['*']")
    {
        return true;
    }
    pack.azure
        .aliases
        .iter()
        .any(|a| a.eq_ignore_ascii_case(alias))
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

        if let Err(msg) = check_cel_syntax(&cc.condition_cel) {
            diags.push(drift(
                Cloud::Gcp,
                Some(&cc.source_policy_id),
                format!("invalid CEL syntax in GCP custom constraint `{}`: {msg}", cc.logical_id),
                "Fix the CEL expression syntax.",
            ));
        }

        let referenced_fields = extract_cel_resource_paths(&cc.condition_cel);

        for rt in &cc.resource_types {
            let Some(schema) = pack.gcp.custom_resources.get(rt) else {
                diags.push(drift(
                    Cloud::Gcp,
                    Some(&cc.source_policy_id),
                    format!(
                        "GCP Custom Org Policy resource type `{rt}` is not supported in active SchemaPack"
                    ),
                    "Check GCP Custom Org Policy supported resource types via `make schemas-live`.",
                ));
                continue;
            };
            for method in &cc.method_types {
                if !schema.supported_methods.contains(method) {
                    diags.push(drift(
                        Cloud::Gcp,
                        Some(&cc.source_policy_id),
                        format!(
                            "GCP resource `{rt}` does not support Custom Org Policy method `{method}`"
                        ),
                        "Use only supported methodTypes from SchemaPack.",
                    ));
                }
            }
            for field_path in &referenced_fields {
                if !cel_field_allowed(&schema.fields, field_path) {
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
        let is_managed = pack.gcp.managed_constraints.contains_key(&op.constraint_name);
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

fn check_cel_syntax(expr: &str) -> Result<(), String> {
    if expr.trim().is_empty() {
        return Err("CEL expression is empty".to_owned());
    }
    let mut parens = 0i32;
    let mut brackets = 0i32;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for ch in expr.chars() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => in_quote = Some(ch),
            '(' => parens += 1,
            ')' => {
                parens -= 1;
                if parens < 0 {
                    return Err("unmatched closing `)`".to_owned());
                }
            }
            '[' => brackets += 1,
            ']' => {
                brackets -= 1;
                if brackets < 0 {
                    return Err("unmatched closing `]`".to_owned());
                }
            }
            _ => {}
        }
    }
    if in_quote.is_some() {
        return Err("unterminated string literal".to_owned());
    }
    if parens != 0 {
        return Err("unbalanced parentheses".to_owned());
    }
    if brackets != 0 {
        return Err("unbalanced brackets".to_owned());
    }
    Ok(())
}

/// Extract dotted `resource.<a.b.c>` field paths referenced outside string literals in CEL.
/// Trailing CEL method calls (like `.startsWith`, `.size`, `.matches`, `.contains`) are stripped.
fn extract_cel_resource_paths(expr: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if expr[i..].starts_with("resource.") {
            let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let start = i;
                let mut end = i + "resource.".len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'.')
                {
                    end += 1;
                }
                let mut path = &expr[start..end];
                // If immediately followed by `(`, the final segment is a CEL method call, not a field.
                if end < bytes.len() && bytes[end] == b'('
                    && let Some(dot_idx) = path.rfind('.')
                {
                    path = &path[..dot_idx];
                }
                if path != "resource" && path.starts_with("resource.") {
                    out.insert(path.to_owned());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    out
}

fn cel_field_allowed(allowed_fields: &BTreeSet<String>, candidate: &str) -> bool {
    if allowed_fields.contains(candidate) {
        return true;
    }
    // Allow prefix match when a known field is a nested prefix or map (e.g., `resource.labels.owner`
    // matches `resource.labels`, or `has(resource.encryption)` matches `resource.encryption.defaultKmsKeyName`).
    allowed_fields.iter().any(|known| {
        candidate
            .strip_prefix(known.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
            || known
                .strip_prefix(candidate)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

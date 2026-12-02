//! Schema conformance validation helpers emitting structured `E_SCHEMA_DRIFT` diagnostics.

use polyscript_ir::{Cloud, Diagnostic, DiagnosticCode, DiagnosticSeverity, SchemaPack};

fn drift(
    cloud: Cloud,
    policy_id: Option<&str>,
    message: String,
    remediation: &str,
) -> Box<Diagnostic> {
    Box::new(Diagnostic {
        code: DiagnosticCode::E_SCHEMA_DRIFT,
        severity: DiagnosticSeverity::Error,
        policy_id: policy_id.map(str::to_owned),
        cloud: Some(cloud),
        scope: None,
        source_span: None,
        message,
        remediation: Some(remediation.to_owned()),
    })
}

/// Check if an AWS condition key matches a catalog key (supporting `${...}` template suffixes
/// such as `aws:RequestTag/${TagKey}` matching `aws:RequestTag/owner`).
pub fn aws_condition_key_matches(catalog_key: &str, candidate: &str) -> bool {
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

/// Validate an AWS IAM action string (exact or service wildcard like `s3:*`) against `SchemaPack`.
pub fn validate_aws_action(
    pack: &SchemaPack,
    action: &str,
    is_rcp: bool,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    if action == "*" && !is_rcp {
        return Ok(());
    }
    let Some((raw_prefix, raw_op)) = action.split_once(':') else {
        return Err(drift(
            Cloud::Aws,
            policy_id,
            format!("invalid AWS action `{action}`: expected `service:Action` format"),
            "Use a valid `service:Action` present in the AWS Service Authorization Reference.",
        ));
    };
    let prefix = raw_prefix.to_ascii_lowercase();

    if is_rcp {
        let Some(rcp_svc) = pack.aws.rcp_supported_services.get(&prefix) else {
            return Err(drift(
                Cloud::Aws,
                policy_id,
                format!("AWS service `{prefix}` is not supported by AWS RCPs in active SchemaPack"),
                "Move this rule to an AWS SCP or verify RCP service support with `make schemas-live`.",
            ));
        };
        if raw_op == "*" || action_matches_set(&rcp_svc.actions, &prefix, raw_op) {
            return Ok(());
        }
        return Err(drift(
            Cloud::Aws,
            policy_id,
            format!("AWS RCP action `{action}` does not exist in active SchemaPack"),
            "Verify the action spelling against live AWS SAR via `make schemas-live`.",
        ));
    }

    let Some(svc) = pack.aws.services.get(&prefix) else {
        // Allow known global service wildcards like `route53:*` in `NotAction` when prefix is registered as global.
        if raw_op == "*" && pack.aws.global_service_prefixes.contains(&prefix) {
            return Ok(());
        }
        return Err(drift(
            Cloud::Aws,
            policy_id,
            format!("AWS service `{prefix}` (from action `{action}`) is missing from active SchemaPack"),
            "Add the service to `schemas/sources.toml` and run `make schemas-live`.",
        ));
    };

    if raw_op == "*" || action_matches_set(&svc.actions, &prefix, raw_op) {
        return Ok(());
    }

    Err(drift(
        Cloud::Aws,
        policy_id,
        format!("AWS action `{action}` does not exist in live AWS SAR for service `{prefix}`"),
        "Check the action name against AWS Service Authorization Reference.",
    ))
}

fn action_matches_set(
    actions: &std::collections::BTreeSet<String>,
    prefix: &str,
    raw_op: &str,
) -> bool {
    let target = format!("{prefix}:{raw_op}");
    if let Some(wild_prefix) = target.strip_suffix('*') {
        let lower_prefix = wild_prefix.to_ascii_lowercase();
        return actions
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with(&lower_prefix));
    }
    actions.iter().any(|a| a.eq_ignore_ascii_case(&target))
}

/// Validate an AWS condition key against global keys + service-scoped keys in `SchemaPack`.
pub fn validate_aws_condition_key(
    pack: &SchemaPack,
    key: &str,
    is_rcp: bool,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    if !is_rcp
        && pack
            .aws
            .global_condition_keys
            .iter()
            .any(|k| aws_condition_key_matches(k, key))
    {
        return Ok(());
    }

    if is_rcp {
        let matched = pack.aws.rcp_supported_services.values().any(|svc| {
            svc.condition_keys
                .iter()
                .any(|k| aws_condition_key_matches(k, key))
        });
        if matched {
            return Ok(());
        }
        return Err(drift(
            Cloud::Aws,
            policy_id,
            format!("AWS RCP condition key `{key}` is not supported in active SchemaPack"),
            "Use an RCP-supported condition key (e.g., `aws:PrincipalOrgID`, `aws:SecureTransport`).",
        ));
    }

    let matched = pack.aws.services.values().any(|svc| {
        svc.condition_keys
            .iter()
            .any(|k| aws_condition_key_matches(k, key))
    });
    if matched {
        return Ok(());
    }

    Err(drift(
        Cloud::Aws,
        policy_id,
        format!("AWS condition key `{key}` does not exist in active SchemaPack"),
        "Verify the condition key in AWS SAR via `make schemas-live`.",
    ))
}

/// Validate an Azure built-in Policy Definition GUID and referenced parameter names.
pub fn validate_azure_builtin(
    pack: &SchemaPack,
    guid: &str,
    params: &[&str],
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    let Some(builtin) = pack
        .azure
        .builtins
        .values()
        .find(|b| b.guid.eq_ignore_ascii_case(guid))
    else {
        return Err(drift(
            Cloud::Azure,
            policy_id,
            format!("Azure built-in Policy GUID `{guid}` not found in active SchemaPack"),
            "Register the built-in path in `schemas/sources.toml` and refresh via `make schemas-live`.",
        ));
    };

    for param in params {
        if !builtin.parameters.contains(*param) {
            return Err(drift(
                Cloud::Azure,
                policy_id,
                format!(
                    "Azure built-in `{}` ({guid}) does not accept parameter `{param}`",
                    builtin.display_name
                ),
                "Inspect the built-in policy's `parameters` in `schemas/snapshots/schema-pack.v1.json`.",
            ));
        }
    }
    Ok(())
}

/// Validate an Azure ARM policy `field` alias (supports `tags['...']` dynamic tag syntax).
pub fn validate_azure_alias(
    pack: &SchemaPack,
    alias: &str,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    if alias.starts_with("tags['") && alias.ends_with("']") && pack.azure.aliases.contains("tags['*']") {
        return Ok(());
    }
    if pack
        .azure
        .aliases
        .iter()
        .any(|a| a.eq_ignore_ascii_case(alias))
    {
        return Ok(());
    }
    Err(drift(
        Cloud::Azure,
        policy_id,
        format!("Azure ARM policy alias `{alias}` is missing from active SchemaPack"),
        "Verify the alias against live Azure Policy metadata via `make schemas-live`.",
    ))
}

/// Validate a GCP managed Org Policy constraint name.
pub fn validate_gcp_managed_constraint(
    pack: &SchemaPack,
    constraint_name: &str,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    if pack.gcp.managed_constraints.contains_key(constraint_name) {
        return Ok(());
    }
    Err(drift(
        Cloud::Gcp,
        policy_id,
        format!("GCP managed constraint `{constraint_name}` not found in active SchemaPack"),
        "Check `constraints/...` spelling and refresh via `make schemas-live`.",
    ))
}

/// Validate a GCP Custom Org Policy resource type and method types against `SchemaPack`.
pub fn validate_gcp_custom_resource(
    pack: &SchemaPack,
    resource_type: &str,
    method_types: &[&str],
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    let Some(schema) = pack.gcp.custom_resources.get(resource_type) else {
        return Err(drift(
            Cloud::Gcp,
            policy_id,
            format!("GCP Custom Org Policy resource type `{resource_type}` is not supported in active SchemaPack"),
            "Check GCP Custom Org Policy supported resource types via `make schemas-live`.",
        ));
    };
    for method in method_types {
        if !schema.supported_methods.contains(*method) {
            return Err(drift(
                Cloud::Gcp,
                policy_id,
                format!(
                    "GCP resource `{resource_type}` does not support Custom Org Policy method `{method}`"
                ),
                "Restrict `methodTypes` to methods supported by this GCP resource schema.",
            ));
        }
    }
    Ok(())
}

//! Schema conformance validation helpers emitting structured `E_SCHEMA_DRIFT` diagnostics.
//!
//! The pure matching logic lives on [`SchemaPack`] in `polyscript-ir` (shared with the
//! Sans-IO `polyscript-core` Pass 6 gate); this module only wraps each mismatch in a
//! `Diagnostic` with a remediation hint.

use polyscript_ir::{Cloud, Diagnostic, DiagnosticCode, DiagnosticSeverity, SchemaPack};

pub use polyscript_ir::aws_condition_key_matches;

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

/// Validate an AWS IAM action string (exact or service wildcard like `s3:*`) against `SchemaPack`.
pub fn validate_aws_action(
    pack: &SchemaPack,
    action: &str,
    is_rcp: bool,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_aws_action(action, is_rcp).map_err(|msg| {
        drift(
            Cloud::Aws,
            policy_id,
            msg,
            "Verify the action (and RCP service support) against live AWS SAR via `make schemas-live`.",
        )
    })
}

/// Validate an AWS condition key against global keys + service-scoped keys in `SchemaPack`.
pub fn validate_aws_condition_key(
    pack: &SchemaPack,
    key: &str,
    is_rcp: bool,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_aws_condition_key(key, is_rcp).map_err(|msg| {
        drift(
            Cloud::Aws,
            policy_id,
            msg,
            "Verify the condition key in AWS SAR (RCPs support a narrower key set) via `make schemas-live`.",
        )
    })
}

/// Validate an Azure built-in Policy Definition GUID and referenced parameter names.
pub fn validate_azure_builtin(
    pack: &SchemaPack,
    guid: &str,
    params: &[&str],
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_azure_builtin(guid, params.iter().copied())
        .map_err(|msg| {
            drift(
                Cloud::Azure,
                policy_id,
                msg,
                "Register the built-in in `schemas/sources.toml`, check its `parameters`, and refresh via `make schemas-live`.",
            )
        })
}

/// Validate an Azure ARM policy `field` alias (supports `tags['...']` dynamic tag syntax).
pub fn validate_azure_alias(
    pack: &SchemaPack,
    alias: &str,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_azure_alias(alias).map_err(|msg| {
        drift(
            Cloud::Azure,
            policy_id,
            msg,
            "Verify the alias against live Azure Policy metadata via `make schemas-live`.",
        )
    })
}

/// Validate a GCP managed Org Policy constraint name.
pub fn validate_gcp_managed_constraint(
    pack: &SchemaPack,
    constraint_name: &str,
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_gcp_managed_constraint(constraint_name)
        .map_err(|msg| {
            drift(
                Cloud::Gcp,
                policy_id,
                msg,
                "Check `constraints/...` spelling and refresh via `make schemas-live`.",
            )
        })
}

/// Validate a GCP Custom Org Policy resource type and method types against `SchemaPack`.
pub fn validate_gcp_custom_resource(
    pack: &SchemaPack,
    resource_type: &str,
    method_types: &[&str],
    policy_id: Option<&str>,
) -> Result<(), Box<Diagnostic>> {
    pack.validate_gcp_custom_resource(resource_type, method_types.iter().copied())
        .map_err(|msg| {
            drift(
                Cloud::Gcp,
                policy_id,
                msg,
                "Check GCP Custom Org Policy supported resource types and methodTypes via `make schemas-live`.",
            )
        })
}

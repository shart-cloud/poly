//! Pass 1: Structural `PolicySpec` and `OrgGraph` validation.

use std::collections::BTreeSet;

use polyscript_ir::{
    Cloud, Diagnostic, DiagnosticCode, DiagnosticSeverity, POLICY_SPEC_VERSION, PolicySpec,
    SourceSpan,
};

use crate::time::UtcTimestamp;

fn invalid_spec(
    policy_id: Option<&str>,
    cloud: Option<Cloud>,
    scope: Option<&str>,
    span: Option<&SourceSpan>,
    message: String,
    remediation: &str,
) -> Diagnostic {
    Diagnostic {
        code: DiagnosticCode::E_INVALID_SPEC,
        severity: DiagnosticSeverity::Error,
        policy_id: policy_id.map(str::to_owned),
        cloud,
        scope: scope.map(str::to_owned),
        source_span: span.cloned(),
        message,
        remediation: Some(remediation.to_owned()),
    }
}

/// Validate `PolicySpec` structure, `OrgGraph` acyclicity, scope references, and waiver syntax.
pub fn validate_spec(spec: &PolicySpec, now_utc: &str) -> Result<UtcTimestamp, Vec<Diagnostic>> {
    let mut diags = Vec::new();

    if spec.schema_version != POLICY_SPEC_VERSION {
        diags.push(invalid_spec(
            None,
            None,
            None,
            None,
            format!(
                "unsupported PolicySpec schemaVersion `{}`; expected `{POLICY_SPEC_VERSION}`",
                spec.schema_version
            ),
            "Regenerate PolicySpec using the matching `@polyscript/dsl` version.",
        ));
    }

    let parsed_now = match UtcTimestamp::parse_rfc3339_utc(now_utc) {
        Ok(ts) => Some(ts),
        Err(msg) => {
            diags.push(invalid_spec(
                None,
                None,
                None,
                None,
                format!("invalid compiler clock `now_utc`: {msg}"),
                "Provide a valid RFC 3339 UTC timestamp (e.g., `2026-12-02T00:00:00Z`).",
            ));
            None
        }
    };

    // Validate OrgGraph parent references and cycle freedom.
    for (scope_name, node) in &spec.org.scopes {
        if let Some(parent) = &node.parent {
            if !spec.org.scopes.contains_key(parent) {
                diags.push(invalid_spec(
                    None,
                    None,
                    Some(scope_name),
                    None,
                    format!("scope `{scope_name}` references unknown parent scope `{parent}`"),
                    "Define the parent scope in `org.scopes` or remove the dangling `parent` field.",
                ));
                continue;
            }
            // Walk ancestor chain to detect cycles.
            let mut visited = BTreeSet::new();
            visited.insert(scope_name.as_str());
            let mut cursor = Some(parent.as_str());
            while let Some(curr) = cursor {
                if !visited.insert(curr) {
                    diags.push(invalid_spec(
                        None,
                        None,
                        Some(scope_name),
                        None,
                        format!("cycle detected in OrgGraph involving scope `{scope_name}`"),
                        "Ensure `org.scopes` forms a strict tree/DAG without circular `parent` links.",
                    ));
                    break;
                }
                cursor = spec
                    .org
                    .scopes
                    .get(curr)
                    .and_then(|n| n.parent.as_deref());
            }
        }
    }

    // Validate policies
    let mut seen_policy_ids = BTreeSet::new();
    let mut targets_aws = false;

    for pol in &spec.policies {
        let span = pol.source_span.as_ref();
        if pol.id.trim().is_empty() {
            diags.push(invalid_spec(
                None,
                None,
                None,
                span,
                "policy has an empty `id`".to_owned(),
                "Provide a unique non-empty slug for `policy(id)`.",
            ));
        } else if !seen_policy_ids.insert(pol.id.as_str()) {
            diags.push(invalid_spec(
                Some(&pol.id),
                None,
                None,
                span,
                format!("duplicate policy id `{}`", pol.id),
                "Ensure every policy in `definePolicySet` has a unique `id`.",
            ));
        }

        if pol.scopes.is_empty() {
            diags.push(invalid_spec(
                Some(&pol.id),
                None,
                None,
                span,
                format!("policy `{}` must target at least one scope", pol.id),
                "Call `.in(org.scopes.<scope>)` on the policy.",
            ));
        }

        if pol.clouds.is_empty() {
            diags.push(invalid_spec(
                Some(&pol.id),
                None,
                None,
                span,
                format!("policy `{}` must target at least one cloud", pol.id),
                "Call `.clouds(\"aws\", \"azure\", \"gcp\")` on the policy.",
            ));
        }

        for scope in &pol.scopes {
            if !spec.org.scopes.contains_key(scope) {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    Some(scope),
                    span,
                    format!(
                        "policy `{}` references unknown scope `{scope}`",
                        pol.id
                    ),
                    "Declare the scope in `defineOrg({ scopes: ... })`.",
                ));
            }
        }

        for &cloud in &pol.clouds {
            if cloud == Cloud::Aws {
                targets_aws = true;
            }
            if pol.intent.is_none() && !pol.escape_hatches.contains_key(&cloud) {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    Some(cloud),
                    None,
                    span,
                    format!(
                        "policy `{}` targets cloud `{}` but defines neither `intent` nor an escape hatch for `{}`",
                        pol.id,
                        cloud.as_str(),
                        cloud.as_str()
                    ),
                    "Attach `.prevent(controls.*)` or `.escapeHatch(cloud, ...)`.",
                ));
            }
        }

        let mut seen_waivers = BTreeSet::new();
        for waiver in &pol.waivers {
            if !seen_waivers.insert(waiver.id.as_str()) {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    waiver.scope.as_deref(),
                    span,
                    format!("duplicate waiver id `{}` on policy `{}`", waiver.id, pol.id),
                    "Give each waiver on a policy a unique `id`.",
                ));
            }
            if waiver.scope.is_none() && waiver.principal.is_none() {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    None,
                    span,
                    format!(
                        "waiver `{}` on policy `{}` must specify `scope` or `principal`",
                        waiver.id, pol.id
                    ),
                    "Pass either a ScopeHandle or `{ principal }` to `.exempt(...)`.",
                ));
            }
            if let Some(w_scope) = &waiver.scope
                && !spec.org.scopes.contains_key(w_scope)
            {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    Some(w_scope),
                    span,
                    format!(
                        "waiver `{}` on policy `{}` references unknown scope `{w_scope}`",
                        waiver.id, pol.id
                    ),
                    "Declare the exempted scope in `org.scopes`.",
                ));
            }
            if let Err(msg) = UtcTimestamp::parse_rfc3339_utc(&waiver.expires_at) {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    waiver.scope.as_deref(),
                    span,
                    format!(
                        "waiver `{}` on policy `{}` has invalid `expiresAt`: {msg}",
                        waiver.id, pol.id
                    ),
                    "Format waiver `expiresAt` as RFC 3339 UTC (e.g., `2026-12-31T00:00:00Z`).",
                ));
            }
        }
    }

    if targets_aws && spec.org.break_glass.aws_principal_arns.is_empty() {
        diags.push(invalid_spec(
            None,
            Some(Cloud::Aws),
            None,
            None,
            "AWS policies require at least one break-glass principal ARN in `org.breakGlass.awsPrincipalArns`".to_owned(),
            "Configure `breakGlass: { awsPrincipalArns: [\"arn:aws:iam::*:role/OrgBreakGlass*\"] }` to prevent org lockout.",
        ));
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    match parsed_now {
        Some(ts) => Ok(ts),
        None => Err(diags),
    }
}

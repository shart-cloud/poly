//! Pass 1: Structural `PolicySpec` and `OrgGraph` validation.

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::{
    AzureTargetKind, Cloud, ControlIntent, Diagnostic, DiagnosticCode, DiagnosticSeverity,
    GcpTargetKind, OrgGraph, POLICY_SPEC_VERSION, PolicyDefinition, PolicySpec, SourceSpan,
};

use crate::regions;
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
            "Regenerate PolicySpec using the matching `@poly/dsl` version.",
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
                cursor = spec.org.scopes.get(curr).and_then(|n| n.parent.as_deref());
            }
        }
    }

    validate_org_targets(&spec.org, &mut diags);
    validate_break_glass(&spec.org, &mut diags);
    validate_normalized_policy_ids(spec, &mut diags);

    // Validate policies
    let mut seen_policy_ids = BTreeSet::new();
    let mut targets_aws = false;
    let mut aws_org_id_required_by: Option<&str> = None;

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
                    format!("policy `{}` references unknown scope `{scope}`", pol.id),
                    "Declare the scope in `defineOrg({ scopes: ... })`.",
                ));
            }
        }

        validate_scope_targets(&spec.org, pol, &mut diags);
        validate_intent_regions(pol, &mut diags);
        validate_v02_intents(&spec.org, pol, &mut diags);
        if aws_org_id_required_by.is_none() && requires_aws_org_id(pol) {
            aws_org_id_required_by = Some(pol.id.as_str());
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

    validate_aws_org_id(
        spec.org.aws_org_id.as_deref(),
        aws_org_id_required_by,
        &mut diags,
    );

    if !diags.is_empty() {
        return Err(diags);
    }

    match parsed_now {
        Some(ts) => Ok(ts),
        None => Err(diags),
    }
}

/// Every concrete cloud target ID must be non-empty and whitespace-free; GCP IDs must carry the
/// resource-name prefix matching their kind. Distinct Azure / GCP target IDs must not collide
/// after the identifier normalization the lowering backends apply to logical IDs and names.
fn validate_org_targets(org: &OrgGraph, diags: &mut Vec<Diagnostic>) {
    let mut azure_keys: BTreeMap<String, String> = BTreeMap::new();
    let mut gcp_keys: BTreeMap<String, String> = BTreeMap::new();
    for (scope, node) in &org.scopes {
        let ids = node
            .targets
            .aws
            .iter()
            .map(|t| (Cloud::Aws, t.id.as_str()))
            .chain(
                node.targets
                    .azure
                    .iter()
                    .map(|t| (Cloud::Azure, t.id.as_str())),
            )
            .chain(node.targets.gcp.iter().map(|t| (Cloud::Gcp, t.id.as_str())));
        for (cloud, id) in ids {
            if id.is_empty() || id.chars().any(char::is_whitespace) {
                diags.push(invalid_spec(
                    None,
                    Some(cloud),
                    Some(scope),
                    None,
                    format!(
                        "scope `{scope}` binds a `{}` target with an empty or whitespace-containing id `{id}`",
                        cloud.as_str()
                    ),
                    "Use the exact cloud target identifier (no empty values or whitespace).",
                ));
            }
        }
        for target in &node.targets.gcp {
            let prefix = match target.kind {
                GcpTargetKind::Organization => "organizations/",
                GcpTargetKind::Folder => "folders/",
                GcpTargetKind::Project => "projects/",
            };
            let suffix_ok = target
                .id
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
            if !suffix_ok {
                diags.push(invalid_spec(
                    None,
                    Some(Cloud::Gcp),
                    Some(scope),
                    None,
                    format!(
                        "scope `{scope}` binds GCP target `{}` whose id does not match its kind (expected `{prefix}<id>`)",
                        target.id
                    ),
                    "Use GCP resource names: `organizations/<id>`, `folders/<id>`, or `projects/<id>`.",
                ));
            }
            check_normalized_collision(
                &mut gcp_keys,
                snake_key(&target.id),
                &target.id,
                Cloud::Gcp,
                scope,
                diags,
            );
        }
        for target in &node.targets.azure {
            // Subscription IDs are bare GUID/ID strings; the emitters build the
            // `/subscriptions/<id>` ARM path themselves.
            if target.kind == AzureTargetKind::Subscription && target.id.contains('/') {
                diags.push(invalid_spec(
                    None,
                    Some(Cloud::Azure),
                    Some(scope),
                    None,
                    format!(
                        "scope `{scope}` binds Azure subscription target `{}`; subscription ids must be bare ids without `/` (not `/subscriptions/<id>`)",
                        target.id
                    ),
                    "Use the bare subscription id (e.g. `00000000-0000-0000-0000-000000000000`).",
                ));
            }
            // Lowering prefixes subscription keys with `sub_` so they never share logical ids
            // or resource names with a Management Group of the same id.
            let (key, label) = match target.kind {
                AzureTargetKind::ManagementGroup => (ident_key(&target.id), target.id.clone()),
                AzureTargetKind::Subscription => (
                    ident_key(&format!("sub_{}", target.id)),
                    format!("subscription:{}", target.id),
                ),
            };
            check_normalized_collision(&mut azure_keys, key, &label, Cloud::Azure, scope, diags);
        }
    }
}

fn check_normalized_collision(
    seen: &mut BTreeMap<String, String>,
    key: String,
    raw: &str,
    cloud: Cloud,
    scope: &str,
    diags: &mut Vec<Diagnostic>,
) {
    match seen.get(&key) {
        Some(prev) if *prev != raw => diags.push(invalid_spec(
            None,
            Some(cloud),
            Some(scope),
            None,
            format!(
                "`{}` target ids `{prev}` and `{raw}` both normalize to identifier `{key}`, which would collide in emitted logical ids and resource names",
                cloud.as_str()
            ),
            "Give each cloud target an id that stays distinct after lowercasing and collapsing non-alphanumerics to `_`.",
        )),
        Some(_) => {}
        None => {
            seen.insert(key, raw.to_owned());
        }
    }
}

/// A bare `*` break-glass ARN would exempt every principal from all SCP denies.
fn validate_break_glass(org: &OrgGraph, diags: &mut Vec<Diagnostic>) {
    for arn in &org.break_glass.aws_principal_arns {
        let trimmed = arn.trim();
        if trimmed.is_empty() || trimmed == "*" {
            diags.push(invalid_spec(
                None,
                Some(Cloud::Aws),
                None,
                None,
                format!(
                    "break-glass ARN `{arn}` is empty or a bare `*`; a bare `*` would exempt every principal from all SCP denies"
                ),
                "List concrete break-glass role ARNs (e.g., `arn:aws:iam::*:role/OrgBreakGlass*`).",
            ));
        }
    }
}

type Normalizer = fn(&str) -> String;

/// Distinct policy ids must stay distinct under every identifier normalization the backends use
/// (Azure `ident`, GCP `snake_case`, GCP custom-constraint `lowerCamelCase`).
fn validate_normalized_policy_ids(spec: &PolicySpec, diags: &mut Vec<Diagnostic>) {
    let normalizers: [(&str, Normalizer); 3] = [
        ("identifier", ident_key),
        ("snake_case identifier", snake_key),
        ("custom constraint name", lower_camel_key),
    ];
    for (label, normalize) in normalizers {
        let mut seen: BTreeMap<String, &str> = BTreeMap::new();
        for pol in &spec.policies {
            if pol.id.trim().is_empty() {
                continue; // reported separately
            }
            let key = normalize(&pol.id);
            match seen.get(&key) {
                Some(prev) if *prev != pol.id => diags.push(invalid_spec(
                    Some(&pol.id),
                    None,
                    None,
                    pol.source_span.as_ref(),
                    format!(
                        "policy ids `{prev}` and `{}` both normalize to {label} `{key}`, which would collide in emitted artifact names",
                        pol.id
                    ),
                    "Rename one policy so ids differ in more than case or punctuation.",
                )),
                Some(_) => {}
                None => {
                    seen.insert(key, pol.id.as_str());
                }
            }
        }
    }
}

/// Azure `ident`: lowercase ASCII alphanumerics, every other run collapsed to `_`.
fn ident_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// GCP `snake_case`: like [`ident_key`] but also splits camelCase boundaries.
fn snake_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut prev_lower_or_digit = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if ch.is_ascii_uppercase() && prev_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        } else {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            prev_lower_or_digit = false;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// GCP custom constraint `lowerCamelCase` (`deny-external-ip` -> `denyExternalIp`).
fn lower_camel_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut upper_next = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if out.is_empty() {
                if !ch.is_ascii_alphabetic() {
                    out.push('p');
                }
                out.push(ch.to_ascii_lowercase());
            } else if upper_next {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
            upper_next = false;
        } else {
            upper_next = true;
        }
    }
    out
}

/// Every `(scope, cloud)` a policy targets must bind at least one concrete cloud target;
/// otherwise the policy would silently attach nowhere on that cloud (ADR 0004).
fn validate_scope_targets(org: &OrgGraph, pol: &PolicyDefinition, diags: &mut Vec<Diagnostic>) {
    for scope in &pol.scopes {
        let Some(node) = org.scopes.get(scope) else {
            continue; // dangling scope already reported
        };
        for &cloud in &pol.clouds {
            let target_count = match cloud {
                Cloud::Aws => node.targets.aws.len(),
                Cloud::Azure => node.targets.azure.len(),
                Cloud::Gcp => node.targets.gcp.len(),
            };
            if target_count == 0 {
                diags.push(invalid_spec(
                    Some(&pol.id),
                    Some(cloud),
                    Some(scope),
                    pol.source_span.as_ref(),
                    format!(
                        "policy `{}` targets cloud `{}` in scope `{scope}`, but scope `{scope}` binds no `{}` targets",
                        pol.id,
                        cloud.as_str(),
                        cloud.as_str()
                    ),
                    "Add concrete cloud targets to the scope in `defineOrg({ scopes: ... })` or remove the cloud from `.clouds(...)`.",
                ));
            }
        }
    }
}

/// `restrict_regions` must list at least one region, and every region must be a known
/// canonical code in the cross-cloud region table (`regions.rs`).
fn validate_intent_regions(pol: &PolicyDefinition, diags: &mut Vec<Diagnostic>) {
    let Some(ControlIntent::RestrictRegions { regions: codes, .. }) = &pol.intent else {
        return;
    };
    let span = pol.source_span.as_ref();
    if codes.is_empty() {
        diags.push(invalid_spec(
            Some(&pol.id),
            None,
            None,
            span,
            format!("policy `{}` restrict_regions lists no regions", pol.id),
            "Pass at least one canonical region to `controls.restrictRegions({ regions: [...] })`.",
        ));
        return;
    }
    for code in codes {
        if let Err(msg) = regions::resolve_region(code) {
            diags.push(invalid_spec(
                Some(&pol.id),
                None,
                None,
                span,
                format!("policy `{}` restrict_regions: {msg}", pol.id),
                "Use canonical AWS-style region codes from the SPEC.md §4 region table (e.g., `us-east-1`).",
            ));
        }
    }
}

/// Structural validation for the v0.2 preventive controls.
fn validate_v02_intents(org: &OrgGraph, pol: &PolicyDefinition, diags: &mut Vec<Diagnostic>) {
    let Some(intent) = &pol.intent else {
        return;
    };
    let span = pol.source_span.as_ref();
    let mut fail = |cloud: Option<Cloud>, message: String, remediation: &str| {
        diags.push(invalid_spec(
            Some(&pol.id),
            cloud,
            None,
            span,
            message,
            remediation,
        ));
    };
    let id = pol.id.as_str();
    match intent {
        ControlIntent::RequireTlsInTransit {
            services,
            min_tls_version,
            ..
        } => {
            if services.is_empty() {
                fail(
                    None,
                    format!("policy `{id}` require_tls_in_transit lists no services"),
                    "Pass at least one service to `controls.requireTlsInTransit({ services: [...] })`.",
                );
            }
            if let Some(v) = min_tls_version
                && !matches!(v.as_str(), "1.2" | "1.3")
            {
                fail(
                    None,
                    format!(
                        "policy `{id}` require_tls_in_transit has unsupported `minTlsVersion` `{v}`"
                    ),
                    "Set `minTlsVersion` to `\"1.2\"` or `\"1.3\"` (or omit it).",
                );
            }
        }
        ControlIntent::BlockPublicNetwork { targets } => {
            if targets.is_empty() {
                fail(
                    None,
                    format!("policy `{id}` block_public_network lists no targets"),
                    "Pass at least one target to `controls.blockPublicNetwork({ targets: [...] })`.",
                );
            }
        }
        ControlIntent::RestrictStaticCredentials {
            block_root_usage,
            block_long_lived_keys,
            block_storage_shared_keys,
        } => {
            if !(*block_root_usage || *block_long_lived_keys || *block_storage_shared_keys) {
                fail(
                    None,
                    format!(
                        "policy `{id}` restrict_static_credentials disables every credential class and would enforce nothing"
                    ),
                    "Enable at least one of `blockRootUsage`, `blockLongLivedKeys`, or `blockStorageSharedKeys`.",
                );
            }
        }
        ControlIntent::RestrictServices {
            denied_services,
            allowed_services,
        } => match (denied_services.is_empty(), allowed_services.is_empty()) {
            (true, true) => fail(
                None,
                format!(
                    "policy `{id}` restrict_services lists neither `deniedServices` nor `allowedServices`"
                ),
                "Pass either `deniedServices` (deny-list) or `allowedServices` (allow-list) to `controls.restrictServices(...)`.",
            ),
            (false, false) => fail(
                None,
                format!(
                    "policy `{id}` restrict_services sets both `deniedServices` and `allowedServices`"
                ),
                "Use a deny-list or an allow-list, not both; split into two policies if needed.",
            ),
            _ => {
                if denied_services
                    .iter()
                    .chain(allowed_services)
                    .any(|svc| svc.trim().is_empty())
                {
                    fail(
                        None,
                        format!("policy `{id}` restrict_services contains an empty service name"),
                        "Remove empty strings from the service list.",
                    );
                }
            }
        },
        ControlIntent::EnforceDataPerimeter {
            allowed_org_ids,
            allowed_domains,
            ..
        } => {
            if intent_applies_to(pol, Cloud::Aws) {
                if allowed_org_ids.is_empty() && org.aws_org_id.is_none() {
                    fail(
                        Some(Cloud::Aws),
                        format!(
                            "policy `{id}` enforce_data_perimeter targets AWS but lists no `allowedOrgIds` and `org.awsOrgId` is unset"
                        ),
                        "Pass `allowedOrgIds: [\"o-...\"]` or set `awsOrgId` in `defineOrg({ ... })`.",
                    );
                }
                for org_id in allowed_org_ids {
                    if !is_valid_aws_org_id(org_id) {
                        fail(
                            Some(Cloud::Aws),
                            format!(
                                "policy `{id}` enforce_data_perimeter `allowedOrgIds` entry `{org_id}` is not a valid AWS Organizations ID"
                            ),
                            "Use AWS Organizations IDs (`o-` + 10-32 lowercase letters/digits, e.g., `o-a1b2c3d4e5`).",
                        );
                    }
                }
            }
            if intent_applies_to(pol, Cloud::Gcp) && allowed_domains.is_empty() {
                fail(
                    Some(Cloud::Gcp),
                    format!(
                        "policy `{id}` enforce_data_perimeter targets GCP but lists no `allowedDomains`"
                    ),
                    "Pass `allowedDomains: [\"C0xxxxxxx\"]` (Cloud Identity customer IDs for `iam.allowedPolicyMemberDomains`).",
                );
            }
        }
        ControlIntent::RequireImdsv2 {
            max_hop_limit: Some(limit),
        } if !(1..=64).contains(limit) => fail(
            None,
            format!(
                "policy `{id}` require_imdsv2 `maxHopLimit` {limit} is outside the AWS IMDSv2 hop limit range 1..=64"
            ),
            "Set `maxHopLimit` between 1 and 64 (1 for hosts, 2 for containers), or omit it.",
        ),
        ControlIntent::HardenComputeRuntime {
            block_default_vpc: false,
            block_public_snapshots: false,
            require_shielded_vm: false,
        } => fail(
            None,
            format!(
                "policy `{id}` harden_compute_runtime disables every hardening flag and would enforce nothing"
            ),
            "Enable at least one of `blockDefaultVpc`, `blockPublicSnapshots`, or `requireShieldedVm`.",
        ),
        ControlIntent::RestrictRegions { .. }
        | ControlIntent::BlockPublicStorage { .. }
        | ControlIntent::RequireTagsOnCreate { .. }
        | ControlIntent::RequireCmkEncryption { .. }
        | ControlIntent::ProtectAuditLogging { .. }
        | ControlIntent::ProtectKmsKeys { .. }
        | ControlIntent::RequireImdsv2 { .. }
        | ControlIntent::HardenComputeRuntime { .. } => {}
    }
}

/// The portable intent (not an escape hatch) is lowered for `cloud`.
fn intent_applies_to(pol: &PolicyDefinition, cloud: Cloud) -> bool {
    pol.clouds.contains(&cloud) && !pol.escape_hatches.contains_key(&cloud)
}

/// AWS lowering needs the Organizations ID for the org-perimeter RCP (`aws:PrincipalOrgID`)
/// and for OU-scoped waiver exclusions (`aws:PrincipalOrgPaths`).
fn requires_aws_org_id(pol: &PolicyDefinition) -> bool {
    if !pol.clouds.contains(&Cloud::Aws) {
        return false;
    }
    let intent_applies_to_aws = !pol.escape_hatches.contains_key(&Cloud::Aws);
    let needs_perimeter_rcp = intent_applies_to_aws
        && matches!(
            pol.intent,
            Some(ControlIntent::BlockPublicStorage {
                require_org_perimeter_rcp: true,
                ..
            })
        );
    let has_scope_waiver = pol.waivers.iter().any(|w| w.scope.is_some());
    needs_perimeter_rcp || has_scope_waiver
}

/// AWS Organizations IDs are `o-` followed by 10–32 lowercase letters or digits.
fn is_valid_aws_org_id(id: &str) -> bool {
    id.strip_prefix("o-").is_some_and(|rest| {
        (10..=32).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

fn validate_aws_org_id(
    aws_org_id: Option<&str>,
    required_by: Option<&str>,
    diags: &mut Vec<Diagnostic>,
) {
    match (aws_org_id, required_by) {
        (Some(id), _) if !is_valid_aws_org_id(id) => diags.push(invalid_spec(
            required_by,
            Some(Cloud::Aws),
            None,
            None,
            format!("`org.awsOrgId` `{id}` is not a valid AWS Organizations ID"),
            "Set `awsOrgId` to your AWS Organizations ID (`o-` + 10-32 lowercase letters/digits, e.g., `o-a1b2c3d4e5`).",
        )),
        (None, Some(policy_id)) => diags.push(invalid_spec(
            Some(policy_id),
            Some(Cloud::Aws),
            None,
            None,
            format!(
                "policy `{policy_id}` requires `org.awsOrgId` (AWS org-perimeter RCP or OU-scoped waiver), but none is set"
            ),
            "Pass `awsOrgId: \"o-...\"` to `defineOrg({ ... })` so AWS lowering can emit `aws:PrincipalOrgID` / `aws:PrincipalOrgPaths` conditions.",
        )),
        _ => {}
    }
}

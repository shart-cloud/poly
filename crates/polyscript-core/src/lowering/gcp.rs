//! GCP Managed Org Policy & Custom CEL lowering backend (ticket `10-gcp-lowering-and-cel`).
//!
//! Every approved `(policy, scope)` item lowers to zero or more **bindings**
//! `(parent_target, constraint_name, rule)` plus org-level `GcpCustomConstraint`s. Bindings that
//! land on the same `(parent_target, constraint_name)` are merged deterministically by the
//! **Managed Constraint Conflict Merger**:
//!
//! - list allowlists intersect (deny lists union); an empty intersection is
//!   `E_GCP_CONSTRAINT_CONFLICT`. `denyAll` absorbs deny lists and other `denyAll` bindings, but
//!   `denyAll` alongside any explicit allowlist is contradictory (`E_GCP_CONSTRAINT_CONFLICT`);
//! - boolean / custom constraints merge when their `enforce` values agree; `true` vs `false` is
//!   `E_GCP_CONSTRAINT_CONFLICT`. A time-bound waiver survives the merge only when every
//!   contributing binding is waived (earliest expiry wins), so an unwaived policy is never relaxed.
//!
//! **Hierarchy region guard:** after merging, `constraints/gcp.resourceLocations` allowlists are
//! resolved top-down through the `OrgGraph` (ancestors first). Each descendant allowlist is
//! intersected with the effective allowlist of its nearest enforcing ancestor scope, so a child
//! folder/project can never widen past its org/folder: narrowing is kept as-is, widening is clamped
//! to `child ∩ ancestor`, and a disjoint child is `E_GCP_CONSTRAINT_CONFLICT`. A deny-only child
//! inherits the ancestor allowlist (it would otherwise replace it, since `inheritFromParent` is off).
//!
//! Active scope waivers on boolean / custom constraints emit a conditional override on the waived
//! child target: `enforce: false` while `request.time < timestamp(expiresAt)`, then `enforce: true`.
//! GCP list constraints cannot express a time-bound exemption, so list waivers stay fail-closed
//! (the parent allowlist keeps applying).
//!
//! Emitted names are verified later by the Pass 6 live-schema gate (`E_SCHEMA_DRIFT`).

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{
    AuditTarget, Cloud, ControlIntent, Diagnostic, DiagnosticCode, DiagnosticSeverity,
    EncryptionScope, EscapeHatch, GcpActionType, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    GcpOrgPolicyRule, GcpTargetKind, PolicyDefinition, PublicNetworkTarget, StorageType,
    TlsService, Waiver,
};

use crate::capability::LoweringItem;
use crate::lowering::{ArtifactAttribution, CloudLoweringResult, LoweringContext};
use crate::regions::resolve_regions_for_cloud;
use crate::services::resolve_services_for_cloud;
use crate::time::UtcTimestamp;

const RESOURCE_LOCATIONS: &str = "constraints/gcp.resourceLocations";
const PUBLIC_ACCESS_PREVENTION: &str = "constraints/storage.publicAccessPrevention";
const VM_EXTERNAL_IP_ACCESS: &str = "constraints/compute.vmExternalIpAccess";
const SQL_RESTRICT_PUBLIC_IP: &str = "constraints/sql.restrictPublicIp";
const DISABLE_SA_KEY_CREATION: &str = "constraints/iam.disableServiceAccountKeyCreation";
const RESTRICT_SERVICE_USAGE: &str = "constraints/gcp.restrictServiceUsage";
const ALLOWED_POLICY_MEMBER_DOMAINS: &str = "constraints/iam.allowedPolicyMemberDomains";
const METHODS_CREATE_UPDATE: &[&str] = &["CREATE", "UPDATE"];
const METHODS_UPDATE_DELETE: &[&str] = &["UPDATE", "DELETE"];
/// GCP limits custom constraint IDs (`custom.<id>`) to 70 characters in total.
const CUSTOM_CONSTRAINT_NAME_MAX: usize = 70;

/// Fixed Custom Org Policy template for a portable intent.
#[derive(Debug)]
struct CustomTemplate {
    short_name: &'static str,
    display_name: &'static str,
    description: &'static str,
    resource_type: &'static str,
    method_types: &'static [&'static str],
    condition_cel: &'static str,
}

const CMK_STORAGE_BUCKET: CustomTemplate = CustomTemplate {
    short_name: "custom.requireCmkStorageBucket",
    display_name: "Require CMEK on Cloud Storage Buckets",
    description: "Deny creating or updating Cloud Storage buckets without a default Cloud KMS key.",
    resource_type: "storage.googleapis.com/Bucket",
    method_types: METHODS_CREATE_UPDATE,
    condition_cel: "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == ''",
};

const CMK_SQL_INSTANCE: CustomTemplate = CustomTemplate {
    short_name: "custom.requireCmkSqlInstance",
    display_name: "Require CMEK on Cloud SQL Instances",
    description: "Deny creating or updating Cloud SQL instances without a disk encryption Cloud KMS key.",
    resource_type: "sqladmin.googleapis.com/Instance",
    method_types: METHODS_CREATE_UPDATE,
    condition_cel: "!has(resource.diskEncryptionConfiguration.kmsKeyName) || resource.diskEncryptionConfiguration.kmsKeyName == ''",
};

const PROTECT_AUDIT_LOG_SINK: CustomTemplate = CustomTemplate {
    short_name: "custom.protectAuditLogSink",
    display_name: "Protect Organization Audit Log Sinks",
    description: "Deny disabling Cloud Logging sinks or deleting/mutating org-audit-* log sinks.",
    resource_type: "logging.googleapis.com/LogSink",
    method_types: METHODS_UPDATE_DELETE,
    condition_cel: "resource.disabled == true || resource.name.startsWith('org-audit-')",
};

const REQUIRE_SSL_CLOUD_SQL: CustomTemplate = CustomTemplate {
    short_name: "custom.requireSslCloudSql",
    display_name: "Require SSL/TLS on Cloud SQL Instances",
    description: "Deny creating or updating Cloud SQL instances without settings.ipConfiguration.requireSsl enabled.",
    resource_type: "sqladmin.googleapis.com/Instance",
    method_types: METHODS_CREATE_UPDATE,
    condition_cel: "!has(resource.settings.ipConfiguration.requireSsl) || resource.settings.ipConfiguration.requireSsl == false",
};

/// Semantic rule contributed by one policy to one `(target, constraint)` binding.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RuleSpec {
    List {
        allowed: BTreeSet<String>,
        denied: BTreeSet<String>,
        /// Deny every value (`denyAll: true`). Never combined with explicit values: GCP rejects
        /// `values` alongside `denyAll`, so a `deny_all` rule keeps `allowed`/`denied` empty.
        deny_all: bool,
    },
    Boolean {
        enforce: bool,
        /// RFC 3339 expiry of an active waiver relaxing this binding (only when `enforce`).
        waiver_expires_at: Option<String>,
    },
}

/// One policy's contribution to a `(target, constraint)` binding.
#[derive(Clone, Debug)]
struct Contribution {
    policy_id: String,
    scope: String,
    rule: RuleSpec,
}

/// A custom constraint plus the binding that enforces it, before target resolution.
#[derive(Debug, Default)]
struct PolicyLowering {
    custom_constraints: Vec<GcpCustomConstraint>,
    bindings: Vec<(String, RuleSpec)>,
}

type BindingKey = (String, String);

/// Mutable accumulator shared across all items.
#[derive(Debug, Default)]
struct Accumulator {
    custom_by_name: BTreeMap<String, GcpCustomConstraint>,
    contributions: BTreeMap<BindingKey, Vec<Contribution>>,
    attribution: ArtifactAttribution,
    diagnostics: Vec<Diagnostic>,
}

/// Lower approved GCP items into merged Org Policies and validated Custom Org Policy CEL constraints.
pub fn lower_gcp(
    ctx: &LoweringContext<'_>,
    items: &[&LoweringItem],
) -> CloudLoweringResult<GcpBundle> {
    let mut acc = Accumulator::default();

    for item in items {
        assert!(
            item.cloud == Cloud::Gcp,
            "GCP backend only receives GCP lowering items"
        );
        let Some(pol) = ctx.spec.policies.iter().find(|p| p.id == item.policy_id) else {
            acc.diagnostics.push(invalid_spec(
                &item.policy_id,
                Some(&item.scope),
                format!(
                    "lowering item references unknown policy `{}`",
                    item.policy_id
                ),
            ));
            continue;
        };
        lower_item(ctx, pol, item, &mut acc);
    }

    let org_policies = merge_contributions(ctx, &acc.contributions, &mut acc.diagnostics);
    let custom_constraints = sorted_custom_constraints(acc.custom_by_name);

    let bundle = GcpBundle {
        custom_constraints,
        org_policies,
    };
    assert_bundle_invariants(&bundle);

    CloudLoweringResult {
        bundle,
        attribution: acc.attribution,
        diagnostics: acc.diagnostics,
    }
}

fn lower_item(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    item: &LoweringItem,
    acc: &mut Accumulator,
) {
    let targets = gcp_targets(ctx, &item.scope);
    if targets.is_empty() {
        acc.diagnostics.push(invalid_spec(
            &pol.id,
            Some(&item.scope),
            format!(
                "policy `{}` targets GCP on scope `{}`, which binds no GCP targets",
                pol.id, item.scope
            ),
        ));
        return;
    }
    let lowering = match lower_policy(ctx, pol, &item.scope) {
        Ok(lowering) => lowering,
        Err(diag) => {
            acc.diagnostics.push(*diag);
            return;
        }
    };

    let attr_key = (pol.id.clone(), item.scope.clone());
    let mut attributed: Vec<String> = Vec::new();

    for cc in lowering.custom_constraints {
        let logical_id = acc
            .custom_by_name
            .entry(cc.name.clone())
            .or_insert(cc)
            .logical_id
            .clone();
        push_unique(&mut attributed, logical_id);
    }

    let waivers = ctx
        .active_waivers
        .get(&pol.id)
        .map_or(&[][..], Vec::as_slice);
    for (constraint, rule) in &lowering.bindings {
        let own_rule = apply_waiver(rule, waiver_expiry_for_scope(waivers, &item.scope));
        for target in &targets {
            add_contribution(
                acc,
                target,
                constraint,
                &pol.id,
                &item.scope,
                own_rule.clone(),
            );
            push_unique(&mut attributed, org_policy_logical_id(target, constraint));
        }
        lower_child_waivers(
            ctx,
            pol,
            item,
            constraint,
            rule,
            waivers,
            acc,
            &mut attributed,
        );
    }

    assert!(
        !attributed.is_empty(),
        "every lowered GCP (policy, scope) is attributed at least one artifact"
    );
    acc.attribution
        .entry(attr_key)
        .or_default()
        .extend(attributed);
}

/// Emit conditional overrides on GCP targets of waived descendant scopes.
#[allow(clippy::too_many_arguments)]
fn lower_child_waivers(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    item: &LoweringItem,
    constraint: &str,
    rule: &RuleSpec,
    waivers: &[Waiver],
    acc: &mut Accumulator,
    attributed: &mut Vec<String>,
) {
    let waived_scopes: BTreeSet<&str> = waivers
        .iter()
        .filter_map(|w| w.scope.as_deref())
        .filter(|s| *s != item.scope && is_descendant_of(ctx, s, &item.scope))
        .collect();
    for waived_scope in waived_scopes {
        let expiry = waiver_expiry_for_scope(waivers, waived_scope);
        let override_rule = apply_waiver(rule, expiry);
        if override_rule == *rule {
            // List constraints cannot express a time-bound exemption: stay fail-closed.
            continue;
        }
        for target in gcp_targets(ctx, waived_scope) {
            add_contribution(
                acc,
                &target,
                constraint,
                &pol.id,
                &item.scope,
                override_rule.clone(),
            );
            push_unique(attributed, org_policy_logical_id(&target, constraint));
        }
    }
}

fn add_contribution(
    acc: &mut Accumulator,
    target: &str,
    constraint: &str,
    policy_id: &str,
    scope: &str,
    rule: RuleSpec,
) {
    acc.contributions
        .entry((target.to_owned(), constraint.to_owned()))
        .or_default()
        .push(Contribution {
            policy_id: policy_id.to_owned(),
            scope: scope.to_owned(),
            rule,
        });
}

// ---------------------------------------------------------------------------
// Policy semantics -> custom constraints + constraint bindings
// ---------------------------------------------------------------------------

fn lower_policy(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    scope: &str,
) -> Result<PolicyLowering, Box<Diagnostic>> {
    if let Some(hatch) = pol.escape_hatches.get(&Cloud::Gcp) {
        return lower_escape_hatch(ctx, pol, scope, hatch);
    }
    let Some(intent) = &pol.intent else {
        return Err(unsupported(
            &pol.id,
            "policy defines neither a portable intent nor a GCP escape hatch",
        ));
    };
    match intent {
        ControlIntent::RestrictRegions { regions, .. } => {
            let allowed = resolve_regions_for_cloud(regions, Cloud::Gcp)
                .map_err(|msg| invalid_spec_err(&pol.id, Some(scope), msg))?;
            Ok(binding_only(
                RESOURCE_LOCATIONS,
                RuleSpec::List {
                    allowed: allowed.into_iter().collect(),
                    denied: BTreeSet::new(),
                    deny_all: false,
                },
            ))
        }
        ControlIntent::BlockPublicStorage { storage_types, .. } => {
            if !storage_types.contains(&StorageType::Object) {
                return Err(unsupported(
                    &pol.id,
                    "GCP public-access prevention covers object storage only; no requested storage type is enforceable",
                ));
            }
            Ok(binding_only(PUBLIC_ACCESS_PREVENTION, enforced()))
        }
        ControlIntent::RequireTagsOnCreate { .. } => Err(unsupported(
            &pol.id,
            "GCP Organization Policy has no preventive mandatory-label constraint; use a `gcp_cel` escape hatch",
        )),
        ControlIntent::RequireCmkEncryption { scopes, .. } => {
            let templates: Vec<&CustomTemplate> = cmk_templates(scopes);
            if templates.is_empty() {
                return Err(unsupported(
                    &pol.id,
                    "no requested encryption scope has a GCP Custom Org Policy CMEK template (supported: object_storage, database)",
                ));
            }
            lower_templates(ctx, pol, scope, &templates)
        }
        ControlIntent::ProtectAuditLogging { targets } => {
            if !targets.contains(&AuditTarget::AuditLogSink) {
                return Err(unsupported(
                    &pol.id,
                    "GCP enforcement of `protect_audit_logging` requires the `audit_log_sink` target",
                ));
            }
            lower_templates(ctx, pol, scope, &[&PROTECT_AUDIT_LOG_SINK])
        }
        ControlIntent::RequireTlsInTransit { services, .. } => {
            if !services.contains(&TlsService::Database) {
                return Err(unsupported(
                    &pol.id,
                    "GCP enforces TLS in transit preventively only for Cloud SQL (`database`); no requested service is enforceable",
                ));
            }
            lower_templates(ctx, pol, scope, &[&REQUIRE_SSL_CLOUD_SQL])
        }
        ControlIntent::BlockPublicNetwork { targets } => lower_block_public_network(pol, targets),
        ControlIntent::RestrictStaticCredentials {
            block_long_lived_keys,
            ..
        } => {
            if !*block_long_lived_keys {
                return Err(unsupported(
                    &pol.id,
                    "GCP enforces `restrict_static_credentials` only via `blockLongLivedKeys` (iam.disableServiceAccountKeyCreation); GCP has no root user or storage shared-key constraint",
                ));
            }
            Ok(binding_only(DISABLE_SA_KEY_CREATION, enforced()))
        }
        ControlIntent::RestrictServices {
            denied_services,
            allowed_services,
        } => lower_restrict_services(pol, scope, denied_services, allowed_services),
        ControlIntent::EnforceDataPerimeter {
            allowed_domains, ..
        } => {
            let allowed: BTreeSet<String> = allowed_domains
                .iter()
                .map(|d| d.trim())
                .filter(|d| !d.is_empty())
                .map(str::to_owned)
                .collect();
            if allowed.is_empty() {
                return Err(invalid_spec_err(
                    &pol.id,
                    Some(scope),
                    "`enforce_data_perimeter` on GCP requires at least one `allowedDomains` Cloud Identity customer ID (`C0…`)".to_owned(),
                ));
            }
            Ok(binding_only(
                ALLOWED_POLICY_MEMBER_DOMAINS,
                RuleSpec::List {
                    allowed,
                    denied: BTreeSet::new(),
                    deny_all: false,
                },
            ))
        }
    }
}

fn lower_block_public_network(
    pol: &PolicyDefinition,
    targets: &[PublicNetworkTarget],
) -> Result<PolicyLowering, Box<Diagnostic>> {
    let mut out = PolicyLowering::default();
    if targets.contains(&PublicNetworkTarget::ComputeVm) {
        out.bindings.push((
            VM_EXTERNAL_IP_ACCESS.to_owned(),
            RuleSpec::List {
                allowed: BTreeSet::new(),
                denied: BTreeSet::new(),
                deny_all: true,
            },
        ));
    }
    if targets.contains(&PublicNetworkTarget::Database) {
        out.bindings
            .push((SQL_RESTRICT_PUBLIC_IP.to_owned(), enforced()));
    }
    if out.bindings.is_empty() {
        return Err(unsupported(
            &pol.id,
            "GCP blocks public network endpoints only for `compute_vm` (compute.vmExternalIpAccess) and `database` (sql.restrictPublicIp); no requested target is enforceable",
        ));
    }
    Ok(out)
}

fn lower_restrict_services(
    pol: &PolicyDefinition,
    scope: &str,
    denied_services: &[String],
    allowed_services: &[String],
) -> Result<PolicyLowering, Box<Diagnostic>> {
    let (entries, is_allowlist) = match (denied_services.is_empty(), allowed_services.is_empty()) {
        (false, true) => (denied_services, false),
        (true, false) => (allowed_services, true),
        _ => {
            return Err(invalid_spec_err(
                &pol.id,
                Some(scope),
                "`restrict_services` requires exactly one of `deniedServices` / `allowedServices`"
                    .to_owned(),
            ));
        }
    };
    let resolved: BTreeSet<String> = resolve_services_for_cloud(entries, Cloud::Gcp)
        .into_iter()
        .collect();
    if resolved.is_empty() {
        return Err(invalid_spec_err(
            &pol.id,
            Some(scope),
            format!(
                "`restrict_services` resolves no GCP API services from [{}]; use canonical slugs or `*.googleapis.com` names",
                entries.join(", ")
            ),
        ));
    }
    let rule = if is_allowlist {
        RuleSpec::List {
            allowed: resolved,
            denied: BTreeSet::new(),
            deny_all: false,
        }
    } else {
        RuleSpec::List {
            allowed: BTreeSet::new(),
            denied: resolved,
            deny_all: false,
        }
    };
    Ok(binding_only(RESTRICT_SERVICE_USAGE, rule))
}

fn cmk_templates(scopes: &[EncryptionScope]) -> Vec<&'static CustomTemplate> {
    let mut out = Vec::new();
    if scopes.contains(&EncryptionScope::ObjectStorage) {
        out.push(&CMK_STORAGE_BUCKET);
    }
    if scopes.contains(&EncryptionScope::Database) {
        out.push(&CMK_SQL_INSTANCE);
    }
    out
}

fn lower_templates(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    scope: &str,
    templates: &[&CustomTemplate],
) -> Result<PolicyLowering, Box<Diagnostic>> {
    let parent_org = resolve_parent_org(ctx, &pol.id, scope)?;
    let base_id = format!("gcp_cc_{}", snake_case(&pol.id));
    let mut out = PolicyLowering::default();
    for template in templates {
        let logical_id = if templates.len() == 1 {
            base_id.clone()
        } else {
            let suffix = template.short_name.trim_start_matches("custom.");
            format!("{base_id}_{}", snake_case(suffix))
        };
        out.custom_constraints.push(GcpCustomConstraint {
            logical_id,
            name: format!("{parent_org}/customConstraints/{}", template.short_name),
            parent_org: parent_org.clone(),
            display_name: template.display_name.to_owned(),
            description: template.description.to_owned(),
            resource_types: vec![template.resource_type.to_owned()],
            method_types: template
                .method_types
                .iter()
                .map(|m| (*m).to_owned())
                .collect(),
            condition_cel: template.condition_cel.to_owned(),
            action_type: GcpActionType::Deny,
            source_policy_id: pol.id.clone(),
        });
        out.bindings
            .push((template.short_name.to_owned(), enforced()));
    }
    Ok(out)
}

fn lower_escape_hatch(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    scope: &str,
    hatch: &EscapeHatch,
) -> Result<PolicyLowering, Box<Diagnostic>> {
    match hatch {
        EscapeHatch::GcpOrgPolicy {
            constraint,
            enforce,
            allowed_values,
            denied_values,
        } => {
            if constraint.trim().is_empty() {
                return Err(invalid_spec_err(
                    &pol.id,
                    Some(scope),
                    "GCP org policy escape hatch has an empty `constraint`".to_owned(),
                ));
            }
            let rule = if allowed_values.is_empty() && denied_values.is_empty() {
                RuleSpec::Boolean {
                    enforce: enforce.unwrap_or(true),
                    waiver_expires_at: None,
                }
            } else {
                RuleSpec::List {
                    allowed: allowed_values.iter().cloned().collect(),
                    denied: denied_values.iter().cloned().collect(),
                    deny_all: false,
                }
            };
            Ok(binding_only(constraint, rule))
        }
        EscapeHatch::GcpCel {
            resource_types,
            method_types,
            condition_cel,
            action_type,
        } => lower_cel_hatch(
            ctx,
            pol,
            scope,
            resource_types,
            method_types,
            condition_cel,
            *action_type,
        ),
        EscapeHatch::AwsScp { .. }
        | EscapeHatch::AwsRcp { .. }
        | EscapeHatch::AzurePolicy { .. } => Err(invalid_spec_err(
            &pol.id,
            Some(scope),
            "GCP escape hatch must be `gcp_org_policy` or `gcp_cel`".to_owned(),
        )),
    }
}

fn lower_cel_hatch(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    scope: &str,
    resource_types: &[String],
    method_types: &[String],
    condition_cel: &str,
    action_type: GcpActionType,
) -> Result<PolicyLowering, Box<Diagnostic>> {
    if resource_types.is_empty() || method_types.is_empty() {
        return Err(invalid_spec_err(
            &pol.id,
            Some(scope),
            "`gcp_cel` escape hatch requires at least one resource type and one method type"
                .to_owned(),
        ));
    }
    let short_name = format!("custom.{}", lower_camel_case(&pol.id));
    if short_name.len() > CUSTOM_CONSTRAINT_NAME_MAX {
        return Err(invalid_spec_err(
            &pol.id,
            Some(scope),
            format!(
                "derived GCP custom constraint name `{short_name}` exceeds {CUSTOM_CONSTRAINT_NAME_MAX} characters; shorten the policy id"
            ),
        ));
    }
    let parent_org = resolve_parent_org(ctx, &pol.id, scope)?;
    let description = if pol.description.is_empty() {
        format!("Polyscript custom constraint for policy `{}`.", pol.id)
    } else {
        pol.description.clone()
    };
    let cc = GcpCustomConstraint {
        logical_id: format!("gcp_cc_{}", snake_case(&pol.id)),
        name: format!("{parent_org}/customConstraints/{short_name}"),
        parent_org,
        display_name: format!("Polyscript {}", pol.id),
        description,
        resource_types: resource_types.to_vec(),
        method_types: method_types.to_vec(),
        condition_cel: condition_cel.to_owned(),
        action_type,
        source_policy_id: pol.id.clone(),
    };
    Ok(PolicyLowering {
        custom_constraints: vec![cc],
        bindings: vec![(short_name, enforced())],
    })
}

fn binding_only(constraint: &str, rule: RuleSpec) -> PolicyLowering {
    PolicyLowering {
        custom_constraints: Vec::new(),
        bindings: vec![(constraint.to_owned(), rule)],
    }
}

const fn enforced() -> RuleSpec {
    RuleSpec::Boolean {
        enforce: true,
        waiver_expires_at: None,
    }
}

// ---------------------------------------------------------------------------
// OrgGraph helpers
// ---------------------------------------------------------------------------

fn gcp_targets(ctx: &LoweringContext<'_>, scope: &str) -> Vec<String> {
    ctx.spec
        .org
        .scopes
        .get(scope)
        .map(|node| node.targets.gcp.iter().map(|t| t.id.clone()).collect())
        .unwrap_or_default()
}

/// Walk `scope` and its ancestors for the GCP organization owning Custom Org Policy constraints.
fn resolve_parent_org(
    ctx: &LoweringContext<'_>,
    policy_id: &str,
    scope: &str,
) -> Result<String, Box<Diagnostic>> {
    let scopes = &ctx.spec.org.scopes;
    let mut current = Some(scope);
    for _ in 0..=scopes.len() {
        let Some(name) = current else { break };
        let Some(node) = scopes.get(name) else { break };
        if let Some(org) = node
            .targets
            .gcp
            .iter()
            .find(|t| t.kind == GcpTargetKind::Organization)
        {
            assert!(
                !org.id.is_empty(),
                "resolved GCP organization id is non-empty"
            );
            return Ok(org.id.clone());
        }
        current = node.parent.as_deref();
    }
    // Fall back to the unique organization declared anywhere in the OrgGraph.
    let orgs: BTreeSet<&str> = scopes
        .values()
        .flat_map(|n| n.targets.gcp.iter())
        .filter(|t| t.kind == GcpTargetKind::Organization)
        .map(|t| t.id.as_str())
        .collect();
    match orgs.into_iter().collect::<Vec<_>>().as_slice() {
        [only] => Ok((*only).to_owned()),
        _ => Err(invalid_spec_err(
            policy_id,
            Some(scope),
            format!(
                "cannot resolve a unique GCP organization (`organizations/<id>`) for Custom Org Policy constraints on scope `{scope}`"
            ),
        )),
    }
}

/// True when `candidate` is a strict or non-strict descendant of `ancestor` in the OrgGraph.
fn is_descendant_of(ctx: &LoweringContext<'_>, candidate: &str, ancestor: &str) -> bool {
    let scopes = &ctx.spec.org.scopes;
    let mut current = Some(candidate);
    for _ in 0..=scopes.len() {
        let Some(name) = current else { return false };
        if name == ancestor {
            return true;
        }
        current = scopes.get(name).and_then(|n| n.parent.as_deref());
    }
    false
}

/// Latest expiry among active waivers naming `scope` (any active waiver relaxes the scope).
fn waiver_expiry_for_scope(waivers: &[Waiver], scope: &str) -> Option<String> {
    waivers
        .iter()
        .filter(|w| w.scope.as_deref() == Some(scope))
        .max_by_key(|w| expiry_key(&w.expires_at))
        .map(|w| w.expires_at.clone())
}

/// Order key for RFC 3339 expiries (Pass 2 only activates waivers with parseable timestamps).
fn expiry_key(expires_at: &str) -> Option<UtcTimestamp> {
    UtcTimestamp::parse_rfc3339_utc(expires_at).ok()
}

fn apply_waiver(rule: &RuleSpec, expiry: Option<String>) -> RuleSpec {
    match (rule, expiry) {
        (RuleSpec::Boolean { enforce: true, .. }, Some(expires_at)) => RuleSpec::Boolean {
            enforce: true,
            waiver_expires_at: Some(expires_at),
        },
        _ => rule.clone(),
    }
}

// ---------------------------------------------------------------------------
// Managed Constraint Conflict Merger
// ---------------------------------------------------------------------------

/// A successfully merged `(target, constraint)` binding and its (sorted) contributions.
#[derive(Debug)]
struct MergedBinding {
    rule: RuleSpec,
    contribs: Vec<Contribution>,
}

fn merge_contributions(
    ctx: &LoweringContext<'_>,
    contributions: &BTreeMap<BindingKey, Vec<Contribution>>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<GcpOrgPolicy> {
    let mut merged: BTreeMap<BindingKey, MergedBinding> = BTreeMap::new();
    for (key, contribs) in contributions {
        assert!(
            !contribs.is_empty(),
            "every GCP binding has at least one contribution"
        );
        let mut sorted = contribs.clone();
        sorted.sort_by(|a, b| a.policy_id.cmp(&b.policy_id).then(a.scope.cmp(&b.scope)));
        match merge_rules(&sorted) {
            Ok(rule) => {
                merged.insert(
                    key.clone(),
                    MergedBinding {
                        rule,
                        contribs: sorted,
                    },
                );
            }
            Err(detail) => diagnostics.push(conflict(&key.0, &key.1, &sorted, &detail)),
        }
    }

    clamp_resource_locations_to_ancestors(ctx, &mut merged, diagnostics);

    let mut out: Vec<GcpOrgPolicy> = merged
        .into_iter()
        .map(|((target, constraint), binding)| {
            let source_policy_ids: Vec<String> = binding
                .contribs
                .iter()
                .map(|c| c.policy_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            GcpOrgPolicy {
                logical_id: org_policy_logical_id(&target, &constraint),
                parent_target: target,
                constraint_name: constraint,
                inherit_from_parent: false,
                reset: false,
                rules: render_rules(&binding.rule),
                source_policy_ids,
            }
        })
        .collect();
    out.sort_by(|a, b| a.logical_id.cmp(&b.logical_id));
    out
}

// ---------------------------------------------------------------------------
// Hierarchy region guard (`constraints/gcp.resourceLocations`)
// ---------------------------------------------------------------------------

/// Effective `resourceLocations` allowlist enforced at one OrgGraph scope.
#[derive(Debug)]
struct ScopeAllowlist {
    allowed: BTreeSet<String>,
    policy_ids: BTreeSet<String>,
}

/// Outcome of clamping one descendant binding against its nearest enforcing ancestor.
enum Clamp {
    Keep,
    Conflict(Box<Diagnostic>),
}

/// Resolve scopes ancestors-first and clamp every descendant `resourceLocations` allowlist to the
/// effective allowlist of its nearest enforcing ancestor (transitively, since ancestors are
/// resolved first). Disjoint descendants fail closed and their binding is dropped.
fn clamp_resource_locations_to_ancestors(
    ctx: &LoweringContext<'_>,
    merged: &mut BTreeMap<BindingKey, MergedBinding>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let scopes = &ctx.spec.org.scopes;
    let mut ordered: Vec<(usize, &str)> = scopes
        .keys()
        .map(|name| (scope_depth(ctx, name), name.as_str()))
        .collect();
    ordered.sort_unstable();

    let mut effective: BTreeMap<&str, ScopeAllowlist> = BTreeMap::new();
    for (_, scope) in ordered {
        let ancestor = nearest_enforcing_ancestor(ctx, scope, &effective);
        let mut scope_allowed: Option<ScopeAllowlist> = None;
        for target in gcp_targets(ctx, scope) {
            let key: BindingKey = (target, RESOURCE_LOCATIONS.to_owned());
            let Some(binding) = merged.get_mut(&key) else {
                continue;
            };
            let outcome = match ancestor {
                Some((anc_scope, anc)) => clamp_binding(scope, &key.0, binding, anc_scope, anc),
                None => Clamp::Keep,
            };
            match outcome {
                Clamp::Conflict(diag) => {
                    diagnostics.push(*diag);
                    merged.remove(&key);
                }
                Clamp::Keep => {
                    if let RuleSpec::List { allowed, .. } = &binding.rule
                        && !allowed.is_empty()
                    {
                        let entry = scope_allowed.get_or_insert_with(|| ScopeAllowlist {
                            allowed: allowed.clone(),
                            policy_ids: BTreeSet::new(),
                        });
                        entry.allowed = entry.allowed.intersection(allowed).cloned().collect();
                        entry
                            .policy_ids
                            .extend(binding.contribs.iter().map(|c| c.policy_id.clone()));
                    }
                }
            }
        }
        if let Some(allowlist) = scope_allowed
            && !allowlist.allowed.is_empty()
        {
            effective.insert(scope, allowlist);
        }
    }
}

/// Intersect one descendant binding with its ancestor's effective allowlist in place.
fn clamp_binding(
    scope: &str,
    target: &str,
    binding: &mut MergedBinding,
    anc_scope: &str,
    anc: &ScopeAllowlist,
) -> Clamp {
    assert!(
        !anc.allowed.is_empty(),
        "only scopes with a non-empty effective allowlist clamp descendants"
    );
    let RuleSpec::List { allowed, .. } = &mut binding.rule else {
        return Clamp::Keep;
    };
    let clamped: BTreeSet<String> = if allowed.is_empty() {
        // Deny-only child: keep the ancestor allowlist instead of silently replacing it.
        anc.allowed.clone()
    } else {
        allowed.intersection(&anc.allowed).cloned().collect()
    };
    if clamped.is_empty() {
        return Clamp::Conflict(Box::new(hierarchy_conflict(
            scope,
            target,
            &binding.contribs,
            allowed,
            anc_scope,
            anc,
        )));
    }
    assert!(
        clamped.is_subset(&anc.allowed),
        "a clamped descendant allowlist never widens past its ancestor"
    );
    *allowed = clamped;
    Clamp::Keep
}

/// Nearest strict ancestor of `scope` that already resolved a non-empty effective allowlist.
fn nearest_enforcing_ancestor<'a>(
    ctx: &'a LoweringContext<'_>,
    scope: &str,
    effective: &'a BTreeMap<&str, ScopeAllowlist>,
) -> Option<(&'a str, &'a ScopeAllowlist)> {
    let scopes = &ctx.spec.org.scopes;
    let mut current = scopes.get(scope).and_then(|n| n.parent.as_deref());
    for _ in 0..=scopes.len() {
        let name = current?;
        if let Some(allowlist) = effective.get(name) {
            return Some((name, allowlist));
        }
        current = scopes.get(name).and_then(|n| n.parent.as_deref());
    }
    None
}

/// Number of ancestors above `scope` (bounded by the scope count, so cycles cannot loop).
fn scope_depth(ctx: &LoweringContext<'_>, scope: &str) -> usize {
    let scopes = &ctx.spec.org.scopes;
    let mut depth = 0;
    let mut current = scopes.get(scope).and_then(|n| n.parent.as_deref());
    while let Some(name) = current {
        if depth >= scopes.len() {
            break;
        }
        depth += 1;
        current = scopes.get(name).and_then(|n| n.parent.as_deref());
    }
    depth
}

fn merge_rules(contribs: &[Contribution]) -> Result<RuleSpec, String> {
    let mut merged = contribs[0].rule.clone();
    for next in &contribs[1..] {
        merged = merge_pair(merged, &next.rule)?;
    }
    if let RuleSpec::List { allowed, .. } = &merged {
        let any_allowlist = contribs
            .iter()
            .any(|c| matches!(&c.rule, RuleSpec::List { allowed, .. } if !allowed.is_empty()));
        if any_allowlist && allowed.is_empty() {
            return Err("allowedValues intersection is empty".to_owned());
        }
    }
    Ok(merged)
}

fn merge_pair(left: RuleSpec, right: &RuleSpec) -> Result<RuleSpec, String> {
    match (left, right) {
        (
            RuleSpec::List {
                allowed: la,
                denied: ld,
                deny_all: lda,
            },
            RuleSpec::List {
                allowed: ra,
                denied: rd,
                deny_all: rda,
            },
        ) => {
            if lda || *rda {
                // `denyAll` subsumes deny lists, but an explicit allowlist contradicts it.
                if let Some(allowlist) = [&la, ra].into_iter().find(|a| !a.is_empty()) {
                    return Err(format!(
                        "`denyAll` contradicts allowedValues [{}]",
                        allowlist.iter().cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
                return Ok(RuleSpec::List {
                    allowed: BTreeSet::new(),
                    denied: BTreeSet::new(),
                    deny_all: true,
                });
            }
            let allowed = match (la.is_empty(), ra.is_empty()) {
                (true, _) => ra.clone(),
                (_, true) => la,
                (false, false) => la.intersection(ra).cloned().collect(),
            };
            let denied = ld.union(rd).cloned().collect();
            Ok(RuleSpec::List {
                allowed,
                denied,
                deny_all: false,
            })
        }
        (
            RuleSpec::Boolean {
                enforce: le,
                waiver_expires_at: lw,
            },
            RuleSpec::Boolean {
                enforce: re,
                waiver_expires_at: rw,
            },
        ) => {
            if le != *re {
                return Err(format!(
                    "contradictory boolean enforcement (`enforce: {le}` vs `enforce: {re}`)"
                ));
            }
            // A waiver survives only if every contribution is waived; the earliest expiry wins.
            let waiver_expires_at = match (lw, rw) {
                (Some(l), Some(r)) => Some(if expiry_key(&l) <= expiry_key(r) {
                    l
                } else {
                    r.clone()
                }),
                _ => None,
            };
            Ok(RuleSpec::Boolean {
                enforce: le,
                waiver_expires_at,
            })
        }
        _ => Err("list and boolean rules target the same constraint".to_owned()),
    }
}

fn render_rules(rule: &RuleSpec) -> Vec<GcpOrgPolicyRule> {
    let base = GcpOrgPolicyRule {
        enforce: None,
        allow_all: None,
        deny_all: None,
        allowed_values: Vec::new(),
        denied_values: Vec::new(),
        condition_cel: None,
    };
    match rule {
        RuleSpec::List {
            deny_all: true,
            allowed,
            denied,
        } => {
            assert!(
                allowed.is_empty() && denied.is_empty(),
                "a `denyAll` GCP list rule never carries explicit values"
            );
            vec![GcpOrgPolicyRule {
                deny_all: Some(true),
                ..base
            }]
        }
        RuleSpec::List {
            allowed,
            denied,
            deny_all: false,
        } => vec![GcpOrgPolicyRule {
            allowed_values: allowed.iter().cloned().collect(),
            denied_values: denied.iter().cloned().collect(),
            ..base
        }],
        RuleSpec::Boolean {
            enforce,
            waiver_expires_at: None,
        } => vec![GcpOrgPolicyRule {
            enforce: Some(*enforce),
            ..base
        }],
        RuleSpec::Boolean {
            enforce,
            waiver_expires_at: Some(expires_at),
        } => {
            assert!(
                *enforce,
                "only enforced GCP bindings carry a waiver override"
            );
            vec![
                GcpOrgPolicyRule {
                    enforce: Some(false),
                    condition_cel: Some(format!("request.time < timestamp('{expires_at}')")),
                    ..base.clone()
                },
                GcpOrgPolicyRule {
                    enforce: Some(true),
                    ..base
                },
            ]
        }
    }
}

fn sorted_custom_constraints(
    by_name: BTreeMap<String, GcpCustomConstraint>,
) -> Vec<GcpCustomConstraint> {
    let mut out: Vec<GcpCustomConstraint> = by_name.into_values().collect();
    out.sort_by(|a, b| a.logical_id.cmp(&b.logical_id).then(a.name.cmp(&b.name)));
    out
}

fn assert_bundle_invariants(bundle: &GcpBundle) {
    for op in &bundle.org_policies {
        assert!(
            !op.rules.is_empty(),
            "every GCP org policy has at least one rule"
        );
        assert!(
            !op.source_policy_ids.is_empty()
                && op.source_policy_ids.windows(2).all(|w| w[0] < w[1]),
            "GCP org policy source ids are non-empty, sorted, and unique"
        );
        assert!(
            op.rules
                .iter()
                .filter(|r| r.condition_cel.is_none())
                .count()
                == 1,
            "every GCP org policy has exactly one unconditional (default) rule"
        );
    }
    for cc in &bundle.custom_constraints {
        assert!(
            cc.name
                .starts_with(&format!("{}/customConstraints/custom.", cc.parent_org)),
            "every GCP custom constraint is named under its parent organization"
        );
    }
}

// ---------------------------------------------------------------------------
// Naming & diagnostics
// ---------------------------------------------------------------------------

/// `gcp_orgpol_<target>_<constraint>`, e.g. `gcp_orgpol_folders_987654321_gcp_resource_locations`.
fn org_policy_logical_id(target: &str, constraint: &str) -> String {
    let short = constraint
        .strip_prefix("constraints/")
        .unwrap_or(constraint);
    format!("gcp_orgpol_{}_{}", snake_case(target), snake_case(short))
}

/// Lower snake_case with camelCase boundaries split and non-alphanumerics collapsed to `_`.
fn snake_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut prev_lower_or_digit = false;
    for ch in input.chars() {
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

/// `deny-external-ip` -> `denyExternalIp` (alphanumeric only, leading letter guaranteed).
fn lower_camel_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut upper_next = false;
    for ch in input.chars() {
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
    if out.is_empty() {
        out.push_str("polyscriptPolicy");
    }
    out
}

fn push_unique(list: &mut Vec<String>, id: String) {
    if !list.contains(&id) {
        list.push(id);
    }
}

fn conflict(target: &str, constraint: &str, contribs: &[Contribution], detail: &str) -> Diagnostic {
    let parts: Vec<String> = contribs
        .iter()
        .map(|c| {
            format!(
                "policy `{}` (scope `{}`) {}",
                c.policy_id,
                c.scope,
                describe_rule(&c.rule)
            )
        })
        .collect();
    let policy_ids: BTreeSet<&str> = contribs.iter().map(|c| c.policy_id.as_str()).collect();
    let scopes: BTreeSet<&str> = contribs.iter().map(|c| c.scope.as_str()).collect();
    Diagnostic {
        code: DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT,
        severity: DiagnosticSeverity::Error,
        policy_id: policy_ids.first().map(|s| (*s).to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: Some(scopes.into_iter().collect::<Vec<_>>().join(",")),
        source_span: None,
        message: format!(
            "conflicting GCP Org Policies for `{constraint}` on `{target}` ({detail}): {}; conflicting policies: [{}]",
            parts.join("; "),
            policy_ids.into_iter().collect::<Vec<_>>().join(", ")
        ),
        remediation: Some(
            "Align the conflicting policies so their allowed values overlap (or their `enforce` values agree, or no allowlist accompanies `denyAll`), or scope them to different targets.".to_owned(),
        ),
    }
}

fn hierarchy_conflict(
    scope: &str,
    target: &str,
    contribs: &[Contribution],
    child_allowed: &BTreeSet<String>,
    anc_scope: &str,
    anc: &ScopeAllowlist,
) -> Diagnostic {
    let child_ids: BTreeSet<&str> = contribs.iter().map(|c| c.policy_id.as_str()).collect();
    let join = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(", ");
    Diagnostic {
        code: DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT,
        severity: DiagnosticSeverity::Error,
        policy_id: child_ids.first().map(|s| (*s).to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: Some(scope.to_owned()),
        source_span: None,
        message: format!(
            "`{RESOURCE_LOCATIONS}` on `{target}` (scope `{scope}`, policies [{}]) allows [{}], which is disjoint from the effective allowlist [{}] of ancestor scope `{anc_scope}` (policies [{}]); a descendant can never widen past its ancestor",
            child_ids.into_iter().collect::<Vec<_>>().join(", "),
            join(child_allowed),
            join(&anc.allowed),
            anc.policy_ids
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
        ),
        remediation: Some(format!(
            "Restrict scope `{scope}` to regions allowed by ancestor scope `{anc_scope}`, or widen the ancestor allowlist."
        )),
    }
}

fn describe_rule(rule: &RuleSpec) -> String {
    match rule {
        RuleSpec::List { deny_all: true, .. } => "sets denyAll".to_owned(),
        RuleSpec::List {
            allowed, denied, ..
        } => format!(
            "allows [{}] denies [{}]",
            allowed.iter().cloned().collect::<Vec<_>>().join(", "),
            denied.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
        RuleSpec::Boolean { enforce, .. } => format!("sets enforce={enforce}"),
    }
}

fn invalid_spec(policy_id: &str, scope: Option<&str>, message: String) -> Diagnostic {
    Diagnostic {
        code: DiagnosticCode::E_INVALID_SPEC,
        severity: DiagnosticSeverity::Error,
        policy_id: Some(policy_id.to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: scope.map(str::to_owned),
        source_span: None,
        message,
        remediation: None,
    }
}

fn invalid_spec_err(policy_id: &str, scope: Option<&str>, message: String) -> Box<Diagnostic> {
    Box::new(invalid_spec(policy_id, scope, message))
}

fn unsupported(policy_id: &str, reason: &str) -> Box<Diagnostic> {
    Box::new(Diagnostic {
        code: DiagnosticCode::E_UNSUPPORTED_CONTROL,
        severity: DiagnosticSeverity::Error,
        policy_id: Some(policy_id.to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: None,
        source_span: None,
        message: format!("policy `{policy_id}` cannot be enforced preventively on `gcp`: {reason}"),
        remediation: Some(
            "Provide a `gcp_org_policy` / `gcp_cel` escape hatch, remove `gcp` from `.clouds(...)`, or adjust the intent.".to_owned(),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naming_helpers() {
        assert_eq!(snake_case("folders/987654321"), "folders_987654321");
        assert_eq!(
            snake_case("gcp.resourceLocations"),
            "gcp_resource_locations"
        );
        assert_eq!(
            snake_case("custom.requireCmkStorageBucket"),
            "custom_require_cmk_storage_bucket"
        );
        assert_eq!(
            snake_case("require-cmk-encryption"),
            "require_cmk_encryption"
        );
        assert_eq!(lower_camel_case("deny-external-ip"), "denyExternalIp");
        assert_eq!(lower_camel_case("9lives"), "p9lives");
    }
}

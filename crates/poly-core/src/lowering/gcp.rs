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
//! A merged list rule never carries both `allowedValues` and `deniedValues` (GCP Org Policy v2
//! rejects that): the deny list is folded into the allowlist (`allowed - denied`), and an emptied
//! allowlist is `E_GCP_CONSTRAINT_CONFLICT`.
//!
//! **Hierarchy list guard:** after merging, every list constraint is resolved top-down through the
//! `OrgGraph` (ancestors first), since org policies are emitted with `inheritFromParent: false`.
//! Each descendant rule is clamped to the effective rule of its nearest enforcing ancestor scope:
//! an ancestor `denyAll` forces `denyAll` (a child allowlist conflicts); an ancestor allowlist is
//! intersected (or inherited by a deny-only child) and the child deny list subtracted; an ancestor
//! deny list is unioned into the child's (or subtracted from a child allowlist). Widening is
//! clamped, and an emptied child allowlist is `E_GCP_CONSTRAINT_CONFLICT`.
//!
//! Active scope waivers on boolean / custom constraints emit a conditional override on the waived
//! child target: `enforce: false` while `request.time < timestamp(expiresAt)`, then `enforce: true`.
//! GCP list constraints cannot express a time-bound exemption, so list waivers stay fail-closed
//! (the parent allowlist keeps applying). Every waiver GCP cannot fully honour (principal waivers,
//! list constraints, ancestor-scope waivers, waived scopes without GCP targets) emits one
//! `W_WAIVER_NOT_ENFORCEABLE` per `(policy, waiver)`.
//!
//! Emitted names are verified later by the Pass 6 live-schema gate (`E_SCHEMA_DRIFT`).

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::{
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
const KMS_DISABLE_BEFORE_DESTROY: &str = "constraints/cloudkms.disableBeforeDestroy";
const SKIP_DEFAULT_NETWORK_CREATION: &str = "constraints/compute.skipDefaultNetworkCreation";
const REQUIRE_SHIELDED_VM: &str = "constraints/compute.requireShieldedVm";
const DISABLE_SERIAL_PORT_ACCESS: &str = "constraints/compute.disableSerialPortAccess";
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
    condition_cel: "resource.disabled == true || resource.name.startsWith('org-audit-') || resource.name.contains('/sinks/org-audit-')",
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
    /// Ordered rules supplied verbatim by a `gcp_org_policy` escape hatch (`rules`), including
    /// conditional rules. Never merged with a different rule set on the same binding.
    Explicit(Vec<GcpOrgPolicyRule>),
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
    /// `(policy_id, waiver_id)` -> reasons the waiver is not (fully) enforced on GCP.
    waiver_gaps: BTreeMap<(String, String), BTreeSet<String>>,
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

    let gap_diags = waiver_gap_diagnostics(ctx, &acc.waiver_gaps);
    acc.diagnostics.extend(gap_diags);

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
    record_waiver_gaps(ctx, pol, &item.scope, waivers, &lowering.bindings, acc);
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

/// Record active waivers GCP Org Policy cannot honour for one `(policy, scope)` item.
fn record_waiver_gaps(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    item_scope: &str,
    waivers: &[Waiver],
    bindings: &[(String, RuleSpec)],
    acc: &mut Accumulator,
) {
    let list_constraints: Vec<&str> = bindings
        .iter()
        .filter(|(_, rule)| matches!(rule, RuleSpec::List { .. }))
        .map(|(constraint, _)| constraint.as_str())
        .collect();
    let explicit_constraints: Vec<&str> = bindings
        .iter()
        .filter(|(_, rule)| matches!(rule, RuleSpec::Explicit(_)))
        .map(|(constraint, _)| constraint.as_str())
        .collect();
    for waiver in waivers {
        let mut reasons: Vec<String> = Vec::new();
        match (waiver.scope.as_deref(), waiver.principal.as_deref()) {
            (None, Some(principal)) => reasons.push(format!(
                "GCP Org Policy cannot exempt individual IAM principals (`{principal}`)"
            )),
            (Some(waived), principal) => {
                let covers = waived == item_scope || is_descendant_of(ctx, waived, item_scope);
                if covers {
                    if let Some(principal) = principal {
                        reasons.push(format!(
                            "GCP Org Policy cannot narrow the exemption to principal `{principal}`; it applies to every principal in scope `{waived}`"
                        ));
                    }
                    if !list_constraints.is_empty() {
                        reasons.push(format!(
                            "list constraint(s) {} cannot express a time-bound exemption",
                            list_constraints.join(", ")
                        ));
                    }
                    if !explicit_constraints.is_empty() {
                        reasons.push(format!(
                            "explicit `rules` on constraint(s) {} are emitted verbatim and cannot express a time-bound exemption",
                            explicit_constraints.join(", ")
                        ));
                    }
                    if waived != item_scope && gcp_targets(ctx, waived).is_empty() {
                        reasons.push(format!(
                            "scope `{waived}` binds no GCP targets, so there is nothing to exempt on GCP"
                        ));
                    }
                } else if is_descendant_of(ctx, item_scope, waived) {
                    reasons.push(format!(
                        "GCP overrides apply only to scope `{waived}`'s own targets, so descendant scope `{item_scope}` stays enforced"
                    ));
                }
            }
            (None, None) => {}
        }
        if reasons.is_empty() {
            continue;
        }
        acc.waiver_gaps
            .entry((pol.id.clone(), waiver.id.clone()))
            .or_default()
            .extend(reasons);
    }
}

fn waiver_gap_diagnostics(
    ctx: &LoweringContext<'_>,
    gaps: &BTreeMap<(String, String), BTreeSet<String>>,
) -> Vec<Diagnostic> {
    let mut out = Vec::with_capacity(gaps.len());
    for ((policy_id, waiver_id), reasons) in gaps {
        let Some(pol) = ctx.spec.policies.iter().find(|p| &p.id == policy_id) else {
            continue;
        };
        let scope = pol
            .waivers
            .iter()
            .find(|w| &w.id == waiver_id)
            .and_then(|w| w.scope.clone());
        let reasons: Vec<&str> = reasons.iter().map(String::as_str).collect();
        out.push(Diagnostic {
            code: DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE,
            severity: DiagnosticSeverity::Warning,
            policy_id: Some(policy_id.clone()),
            cloud: Some(Cloud::Gcp),
            scope,
            source_span: pol.source_span.clone(),
            message: format!(
                "waiver `{waiver_id}` on policy `{policy_id}` is not fully enforceable on GCP: {}",
                reasons.join("; ")
            ),
            remediation: Some(
                "Use a scope waiver on the exact scope that binds the GCP targets (boolean / custom constraints only), or exempt the resources with a `gcp_org_policy` escape hatch."
                    .to_owned(),
            ),
        });
    }
    out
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
        ControlIntent::ProtectKmsKeys { .. } => {
            enforced_managed(ctx, pol, &[KMS_DISABLE_BEFORE_DESTROY])
        }
        ControlIntent::RequireImdsv2 { .. } => Err(unsupported(
            &pol.id,
            "the GCE metadata server is header-gated natively (`Metadata-Flavor: Google`) and has no IMDSv1/v2 Org Policy constraint",
        )),
        ControlIntent::HardenComputeRuntime {
            block_default_vpc,
            require_shielded_vm,
            ..
        } => {
            let mut constraints: Vec<&str> = Vec::new();
            if *block_default_vpc {
                constraints.push(SKIP_DEFAULT_NETWORK_CREATION);
            }
            if *require_shielded_vm {
                constraints.extend([REQUIRE_SHIELDED_VM, DISABLE_SERIAL_PORT_ACCESS]);
            }
            if constraints.is_empty() {
                return Err(unsupported(
                    &pol.id,
                    "GCP enforces `harden_compute_runtime` only via `blockDefaultVpc` (compute.skipDefaultNetworkCreation) and `requireShieldedVm` (compute.requireShieldedVm + compute.disableSerialPortAccess)",
                ));
            }
            enforced_managed(ctx, pol, &constraints)
        }
    }
}

/// `enforce: true` bindings for managed boolean constraints, each verified against the live
/// SchemaPack up front (`E_SCHEMA_DRIFT`) so a retired constraint fails closed at lowering.
fn enforced_managed(
    ctx: &LoweringContext<'_>,
    pol: &PolicyDefinition,
    constraints: &[&str],
) -> Result<PolicyLowering, Box<Diagnostic>> {
    let mut out = PolicyLowering::default();
    for constraint in constraints {
        if let Err(msg) = ctx.schemas.validate_gcp_managed_constraint(constraint) {
            return Err(Box::new(Diagnostic {
                code: DiagnosticCode::E_SCHEMA_DRIFT,
                severity: DiagnosticSeverity::Error,
                policy_id: Some(pol.id.clone()),
                cloud: Some(Cloud::Gcp),
                scope: None,
                source_span: pol.source_span.clone(),
                message: format!("policy `{}`: {msg}", pol.id),
                remediation: Some(
                    "Refresh the SchemaPack (`make schemas-live`) so `gcp.managedConstraints` lists the constraint."
                        .to_owned(),
                ),
            }));
        }
        out.bindings.push(((*constraint).to_owned(), enforced()));
    }
    Ok(out)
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
            rules,
        } => {
            if constraint.trim().is_empty() {
                return Err(invalid_spec_err(
                    &pol.id,
                    Some(scope),
                    "GCP org policy escape hatch has an empty `constraint`".to_owned(),
                ));
            }
            if !rules.is_empty() {
                if enforce.is_some() || !allowed_values.is_empty() || !denied_values.is_empty() {
                    return Err(invalid_spec_err(
                        &pol.id,
                        Some(scope),
                        format!(
                            "GCP org policy escape hatch for `{constraint}` sets both `rules` and the `enforce` / `allowedValues` / `deniedValues` shorthand; use one or the other"
                        ),
                    ));
                }
                validate_explicit_rules(constraint, rules)
                    .map_err(|msg| invalid_spec_err(&pol.id, Some(scope), msg))?;
                return Ok(binding_only(constraint, RuleSpec::Explicit(rules.clone())));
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

/// Structural checks on verbatim escape-hatch rules (CEL and constraint existence are validated by
/// the Pass 6 Schema Gate): exactly one unconditional default rule, non-blank conditions, and
/// exactly one effect per rule (`enforce`, `allowAll`, `denyAll`, or value lists).
fn validate_explicit_rules(constraint: &str, rules: &[GcpOrgPolicyRule]) -> Result<(), String> {
    let unconditional = rules.iter().filter(|r| r.condition_cel.is_none()).count();
    if unconditional != 1 {
        return Err(format!(
            "GCP org policy escape hatch for `{constraint}` has {unconditional} unconditional rules; `rules` must contain exactly one rule without `conditionCel` (the default)"
        ));
    }
    for (idx, rule) in rules.iter().enumerate() {
        if rule
            .condition_cel
            .as_deref()
            .is_some_and(|cel| cel.trim().is_empty())
        {
            return Err(format!(
                "GCP org policy escape hatch for `{constraint}` has a blank `conditionCel` on rule {idx}"
            ));
        }
        let has_values = !rule.allowed_values.is_empty() || !rule.denied_values.is_empty();
        let effects = [
            rule.enforce.is_some(),
            rule.allow_all == Some(true),
            rule.deny_all == Some(true),
            has_values,
        ]
        .into_iter()
        .filter(|set| *set)
        .count();
        if effects != 1 {
            return Err(format!(
                "GCP org policy escape hatch for `{constraint}` rule {idx} must set exactly one of `enforce`, `allowAll: true`, `denyAll: true`, or `allowedValues` / `deniedValues` (found {effects})"
            ));
        }
    }
    Ok(())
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
        format!("Poly custom constraint for policy `{}`.", pol.id)
    } else {
        pol.description.clone()
    };
    let cc = GcpCustomConstraint {
        logical_id: format!("gcp_cc_{}", snake_case(&pol.id)),
        name: format!("{parent_org}/customConstraints/{short_name}"),
        parent_org,
        display_name: format!("Poly {}", pol.id),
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
            if !is_org_resource_name(&org.id) {
                return Err(invalid_spec_err(
                    policy_id,
                    Some(name),
                    format!(
                        "GCP organization target `{}` on scope `{name}` is not an `organizations/<id>` resource name",
                        org.id
                    ),
                ));
            }
            return Ok(org.id.clone());
        }
        current = node.parent.as_deref();
    }
    // Fall back to the unique organization declared anywhere in the OrgGraph.
    let orgs: BTreeSet<&str> = scopes
        .values()
        .flat_map(|n| n.targets.gcp.iter())
        .filter(|t| t.kind == GcpTargetKind::Organization && is_org_resource_name(&t.id))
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

/// `organizations/<id>` with a non-empty, whitespace-free, slash-free `<id>`.
fn is_org_resource_name(id: &str) -> bool {
    id.strip_prefix("organizations/").is_some_and(|rest| {
        !rest.is_empty() && !rest.contains('/') && !rest.chars().any(char::is_whitespace)
    })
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

    clamp_list_hierarchy(ctx, &mut merged, diagnostics);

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
// Hierarchy list guard (every list constraint)
// ---------------------------------------------------------------------------

/// Effective list policy enforced at one OrgGraph scope for one list constraint (normalized:
/// never both `allowed` and `denied`, never values alongside `deny_all`).
#[derive(Debug)]
struct ScopeListPolicy {
    allowed: BTreeSet<String>,
    denied: BTreeSet<String>,
    deny_all: bool,
    policy_ids: BTreeSet<String>,
}

impl ScopeListPolicy {
    /// Fold another target's rule at the same scope into this one, keeping the most restrictive.
    fn absorb(&mut self, allowed: &BTreeSet<String>, denied: &BTreeSet<String>, deny_all: bool) {
        if self.deny_all || deny_all {
            self.set_deny_all();
            return;
        }
        match (self.allowed.is_empty(), allowed.is_empty()) {
            (true, _) => self.allowed.clone_from(allowed),
            (_, true) => {}
            (false, false) => {
                self.allowed = self.allowed.intersection(allowed).cloned().collect();
                if self.allowed.is_empty() {
                    self.set_deny_all();
                    return;
                }
            }
        }
        self.denied.extend(denied.iter().cloned());
        if !self.allowed.is_empty() && !self.denied.is_empty() {
            self.allowed = self.allowed.difference(&self.denied).cloned().collect();
            self.denied.clear();
            if self.allowed.is_empty() {
                self.set_deny_all();
            }
        }
    }

    fn set_deny_all(&mut self) {
        self.allowed.clear();
        self.denied.clear();
        self.deny_all = true;
    }

    fn describe(&self) -> String {
        if self.deny_all {
            "sets denyAll".to_owned()
        } else {
            format!(
                "allows [{}] denies [{}]",
                join_set(&self.allowed),
                join_set(&self.denied)
            )
        }
    }
}

/// For every list constraint, resolve scopes ancestors-first and clamp each descendant binding to
/// the effective policy of its nearest enforcing ancestor (transitively, since ancestors resolve
/// first). Org policies are emitted with `inheritFromParent: false`, so without this a child rule
/// would silently replace — and widen past — its ancestor's. Conflicting descendants fail closed
/// (`E_GCP_CONSTRAINT_CONFLICT`) and their binding is dropped.
fn clamp_list_hierarchy(
    ctx: &LoweringContext<'_>,
    merged: &mut BTreeMap<BindingKey, MergedBinding>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let list_constraints: BTreeSet<String> = merged
        .iter()
        .filter(|(_, b)| matches!(b.rule, RuleSpec::List { .. }))
        .map(|((_, constraint), _)| constraint.clone())
        .collect();
    let mut ordered: Vec<(usize, &str)> = ctx
        .spec
        .org
        .scopes
        .keys()
        .map(|name| (scope_depth(ctx, name), name.as_str()))
        .collect();
    ordered.sort_unstable();

    for constraint in &list_constraints {
        let mut effective: BTreeMap<&str, ScopeListPolicy> = BTreeMap::new();
        for &(_, scope) in &ordered {
            let ancestor = nearest_enforcing_ancestor(ctx, scope, &effective);
            let mut scope_policy: Option<ScopeListPolicy> = None;
            for target in gcp_targets(ctx, scope) {
                let key: BindingKey = (target, constraint.clone());
                let Some(binding) = merged.get_mut(&key) else {
                    continue;
                };
                if let Some((anc_scope, anc)) = ancestor
                    && let Err(diag) =
                        clamp_binding(constraint, scope, &key.0, binding, anc_scope, anc)
                {
                    diagnostics.push(*diag);
                    merged.remove(&key);
                    continue;
                }
                let RuleSpec::List {
                    allowed,
                    denied,
                    deny_all,
                } = &binding.rule
                else {
                    continue;
                };
                let ids = binding.contribs.iter().map(|c| c.policy_id.clone());
                match &mut scope_policy {
                    Some(policy) => {
                        policy.policy_ids.extend(ids);
                        policy.absorb(allowed, denied, *deny_all);
                    }
                    None => {
                        let mut policy = ScopeListPolicy {
                            allowed: BTreeSet::new(),
                            denied: BTreeSet::new(),
                            deny_all: false,
                            policy_ids: ids.collect(),
                        };
                        policy.absorb(allowed, denied, *deny_all);
                        scope_policy = Some(policy);
                    }
                }
            }
            if let Some(policy) = scope_policy {
                effective.insert(scope, policy);
            }
        }
    }
}

/// Clamp one descendant list binding in place against its ancestor's effective policy.
fn clamp_binding(
    constraint: &str,
    scope: &str,
    target: &str,
    binding: &mut MergedBinding,
    anc_scope: &str,
    anc: &ScopeListPolicy,
) -> Result<(), Box<Diagnostic>> {
    let child_desc = describe_rule(&binding.rule);
    let fail = |detail: &str, contribs: &[Contribution]| {
        Box::new(hierarchy_conflict(
            constraint,
            scope,
            target,
            contribs,
            &child_desc,
            detail,
            anc_scope,
            anc,
        ))
    };
    let RuleSpec::List {
        allowed,
        denied,
        deny_all,
    } = &mut binding.rule
    else {
        return Ok(());
    };
    if anc.deny_all {
        if !allowed.is_empty() {
            return Err(fail(
                "an allowlist cannot reopen values the ancestor denies entirely",
                &binding.contribs,
            ));
        }
        allowed.clear();
        denied.clear();
        *deny_all = true;
        return Ok(());
    }
    if *deny_all {
        // `denyAll` is already at least as strict as any ancestor list.
        return Ok(());
    }
    if anc.allowed.is_empty() {
        // Deny-only ancestor: its deny list must survive into the child rule.
        let union: BTreeSet<String> = denied.union(&anc.denied).cloned().collect();
        if allowed.is_empty() {
            *denied = union;
        } else {
            let clamped: BTreeSet<String> = allowed.difference(&union).cloned().collect();
            if clamped.is_empty() {
                return Err(fail(
                    "every allowed value is denied by the ancestor",
                    &binding.contribs,
                ));
            }
            *allowed = clamped;
            denied.clear();
        }
    } else {
        // Allowlisting ancestor: narrow (or inherit) its allowlist, then apply the child deny list.
        let base: BTreeSet<String> = if allowed.is_empty() {
            anc.allowed.clone()
        } else {
            allowed.intersection(&anc.allowed).cloned().collect()
        };
        let clamped: BTreeSet<String> = base.difference(denied).cloned().collect();
        if clamped.is_empty() {
            return Err(fail(
                "disjoint from the ancestor allowlist",
                &binding.contribs,
            ));
        }
        assert!(
            clamped.is_subset(&anc.allowed),
            "a clamped descendant allowlist never widens past its ancestor"
        );
        *allowed = clamped;
        denied.clear();
    }
    Ok(())
}

/// Nearest strict ancestor of `scope` that already resolved an effective list policy.
fn nearest_enforcing_ancestor<'a>(
    ctx: &'a LoweringContext<'_>,
    scope: &str,
    effective: &'a BTreeMap<&str, ScopeListPolicy>,
) -> Option<(&'a str, &'a ScopeListPolicy)> {
    let scopes = &ctx.spec.org.scopes;
    let mut current = scopes.get(scope).and_then(|n| n.parent.as_deref());
    for _ in 0..=scopes.len() {
        let name = current?;
        if let Some(policy) = effective.get(name) {
            return Some((name, policy));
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
    normalize_list(merged)
}

/// GCP Org Policy v2 rejects a rule carrying both `allowedValues` and `deniedValues`: fold the
/// deny list into the allowlist (`allowed - denied`). An allowlist emptied by its own deny list
/// is contradictory (`E_GCP_CONSTRAINT_CONFLICT`).
fn normalize_list(rule: RuleSpec) -> Result<RuleSpec, String> {
    match rule {
        RuleSpec::List {
            allowed,
            denied,
            deny_all: false,
        } if !allowed.is_empty() && !denied.is_empty() => {
            let remaining: BTreeSet<String> = allowed.difference(&denied).cloned().collect();
            if remaining.is_empty() {
                return Err(format!(
                    "allowedValues [{}] minus deniedValues [{}] is empty",
                    join_set(&allowed),
                    join_set(&denied)
                ));
            }
            Ok(RuleSpec::List {
                allowed: remaining,
                denied: BTreeSet::new(),
                deny_all: false,
            })
        }
        other => Ok(other),
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(", ")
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
        (RuleSpec::Explicit(left), RuleSpec::Explicit(right)) => {
            if left == *right {
                Ok(RuleSpec::Explicit(left))
            } else {
                Err("different explicit `rules` target the same constraint".to_owned())
            }
        }
        (RuleSpec::Explicit(_), _) | (_, RuleSpec::Explicit(_)) => Err(
            "explicit `rules` cannot be merged with other rules for the same constraint".to_owned(),
        ),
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
        RuleSpec::Explicit(rules) => rules.clone(),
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
        } if !allowed.is_empty() => {
            // Never emit both value lists (GCP rejects it); an emptied allowlist fails closed.
            let remaining: Vec<String> = allowed.difference(denied).cloned().collect();
            if remaining.is_empty() {
                vec![GcpOrgPolicyRule {
                    deny_all: Some(true),
                    ..base
                }]
            } else {
                vec![GcpOrgPolicyRule {
                    allowed_values: remaining,
                    ..base
                }]
            }
        }
        RuleSpec::List {
            denied,
            deny_all: false,
            ..
        } => vec![GcpOrgPolicyRule {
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
        out.push_str("polyPolicy");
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

#[allow(clippy::too_many_arguments)]
fn hierarchy_conflict(
    constraint: &str,
    scope: &str,
    target: &str,
    contribs: &[Contribution],
    child_desc: &str,
    detail: &str,
    anc_scope: &str,
    anc: &ScopeListPolicy,
) -> Diagnostic {
    let child_ids: BTreeSet<&str> = contribs.iter().map(|c| c.policy_id.as_str()).collect();
    Diagnostic {
        code: DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT,
        severity: DiagnosticSeverity::Error,
        policy_id: child_ids.first().map(|s| (*s).to_owned()),
        cloud: Some(Cloud::Gcp),
        scope: Some(scope.to_owned()),
        source_span: None,
        message: format!(
            "`{constraint}` on `{target}` (scope `{scope}`, policies [{}]) {child_desc}, which conflicts with ancestor scope `{anc_scope}` (policies [{}]) that {} ({detail}); a descendant can never widen past its ancestor",
            child_ids.into_iter().collect::<Vec<_>>().join(", "),
            join_set(&anc.policy_ids),
            anc.describe(),
        ),
        remediation: Some(format!(
            "Restrict scope `{scope}` to values permitted by ancestor scope `{anc_scope}`, or relax the ancestor policy."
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
        RuleSpec::Explicit(rules) => format!("sets {} explicit rule(s)", rules.len()),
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

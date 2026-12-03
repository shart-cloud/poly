//! Azure Policy & Initiative lowering backend (ticket `09-azure-lowering-and-initiatives`).
//!
//! Lowering strategy:
//! - Built-in Policy Definitions are resolved dynamically from `SchemaPack.azure.builtins` by
//!   catalog key (never hardcoded GUIDs). A missing key or undeclared parameter is
//!   `E_SCHEMA_DRIFT`.
//! - Custom `PolicyDefinition`s are emitted only where no preventive (`Deny`) built-in exists,
//!   de-duplicated per policy and defined at the root Management Group when the `OrgGraph`
//!   has a unique one (so every descendant scope can assign them).
//! - Policies that target the same `(scope_id, enforcement_mode)` are bundled into one
//!   deterministic Initiative (`PolicySetDefinition`) when there is more than one member, so
//!   Azure's per-scope assignment limit is respected.
//! - Waivered policies share that Initiative too: their `AzureExemption`s carry the waived
//!   policy's member `policyDefinitionReferenceIds`, so sibling members stay enforced. Exemptions
//!   on a direct (single-definition) assignment leave the reference IDs empty.
//! - Assignment names are capped at ARM's 24-character limit with a stable hash suffix.

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{
    AzureAssignment, AzureBundle, AzureCustomDefinition, AzureEnforcementMode, AzureExemption,
    AzureInitiative, AzureInitiativeMember, AzurePolicyRef, AzureTargetKind, Cloud, ControlIntent,
    Diagnostic, DiagnosticCode, DiagnosticSeverity, EscapeHatch, OrgGraph, PolicyDefinition,
    PublicNetworkTarget, TlsService, Waiver,
};
use serde_json::{Value, json};

use crate::capability::LoweringItem;
use crate::lowering::{ArtifactAttribution, CloudLoweringResult, LoweringContext};
use crate::regions::resolve_regions_for_cloud;
use crate::services::resolve_services_for_cloud;

/// ARM limit on policy assignment names at management-group scope.
pub const AZURE_ASSIGNMENT_NAME_MAX: usize = 24;
/// ARM limit on policy definition / set definition / exemption names.
pub const AZURE_RESOURCE_NAME_MAX: usize = 64;

/// SchemaPack catalog key: `Allowed locations`.
pub const BUILTIN_KEY_ALLOWED_LOCATIONS: &str = "allowed_locations";
/// SchemaPack catalog key: `Storage accounts should disable public network access`.
pub const BUILTIN_KEY_STORAGE_PUBLIC_NETWORK_DENY: &str = "storage_public_network_access_deny";
/// SchemaPack catalog key: `Require a tag on resources`.
pub const BUILTIN_KEY_REQUIRE_TAG: &str = "require_tag_deny";
/// SchemaPack catalog key: `Require a tag and its value on resources`.
pub const BUILTIN_KEY_REQUIRE_TAG_AND_VALUE: &str = "require_tag_and_value_deny";
/// SchemaPack catalog key: `Network interfaces should not have public IPs` (Deny, no params).
pub const BUILTIN_KEY_NETWORK_PUBLIC_IP_NIC_DENY: &str = "network_public_ip_nic_deny";
/// SchemaPack catalog key of the Audit-only CMK built-in (referenced in custom definition docs).
const BUILTIN_KEY_STORAGE_CMK_AUDIT: &str = "storage_cmk_audit";
/// Audit-default built-ins superseded by custom Deny definitions (referenced in descriptions).
const BUILTIN_KEY_STORAGE_HTTPS_ONLY_AUDIT: &str = "storage_https_only_audit";
const BUILTIN_KEY_STORAGE_MIN_TLS_AUDIT: &str = "storage_min_tls_audit";
const BUILTIN_KEY_STORAGE_SHARED_KEY_AUDIT: &str = "storage_allow_shared_key_audit";

/// ARM resource type of Azure Storage Accounts.
const STORAGE_ACCOUNT_TYPE: &str = "Microsoft.Storage/storageAccounts";

const ENFORCEMENT_MODE: AzureEnforcementMode = AzureEnforcementMode::Default;

/// One policy member (built-in or custom) produced by lowering a single policy.
#[derive(Clone, Debug)]
struct Member {
    /// Suffix distinguishing multiple members of one policy (e.g. a tag key).
    suffix: Option<String>,
    display_name: String,
    policy_ref: AzurePolicyRef,
    parameter_values: BTreeMap<String, Value>,
}

/// Lowered `(policy, logical scope, Azure target)` awaiting assignment planning.
#[derive(Clone, Debug)]
struct Plan {
    policy_id: String,
    logical_scope: String,
    scope_id: String,
    members: Vec<Member>,
    /// `(waiver, exempted Azure target id)` pairs that land on this plan's assignment.
    exemptions: Vec<(Waiver, String)>,
}

/// Mutable lowering state shared across helper passes.
#[derive(Debug, Default)]
struct State {
    custom_definitions: BTreeMap<String, AzureCustomDefinition>,
    initiatives: Vec<AzureInitiative>,
    assignments: Vec<AzureAssignment>,
    exemptions: Vec<AzureExemption>,
    attribution: ArtifactAttribution,
    diagnostics: Vec<Diagnostic>,
    assignment_names: BTreeSet<(String, String)>,
    exemption_names: BTreeSet<(String, String)>,
}

/// Lower approved Azure items into built-in/custom definitions, Initiatives, assignments, and exemptions.
pub fn lower_azure(
    ctx: &LoweringContext<'_>,
    items: &[&LoweringItem],
) -> CloudLoweringResult<AzureBundle> {
    let mut state = State::default();
    let home = definition_home(&ctx.spec.org);

    let mut plans = Vec::new();
    for item in items {
        assert!(
            item.cloud == Cloud::Azure,
            "Azure backend only receives Azure items"
        );
        let Some(policy) = ctx.spec.policies.iter().find(|p| p.id == item.policy_id) else {
            continue;
        };
        let Some(node) = ctx.spec.org.scopes.get(&item.scope) else {
            continue;
        };
        let waivers = ctx
            .active_waivers
            .get(&policy.id)
            .map_or(&[][..], Vec::as_slice);
        for target in &node.targets.azure {
            let def_home = home.clone().unwrap_or_else(|| target.id.clone());
            let members = lower_policy(
                ctx,
                policy,
                &item.scope,
                &def_home,
                home.is_none(),
                &mut state,
            );
            if members.is_empty() {
                continue;
            }
            let exemptions = exemptions_for(&ctx.spec.org, &item.scope, &target.id, waivers);
            plans.push(Plan {
                policy_id: policy.id.clone(),
                logical_scope: item.scope.clone(),
                scope_id: target.id.clone(),
                members,
                exemptions,
            });
        }
    }

    plan_assignments(plans, &mut state);

    let mut bundle = AzureBundle {
        custom_definitions: state.custom_definitions.into_values().collect(),
        initiatives: state.initiatives,
        assignments: state.assignments,
        exemptions: state.exemptions,
    };
    bundle
        .initiatives
        .sort_by(|a, b| a.logical_id.cmp(&b.logical_id));
    bundle
        .assignments
        .sort_by(|a, b| a.logical_id.cmp(&b.logical_id));
    bundle
        .exemptions
        .sort_by(|a, b| a.logical_id.cmp(&b.logical_id));
    assert_bundle_invariants(&bundle);

    // A policy lowered onto several Azure targets reports each drift once.
    let mut diagnostics: Vec<Diagnostic> = Vec::with_capacity(state.diagnostics.len());
    for diag in state.diagnostics {
        if !diagnostics.contains(&diag) {
            diagnostics.push(diag);
        }
    }

    CloudLoweringResult {
        bundle,
        attribution: state.attribution,
        diagnostics,
    }
}

// ---------------------------------------------------------------------------
// Per-policy lowering
// ---------------------------------------------------------------------------

fn lower_policy(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    logical_scope: &str,
    def_home: &str,
    home_is_per_scope: bool,
    state: &mut State,
) -> Vec<Member> {
    let mut cx = PolicyCx {
        ctx,
        policy,
        logical_scope,
        def_home,
        home_is_per_scope,
        state,
    };

    if let Some(hatch) = policy.escape_hatches.get(&Cloud::Azure) {
        return match hatch {
            EscapeHatch::AzurePolicy {
                mode,
                policy_rule,
                parameters,
            } => {
                let display = format!("Polyscript escape hatch: {}", policy.id);
                let description = if policy.description.is_empty() {
                    format!(
                        "Provider-native Azure Policy escape hatch for `{}`.",
                        policy.id
                    )
                } else {
                    policy.description.clone()
                };
                vec![cx.custom(
                    None,
                    display,
                    description,
                    mode,
                    policy_rule.clone(),
                    parameters.clone(),
                )]
            }
            _ => {
                cx.diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    format!(
                        "policy `{}` declares a non-Azure escape hatch under the `azure` cloud key",
                        policy.id
                    ),
                    "Use `{ kind: \"azure_policy\", mode, policyRule }` for Azure escape hatches.",
                );
                Vec::new()
            }
        };
    }

    let Some(intent) = &policy.intent else {
        return Vec::new();
    };
    match intent {
        ControlIntent::RestrictRegions { regions, .. } => {
            match resolve_regions_for_cloud(regions, Cloud::Azure) {
                Ok(locations) => {
                    let mut params = BTreeMap::new();
                    params.insert("effect".to_owned(), json!({ "value": "Deny" }));
                    params.insert(
                        "listOfAllowedLocations".to_owned(),
                        json!({ "value": locations }),
                    );
                    cx.builtin(BUILTIN_KEY_ALLOWED_LOCATIONS, None, params)
                        .into_iter()
                        .collect()
                }
                Err(msg) => {
                    cx.diag(
                        DiagnosticCode::E_INVALID_SPEC,
                        format!("policy `{}`: {msg}", policy.id),
                        "Use canonical region codes from SPEC.md §4.",
                    );
                    Vec::new()
                }
            }
        }
        ControlIntent::BlockPublicStorage { .. } => {
            let mut params = BTreeMap::new();
            params.insert("effect".to_owned(), json!({ "value": "Deny" }));
            cx.builtin(BUILTIN_KEY_STORAGE_PUBLIC_NETWORK_DENY, None, params)
                .into_iter()
                .collect()
        }
        ControlIntent::RequireTagsOnCreate { required_tags, .. } => {
            // `BTreeMap` iteration gives deterministic sorted tag order.
            let mut members = Vec::new();
            for (tag, constraint) in required_tags {
                let values = constraint.allowed_values.as_deref().unwrap_or(&[]);
                let member = match values {
                    [] => {
                        let mut params = BTreeMap::new();
                        params.insert("tagName".to_owned(), json!({ "value": tag }));
                        cx.builtin(BUILTIN_KEY_REQUIRE_TAG, Some(tag.clone()), params)
                    }
                    [value] => {
                        let mut params = BTreeMap::new();
                        params.insert("tagName".to_owned(), json!({ "value": tag }));
                        params.insert("tagValue".to_owned(), json!({ "value": value }));
                        cx.builtin(BUILTIN_KEY_REQUIRE_TAG_AND_VALUE, Some(tag.clone()), params)
                    }
                    many => {
                        let allowed: BTreeSet<&String> = many.iter().collect();
                        let rule = json!({
                            "if": { "field": format!("tags['{tag}']"), "notIn": allowed },
                            "then": { "effect": "Deny" }
                        });
                        Some(cx.custom(
                            Some(tag.clone()),
                            format!("Require tag `{tag}` with an allowed value (Deny)"),
                            format!(
                                "Custom preventive Deny policy: tag `{tag}` must be one of the {} allowed values (no multi-value built-in exists).",
                                allowed.len()
                            ),
                            "Indexed",
                            rule,
                            BTreeMap::new(),
                        ))
                    }
                };
                members.extend(member);
            }
            members
        }
        ControlIntent::RequireCmkEncryption { .. } => {
            let audit_ref = ctx
                .schemas
                .azure
                .builtins
                .get(BUILTIN_KEY_STORAGE_CMK_AUDIT)
                .map_or_else(
                    || "the storage CMK built-in".to_owned(),
                    |b| format!("built-in {}", b.guid),
                );
            let rule = json!({
                "if": { "allOf": [
                    { "field": "type", "equals": "Microsoft.Storage/storageAccounts" },
                    { "field": "Microsoft.Storage/storageAccounts/encryption.keySource",
                      "notEquals": "Microsoft.Keyvault" }
                ]},
                "then": { "effect": "Deny" }
            });
            vec![
                cx.custom(
                    None,
                    "Require customer-managed key encryption on Azure Storage Accounts (Deny)"
                        .to_owned(),
                    format!(
                        "Custom preventive Deny policy emitted because {audit_ref} is Audit-only."
                    ),
                    "Indexed",
                    rule,
                    BTreeMap::new(),
                ),
            ]
        }
        ControlIntent::ProtectAuditLogging { .. } => {
            let rule = json!({
                "if": { "allOf": [
                    { "field": "type", "equals": "Microsoft.Insights/diagnosticSettings" },
                    { "field": "Microsoft.Insights/diagnosticSettings/logs[*].enabled",
                      "equals": false }
                ]},
                "then": { "effect": "Deny" }
            });
            vec![cx.custom(
                None,
                "Deny disabling Activity Log diagnostic settings".to_owned(),
                "Custom preventive Deny policy preventing diagnostic settings from disabling log categories.".to_owned(),
                "All",
                rule,
                BTreeMap::new(),
            )]
        }
        ControlIntent::RequireTlsInTransit {
            services,
            min_tls_version,
            ..
        } => {
            if !services.contains(&TlsService::ObjectStorage) {
                cx.unsupported(
                    intent.slug(),
                    "only the `object_storage` TLS service has verified Azure Policy aliases",
                );
                return Vec::new();
            }
            let Some(rule) = tls_in_transit_rule(min_tls_version.as_deref()) else {
                cx.diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    format!(
                        "policy `{}`: unsupported `minTlsVersion` {:?} (expected \"1.2\" or \"1.3\")",
                        policy.id,
                        min_tls_version.as_deref().unwrap_or_default()
                    ),
                    "Set `minTlsVersion` to \"1.2\" or \"1.3\", or omit it.",
                );
                return Vec::new();
            };
            let floor = min_tls_version
                .as_deref()
                .map_or_else(String::new, |v| format!(" and minimum TLS {v}"));
            let audit_refs = builtin_refs(
                ctx,
                &[
                    BUILTIN_KEY_STORAGE_HTTPS_ONLY_AUDIT,
                    BUILTIN_KEY_STORAGE_MIN_TLS_AUDIT,
                ],
            );
            vec![cx.custom(
                None,
                format!("Require HTTPS-only{floor} on Azure Storage Accounts (Deny)"),
                format!(
                    "Custom preventive Deny policy emitted because {audit_refs} are Audit-default."
                ),
                "Indexed",
                rule,
                BTreeMap::new(),
            )]
        }
        ControlIntent::BlockPublicNetwork { targets } => {
            if !targets.contains(&PublicNetworkTarget::ComputeVm) {
                cx.unsupported(
                    intent.slug(),
                    "only the `compute_vm` target maps to an Azure Deny built-in (`NetworkPublicIPNic_Deny`)",
                );
                return Vec::new();
            }
            // `parameters: []` in the live catalog: the built-in is already Deny.
            cx.builtin(
                BUILTIN_KEY_NETWORK_PUBLIC_IP_NIC_DENY,
                None,
                BTreeMap::new(),
            )
            .into_iter()
            .collect()
        }
        ControlIntent::RestrictStaticCredentials {
            block_storage_shared_keys,
            ..
        } => {
            if !*block_storage_shared_keys {
                cx.unsupported(
                    intent.slug(),
                    "only `blockStorageSharedKeys` is enforceable by Azure Policy",
                );
                return Vec::new();
            }
            let rule = json!({
                "if": { "allOf": [
                    { "field": "type", "equals": STORAGE_ACCOUNT_TYPE },
                    { "field": "Microsoft.Storage/storageAccounts/allowSharedKeyAccess",
                      "notEquals": false }
                ]},
                "then": { "effect": "Deny" }
            });
            let audit_refs = builtin_refs(ctx, &[BUILTIN_KEY_STORAGE_SHARED_KEY_AUDIT]);
            vec![cx.custom(
                None,
                "Deny shared key access on Azure Storage Accounts (Deny)".to_owned(),
                format!(
                    "Custom preventive Deny policy emitted because {audit_refs} is Audit-default; an omitted `allowSharedKeyAccess` (platform default `true`) is denied."
                ),
                "Indexed",
                rule,
                BTreeMap::new(),
            )]
        }
        ControlIntent::RestrictServices {
            denied_services,
            allowed_services,
        } => {
            let allow_list = denied_services.is_empty();
            let entries = if allow_list {
                allowed_services
            } else {
                denied_services
            };
            let types = resolve_services_for_cloud(entries, Cloud::Azure);
            if types.is_empty() {
                cx.diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    format!(
                        "policy `{}`: none of the {} services resolve to an Azure resource type",
                        policy.id,
                        if allow_list { "allowed" } else { "denied" }
                    ),
                    "List canonical service slugs (e.g. `relational_database`) or ARM resource types (e.g. `Microsoft.Sql/servers`).",
                );
                return Vec::new();
            }
            let matches = type_match(&types);
            let condition = if allow_list {
                json!({ "not": matches })
            } else {
                matches
            };
            let rule = json!({ "if": condition, "then": { "effect": "Deny" } });
            let verb = if allow_list { "Allow only" } else { "Deny" };
            vec![cx.custom(
                None,
                format!("{verb} {} Azure resource type(s) (Deny)", types.len()),
                format!(
                    "Custom preventive Deny policy ({}): {}.",
                    if allow_list {
                        "allow-list"
                    } else {
                        "deny-list"
                    },
                    types.join(", ")
                ),
                "All",
                rule,
                BTreeMap::new(),
            )]
        }
        ControlIntent::EnforceDataPerimeter { .. } => {
            // The `services` filter holds RCP service prefixes (AWS); Azure Policy's only
            // enforceable perimeter is the Storage network one, which Pass 3 classifies Partial.
            let rule = json!({
                "if": { "allOf": [
                    { "field": "type", "equals": STORAGE_ACCOUNT_TYPE },
                    { "anyOf": [
                        { "field": "Microsoft.Storage/storageAccounts/publicNetworkAccess",
                          "notEquals": "Disabled" },
                        { "field": "Microsoft.Storage/storageAccounts/allowBlobPublicAccess",
                          "notEquals": false }
                    ]}
                ]},
                "then": { "effect": "Deny" }
            });
            vec![cx.custom(
                None,
                "Enforce a private network perimeter on Azure Storage Accounts (Deny)".to_owned(),
                "Custom preventive Deny policy: Storage Accounts must disable public network access and anonymous blob access. Entra cross-tenant access is outside ARM Policy.".to_owned(),
                "Indexed",
                rule,
                BTreeMap::new(),
            )]
        }
    }
}

/// HTTPS-only + optional TLS floor Deny rule for Storage Accounts; `None` for an unknown floor.
fn tls_in_transit_rule(min_tls_version: Option<&str>) -> Option<Value> {
    let https = json!({
        "field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
        "notEquals": true
    });
    let violation = match min_tls_version {
        None => https,
        Some(version) => {
            let allowed: &[&str] = match version {
                "1.2" => &["TLS1_2", "TLS1_3"],
                "1.3" => &["TLS1_3"],
                _ => return None,
            };
            json!({ "anyOf": [
                https,
                { "field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
                  "notIn": allowed }
            ]})
        }
    };
    Some(json!({
        "if": { "allOf": [
            { "field": "type", "equals": STORAGE_ACCOUNT_TYPE },
            violation
        ]},
        "then": { "effect": "Deny" }
    }))
}

/// Condition matching a resource whose `type` is any of `types` (`*` wildcards use `like`).
fn type_match(types: &[String]) -> Value {
    assert!(!types.is_empty(), "type_match needs at least one type");
    if types.iter().all(|t| !t.contains('*')) {
        return json!({ "field": "type", "in": types });
    }
    let alternatives: Vec<Value> = types
        .iter()
        .map(|t| {
            if t.contains('*') {
                json!({ "field": "type", "like": t })
            } else {
                json!({ "field": "type", "equals": t })
            }
        })
        .collect();
    json!({ "anyOf": alternatives })
}

/// Human-readable reference to Audit-only built-ins, for custom definition descriptions.
fn builtin_refs(ctx: &LoweringContext<'_>, keys: &[&str]) -> String {
    let refs: Vec<String> = keys
        .iter()
        .map(|key| {
            ctx.schemas.azure.builtins.get(*key).map_or_else(
                || format!("built-in `{key}`"),
                |b| format!("built-in {}", b.guid),
            )
        })
        .collect();
    refs.join(" and ")
}

/// Borrowed context for lowering one policy on one target.
struct PolicyCx<'a, 'b> {
    ctx: &'a LoweringContext<'b>,
    policy: &'a PolicyDefinition,
    logical_scope: &'a str,
    def_home: &'a str,
    home_is_per_scope: bool,
    state: &'a mut State,
}

impl PolicyCx<'_, '_> {
    fn diag(&mut self, code: DiagnosticCode, message: String, remediation: &str) {
        self.state.diagnostics.push(Diagnostic {
            code,
            severity: DiagnosticSeverity::Error,
            policy_id: Some(self.policy.id.clone()),
            cloud: Some(Cloud::Azure),
            scope: Some(self.logical_scope.to_owned()),
            source_span: self.policy.source_span.clone(),
            message,
            remediation: Some(remediation.to_owned()),
        });
    }

    /// Fail closed (ADR 0004) when Pass 3 admitted an intent with nothing Azure can enforce.
    fn unsupported(&mut self, slug: &str, why: &str) {
        let message = format!(
            "policy `{}` ({slug}) has no enforceable Azure lowering: {why}",
            self.policy.id
        );
        self.diag(
            DiagnosticCode::E_UNSUPPORTED_CONTROL,
            message,
            "Provide an `azure_policy` escape hatch or remove `azure` from `.clouds(...)`.",
        );
    }

    /// Resolve a built-in by SchemaPack catalog key, verifying every parameter is declared.
    fn builtin(
        &mut self,
        key: &str,
        suffix: Option<String>,
        parameter_values: BTreeMap<String, Value>,
    ) -> Option<Member> {
        let Some(builtin) = self.ctx.schemas.azure.builtins.get(key) else {
            self.diag(
                DiagnosticCode::E_SCHEMA_DRIFT,
                format!(
                    "Azure built-in policy catalog key `{key}` required by policy `{}` is missing from the active SchemaPack",
                    self.policy.id
                ),
                "Re-fetch the Azure built-in catalog (`make schemas-live`) and verify `schemas/sources.toml` lists this built-in.",
            );
            return None;
        };
        let undeclared: Vec<&String> = parameter_values
            .keys()
            .filter(|p| !builtin.parameters.contains(*p))
            .collect();
        if !undeclared.is_empty() {
            let names: Vec<&str> = undeclared.iter().map(|s| s.as_str()).collect();
            self.diag(
                DiagnosticCode::E_SCHEMA_DRIFT,
                format!(
                    "Azure built-in `{key}` ({}) does not declare parameter(s) `{}` in the active SchemaPack",
                    builtin.guid,
                    names.join("`, `")
                ),
                "Check the built-in's live parameter names via `make schemas-live`.",
            );
            return None;
        }
        Some(Member {
            suffix,
            display_name: builtin.display_name.clone(),
            policy_ref: AzurePolicyRef::Builtin {
                definition_id: builtin.definition_id.clone(),
                guid: builtin.guid.clone(),
            },
            parameter_values,
        })
    }

    /// Register (or reuse) a custom definition owned by this policy and reference it.
    fn custom(
        &mut self,
        suffix: Option<String>,
        display_name: String,
        description: String,
        mode: &str,
        policy_rule: Value,
        parameters: BTreeMap<String, Value>,
    ) -> Member {
        let mut parts = vec![self.policy.id.as_str()];
        if let Some(s) = &suffix {
            parts.push(s);
        }
        if self.home_is_per_scope {
            parts.push(self.def_home);
        }
        let logical_id = format!("az_def_{}", ident(&parts.join("_")));
        let name = capped_name(
            &format!("ps-{}", slug(&parts.join("-"))),
            AZURE_RESOURCE_NAME_MAX,
            &logical_id,
        );
        self.state
            .custom_definitions
            .entry(logical_id.clone())
            .or_insert_with(|| AzureCustomDefinition {
                logical_id: logical_id.clone(),
                name,
                display_name: display_name.clone(),
                description,
                mode: mode.to_owned(),
                management_group_id: self.def_home.to_owned(),
                policy_rule,
                parameters,
                source_policy_id: self.policy.id.clone(),
            });
        Member {
            suffix,
            display_name,
            policy_ref: AzurePolicyRef::Custom { logical_id },
            parameter_values: BTreeMap::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Assignment planning: Initiative bundling, assignments, exemptions
// ---------------------------------------------------------------------------

fn plan_assignments(plans: Vec<Plan>, state: &mut State) {
    let mut groups: BTreeMap<String, Vec<Plan>> = BTreeMap::new();
    for plan in plans {
        groups.entry(plan.scope_id.clone()).or_default().push(plan);
    }

    for (scope_id, group) in groups {
        let member_count: usize = group.iter().map(|p| p.members.len()).sum();
        if member_count == 1 {
            for plan in group {
                direct(plan, state);
            }
            continue;
        }
        assert!(
            member_count > 1,
            "scope groups only hold plans with members"
        );
        let mode = enforcement_mode_slug(ENFORCEMENT_MODE);
        let init_id = format!("az_init_{}_{mode}", ident(&scope_id));
        let assign_id = format!("az_assign_{}_init_{mode}", ident(&scope_id));
        let display = format!("Polyscript Preventive Guardrails ({scope_id})");
        let (initiative, reference_ids) = build_initiative(
            &init_id,
            &format!("ps-init-{scope_id}-{mode}"),
            display.clone(),
            format!("Bundled Azure Policy Initiative for {scope_id}"),
            &scope_id,
            &group,
        );
        let source_policy_ids = initiative.source_policy_ids.clone();
        state.initiatives.push(initiative);
        let assignment = new_assignment(
            state,
            assign_id.clone(),
            &format!("ps-init-{scope_id}"),
            display,
            &scope_id,
            AzurePolicyRef::Initiative {
                logical_id: init_id.clone(),
            },
            BTreeMap::new(),
            source_policy_ids,
        );
        state.assignments.push(assignment);
        assert!(
            reference_ids.len() == group.len(),
            "every bundled plan maps to its Initiative member reference IDs"
        );
        for (plan, refs) in group.iter().zip(reference_ids) {
            assert!(
                refs.len() == plan.members.len(),
                "each plan member has exactly one Initiative reference ID"
            );
            let mut ids = custom_ids(plan);
            ids.push(init_id.clone());
            ids.push(assign_id.clone());
            // Member-scoped exemptions: the waiver covers only this policy's members, so
            // sibling policies in the same Initiative stay enforced.
            ids.extend(emit_exemptions(state, plan, &assign_id, refs));
            attribute(state, plan, ids);
        }
    }
}

/// Emit a direct assignment of a plan's single built-in or custom definition.
fn direct(plan: Plan, state: &mut State) {
    assert!(
        plan.members.len() == 1,
        "direct assignments hold exactly one member"
    );
    let Some(member) = plan.members.first() else {
        return;
    };
    let assign_id = format!(
        "az_assign_{}_{}",
        ident(&plan.scope_id),
        ident(&plan.policy_id)
    );
    let assignment = new_assignment(
        state,
        assign_id.clone(),
        &format!("ps-{}-{}", plan.policy_id, plan.scope_id),
        format!("{} ({})", member.display_name, plan.scope_id),
        &plan.scope_id,
        member.policy_ref.clone(),
        member.parameter_values.clone(),
        vec![plan.policy_id.clone()],
    );
    state.assignments.push(assignment);
    let mut ids = custom_ids(&plan);
    ids.push(assign_id.clone());
    // A direct assignment holds only this policy, so its exemptions cover the whole assignment.
    ids.extend(emit_exemptions(state, &plan, &assign_id, Vec::new()));
    attribute(state, &plan, ids);
}

/// Emit one time-bound `AzureExemption` per active waiver landing on `assign_id`, scoped to
/// `reference_ids` (empty when the assignment targets a single definition). Returns their IDs.
fn emit_exemptions(
    state: &mut State,
    plan: &Plan,
    assign_id: &str,
    mut reference_ids: Vec<String>,
) -> Vec<String> {
    reference_ids.sort();
    reference_ids.dedup();
    let mut ids = Vec::with_capacity(plan.exemptions.len());
    for (waiver, exempt_scope_id) in &plan.exemptions {
        let exempt_id = format!(
            "az_exempt_{}_{}_{}_{}",
            ident(&plan.policy_id),
            ident(&waiver.id),
            ident(exempt_scope_id),
            ident(&plan.scope_id)
        );
        if let Some(existing) = state
            .exemptions
            .iter_mut()
            .find(|e| e.logical_id == exempt_id)
        {
            // The same policy reached this assignment via several logical scopes: widen the
            // existing exemption to all of its members rather than emitting a duplicate.
            assert!(
                existing.assignment_logical_id == assign_id,
                "an exemption logical ID always targets one assignment"
            );
            existing
                .policy_definition_reference_ids
                .extend(reference_ids.iter().cloned());
            existing.policy_definition_reference_ids.sort();
            existing.policy_definition_reference_ids.dedup();
        } else {
            let name = unique_name(
                &mut state.exemption_names,
                exempt_scope_id,
                &format!("ps-exempt-{}-{}", waiver.id, plan.policy_id),
                AZURE_RESOURCE_NAME_MAX,
                &exempt_id,
            );
            state.exemptions.push(AzureExemption {
                logical_id: exempt_id.clone(),
                name,
                scope_id: exempt_scope_id.clone(),
                assignment_logical_id: assign_id.to_owned(),
                category: "Waiver".to_owned(),
                expires_on: waiver.expires_at.clone(),
                description: format!("{} (owner: {})", waiver.reason, waiver.owner),
                waiver_id: waiver.id.clone(),
                policy_definition_reference_ids: reference_ids.clone(),
            });
        }
        if !ids.contains(&exempt_id) {
            ids.push(exempt_id);
        }
    }
    ids
}

/// Build an Initiative over `plans`, returning it with each plan's member `reference_id`s
/// (same order as `plans`).
fn build_initiative(
    logical_id: &str,
    name_seed: &str,
    display_name: String,
    description: String,
    scope_id: &str,
    plans: &[Plan],
) -> (AzureInitiative, Vec<Vec<String>>) {
    let mut seen = BTreeSet::new();
    let mut members = Vec::new();
    let mut sources = BTreeSet::new();
    let mut per_plan = Vec::with_capacity(plans.len());
    for plan in plans {
        sources.insert(plan.policy_id.clone());
        let mut plan_refs = Vec::with_capacity(plan.members.len());
        for member in &plan.members {
            let base = match &member.suffix {
                Some(s) => ident(&format!("{}_{s}", plan.policy_id)),
                None => ident(&plan.policy_id),
            };
            let mut reference_id = base.clone();
            let mut n = 2usize;
            while !seen.insert(reference_id.clone()) {
                reference_id = format!("{base}_{n}");
                n += 1;
            }
            plan_refs.push(reference_id.clone());
            members.push(AzureInitiativeMember {
                reference_id,
                policy_ref: member.policy_ref.clone(),
                parameter_values: member.parameter_values.clone(),
            });
        }
        per_plan.push(plan_refs);
    }
    assert!(
        !members.is_empty(),
        "every Initiative bundles at least one member"
    );
    assert!(
        members
            .iter()
            .all(|m| !matches!(m.policy_ref, AzurePolicyRef::Initiative { .. })),
        "Initiatives never nest other Initiatives"
    );
    let initiative = AzureInitiative {
        logical_id: logical_id.to_owned(),
        name: capped_name(&slug(name_seed), AZURE_RESOURCE_NAME_MAX, logical_id),
        display_name,
        description,
        management_group_id: scope_id.to_owned(),
        members,
        source_policy_ids: sources.into_iter().collect(),
    };
    (initiative, per_plan)
}

#[allow(clippy::too_many_arguments)]
fn new_assignment(
    state: &mut State,
    logical_id: String,
    name_seed: &str,
    display_name: String,
    scope_id: &str,
    policy_ref: AzurePolicyRef,
    parameter_values: BTreeMap<String, Value>,
    source_policy_ids: Vec<String>,
) -> AzureAssignment {
    let name = unique_name(
        &mut state.assignment_names,
        scope_id,
        name_seed,
        AZURE_ASSIGNMENT_NAME_MAX,
        &logical_id,
    );
    let assign = AzureAssignment {
        logical_id,
        name,
        display_name,
        scope_id: scope_id.to_owned(),
        policy_ref,
        enforcement_mode: ENFORCEMENT_MODE,
        parameter_values,
        source_policy_ids,
    };
    assert!(
        assign.name.len() <= 24,
        "Azure management group policy assignment name fits within 24 chars"
    );
    assign
}

fn custom_ids(plan: &Plan) -> Vec<String> {
    plan.members
        .iter()
        .filter_map(|m| match &m.policy_ref {
            AzurePolicyRef::Custom { logical_id } => Some(logical_id.clone()),
            _ => None,
        })
        .collect()
}

fn attribute(state: &mut State, plan: &Plan, ids: Vec<String>) {
    let entry = state
        .attribution
        .entry((plan.policy_id.clone(), plan.logical_scope.clone()))
        .or_default();
    for id in ids {
        if !entry.contains(&id) {
            entry.push(id);
        }
    }
}

const fn enforcement_mode_slug(mode: AzureEnforcementMode) -> &'static str {
    match mode {
        AzureEnforcementMode::Default => "default",
        AzureEnforcementMode::DoNotEnforce => "donotenforce",
    }
}

// ---------------------------------------------------------------------------
// OrgGraph helpers
// ---------------------------------------------------------------------------

/// The unique root Management Group custom definitions are stored at, if the graph has one.
fn definition_home(org: &OrgGraph) -> Option<String> {
    let mut roots = org.scopes.values().filter(|n| n.parent.is_none());
    let root = roots.next()?;
    if roots.next().is_some() {
        return None;
    }
    let mut mgs = root
        .targets
        .azure
        .iter()
        .filter(|t| t.kind == AzureTargetKind::ManagementGroup);
    let mg = mgs.next()?;
    if mgs.next().is_some() {
        return None;
    }
    Some(mg.id.clone())
}

/// True iff `scope` equals `ancestor` or sits beneath it in the `OrgGraph`.
fn is_within(org: &OrgGraph, scope: &str, ancestor: &str) -> bool {
    let mut current = Some(scope);
    // Bounded walk: Pass 1 guarantees acyclicity, the bound guards against regressions.
    for _ in 0..=org.scopes.len() {
        let Some(name) = current else {
            return false;
        };
        if name == ancestor {
            return true;
        }
        current = org.scopes.get(name).and_then(|n| n.parent.as_deref());
    }
    false
}

/// Active scope waivers of a policy that land inside `logical_scope`, expanded to the Azure
/// targets an exemption on the `assignment_target` assignment may be placed at.
///
/// A waiver on the assignment's own logical scope exempts only that same target (an ARM
/// exemption must sit at or below its assignment's scope); a waiver on a descendant scope
/// exempts every Azure target bound to that descendant.
fn exemptions_for(
    org: &OrgGraph,
    logical_scope: &str,
    assignment_target: &str,
    waivers: &[Waiver],
) -> Vec<(Waiver, String)> {
    let mut out = Vec::new();
    for waiver in waivers {
        let Some(w_scope) = &waiver.scope else {
            // Principal waivers have no Azure Policy equivalent; enforcement stays fail-closed.
            continue;
        };
        if !is_within(org, w_scope, logical_scope) {
            continue;
        }
        let Some(node) = org.scopes.get(w_scope) else {
            continue;
        };
        for target in &node.targets.azure {
            if w_scope == logical_scope && target.id != assignment_target {
                continue;
            }
            out.push((waiver.clone(), target.id.clone()));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------

/// Lowercase `[a-z0-9_]` identifier fragment for logical IDs.
fn ident(raw: &str) -> String {
    normalize(raw, '_')
}

/// Lowercase `[a-z0-9-]` slug for ARM resource names.
fn slug(raw: &str) -> String {
    normalize(raw, '-')
}

fn normalize(raw: &str, sep: char) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with(sep) {
            out.push(sep);
        }
    }
    while out.ends_with(sep) {
        out.pop();
    }
    out
}

/// Deterministic FNV-1a 64-bit hash (stable across platforms and releases).
fn fnv1a64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Slugify `seed` and cap it at `max` chars, replacing the tail with a stable 7-hex hash of
/// `hash_input` when truncation is needed.
fn capped_name(seed: &str, max: usize, hash_input: &str) -> String {
    let s = slug(seed);
    let s = if s.is_empty() { "ps".to_owned() } else { s };
    if s.len() <= max {
        return s;
    }
    hashed_name(&s, max, hash_input)
}

fn hashed_name(slugged: &str, max: usize, hash_input: &str) -> String {
    const HASH_LEN: usize = 7;
    assert!(max > HASH_LEN + 1, "name cap leaves room for a hash suffix");
    let hash = format!("{:07x}", fnv1a64(hash_input) & 0x0fff_ffff);
    let prefix: String = slugged.chars().take(max - HASH_LEN - 1).collect();
    let prefix = prefix.trim_end_matches('-');
    let out = if prefix.is_empty() {
        hash
    } else {
        format!("{prefix}-{hash}")
    };
    assert!(
        out.len() <= max,
        "hashed name fits within its ARM length cap"
    );
    out
}

/// Capped name unique within `scope_id`; collisions re-hash with a deterministic salt.
fn unique_name(
    taken: &mut BTreeSet<(String, String)>,
    scope_id: &str,
    seed: &str,
    max: usize,
    hash_input: &str,
) -> String {
    let mut name = capped_name(seed, max, hash_input);
    let mut salt = 1usize;
    while taken.contains(&(scope_id.to_owned(), name.clone())) {
        let s = slug(seed);
        name = hashed_name(
            if s.is_empty() { "ps" } else { &s },
            max,
            &format!("{hash_input}#{salt}"),
        );
        salt += 1;
    }
    taken.insert((scope_id.to_owned(), name.clone()));
    assert!(
        name.len() <= max
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
        "ARM resource names are lowercase alphanumeric/hyphen and within their cap"
    );
    name
}

// ---------------------------------------------------------------------------
// Post-condition invariants
// ---------------------------------------------------------------------------

fn assert_bundle_invariants(bundle: &AzureBundle) {
    let custom: BTreeSet<&str> = bundle
        .custom_definitions
        .iter()
        .map(|d| d.logical_id.as_str())
        .collect();
    let inits: BTreeSet<&str> = bundle
        .initiatives
        .iter()
        .map(|i| i.logical_id.as_str())
        .collect();
    let refs_resolve = |r: &AzurePolicyRef| match r {
        AzurePolicyRef::Builtin { .. } => true,
        AzurePolicyRef::Custom { logical_id } => custom.contains(logical_id.as_str()),
        AzurePolicyRef::Initiative { logical_id } => inits.contains(logical_id.as_str()),
    };
    assert!(
        bundle
            .initiatives
            .iter()
            .flat_map(|i| &i.members)
            .all(|m| refs_resolve(&m.policy_ref)),
        "every Initiative member references an emitted definition"
    );
    let mut assignment_ids = BTreeSet::new();
    for assign in &bundle.assignments {
        assert!(
            assign.name.len() <= 24,
            "Azure management group policy assignment name fits within 24 chars"
        );
        assert!(
            refs_resolve(&assign.policy_ref),
            "every Azure assignment references an emitted definition or Initiative"
        );
        assert!(
            assignment_ids.insert(assign.logical_id.as_str()),
            "Azure assignment logical IDs are unique"
        );
    }
    assert!(
        bundle
            .exemptions
            .iter()
            .all(|e| assignment_ids.contains(e.assignment_logical_id.as_str())),
        "every Azure exemption links to an emitted assignment"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_slugged_and_capped_with_stable_hash() {
        assert_eq!(capped_name("ps-Regions_Prod", 24, "x"), "ps-regions-prod");
        let long = capped_name(
            "ps-restrict-regions-global-00000000-0000-0000-0000-000000000000",
            24,
            "az_assign_x",
        );
        assert_eq!(long.len(), 24);
        assert_eq!(
            long,
            capped_name(
                "ps-restrict-regions-global-00000000-0000-0000-0000-000000000000",
                24,
                "az_assign_x"
            )
        );
        assert_ne!(
            long,
            capped_name(
                "ps-restrict-regions-global-00000000-0000-0000-0000-000000000000",
                24,
                "az_assign_y"
            )
        );
        assert_eq!(ident("Require-Tags.On Create"), "require_tags_on_create");
    }

    #[test]
    fn unique_name_resolves_collisions_per_scope() {
        let mut taken = BTreeSet::new();
        let a = unique_name(&mut taken, "mg", "ps-a", 24, "id-a");
        let b = unique_name(&mut taken, "mg", "ps-a", 24, "id-b");
        let c = unique_name(&mut taken, "mg-other", "ps-a", 24, "id-c");
        assert_eq!(a, "ps-a");
        assert_ne!(a, b);
        assert!(b.len() <= 24);
        assert_eq!(c, "ps-a");
    }
}

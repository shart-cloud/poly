//! `AzureBundle` -> `azure/main.tf.json` (hashicorp/azurerm).
//!
//! Management-Group-scoped artifacts (the default `scope_kind`) map to the `management_group_*`
//! resources. Subscription-scoped artifacts map to `azurerm_policy_definition` /
//! `azurerm_policy_set_definition` (no `management_group_id`, pinned to a per-subscription
//! provider alias because azurerm creates them in the provider's subscription) and to
//! `azurerm_subscription_policy_{assignment,exemption}` with `subscription_id`.

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::{AzureBundle, AzureEnforcementMode, AzurePolicyRef, AzureTargetKind};
use serde_json::Value;

use crate::json::{
    Obj, compact_string, map_string, object, reference, required_provider, resource_block,
};

pub(crate) const DEFINITION: &str = "azurerm_policy_definition";
/// azurerm v4 Management-Group-scoped Initiative resource (replaces the deprecated
/// `azurerm_policy_set_definition.management_group_id`).
pub(crate) const SET_DEFINITION: &str = "azurerm_management_group_policy_set_definition";
pub(crate) const ASSIGNMENT: &str = "azurerm_management_group_policy_assignment";
pub(crate) const EXEMPTION: &str = "azurerm_management_group_policy_exemption";
/// Subscription-scoped Initiative (created in the provider's subscription).
pub(crate) const SUB_SET_DEFINITION: &str = "azurerm_policy_set_definition";
pub(crate) const SUB_ASSIGNMENT: &str = "azurerm_subscription_policy_assignment";
pub(crate) const SUB_EXEMPTION: &str = "azurerm_subscription_policy_exemption";

const MG_PREFIX: &str = "/providers/Microsoft.Management/managementGroups/";
const SUBSCRIPTION_PREFIX: &str = "/subscriptions/";

/// Normalizes a short management group ID (`mg-prod`) into the full ARM
/// resource ID required by azurerm; full ARM IDs pass through unchanged.
pub fn management_group_arm_id(id: &str) -> String {
    if id.starts_with('/') {
        id.to_string()
    } else {
        format!("{MG_PREFIX}{id}")
    }
}

/// Normalizes a bare subscription ID into the `/subscriptions/<id>` ARM resource ID required
/// by azurerm; full ARM IDs pass through unchanged.
pub fn subscription_arm_id(id: &str) -> String {
    if id.starts_with('/') {
        id.to_string()
    } else {
        format!("{SUBSCRIPTION_PREFIX}{id}")
    }
}

/// Bare subscription GUID for the azurerm provider's `subscription_id` argument.
fn bare_subscription_id(id: &str) -> &str {
    id.strip_prefix(SUBSCRIPTION_PREFIX)
        .unwrap_or(id)
        .trim_end_matches('/')
}

/// `azurerm` provider alias pinned to one subscription (definitions are created in the
/// provider's subscription, so each subscription-scoped home needs its own configuration).
fn subscription_alias(id: &str) -> String {
    let mut alias = String::from("sub_");
    for ch in bare_subscription_id(id).chars() {
        alias.push(if ch.is_ascii_alphanumeric() {
            ch.to_ascii_lowercase()
        } else {
            '_'
        });
    }
    alias
}

/// Logical IDs of subscription-scoped Initiatives and assignments, for reference resolution.
struct SubscriptionScoped<'a> {
    initiatives: BTreeSet<&'a str>,
    assignments: BTreeSet<&'a str>,
}

impl<'a> SubscriptionScoped<'a> {
    fn of(azure: &'a AzureBundle) -> Self {
        Self {
            initiatives: azure
                .initiatives
                .iter()
                .filter(|i| i.scope_kind == AzureTargetKind::Subscription)
                .map(|i| i.logical_id.as_str())
                .collect(),
            assignments: azure
                .assignments
                .iter()
                .filter(|a| a.scope_kind == AzureTargetKind::Subscription)
                .map(|a| a.logical_id.as_str())
                .collect(),
        }
    }

    fn set_definition_type(&self, logical_id: &str) -> &'static str {
        if self.initiatives.contains(logical_id) {
            SUB_SET_DEFINITION
        } else {
            SET_DEFINITION
        }
    }

    fn assignment_type(&self, logical_id: &str) -> &'static str {
        if self.assignments.contains(logical_id) {
            SUB_ASSIGNMENT
        } else {
            ASSIGNMENT
        }
    }
}

/// Resolves a policy reference to the value of a `policy_definition_id`.
fn policy_definition_id(policy_ref: &AzurePolicyRef, scoped: &SubscriptionScoped<'_>) -> Value {
    match policy_ref {
        AzurePolicyRef::Builtin { definition_id, .. } => Value::from(definition_id.as_str()),
        AzurePolicyRef::Custom { logical_id } => reference(DEFINITION, logical_id, "id"),
        AzurePolicyRef::Initiative { logical_id } => {
            reference(scoped.set_definition_type(logical_id), logical_id, "id")
        }
    }
}

/// `provider.azurerm`: the default configuration, plus one alias per subscription that homes a
/// subscription-scoped definition or Initiative. Management-Group-only bundles keep the v0.3
/// single-object shape byte-for-byte.
fn providers(azure: &AzureBundle) -> Value {
    let homes: BTreeSet<&str> = azure
        .custom_definitions
        .iter()
        .filter(|d| d.scope_kind == AzureTargetKind::Subscription)
        .map(|d| d.management_group_id.as_str())
        .chain(
            azure
                .initiatives
                .iter()
                .filter(|i| i.scope_kind == AzureTargetKind::Subscription)
                .map(|i| i.management_group_id.as_str()),
        )
        .collect();
    let features = || {
        let mut body = Obj::new();
        body.insert("features".into(), object(Obj::new()));
        body
    };
    let azurerm = if homes.is_empty() {
        object(features())
    } else {
        let mut configs = vec![object(features())];
        let mut aliases: BTreeMap<String, &str> = BTreeMap::new();
        for home in homes {
            aliases.insert(subscription_alias(home), home);
        }
        for (alias, home) in aliases {
            let mut body = features();
            body.insert("alias".into(), Value::from(alias));
            body.insert(
                "subscription_id".into(),
                Value::from(bare_subscription_id(home)),
            );
            configs.push(object(body));
        }
        Value::Array(configs)
    };
    let mut provider = Obj::new();
    provider.insert("azurerm".into(), azurerm);
    object(provider)
}

/// Returns `None` when the bundle has no Azure resources.
pub(crate) fn emit(azure: &AzureBundle) -> Option<Value> {
    if azure.custom_definitions.is_empty()
        && azure.initiatives.is_empty()
        && azure.assignments.is_empty()
        && azure.exemptions.is_empty()
    {
        return None;
    }

    let scoped = SubscriptionScoped::of(azure);
    let mut root = Obj::new();
    root.insert(
        "terraform".into(),
        required_provider("azurerm", "hashicorp/azurerm", "~> 4.0"),
    );
    root.insert("provider".into(), providers(azure));
    let (mg_sets, sub_sets) = set_definitions(azure, &scoped);
    let (mg_assigns, sub_assigns) = assignments(azure, &scoped);
    let (mg_exempts, sub_exempts) = exemptions(azure, &scoped);
    root.insert(
        "resource".into(),
        resource_block(vec![
            (DEFINITION, definitions(azure)),
            (SET_DEFINITION, mg_sets),
            (SUB_SET_DEFINITION, sub_sets),
            (ASSIGNMENT, mg_assigns),
            (SUB_ASSIGNMENT, sub_assigns),
            (EXEMPTION, mg_exempts),
            (SUB_EXEMPTION, sub_exempts),
        ]),
    );
    Some(object(root))
}

fn definitions(azure: &AzureBundle) -> Obj {
    let mut out = Obj::new();
    for def in &azure.custom_definitions {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(def.name.as_str()));
        body.insert("policy_type".into(), Value::from("Custom"));
        body.insert("mode".into(), Value::from(def.mode.as_str()));
        body.insert(
            "display_name".into(),
            Value::from(def.display_name.as_str()),
        );
        body.insert("description".into(), Value::from(def.description.as_str()));
        match def.scope_kind {
            AzureTargetKind::ManagementGroup => {
                body.insert(
                    "management_group_id".into(),
                    Value::from(management_group_arm_id(&def.management_group_id)),
                );
            }
            AzureTargetKind::Subscription => {
                body.insert(
                    "provider".into(),
                    Value::from(format!(
                        "azurerm.{}",
                        subscription_alias(&def.management_group_id)
                    )),
                );
            }
        }
        body.insert(
            "policy_rule".into(),
            Value::from(compact_string(&def.policy_rule)),
        );
        if !def.parameters.is_empty() {
            body.insert(
                "parameters".into(),
                Value::from(map_string(&def.parameters)),
            );
        }
        out.insert(def.logical_id.clone(), object(body));
    }
    out
}

/// Returns `(management-group-scoped, subscription-scoped)` Initiatives.
fn set_definitions(azure: &AzureBundle, scoped: &SubscriptionScoped<'_>) -> (Obj, Obj) {
    let mut mg = Obj::new();
    let mut sub = Obj::new();
    for init in &azure.initiatives {
        let mut references = Vec::with_capacity(init.members.len());
        for member in &init.members {
            let mut item = Obj::new();
            item.insert(
                "policy_definition_id".into(),
                policy_definition_id(&member.policy_ref, scoped),
            );
            item.insert(
                "reference_id".into(),
                Value::from(member.reference_id.as_str()),
            );
            if !member.parameter_values.is_empty() {
                item.insert(
                    "parameter_values".into(),
                    Value::from(map_string(&member.parameter_values)),
                );
            }
            references.push(object(item));
        }
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(init.name.as_str()));
        body.insert("policy_type".into(), Value::from("Custom"));
        body.insert(
            "display_name".into(),
            Value::from(init.display_name.as_str()),
        );
        body.insert("description".into(), Value::from(init.description.as_str()));
        body.insert(
            "policy_definition_reference".into(),
            Value::Array(references),
        );
        match init.scope_kind {
            AzureTargetKind::ManagementGroup => {
                body.insert(
                    "management_group_id".into(),
                    Value::from(management_group_arm_id(&init.management_group_id)),
                );
                mg.insert(init.logical_id.clone(), object(body));
            }
            AzureTargetKind::Subscription => {
                body.insert(
                    "provider".into(),
                    Value::from(format!(
                        "azurerm.{}",
                        subscription_alias(&init.management_group_id)
                    )),
                );
                sub.insert(init.logical_id.clone(), object(body));
            }
        }
    }
    (mg, sub)
}

/// Returns `(management-group-scoped, subscription-scoped)` assignments.
fn assignments(azure: &AzureBundle, scoped: &SubscriptionScoped<'_>) -> (Obj, Obj) {
    let mut mg = Obj::new();
    let mut sub = Obj::new();
    for assign in &azure.assignments {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(assign.name.as_str()));
        body.insert(
            "display_name".into(),
            Value::from(assign.display_name.as_str()),
        );
        body.insert(
            "policy_definition_id".into(),
            policy_definition_id(&assign.policy_ref, scoped),
        );
        let enforce = match assign.enforcement_mode {
            AzureEnforcementMode::Default => true,
            AzureEnforcementMode::DoNotEnforce => false,
        };
        body.insert("enforce".into(), Value::from(enforce));
        if !assign.parameter_values.is_empty() {
            body.insert(
                "parameters".into(),
                Value::from(map_string(&assign.parameter_values)),
            );
        }
        match assign.scope_kind {
            AzureTargetKind::ManagementGroup => {
                body.insert(
                    "management_group_id".into(),
                    Value::from(management_group_arm_id(&assign.scope_id)),
                );
                mg.insert(assign.logical_id.clone(), object(body));
            }
            AzureTargetKind::Subscription => {
                body.insert(
                    "subscription_id".into(),
                    Value::from(subscription_arm_id(&assign.scope_id)),
                );
                sub.insert(assign.logical_id.clone(), object(body));
            }
        }
    }
    (mg, sub)
}

/// Returns `(management-group-scoped, subscription-scoped)` exemptions.
fn exemptions(azure: &AzureBundle, scoped: &SubscriptionScoped<'_>) -> (Obj, Obj) {
    let mut mg = Obj::new();
    let mut sub = Obj::new();
    for exempt in &azure.exemptions {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(exempt.name.as_str()));
        body.insert(
            "policy_assignment_id".into(),
            reference(
                scoped.assignment_type(&exempt.assignment_logical_id),
                &exempt.assignment_logical_id,
                "id",
            ),
        );
        body.insert(
            "exemption_category".into(),
            Value::from(exempt.category.as_str()),
        );
        body.insert("expires_on".into(), Value::from(exempt.expires_on.as_str()));
        body.insert(
            "description".into(),
            Value::from(exempt.description.as_str()),
        );
        if !exempt.policy_definition_reference_ids.is_empty() {
            body.insert(
                "policy_definition_reference_ids".into(),
                Value::Array(
                    exempt
                        .policy_definition_reference_ids
                        .iter()
                        .map(|r| Value::from(r.as_str()))
                        .collect(),
                ),
            );
        }
        match exempt.scope_kind {
            AzureTargetKind::ManagementGroup => {
                body.insert(
                    "management_group_id".into(),
                    Value::from(management_group_arm_id(&exempt.scope_id)),
                );
                mg.insert(exempt.logical_id.clone(), object(body));
            }
            AzureTargetKind::Subscription => {
                body.insert(
                    "subscription_id".into(),
                    Value::from(subscription_arm_id(&exempt.scope_id)),
                );
                sub.insert(exempt.logical_id.clone(), object(body));
            }
        }
    }
    (mg, sub)
}

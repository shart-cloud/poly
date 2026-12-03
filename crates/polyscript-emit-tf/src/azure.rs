//! `AzureBundle` -> `azure/main.tf.json` (hashicorp/azurerm).

use polyscript_ir::{AzureBundle, AzureEnforcementMode, AzurePolicyRef};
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

const MG_PREFIX: &str = "/providers/Microsoft.Management/managementGroups/";

/// Normalizes a short management group ID (`mg-prod`) into the full ARM
/// resource ID required by azurerm; full ARM IDs pass through unchanged.
pub fn management_group_arm_id(id: &str) -> String {
    if id.starts_with('/') {
        id.to_string()
    } else {
        format!("{MG_PREFIX}{id}")
    }
}

/// Resolves a policy reference to the value of a `policy_definition_id`.
fn policy_definition_id(policy_ref: &AzurePolicyRef) -> Value {
    match policy_ref {
        AzurePolicyRef::Builtin { definition_id, .. } => Value::from(definition_id.as_str()),
        AzurePolicyRef::Custom { logical_id } => reference(DEFINITION, logical_id, "id"),
        AzurePolicyRef::Initiative { logical_id } => reference(SET_DEFINITION, logical_id, "id"),
    }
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

    let mut root = Obj::new();
    root.insert(
        "terraform".into(),
        required_provider("azurerm", "hashicorp/azurerm", "~> 4.0"),
    );
    let mut features = Obj::new();
    features.insert("features".into(), object(Obj::new()));
    let mut provider = Obj::new();
    provider.insert("azurerm".into(), object(features));
    root.insert("provider".into(), object(provider));
    root.insert(
        "resource".into(),
        resource_block(vec![
            (DEFINITION, definitions(azure)),
            (SET_DEFINITION, set_definitions(azure)),
            (ASSIGNMENT, assignments(azure)),
            (EXEMPTION, exemptions(azure)),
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
        body.insert(
            "management_group_id".into(),
            Value::from(management_group_arm_id(&def.management_group_id)),
        );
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

fn set_definitions(azure: &AzureBundle) -> Obj {
    let mut out = Obj::new();
    for init in &azure.initiatives {
        let mut references = Vec::with_capacity(init.members.len());
        for member in &init.members {
            let mut item = Obj::new();
            item.insert(
                "policy_definition_id".into(),
                policy_definition_id(&member.policy_ref),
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
            "management_group_id".into(),
            Value::from(management_group_arm_id(&init.management_group_id)),
        );
        body.insert(
            "policy_definition_reference".into(),
            Value::Array(references),
        );
        out.insert(init.logical_id.clone(), object(body));
    }
    out
}

fn assignments(azure: &AzureBundle) -> Obj {
    let mut out = Obj::new();
    for assign in &azure.assignments {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(assign.name.as_str()));
        body.insert(
            "display_name".into(),
            Value::from(assign.display_name.as_str()),
        );
        body.insert(
            "management_group_id".into(),
            Value::from(management_group_arm_id(&assign.scope_id)),
        );
        body.insert(
            "policy_definition_id".into(),
            policy_definition_id(&assign.policy_ref),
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
        out.insert(assign.logical_id.clone(), object(body));
    }
    out
}

fn exemptions(azure: &AzureBundle) -> Obj {
    let mut out = Obj::new();
    for exempt in &azure.exemptions {
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(exempt.name.as_str()));
        body.insert(
            "management_group_id".into(),
            Value::from(management_group_arm_id(&exempt.scope_id)),
        );
        body.insert(
            "policy_assignment_id".into(),
            reference(ASSIGNMENT, &exempt.assignment_logical_id, "id"),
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
        out.insert(exempt.logical_id.clone(), object(body));
    }
    out
}

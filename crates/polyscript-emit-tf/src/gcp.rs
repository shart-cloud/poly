//! `GcpBundle` -> `gcp/main.tf.json` (hashicorp/google).

use polyscript_ir::{GcpActionType, GcpBundle, GcpOrgPolicy, GcpOrgPolicyRule};
use serde_json::Value;

use crate::json::{Obj, object, required_provider, resource_block, strings};

pub(crate) const CUSTOM_CONSTRAINT: &str = "google_org_policy_custom_constraint";
pub(crate) const POLICY: &str = "google_org_policy_policy";

/// Short constraint name: `constraints/gcp.resourceLocations` ->
/// `gcp.resourceLocations`, `organizations/1/customConstraints/custom.x` ->
/// `custom.x`. Constraint short names never contain `/`.
pub fn short_constraint_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn bool_enum(value: bool) -> Value {
    Value::from(if value { "TRUE" } else { "FALSE" })
}

/// Returns `None` when the bundle has no GCP resources.
pub(crate) fn emit(gcp: &GcpBundle) -> Option<Value> {
    if gcp.custom_constraints.is_empty() && gcp.org_policies.is_empty() {
        return None;
    }

    let mut constraints = Obj::new();
    for cc in &gcp.custom_constraints {
        let action = match cc.action_type {
            GcpActionType::Allow => "ALLOW",
            GcpActionType::Deny => "DENY",
        };
        let mut body = Obj::new();
        body.insert("name".into(), Value::from(short_constraint_name(&cc.name)));
        body.insert("parent".into(), Value::from(cc.parent_org.as_str()));
        body.insert("display_name".into(), Value::from(cc.display_name.as_str()));
        body.insert("description".into(), Value::from(cc.description.as_str()));
        body.insert("resource_types".into(), strings(&cc.resource_types));
        body.insert("method_types".into(), strings(&cc.method_types));
        body.insert("condition".into(), Value::from(cc.condition_cel.as_str()));
        body.insert("action_type".into(), Value::from(action));
        constraints.insert(cc.logical_id.clone(), object(body));
    }

    let mut policies = Obj::new();
    for policy in &gcp.org_policies {
        policies.insert(policy.logical_id.clone(), org_policy(gcp, policy));
    }

    let mut root = Obj::new();
    root.insert(
        "terraform".into(),
        required_provider("google", "hashicorp/google", "~> 6.0"),
    );
    root.insert(
        "resource".into(),
        resource_block(vec![(CUSTOM_CONSTRAINT, constraints), (POLICY, policies)]),
    );
    Some(object(root))
}

fn org_policy(gcp: &GcpBundle, policy: &GcpOrgPolicy) -> Value {
    let short = short_constraint_name(&policy.constraint_name);

    let mut spec = Obj::new();
    spec.insert(
        "inherit_from_parent".into(),
        Value::from(policy.inherit_from_parent),
    );
    spec.insert("reset".into(), Value::from(policy.reset));
    if !policy.rules.is_empty() {
        spec.insert(
            "rules".into(),
            Value::Array(policy.rules.iter().map(rule).collect()),
        );
    }

    let mut body = Obj::new();
    body.insert(
        "name".into(),
        Value::from(format!("{}/policies/{short}", policy.parent_target)),
    );
    body.insert("parent".into(), Value::from(policy.parent_target.as_str()));
    body.insert("spec".into(), object(spec));

    // Explicit ordering edge: the custom constraint must exist before an org
    // policy can enforce it (the name is a literal, so there is no implicit edge).
    let mut depends_on: Vec<String> = gcp
        .custom_constraints
        .iter()
        .filter(|cc| short_constraint_name(&cc.name) == short)
        .map(|cc| format!("{CUSTOM_CONSTRAINT}.{}", cc.logical_id))
        .collect();
    depends_on.sort();
    depends_on.dedup();
    if !depends_on.is_empty() {
        body.insert("depends_on".into(), strings(&depends_on));
    }
    object(body)
}

fn rule(rule: &GcpOrgPolicyRule) -> Value {
    let mut body = Obj::new();
    if let Some(enforce) = rule.enforce {
        body.insert("enforce".into(), bool_enum(enforce));
    }
    if let Some(allow_all) = rule.allow_all {
        body.insert("allow_all".into(), bool_enum(allow_all));
    }
    if let Some(deny_all) = rule.deny_all {
        body.insert("deny_all".into(), bool_enum(deny_all));
    }
    if !rule.allowed_values.is_empty() || !rule.denied_values.is_empty() {
        let mut values = Obj::new();
        if !rule.allowed_values.is_empty() {
            values.insert("allowed_values".into(), strings(&rule.allowed_values));
        }
        if !rule.denied_values.is_empty() {
            values.insert("denied_values".into(), strings(&rule.denied_values));
        }
        body.insert("values".into(), object(values));
    }
    if let Some(cel) = &rule.condition_cel {
        let mut condition = Obj::new();
        condition.insert("expression".into(), Value::from(cel.as_str()));
        body.insert("condition".into(), object(condition));
    }
    object(body)
}

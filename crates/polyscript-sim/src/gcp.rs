//! GCP Organization Policy evaluator (managed boolean / list constraints + Custom CEL).
//!
//! Semantics modelled:
//! - For each constraint bound anywhere on `vector.target_path`, the effective policy is the
//!   most specific (closest to the leaf) `GcpOrgPolicy`. `reset: true` restores the
//!   constraint default (not enforced). For list constraints, `inheritFromParent: true` merges
//!   the parent's effective rules.
//! - Rules: conditional rules (`conditionCel`, evaluated with `request.time = nowUtc`) take
//!   precedence when their condition holds; otherwise the unconditional rule applies.
//! - Custom constraints (`custom.*`) apply when enforced and the request's resource type and
//!   method are listed; `DENY` constraints deny when their CEL is true, `ALLOW` constraints
//!   deny when it is false.
//! - Managed constraints with a simulation hook: `gcp.resourceLocations` (list, `in:` value
//!   groups), `storage.publicAccessPrevention` and `storage.uniformBucketLevelAccess`
//!   (boolean). Anything else is reported as unsimulated (fail-closed).

use std::collections::BTreeSet;

use serde_json::Value;

use polyscript_ir::{
    ConformanceVector, GcpActionType, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    GcpOrgPolicyRule, SimInput,
};

use crate::Evaluation;
use crate::cel::{Activation, eval_bool};
use crate::time::Instant;

pub const RESOURCE_LOCATIONS: &str = "constraints/gcp.resourceLocations";
pub const PUBLIC_ACCESS_PREVENTION: &str = "constraints/storage.publicAccessPrevention";
pub const UNIFORM_BUCKET_LEVEL_ACCESS: &str = "constraints/storage.uniformBucketLevelAccess";
const BUCKET: &str = "storage.googleapis.com/Bucket";

/// Simulated GCP resource operation.
#[derive(Debug)]
struct GcpRequest<'a> {
    resource_type: &'a str,
    method: &'a str,
    location: Option<&'a str>,
    resource: &'a Value,
    now: Instant,
}

pub(crate) fn evaluate(
    bundle: &GcpBundle,
    vector: &ConformanceVector,
    now: Instant,
    eval: &mut Evaluation,
) {
    let SimInput::GcpResourceOp {
        resource_type,
        method,
        location,
        resource,
    } = &vector.input
    else {
        eval.unsimulated("GCP evaluator received a non-GCP input");
        return;
    };
    let location = location
        .as_deref()
        .or_else(|| resource.get("location").and_then(Value::as_str));
    let request = GcpRequest {
        resource_type,
        method,
        location,
        resource,
        now,
    };
    eval.trace(format!(
        "GCP org policy check: {method} {resource_type} location={}",
        location.unwrap_or("<none>")
    ));

    let constraints: BTreeSet<&str> = bundle
        .org_policies
        .iter()
        .filter(|p| vector.target_path.contains(&p.parent_target))
        .map(|p| p.constraint_name.as_str())
        .collect();
    for constraint in constraints {
        let chain = effective_chain(bundle, constraint, &vector.target_path);
        if chain.is_empty() {
            eval.trace(format!("{constraint}: reset to default (not enforced)"));
            continue;
        }
        evaluate_constraint(bundle, constraint, &chain, &request, eval);
    }
}

/// Policies contributing to the effective policy, most specific first. Empty means the
/// constraint was reset to its default.
fn effective_chain<'a>(
    bundle: &'a GcpBundle,
    constraint: &str,
    target_path: &[String],
) -> Vec<&'a GcpOrgPolicy> {
    let mut chain = Vec::new();
    for target in target_path.iter().rev() {
        let Some(policy) = bundle
            .org_policies
            .iter()
            .find(|p| p.parent_target == *target && p.constraint_name == constraint)
        else {
            continue;
        };
        if policy.reset {
            break;
        }
        chain.push(policy);
        if !policy.inherit_from_parent {
            break;
        }
    }
    chain
}

fn evaluate_constraint(
    bundle: &GcpBundle,
    constraint: &str,
    chain: &[&GcpOrgPolicy],
    request: &GcpRequest<'_>,
    eval: &mut Evaluation,
) {
    let source = chain
        .iter()
        .map(|p| format!("{} @ {}", p.logical_id, p.parent_target))
        .collect::<Vec<_>>()
        .join(" + ");
    let where_ = format!("{constraint} via {source}");
    if constraint == RESOURCE_LOCATIONS {
        evaluate_locations(&where_, chain, request, eval);
        return;
    }
    let enforced = match boolean_enforcement(chain[0], request.now) {
        Ok((enforced, why)) => {
            eval.trace(format!("{where_}: enforce={enforced} ({why})"));
            enforced
        }
        Err(e) => {
            eval.unsimulated(format!("{where_}: {e}"));
            return;
        }
    };
    if !enforced {
        return;
    }
    let artifact = format!("gcp:{}#{constraint}", chain[0].logical_id);
    if constraint.starts_with("custom.") {
        match find_custom(bundle, constraint) {
            Some(custom) => evaluate_custom(&where_, custom, &artifact, request, eval),
            None => eval.unsimulated(format!(
                "{where_}: no GcpCustomConstraint named `{constraint}` in bundle"
            )),
        }
        return;
    }
    match managed_boolean_violation(constraint, request) {
        Some(Ok(Some(why))) => {
            eval.trace(format!("{where_}: VIOLATED — {why}"));
            eval.deny(artifact);
        }
        Some(Ok(None)) => eval.trace(format!("{where_}: compliant or not applicable")),
        Some(Err(e)) => eval.unsimulated(format!("{where_}: {e}")),
        None => eval.unsimulated(format!(
            "{where_}: no simulation hook for managed constraint `{constraint}`"
        )),
    }
}

/// Boolean enforcement of the most specific policy: matching conditional rule first,
/// then the unconditional rule, else the default (not enforced).
fn boolean_enforcement(policy: &GcpOrgPolicy, now: Instant) -> Result<(bool, String), String> {
    for rule in policy.rules.iter().filter(|r| r.condition_cel.is_some()) {
        if condition_holds(rule, now)? {
            let condition = rule.condition_cel.as_deref().unwrap_or_default();
            return Ok((
                rule.enforce.unwrap_or(false),
                format!("conditional rule `{condition}` holds"),
            ));
        }
    }
    match policy.rules.iter().find(|r| r.condition_cel.is_none()) {
        Some(rule) => Ok((
            rule.enforce.unwrap_or(false),
            "unconditional rule".to_owned(),
        )),
        None => Ok((false, "no applicable rule".to_owned())),
    }
}

fn condition_holds(rule: &GcpOrgPolicyRule, now: Instant) -> Result<bool, String> {
    match &rule.condition_cel {
        None => Ok(true),
        Some(source) => eval_bool(source, &Activation::gcp(None, now))
            .map_err(|e| format!("rule condition `{source}`: {e}")),
    }
}

fn find_custom<'a>(bundle: &'a GcpBundle, constraint: &str) -> Option<&'a GcpCustomConstraint> {
    let suffix = format!("/customConstraints/{constraint}");
    bundle
        .custom_constraints
        .iter()
        .find(|c| c.name == constraint || c.name.ends_with(&suffix))
}

fn evaluate_custom(
    where_: &str,
    custom: &GcpCustomConstraint,
    artifact: &str,
    request: &GcpRequest<'_>,
    eval: &mut Evaluation,
) {
    let type_applies = custom
        .resource_types
        .iter()
        .any(|t| t == request.resource_type);
    let method_applies = custom
        .method_types
        .iter()
        .any(|m| m.eq_ignore_ascii_case(request.method));
    if !type_applies || !method_applies {
        eval.trace(format!(
            "{where_}: custom constraint {} not applicable to {} {}",
            custom.logical_id, request.method, request.resource_type
        ));
        return;
    }
    let activation = Activation::gcp(Some(request.resource), request.now);
    let holds = match eval_bool(&custom.condition_cel, &activation) {
        Ok(holds) => holds,
        Err(e) => {
            eval.unsimulated(format!("{where_}: CEL `{}`: {e}", custom.condition_cel));
            return;
        }
    };
    let denied = match custom.action_type {
        GcpActionType::Deny => holds,
        GcpActionType::Allow => !holds,
    };
    let verdict = if denied { "DENY" } else { "allow" };
    eval.trace(format!(
        "{where_}: CEL `{}` => {holds} (actionType {:?}) => {verdict}",
        custom.condition_cel, custom.action_type
    ));
    if denied {
        eval.deny(artifact);
    }
}

/// `Some(Ok(Some(reason)))` = violation, `Some(Ok(None))` = compliant/not applicable,
/// `None` = no simulation hook for this managed constraint.
fn managed_boolean_violation(
    constraint: &str,
    request: &GcpRequest<'_>,
) -> Option<Result<Option<String>, String>> {
    let creates_or_updates = ["CREATE", "UPDATE"]
        .iter()
        .any(|m| m.eq_ignore_ascii_case(request.method));
    let applies = request.resource_type == BUCKET && creates_or_updates;
    let iam = request.resource.get("iamConfiguration");
    match constraint {
        PUBLIC_ACCESS_PREVENTION => Some(Ok(applies
            .then(|| {
                let pap = iam
                    .and_then(|c| c.get("publicAccessPrevention"))
                    .and_then(Value::as_str);
                (!pap.is_some_and(|p| p.eq_ignore_ascii_case("enforced"))).then(|| {
                    format!(
                        "bucket iamConfiguration.publicAccessPrevention is {:?}, must be \"enforced\"",
                        pap
                    )
                })
            })
            .flatten())),
        UNIFORM_BUCKET_LEVEL_ACCESS => Some(Ok(applies
            .then(|| {
                let ubla = iam
                    .and_then(|c| c.get("uniformBucketLevelAccess"))
                    .and_then(|u| u.get("enabled"))
                    .and_then(Value::as_bool);
                (ubla != Some(true)).then(|| {
                    "bucket uniformBucketLevelAccess.enabled is not true".to_owned()
                })
            })
            .flatten())),
        _ => None,
    }
}

fn evaluate_locations(
    where_: &str,
    chain: &[&GcpOrgPolicy],
    request: &GcpRequest<'_>,
    eval: &mut Evaluation,
) {
    if !request.method.eq_ignore_ascii_case("CREATE") {
        eval.trace(format!("{where_}: only enforced on CREATE"));
        return;
    }
    let Some(location) = request.location else {
        eval.trace(format!(
            "{where_}: resource has no location; not applicable"
        ));
        return;
    };
    let mut rules = Vec::new();
    for policy in chain {
        let mut matched_conditional = false;
        for rule in policy.rules.iter().filter(|r| r.condition_cel.is_some()) {
            match condition_holds(rule, request.now) {
                Ok(true) => {
                    rules.push(rule);
                    matched_conditional = true;
                }
                Ok(false) => {}
                Err(e) => {
                    eval.unsimulated(format!("{where_}: {e}"));
                    return;
                }
            }
        }
        if !matched_conditional {
            rules.extend(policy.rules.iter().filter(|r| r.condition_cel.is_none()));
        }
    }
    let artifact = format!("gcp:{}#{RESOURCE_LOCATIONS}", chain[0].logical_id);
    match list_verdict(&rules, location) {
        Some(why) => {
            eval.trace(format!("{where_}: location `{location}` DENIED — {why}"));
            eval.deny(artifact);
        }
        None => eval.trace(format!("{where_}: location `{location}` allowed")),
    }
}

/// `Some(reason)` when the value is denied by the merged list rules.
fn list_verdict(rules: &[&GcpOrgPolicyRule], value: &str) -> Option<String> {
    if rules.iter().any(|r| r.deny_all == Some(true)) {
        return Some("denyAll".to_owned());
    }
    if rules.iter().any(|r| r.allow_all == Some(true)) {
        return None;
    }
    if let Some(hit) = rules
        .iter()
        .flat_map(|r| &r.denied_values)
        .find(|d| location_matches(d, value))
    {
        return Some(format!("matches deniedValues entry `{hit}`"));
    }
    let allowed: Vec<&String> = rules.iter().flat_map(|r| &r.allowed_values).collect();
    if !allowed.is_empty() && !allowed.iter().any(|a| location_matches(a, value)) {
        let list = allowed
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(format!("not in allowedValues [{list}]"));
    }
    None
}

/// Match a `gcp.resourceLocations` value (`in:<group>-locations` or a literal location).
pub fn location_matches(value: &str, location: &str) -> bool {
    let location = location.to_ascii_lowercase();
    let value = value.to_ascii_lowercase();
    match value.strip_prefix("in:") {
        Some(group) => {
            let group = group.strip_suffix("-locations").unwrap_or(group);
            location == group || location.starts_with(&format!("{group}-"))
        }
        None => location == value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_groups() {
        assert!(location_matches("in:us-east1-locations", "us-east1"));
        assert!(location_matches("in:us-east1-locations", "us-east1-b"));
        assert!(!location_matches("in:us-east1-locations", "us-east4"));
        assert!(!location_matches(
            "in:europe-west1-locations",
            "europe-west10"
        ));
        assert!(location_matches("in:us-locations", "us-west2"));
        assert!(location_matches("in:us-locations", "US"));
        assert!(location_matches("us-west2", "us-west2"));
        assert!(!location_matches("us-west2", "us-west2-a"));
    }

    fn rule(allowed: &[&str], denied: &[&str]) -> GcpOrgPolicyRule {
        GcpOrgPolicyRule {
            enforce: None,
            allow_all: None,
            deny_all: None,
            allowed_values: allowed.iter().map(|s| (*s).to_owned()).collect(),
            denied_values: denied.iter().map(|s| (*s).to_owned()).collect(),
            condition_cel: None,
        }
    }

    #[test]
    fn list_rules() {
        let allow = rule(&["in:us-east1-locations"], &[]);
        assert!(list_verdict(&[&allow], "us-east1").is_none());
        assert!(list_verdict(&[&allow], "asia-southeast1").is_some());
        let deny = rule(&[], &["in:us-east1-locations"]);
        assert!(list_verdict(&[&deny], "us-east1-c").is_some());
        assert!(list_verdict(&[&deny], "us-west2").is_none());
        let mut deny_all = rule(&[], &[]);
        deny_all.deny_all = Some(true);
        assert!(list_verdict(&[&deny_all], "us-east1").is_some());
        assert!(list_verdict(&[], "anywhere").is_none());
    }
}

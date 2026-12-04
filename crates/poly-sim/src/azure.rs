//! Azure Policy (ARM admission) evaluator.
//!
//! Semantics modelled:
//! - Assignments whose `scopeId` is any scope on `vector.target_path` apply, unless
//!   `enforcementMode` is `DoNotEnforce`.
//! - An `AzureExemption` on any scope of the path for that assignment exempts the request only
//!   while `nowUtc < expiresOn` (expired exemptions grant nothing). An exemption with empty
//!   `policyDefinitionReferenceIds` exempts the whole assignment; a non-empty list exempts only
//!   the Initiative members with those `referenceId`s, so sibling members stay enforced.
//! - Initiatives are expanded to their members; `[parameters('x')]` references resolve against
//!   the assignment's parameter values (then the definition's `defaultValue`).
//! - Custom `policyRule` trees: `allOf`, `anyOf`, `not`, `field` / `value` conditions with
//!   `equals`, `notEquals`, `in`, `notIn`, `like`, `notLike`, `contains`, `notContains`,
//!   `containsKey`, `notContainsKey`, `exists`, `less`, `lessOrEquals`, `greater`,
//!   `greaterOrEquals`. String comparisons are case-insensitive, as in ARM.
//! - `[*]` aliases evaluate the condition for every array element and AND the results.
//! - Verified built-ins referenced by the Golden 5, v0.2 and v0.7 controls are simulated by their
//!   published rules. Any other built-in GUID is reported as unsimulated (fail-closed).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use poly_ir::{
    AzureAssignment, AzureBundle, AzureEnforcementMode, AzurePolicyRef, ConformanceVector, SimInput,
};

use crate::Evaluation;
use crate::glob::{Wildcards, wildcard_match};
use crate::time::{Instant, parse_rfc3339};

/// `Allowed locations`.
pub const BUILTIN_ALLOWED_LOCATIONS: &str = "e56962a6-4747-49cd-b67b-bf8b01975c4c";
/// `Storage accounts should disable public network access`.
pub const BUILTIN_STORAGE_DISABLE_PUBLIC_NETWORK: &str = "b2982f36-99f2-4db5-8eff-283140c09693";
/// `Require a tag on resources`.
pub const BUILTIN_REQUIRE_TAG: &str = "871b6d14-10aa-478d-b590-94f262ecfa99";
/// `Require a tag and its value on resources`.
pub const BUILTIN_REQUIRE_TAG_AND_VALUE: &str = "1e30110a-5ceb-460c-a204-c1c3969c6d62";
/// `Network interfaces should not have public IPs` (always `deny`).
pub const BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY: &str = "83a86a26-fd1f-447c-b59d-e51f44264114";
/// `Storage accounts should prevent shared key access` (`effect` defaults to `Audit`).
pub const BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT: &str = "8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54";
/// `Secure transfer to storage accounts should be enabled` (`effect` defaults to `Audit`).
pub const BUILTIN_STORAGE_HTTPS_ONLY_AUDIT: &str = "404c3081-a854-4457-ae30-26a93ef643f9";
/// `Storage accounts should have the specified minimum TLS version` (`effect` defaults to
/// `Audit`, `minimumTlsVersion` to `TLS1_2`).
pub const BUILTIN_STORAGE_MIN_TLS_AUDIT: &str = "fe83a0eb-a853-422d-aac2-1bffd182c5d0";
/// `Key vaults should have deletion protection enabled` (`effect` defaults to `Audit`).
pub const BUILTIN_KEYVAULT_DELETION_PROTECTION: &str = "0b60c0b2-2dc2-4e1c-b5c9-abbed971de53";
/// `Managed disks should disable public network access` (`effect` defaults to `Audit`).
pub const BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS: &str = "8405fdab-1faf-48aa-b702-999c9c172094";
const STORAGE_ACCOUNTS: &str = "Microsoft.Storage/storageAccounts";

/// Simulated ARM resource payload.
#[derive(Debug)]
pub(crate) struct ArmResource<'a> {
    pub(crate) resource_type: &'a str,
    pub(crate) location: &'a str,
    pub(crate) properties: &'a Value,
    pub(crate) tags: &'a BTreeMap<String, String>,
}

/// One concrete policy definition to evaluate, with its resolved parameter values.
#[derive(Debug)]
struct ResolvedPolicy {
    /// Initiative member `referenceId`; `None` for a direct single-definition assignment.
    reference_id: Option<String>,
    label: String,
    rule: Value,
    params: BTreeMap<String, Value>,
}

pub(crate) fn evaluate(
    bundle: &AzureBundle,
    vector: &ConformanceVector,
    now: Instant,
    eval: &mut Evaluation,
) {
    let SimInput::AzureArmResource {
        resource_type,
        location,
        properties,
        tags,
    } = &vector.input
    else {
        eval.unsimulated("Azure evaluator received a non-Azure input");
        return;
    };
    let resource = ArmResource {
        resource_type,
        location,
        properties,
        tags,
    };
    eval.trace(format!(
        "Azure ARM admission: type={resource_type} location={location}"
    ));

    for assignment in &bundle.assignments {
        if !vector.target_path.contains(&assignment.scope_id) {
            continue;
        }
        let where_ = format!(
            "assignment {} @ {}",
            assignment.logical_id, assignment.scope_id
        );
        if assignment.enforcement_mode == AzureEnforcementMode::DoNotEnforce {
            eval.trace(format!("{where_}: enforcementMode DoNotEnforce, skipped"));
            continue;
        }
        let exempted = match exemption_for(bundle, assignment, &vector.target_path, now, eval) {
            Ok(Exempted::Assignment(exemption)) => {
                eval.trace(format!(
                    "{where_}: exempted by active exemption {exemption}"
                ));
                continue;
            }
            Ok(Exempted::Members(members)) => members,
            Err(e) => {
                eval.unsimulated(format!("{where_}: {e}"));
                continue;
            }
        };
        let policies = match expand_assignment(bundle, assignment) {
            Ok(p) => p,
            Err(e) => {
                eval.unsimulated(format!("{where_}: {e}"));
                continue;
            }
        };
        if let Err(e) = check_member_exemptions(&exempted, &policies) {
            eval.unsimulated(format!("{where_}: {e}"));
            continue;
        }
        for policy in policies {
            let member_exemption = policy.reference_id.as_ref().and_then(|r| exempted.get(r));
            if let Some(exemption) = member_exemption {
                eval.trace(format!(
                    "{where_} / {}: member exempted by active exemption {exemption}",
                    policy.label
                ));
                continue;
            }
            apply_policy(&where_, assignment, &policy, &resource, eval);
        }
    }
}

fn apply_policy(
    where_: &str,
    assignment: &AzureAssignment,
    policy: &ResolvedPolicy,
    resource: &ArmResource<'_>,
    eval: &mut Evaluation,
) {
    let label = format!("{where_} / {}", policy.label);
    match evaluate_rule(&policy.rule, &policy.params, resource) {
        Ok(Some(effect)) if effect.eq_ignore_ascii_case("deny") => {
            eval.trace(format!("{label}: if-condition TRUE, effect Deny"));
            eval.deny(format!("azure:{}#{}", assignment.logical_id, policy.label));
        }
        Ok(Some(effect)) => eval.trace(format!(
            "{label}: if-condition TRUE but effect `{effect}` is not preventive"
        )),
        Ok(None) => eval.trace(format!("{label}: if-condition false (compliant)")),
        Err(e) => eval.unsimulated(format!("{label}: {e}")),
    }
}

/// Active exemptions covering one assignment on the request's scope path.
#[derive(Debug)]
enum Exempted {
    /// An exemption without `policyDefinitionReferenceIds` covers the whole assignment.
    Assignment(String),
    /// Initiative member `referenceId` -> description of the active exemption covering it.
    Members(BTreeMap<String, String>),
}

/// Collects active exemptions covering `assignment` on the path (whole-assignment wins).
fn exemption_for(
    bundle: &AzureBundle,
    assignment: &AzureAssignment,
    target_path: &[String],
    now: Instant,
    eval: &mut Evaluation,
) -> Result<Exempted, String> {
    let mut members = BTreeMap::new();
    for exemption in &bundle.exemptions {
        if exemption.assignment_logical_id != assignment.logical_id
            || !target_path.contains(&exemption.scope_id)
        {
            continue;
        }
        let expires = parse_rfc3339(&exemption.expires_on)
            .map_err(|e| format!("exemption `{}` expiresOn: {e}", exemption.logical_id))?;
        if now >= expires {
            eval.trace(format!(
                "exemption {} @ {} EXPIRED at {expires} (now {now}); grants nothing",
                exemption.logical_id, exemption.scope_id
            ));
            continue;
        }
        let description = format!(
            "{} (scope {}, expires {expires})",
            exemption.logical_id, exemption.scope_id
        );
        if exemption.policy_definition_reference_ids.is_empty() {
            return Ok(Exempted::Assignment(description));
        }
        if !matches!(assignment.policy_ref, AzurePolicyRef::Initiative { .. }) {
            return Err(format!(
                "exemption `{}` lists policyDefinitionReferenceIds but assignment `{}` does not target an Initiative",
                exemption.logical_id, assignment.logical_id
            ));
        }
        for reference_id in &exemption.policy_definition_reference_ids {
            members
                .entry(reference_id.clone())
                .or_insert_with(|| description.clone());
        }
    }
    Ok(Exempted::Members(members))
}

/// ARM rejects exemptions naming `referenceId`s absent from the assigned Initiative.
fn check_member_exemptions(
    exempted: &BTreeMap<String, String>,
    policies: &[ResolvedPolicy],
) -> Result<(), String> {
    let known: BTreeSet<&str> = policies
        .iter()
        .filter_map(|p| p.reference_id.as_deref())
        .collect();
    match exempted.keys().find(|r| !known.contains(r.as_str())) {
        Some(unknown) => Err(format!(
            "exemption references unknown Initiative member `{unknown}`"
        )),
        None => Ok(()),
    }
}

fn expand_assignment(
    bundle: &AzureBundle,
    assignment: &AzureAssignment,
) -> Result<Vec<ResolvedPolicy>, String> {
    let assignment_params = unwrap_parameter_values(&assignment.parameter_values);
    match &assignment.policy_ref {
        AzurePolicyRef::Initiative { logical_id } => {
            let initiative = bundle
                .initiatives
                .iter()
                .find(|i| i.logical_id == *logical_id)
                .ok_or_else(|| format!("references missing initiative `{logical_id}`"))?;
            let mut out = Vec::new();
            for member in &initiative.members {
                let mut params = BTreeMap::new();
                for (name, value) in unwrap_parameter_values(&member.parameter_values) {
                    params.insert(name, resolve_parameters(&value, &assignment_params)?);
                }
                let label = format!("{}:{}", initiative.logical_id, member.reference_id);
                let mut policy = resolve_definition(bundle, &member.policy_ref, label, params)?;
                policy.reference_id = Some(member.reference_id.clone());
                out.push(policy);
            }
            Ok(out)
        }
        direct => {
            let label = describe_ref(direct);
            Ok(vec![resolve_definition(
                bundle,
                direct,
                label,
                assignment_params,
            )?])
        }
    }
}

fn describe_ref(policy_ref: &AzurePolicyRef) -> String {
    match policy_ref {
        AzurePolicyRef::Builtin { guid, .. } => format!("builtin:{guid}"),
        AzurePolicyRef::Custom { logical_id } => format!("custom:{logical_id}"),
        AzurePolicyRef::Initiative { logical_id } => format!("initiative:{logical_id}"),
    }
}

fn resolve_definition(
    bundle: &AzureBundle,
    policy_ref: &AzurePolicyRef,
    label: String,
    mut params: BTreeMap<String, Value>,
) -> Result<ResolvedPolicy, String> {
    match policy_ref {
        AzurePolicyRef::Builtin { guid, .. } => {
            let rule = builtin_rule(guid, &mut params)?;
            Ok(ResolvedPolicy {
                reference_id: None,
                label,
                rule,
                params,
            })
        }
        AzurePolicyRef::Custom { logical_id } => {
            let definition = bundle
                .custom_definitions
                .iter()
                .find(|d| d.logical_id == *logical_id)
                .ok_or_else(|| format!("references missing custom definition `{logical_id}`"))?;
            for (name, spec) in &definition.parameters {
                if let Some(default) = spec.get("defaultValue") {
                    params
                        .entry(name.clone())
                        .or_insert_with(|| default.clone());
                }
            }
            Ok(ResolvedPolicy {
                reference_id: None,
                label,
                rule: definition.policy_rule.clone(),
                params,
            })
        }
        AzurePolicyRef::Initiative { logical_id } => Err(format!(
            "nested initiative `{logical_id}` inside an initiative is not valid ARM"
        )),
    }
}

/// Published `policyRule`s of the verified built-ins exercised by the conformance suites.
fn builtin_rule(guid: &str, params: &mut BTreeMap<String, Value>) -> Result<Value, String> {
    let guid = guid.to_ascii_lowercase();
    let tag_name = |params: &BTreeMap<String, Value>| -> Result<String, String> {
        params
            .get("tagName")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("built-in {guid} requires string parameter `tagName`"))
    };
    let rule = match guid.as_str() {
        BUILTIN_ALLOWED_LOCATIONS => {
            default_param(params, "effect", json!("Deny"));
            json!({
                "if": {"allOf": [
                    {"field": "location", "notIn": "[parameters('listOfAllowedLocations')]"},
                    {"field": "location", "notEquals": "global"},
                    {"field": "type", "notEquals": "Microsoft.AzureActiveDirectory/b2cDirectories"}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        BUILTIN_STORAGE_DISABLE_PUBLIC_NETWORK => {
            default_param(params, "effect", json!("Audit"));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": STORAGE_ACCOUNTS},
                    {"field": "Microsoft.Storage/storageAccounts/publicNetworkAccess",
                     "notEquals": "Disabled"}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        BUILTIN_REQUIRE_TAG => json!({
            "if": {"field": format!("tags['{}']", tag_name(params)?), "exists": "false"},
            "then": {"effect": "deny"}
        }),
        BUILTIN_REQUIRE_TAG_AND_VALUE => json!({
            "if": {"field": format!("tags['{}']", tag_name(params)?),
                   "notEquals": "[parameters('tagValue')]"},
            "then": {"effect": "deny"}
        }),
        // `[*]` ANDs per element, so `not(all elements lack a public IP)` denies a NIC with ANY
        // public IP configuration, and allows private-only or empty `ipConfigurations`.
        BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY => json!({
            "if": {"allOf": [
                {"field": "type", "equals": "Microsoft.Network/networkInterfaces"},
                {"not": {
                    "field": "Microsoft.Network/networkInterfaces/ipconfigurations[*].publicIpAddress.id",
                    "notLike": "*"
                }}
            ]},
            "then": {"effect": "deny"}
        }),
        // `excludedManagedByResourceProviders` only exempts resources with a `managedBy`
        // provider; simulated ARM payloads carry none, so the exclusion never applies.
        BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT => {
            default_param(params, "effect", json!("Audit"));
            default_param(params, "excludedManagedByResourceProviders", json!([]));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": STORAGE_ACCOUNTS},
                    {"field": "Microsoft.Storage/storageAccounts/allowSharedKeyAccess",
                     "notEquals": false}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        // An absent property is treated as non-compliant (the published rule's pre-2019-04-01
        // API-version branch): the request payload alone cannot prove the secure default.
        BUILTIN_STORAGE_HTTPS_ONLY_AUDIT => {
            default_param(params, "effect", json!("Audit"));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": STORAGE_ACCOUNTS},
                    {"field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
                     "notEquals": true}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        // `TLS1_0` < `TLS1_1` < `TLS1_2` < `TLS1_3` orders correctly as strings.
        BUILTIN_STORAGE_MIN_TLS_AUDIT => {
            default_param(params, "effect", json!("Audit"));
            default_param(params, "minimumTlsVersion", json!("TLS1_2"));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": STORAGE_ACCOUNTS},
                    {"anyOf": [
                        {"field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
                         "exists": "false"},
                        {"field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
                         "less": "[parameters('minimumTlsVersion')]"}
                    ]}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        // Published rule v2.1.0. Its pre-2019-09-01 `requestContext().apiVersion` branch (absent
        // `enableSoftDelete` is non-compliant) is not simulated: current API versions make soft
        // delete mandatory, so only an explicit `enableSoftDelete: false` violates it.
        BUILTIN_KEYVAULT_DELETION_PROTECTION => {
            default_param(params, "effect", json!("Audit"));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": "Microsoft.KeyVault/vaults"},
                    {"field": "Microsoft.KeyVault/vaults/createMode", "notEquals": "recover"},
                    {"anyOf": [
                        {"field": "Microsoft.KeyVault/vaults/enableSoftDelete", "equals": "false"},
                        {"field": "Microsoft.KeyVault/vaults/enablePurgeProtection",
                         "exists": "false"},
                        {"field": "Microsoft.KeyVault/vaults/enablePurgeProtection",
                         "equals": "false"}
                    ]}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        // Published rule v2.1.0: compliant when `networkAccessPolicy` is `DenyAll` /
        // `AllowPrivate` or `publicNetworkAccess` is `Disabled`.
        BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS => {
            default_param(params, "effect", json!("Audit"));
            json!({
                "if": {"allOf": [
                    {"field": "type", "equals": "Microsoft.Compute/disks"},
                    {"field": "Microsoft.Compute/disks/networkAccessPolicy",
                     "notIn": ["DenyAll", "AllowPrivate"]},
                    {"field": "Microsoft.Compute/disks/publicNetworkAccess",
                     "notEquals": "Disabled"}
                ]},
                "then": {"effect": "[parameters('effect')]"}
            })
        }
        other => {
            return Err(format!(
                "no simulation hook for built-in policy GUID `{other}`"
            ));
        }
    };
    Ok(rule)
}

/// Apply a built-in definition's `defaultValue` when the assignment leaves `name` unset.
fn default_param(params: &mut BTreeMap<String, Value>, name: &str, value: Value) {
    params.entry(name.to_owned()).or_insert(value);
}

/// Strip the ARM `{ "value": X }` wrapper from parameter values.
fn unwrap_parameter_values(raw: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    raw.iter()
        .map(|(name, value)| {
            let inner = value.get("value").cloned().unwrap_or_else(|| value.clone());
            (name.clone(), inner)
        })
        .collect()
}

/// Resolve a `[parameters('name')]` ARM template expression; other values pass through.
fn resolve_parameters(value: &Value, params: &BTreeMap<String, Value>) -> Result<Value, String> {
    let Value::String(s) = value else {
        return Ok(value.clone());
    };
    if s.starts_with("[[") || !s.starts_with('[') {
        return Ok(value.clone());
    }
    let name = s
        .strip_prefix("[parameters('")
        .and_then(|rest| rest.strip_suffix("')]"))
        .ok_or_else(|| format!("unsupported ARM template expression `{s}`"))?;
    params
        .get(name)
        .cloned()
        .ok_or_else(|| format!("parameter `{name}` has no value"))
}

/// Evaluate a `policyRule`; `Some(effect)` when the `if` condition matched.
pub(crate) fn evaluate_rule(
    rule: &Value,
    params: &BTreeMap<String, Value>,
    resource: &ArmResource<'_>,
) -> Result<Option<String>, String> {
    let condition = rule.get("if").ok_or("policyRule has no `if`")?;
    if !evaluate_condition(condition, params, resource, 0)? {
        return Ok(None);
    }
    let effect = rule
        .get("then")
        .and_then(|t| t.get("effect"))
        .ok_or("policyRule has no `then.effect`")?;
    match resolve_parameters(effect, params)? {
        Value::String(effect) => Ok(Some(effect)),
        other => Err(format!("effect must resolve to a string, got {other}")),
    }
}

const MAX_RULE_DEPTH: usize = 64;

fn evaluate_condition(
    node: &Value,
    params: &BTreeMap<String, Value>,
    resource: &ArmResource<'_>,
    depth: usize,
) -> Result<bool, String> {
    if depth > MAX_RULE_DEPTH {
        return Err(format!(
            "policyRule nesting exceeds {MAX_RULE_DEPTH} levels"
        ));
    }
    let Value::Object(map) = node else {
        return Err(format!(
            "policyRule condition must be an object, got {node}"
        ));
    };
    if let Some(children) = get_ci(map, "allOf") {
        let mut all = true;
        for child in as_array(children, "allOf")? {
            all &= evaluate_condition(child, params, resource, depth + 1)?;
        }
        return Ok(all);
    }
    if let Some(children) = get_ci(map, "anyOf") {
        let mut any = false;
        for child in as_array(children, "anyOf")? {
            any |= evaluate_condition(child, params, resource, depth + 1)?;
        }
        return Ok(any);
    }
    if let Some(child) = get_ci(map, "not") {
        return Ok(!evaluate_condition(child, params, resource, depth + 1)?);
    }
    let subject = if let Some(field) = get_ci(map, "field") {
        let field = resolve_parameters(field, params)?;
        let field = field.as_str().ok_or("`field` must be a string")?;
        resolve_field(field, resource)
    } else if let Some(value) = get_ci(map, "value") {
        FieldValue::Scalar(Some(resolve_parameters(value, params)?))
    } else if get_ci(map, "count").is_some() {
        return Err("`count` conditions are not simulated".into());
    } else {
        return Err(format!("unrecognized policyRule condition {node}"));
    };
    let (operator, operand) = map
        .iter()
        .find(|(k, _)| !k.eq_ignore_ascii_case("field") && !k.eq_ignore_ascii_case("value"))
        .ok_or_else(|| format!("condition {node} has no operator"))?;
    let operand = resolve_parameters(operand, params)?;
    match subject {
        FieldValue::Scalar(v) => apply_operator(operator, v.as_ref(), &operand),
        FieldValue::Each(values) => {
            let mut all = true;
            for v in &values {
                all &= apply_operator(operator, v.as_ref(), &operand)?;
            }
            Ok(all)
        }
    }
}

fn as_array<'a>(value: &'a Value, what: &str) -> Result<&'a Vec<Value>, String> {
    value
        .as_array()
        .ok_or_else(|| format!("`{what}` must be an array"))
}

fn get_ci<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v)
}

/// A resolved `field`: a single value, or one value per `[*]` array element.
#[derive(Debug, PartialEq)]
pub(crate) enum FieldValue {
    Scalar(Option<Value>),
    Each(Vec<Option<Value>>),
}

pub(crate) fn resolve_field(field: &str, resource: &ArmResource<'_>) -> FieldValue {
    let lower = field.to_ascii_lowercase();
    match lower.as_str() {
        "type" => return FieldValue::Scalar(Some(Value::String(resource.resource_type.into()))),
        "location" => return FieldValue::Scalar(Some(Value::String(resource.location.into()))),
        "tags" => {
            let tags: Map<String, Value> = resource
                .tags
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            return FieldValue::Scalar(Some(Value::Object(tags)));
        }
        _ => {}
    }
    if let Some(tag) = tag_name_of(field) {
        let value = resource
            .tags
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(tag))
            .map(|(_, v)| Value::String(v.clone()));
        return FieldValue::Scalar(value);
    }
    let prefix = format!("{}/", resource.resource_type.to_ascii_lowercase());
    match lower.strip_prefix(&prefix) {
        Some(_) => walk_alias_path(&field[prefix.len()..], resource.properties),
        // The alias belongs to a different resource type: it does not exist on this payload.
        None => FieldValue::Scalar(None),
    }
}

fn tag_name_of(field: &str) -> Option<&str> {
    let lower = field.to_ascii_lowercase();
    if lower.starts_with("tags[") && field.ends_with(']') && field.len() > 6 {
        let inner = &field[5..field.len() - 1];
        let unquoted = inner.strip_prefix('\'').and_then(|s| s.strip_suffix('\''));
        return Some(unquoted.unwrap_or(inner));
    }
    if lower.starts_with("tags.") {
        return Some(&field[5..]);
    }
    None
}

fn walk_alias_path(path: &str, properties: &Value) -> FieldValue {
    let mut current: Vec<Option<&Value>> = vec![Some(properties)];
    let mut fanned_out = false;
    for segment in path.split('.') {
        let (name, wildcard) = match segment.strip_suffix("[*]") {
            Some(name) => (name, true),
            None => (segment, false),
        };
        let mut next = Vec::new();
        for value in current {
            let child = value
                .and_then(|v| v.as_object())
                .and_then(|o| get_ci(o, name));
            match (wildcard, child) {
                (true, Some(Value::Array(items))) => next.extend(items.iter().map(Some)),
                (true, _) => {}
                (false, child) => next.push(child.filter(|c| !c.is_null())),
            }
        }
        fanned_out |= wildcard;
        current = next;
    }
    if fanned_out {
        FieldValue::Each(current.into_iter().map(|v| v.cloned()).collect())
    } else {
        FieldValue::Scalar(current.into_iter().next().flatten().cloned())
    }
}

fn apply_operator(operator: &str, actual: Option<&Value>, operand: &Value) -> Result<bool, String> {
    let op = operator.to_ascii_lowercase();
    let list = || -> Result<&Vec<Value>, String> {
        operand
            .as_array()
            .ok_or_else(|| format!("`{operator}` expects an array operand, got {operand}"))
    };
    Ok(match op.as_str() {
        "equals" => actual.is_some_and(|a| loose_eq(a, operand)),
        "notequals" => !actual.is_some_and(|a| loose_eq(a, operand)),
        "in" => {
            let l = list()?;
            actual.is_some_and(|a| l.iter().any(|e| loose_eq(a, e)))
        }
        "notin" => {
            let l = list()?;
            !actual.is_some_and(|a| l.iter().any(|e| loose_eq(a, e)))
        }
        "like" => actual.is_some_and(|a| like(a, operand)),
        "notlike" => !actual.is_some_and(|a| like(a, operand)),
        "contains" => actual.is_some_and(|a| contains(a, operand)),
        "notcontains" => !actual.is_some_and(|a| contains(a, operand)),
        "containskey" => actual.is_some_and(|a| contains_key(a, operand)),
        "notcontainskey" => !actual.is_some_and(|a| contains_key(a, operand)),
        "exists" => {
            let want = match operand {
                Value::Bool(b) => *b,
                Value::String(s) if s.eq_ignore_ascii_case("true") => true,
                Value::String(s) if s.eq_ignore_ascii_case("false") => false,
                other => return Err(format!("`exists` expects a boolean, got {other}")),
            };
            actual.is_some() == want
        }
        "less" | "lessorequals" | "greater" | "greaterorequals" => {
            let Some(a) = actual else { return Ok(false) };
            let ordering = compare(a, operand)?;
            match op.as_str() {
                "less" => ordering.is_lt(),
                "lessorequals" => ordering.is_le(),
                "greater" => ordering.is_gt(),
                _ => ordering.is_ge(),
            }
        }
        _ => return Err(format!("policyRule operator `{operator}` is not simulated")),
    })
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn loose_eq(a: &Value, b: &Value) -> bool {
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        return x == y;
    }
    match (scalar_text(a), scalar_text(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
        _ => a == b,
    }
}

fn like(actual: &Value, pattern: &Value) -> bool {
    match (scalar_text(actual), scalar_text(pattern)) {
        (Some(a), Some(p)) => wildcard_match(&p, &a, Wildcards::StarOnly, true),
        _ => false,
    }
}

fn contains(actual: &Value, needle: &Value) -> bool {
    match actual {
        Value::Array(items) => items.iter().any(|i| loose_eq(i, needle)),
        other => match (scalar_text(other), scalar_text(needle)) {
            (Some(a), Some(n)) => a.to_ascii_lowercase().contains(&n.to_ascii_lowercase()),
            _ => false,
        },
    }
}

fn contains_key(actual: &Value, key: &Value) -> bool {
    match (actual.as_object(), key.as_str()) {
        (Some(map), Some(key)) => map.keys().any(|k| k.eq_ignore_ascii_case(key)),
        _ => false,
    }
}

fn compare(a: &Value, b: &Value) -> Result<std::cmp::Ordering, String> {
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        return x
            .partial_cmp(&y)
            .ok_or_else(|| format!("cannot order {x} and {y}"));
    }
    match (a.as_str(), b.as_str()) {
        (Some(x), Some(y)) => Ok(x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())),
        _ => Err(format!("cannot order {a} and {b}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage<'a>(properties: &'a Value, tags: &'a BTreeMap<String, String>) -> ArmResource<'a> {
        ArmResource {
            resource_type: "Microsoft.Storage/storageAccounts",
            location: "eastus",
            properties,
            tags,
        }
    }

    fn rule_matches(rule: Value, resource: &ArmResource<'_>) -> bool {
        match evaluate_rule(&rule, &BTreeMap::new(), resource) {
            Ok(effect) => effect.is_some(),
            Err(e) => panic!("{e}"),
        }
    }

    #[test]
    fn resolves_aliases_tags_and_wildcards() {
        let props = json!({"encryption": {"keySource": "Microsoft.Keyvault"},
                           "logs": [{"enabled": true}, {"enabled": false}]});
        let mut tags = BTreeMap::new();
        tags.insert("Owner".to_owned(), "team".to_owned());
        let r = storage(&props, &tags);
        assert_eq!(
            resolve_field("Microsoft.Storage/storageAccounts/encryption.keySource", &r),
            FieldValue::Scalar(Some(json!("Microsoft.Keyvault")))
        );
        assert_eq!(
            resolve_field("tags['owner']", &r),
            FieldValue::Scalar(Some(json!("team")))
        );
        assert_eq!(resolve_field("tags[missing]", &r), FieldValue::Scalar(None));
        assert_eq!(
            resolve_field("Microsoft.Storage/storageAccounts/logs[*].enabled", &r),
            FieldValue::Each(vec![Some(json!(true)), Some(json!(false))])
        );
        assert_eq!(
            resolve_field("Microsoft.Compute/virtualMachines/osProfile", &r),
            FieldValue::Scalar(None)
        );
    }

    #[test]
    fn logical_operators_and_missing_fields() {
        let props = json!({});
        let tags = BTreeMap::new();
        let r = storage(&props, &tags);
        let deny = |cond: Value| json!({"if": cond, "then": {"effect": "deny"}});
        assert!(rule_matches(
            deny(json!({"field": "location", "in": ["eastus", "westus"]})),
            &r
        ));
        assert!(rule_matches(
            deny(json!({"not": {"field": "type", "like": "Microsoft.Compute/*"}})),
            &r
        ));
        assert!(rule_matches(
            deny(json!({"anyOf": [
                {"field": "location", "equals": "nowhere"},
                {"field": "type", "contains": "storage"}
            ]})),
            &r
        ));
        assert!(rule_matches(
            deny(json!({"field": "tags['x']", "exists": false})),
            &r
        ));
        assert!(rule_matches(
            deny(json!({"field": "Microsoft.Storage/storageAccounts/missing", "notEquals": "a"})),
            &r
        ));
        assert!(!rule_matches(
            deny(json!({"field": "Microsoft.Storage/storageAccounts/missing", "equals": "a"})),
            &r
        ));
    }

    #[test]
    fn unsupported_constructs_are_errors() {
        let props = json!({});
        let tags = BTreeMap::new();
        let r = storage(&props, &tags);
        let rule =
            json!({"if": {"count": {"field": "x[*]"}, "greater": 0}, "then": {"effect": "deny"}});
        assert!(evaluate_rule(&rule, &BTreeMap::new(), &r).is_err());
        let rule =
            json!({"if": {"field": "type", "matchInsensitively": "x"}, "then": {"effect": "deny"}});
        assert!(evaluate_rule(&rule, &BTreeMap::new(), &r).is_err());
        let mut params = BTreeMap::new();
        assert!(builtin_rule("00000000-0000-0000-0000-000000000000", &mut params).is_err());
    }

    #[test]
    fn parameter_expressions_resolve() {
        let mut params = BTreeMap::new();
        params.insert("effect".to_owned(), json!("Deny"));
        assert_eq!(
            resolve_parameters(&json!("[parameters('effect')]"), &params),
            Ok(json!("Deny"))
        );
        assert_eq!(
            resolve_parameters(&json!("[[literal]"), &params),
            Ok(json!("[[literal]"))
        );
        assert!(resolve_parameters(&json!("[concat('a','b')]"), &params).is_err());
        assert!(resolve_parameters(&json!("[parameters('missing')]"), &params).is_err());
    }

    fn builtin_effect(
        guid: &str,
        assigned: &[(&str, Value)],
        resource: &ArmResource<'_>,
    ) -> Option<String> {
        let mut params: BTreeMap<String, Value> = assigned
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect();
        let rule = builtin_rule(guid, &mut params).unwrap_or_else(|e| panic!("{e}"));
        evaluate_rule(&rule, &params, resource).unwrap_or_else(|e| panic!("{e}"))
    }

    fn nic<'a>(properties: &'a Value, tags: &'a BTreeMap<String, String>) -> ArmResource<'a> {
        ArmResource {
            resource_type: "Microsoft.Network/networkInterfaces",
            location: "eastus",
            properties,
            tags,
        }
    }

    #[test]
    fn nic_public_ip_builtin_denies_any_public_ip_configuration() {
        let tags = BTreeMap::new();
        let public = json!({"name": "pub", "publicIpAddress": {"id": "/subscriptions/s/pip"}});
        let private = json!({"name": "priv", "privateIpAddress": "10.0.0.4"});
        let deny = Some("deny".to_owned());
        let cases = [
            (json!({"ipConfigurations": [public.clone()]}), deny.clone()),
            (json!({"ipConfigurations": [private.clone()]}), None),
            (
                json!({"ipConfigurations": [private.clone(), public.clone()]}),
                deny.clone(),
            ),
            (
                json!({"ipConfigurations": [public.clone(), private.clone()]}),
                deny.clone(),
            ),
            (
                json!({"ipConfigurations": [private.clone(), private.clone()]}),
                None,
            ),
            (json!({"ipConfigurations": []}), None),
            (json!({}), None),
            (
                json!({"ipConfigurations": [{"publicIpAddress": null}]}),
                None,
            ),
            (
                json!({"ipConfigurations": [{"publicIpAddress": {"id": null}}]}),
                None,
            ),
        ];
        for (props, expected) in cases {
            let effect =
                builtin_effect(BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY, &[], &nic(&props, &tags));
            assert_eq!(effect, expected, "{props}");
        }
        // The alias belongs to NICs only; other resource types are compliant.
        let props = json!({"ipConfigurations": [public]});
        assert_eq!(
            builtin_effect(
                BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY,
                &[],
                &storage(&props, &tags)
            ),
            None
        );
    }

    fn arm<'a>(
        resource_type: &'a str,
        properties: &'a Value,
        tags: &'a BTreeMap<String, String>,
    ) -> ArmResource<'a> {
        ArmResource {
            resource_type,
            location: "eastus",
            properties,
            tags,
        }
    }

    #[test]
    fn keyvault_deletion_protection_builtin_requires_purge_protection() {
        let tags = BTreeMap::new();
        let deny = [("effect", json!("Deny"))];
        let check = |props: Value, assigned: &[(&str, Value)]| {
            builtin_effect(
                BUILTIN_KEYVAULT_DELETION_PROTECTION,
                assigned,
                &arm("Microsoft.KeyVault/vaults", &props, &tags),
            )
        };
        let denied = Some("Deny".to_owned());
        assert_eq!(
            check(
                json!({"enableSoftDelete": true, "enablePurgeProtection": true}),
                &deny
            ),
            None
        );
        assert_eq!(check(json!({"enablePurgeProtection": true}), &deny), None);
        assert_eq!(check(json!({"enableSoftDelete": true}), &deny), denied);
        assert_eq!(
            check(
                json!({"enableSoftDelete": false, "enablePurgeProtection": true}),
                &deny
            ),
            denied
        );
        assert_eq!(
            check(
                json!({"enableSoftDelete": true, "enablePurgeProtection": false}),
                &deny
            ),
            denied
        );
        assert_eq!(
            check(
                json!({"createMode": "recover", "enableSoftDelete": true}),
                &deny
            ),
            None
        );
        assert_eq!(check(json!({}), &[]), Some("Audit".to_owned()));
        let props = json!({});
        assert_eq!(
            builtin_effect(
                BUILTIN_KEYVAULT_DELETION_PROTECTION,
                &deny,
                &storage(&props, &tags)
            ),
            None
        );
    }

    #[test]
    fn compute_disk_public_network_builtin_allows_private_disks() {
        let tags = BTreeMap::new();
        let deny = [("effect", json!("Deny"))];
        let check = |props: Value| {
            builtin_effect(
                BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS,
                &deny,
                &arm("Microsoft.Compute/disks", &props, &tags),
            )
        };
        let denied = Some("Deny".to_owned());
        assert_eq!(check(json!({"networkAccessPolicy": "AllowAll"})), denied);
        assert_eq!(check(json!({})), denied);
        assert_eq!(check(json!({"networkAccessPolicy": "DenyAll"})), None);
        assert_eq!(check(json!({"networkAccessPolicy": "AllowPrivate"})), None);
        assert_eq!(
            check(json!({"networkAccessPolicy": "AllowAll", "publicNetworkAccess": "Disabled"})),
            None
        );
        assert_eq!(
            check(json!({"networkAccessPolicy": "AllowAll", "publicNetworkAccess": "Enabled"})),
            denied
        );
    }

    #[test]
    fn storage_shared_key_builtin_defaults_to_audit() {
        let tags = BTreeMap::new();
        let check = |props: Value, assigned: &[(&str, Value)]| {
            builtin_effect(
                BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
                assigned,
                &storage(&props, &tags),
            )
        };
        let audit = Some("Audit".to_owned());
        assert_eq!(check(json!({"allowSharedKeyAccess": true}), &[]), audit);
        assert_eq!(check(json!({}), &[]), audit);
        assert_eq!(check(json!({"allowSharedKeyAccess": false}), &[]), None);
        assert_eq!(check(json!({"allowSharedKeyAccess": "False"}), &[]), None);
        assert_eq!(
            check(
                json!({"allowSharedKeyAccess": true}),
                &[("effect", json!("Deny"))]
            ),
            Some("Deny".to_owned())
        );
        let props = json!({"allowSharedKeyAccess": true});
        assert_eq!(
            builtin_effect(
                BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
                &[],
                &nic(&props, &tags)
            ),
            None
        );
    }

    #[test]
    fn storage_https_only_builtin_defaults_to_audit() {
        let tags = BTreeMap::new();
        let check = |props: Value, assigned: &[(&str, Value)]| {
            builtin_effect(
                BUILTIN_STORAGE_HTTPS_ONLY_AUDIT,
                assigned,
                &storage(&props, &tags),
            )
        };
        let audit = Some("Audit".to_owned());
        assert_eq!(
            check(json!({"supportsHttpsTrafficOnly": false}), &[]),
            audit
        );
        assert_eq!(check(json!({}), &[]), audit);
        assert_eq!(check(json!({"supportsHttpsTrafficOnly": true}), &[]), None);
        assert_eq!(
            check(
                json!({"supportsHttpsTrafficOnly": false}),
                &[("effect", json!("Deny"))]
            ),
            Some("Deny".to_owned())
        );
        assert_eq!(
            check(
                json!({"supportsHttpsTrafficOnly": false}),
                &[("effect", json!("Disabled"))]
            ),
            Some("Disabled".to_owned())
        );
    }

    #[test]
    fn storage_min_tls_builtin_orders_versions() {
        let tags = BTreeMap::new();
        let check = |version: Option<&str>, assigned: &[(&str, Value)]| {
            let props = match version {
                Some(v) => json!({"minimumTlsVersion": v}),
                None => json!({}),
            };
            builtin_effect(
                BUILTIN_STORAGE_MIN_TLS_AUDIT,
                assigned,
                &storage(&props, &tags),
            )
        };
        let audit = Some("Audit".to_owned());
        assert_eq!(check(Some("TLS1_0"), &[]), audit);
        assert_eq!(check(Some("TLS1_1"), &[]), audit);
        assert_eq!(check(Some("tls1_0"), &[]), audit);
        assert_eq!(check(None, &[]), audit);
        assert_eq!(check(Some("TLS1_2"), &[]), None);
        assert_eq!(check(Some("TLS1_3"), &[]), None);
        let tls13 = [("minimumTlsVersion", json!("TLS1_3"))];
        assert_eq!(check(Some("TLS1_2"), &tls13), audit);
        assert_eq!(check(Some("TLS1_3"), &tls13), None);
        let deny = [
            ("effect", json!("Deny")),
            ("minimumTlsVersion", json!("TLS1_2")),
        ];
        assert_eq!(check(Some("TLS1_0"), &deny), Some("Deny".to_owned()));
        assert_eq!(check(Some("TLS1_2"), &deny), None);
    }
}

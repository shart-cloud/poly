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
//! - Managed list constraints with a simulation hook share one rule merge (inheritance,
//!   conditional rules, `allowAll` / `denyAll` / `allowedValues` / `deniedValues`):
//!   `gcp.resourceLocations` (`in:` value groups), `compute.vmExternalIpAccess` (instance name),
//!   `gcp.restrictServiceUsage` (service name) and `iam.allowedPolicyMemberDomains` (every
//!   member customer ID). `in:` / `under:` values on the latter three are unsimulated.
//! - Managed boolean constraints with a simulation hook: `storage.publicAccessPrevention`,
//!   `storage.uniformBucketLevelAccess`, `sql.restrictPublicIp` and
//!   `iam.disableServiceAccountKeyCreation`, `cloudkms.disableBeforeDestroy`,
//!   `compute.skipDefaultNetworkCreation`, `compute.requireShieldedVm` and
//!   `compute.disableSerialPortAccess`.
//! - Anything else is reported as unsimulated (fail-closed).

use std::collections::BTreeSet;

use serde_json::Value;

use poly_ir::{
    ConformanceVector, GcpActionType, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    GcpOrgPolicyRule, SimInput,
};

use crate::Evaluation;
use crate::cel::{Activation, eval_bool};
use crate::time::Instant;

pub const RESOURCE_LOCATIONS: &str = "constraints/gcp.resourceLocations";
pub const PUBLIC_ACCESS_PREVENTION: &str = "constraints/storage.publicAccessPrevention";
pub const UNIFORM_BUCKET_LEVEL_ACCESS: &str = "constraints/storage.uniformBucketLevelAccess";
pub const SQL_RESTRICT_PUBLIC_IP: &str = "constraints/sql.restrictPublicIp";
pub const DISABLE_SA_KEY_CREATION: &str = "constraints/iam.disableServiceAccountKeyCreation";
pub const VM_EXTERNAL_IP_ACCESS: &str = "constraints/compute.vmExternalIpAccess";
pub const RESTRICT_SERVICE_USAGE: &str = "constraints/gcp.restrictServiceUsage";
pub const ALLOWED_POLICY_MEMBER_DOMAINS: &str = "constraints/iam.allowedPolicyMemberDomains";
pub const KMS_DISABLE_BEFORE_DESTROY: &str = "constraints/cloudkms.disableBeforeDestroy";
pub const SKIP_DEFAULT_NETWORK_CREATION: &str = "constraints/compute.skipDefaultNetworkCreation";
pub const REQUIRE_SHIELDED_VM: &str = "constraints/compute.requireShieldedVm";
pub const DISABLE_SERIAL_PORT_ACCESS: &str = "constraints/compute.disableSerialPortAccess";
const CRYPTO_KEY_VERSION: &str = "cloudkms.googleapis.com/CryptoKeyVersion";
const COMPUTE_NETWORK: &str = "compute.googleapis.com/Network";
const DELETE: &[&str] = &["DELETE"];
const BUCKET: &str = "storage.googleapis.com/Bucket";
const SQL_INSTANCE: &str = "sqladmin.googleapis.com/Instance";
const SERVICE_ACCOUNT_KEY: &str = "iam.googleapis.com/ServiceAccountKey";
const COMPUTE_INSTANCE: &str = "compute.googleapis.com/Instance";
const SERVICE_USAGE_SERVICE: &str = "serviceusage.googleapis.com/Service";
const CREATE: &[&str] = &["CREATE"];
const CREATE_OR_UPDATE: &[&str] = &["CREATE", "UPDATE"];

/// Simulated GCP resource operation.
#[derive(Debug)]
struct GcpRequest<'a> {
    resource_type: &'a str,
    method: &'a str,
    location: Option<&'a str>,
    resource: &'a Value,
    now: Instant,
}

impl GcpRequest<'_> {
    fn method_is(&self, methods: &[&str]) -> bool {
        methods.iter().any(|m| m.eq_ignore_ascii_case(self.method))
    }

    fn is(&self, resource_type: &str, methods: &[&str]) -> bool {
        self.resource_type == resource_type && self.method_is(methods)
    }

    fn not_applicable(&self) -> ListCheck {
        ListCheck::NotApplicable(format!(
            "not applicable to {} {}",
            self.method, self.resource_type
        ))
    }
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
    if let Some(check) = managed_list_check(constraint, request) {
        evaluate_list(&where_, constraint, chain, check, request.now, eval);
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

/// Outcome of a managed boolean hook: `Ok(Some(reason))` = violation, `Ok(None)` =
/// compliant or not applicable.
type BooleanHook = fn(&GcpRequest<'_>) -> Result<Option<String>, String>;

/// `None` = no simulation hook for this managed boolean constraint.
fn managed_boolean_violation(
    constraint: &str,
    request: &GcpRequest<'_>,
) -> Option<Result<Option<String>, String>> {
    let hook: BooleanHook = match constraint {
        PUBLIC_ACCESS_PREVENTION => bucket_public_access_prevention,
        UNIFORM_BUCKET_LEVEL_ACCESS => bucket_uniform_access,
        SQL_RESTRICT_PUBLIC_IP => sql_public_ip,
        DISABLE_SA_KEY_CREATION => service_account_key_creation,
        KMS_DISABLE_BEFORE_DESTROY => kms_destroy_requires_disabled,
        SKIP_DEFAULT_NETWORK_CREATION => default_network_creation,
        REQUIRE_SHIELDED_VM => shielded_vm_required,
        DISABLE_SERIAL_PORT_ACCESS => serial_port_access,
        _ => return None,
    };
    Some(hook(request))
}

fn bucket_public_access_prevention(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(BUCKET, CREATE_OR_UPDATE) {
        return Ok(None);
    }
    let pap = request
        .resource
        .get("iamConfiguration")
        .and_then(|c| c.get("publicAccessPrevention"))
        .and_then(Value::as_str);
    Ok(
        (!pap.is_some_and(|p| p.eq_ignore_ascii_case("enforced"))).then(|| {
            format!(
                "bucket iamConfiguration.publicAccessPrevention is {pap:?}, must be \"enforced\""
            )
        }),
    )
}

fn bucket_uniform_access(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(BUCKET, CREATE_OR_UPDATE) {
        return Ok(None);
    }
    let ubla = request
        .resource
        .get("iamConfiguration")
        .and_then(|c| c.get("uniformBucketLevelAccess"))
        .and_then(|u| u.get("enabled"))
        .and_then(Value::as_bool);
    Ok((ubla != Some(true))
        .then(|| "bucket uniformBucketLevelAccess.enabled is not true".to_owned()))
}

/// Cloud SQL assigns a public IPv4 address unless `ipv4Enabled` is `false`, so an unset value
/// on CREATE configures a public IP; an UPDATE that omits it leaves the IP config untouched.
fn sql_public_ip(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(SQL_INSTANCE, CREATE_OR_UPDATE) {
        return Ok(None);
    }
    let ipv4 = request
        .resource
        .get("settings")
        .and_then(|s| s.get("ipConfiguration"))
        .and_then(|c| c.get("ipv4Enabled"));
    match ipv4 {
        Some(Value::Bool(true)) => Ok(Some(
            "Cloud SQL settings.ipConfiguration.ipv4Enabled is true (public IP)".to_owned(),
        )),
        Some(Value::Bool(false)) => Ok(None),
        None | Some(Value::Null) if request.method_is(CREATE) => Ok(Some(
            "Cloud SQL settings.ipConfiguration.ipv4Enabled is unset; CREATE assigns a public IP by default"
                .to_owned(),
        )),
        None | Some(Value::Null) => Ok(None),
        Some(other) => Err(format!(
            "settings.ipConfiguration.ipv4Enabled must be a boolean, got {other}"
        )),
    }
}

fn service_account_key_creation(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(SERVICE_ACCOUNT_KEY, CREATE) {
        return Ok(None);
    }
    let key_type = request.resource.get("keyType").and_then(Value::as_str);
    if key_type.is_some_and(|t| t.eq_ignore_ascii_case("SYSTEM_MANAGED")) {
        return Ok(None);
    }
    Ok(Some(format!(
        "service account key creation with keyType {key_type:?} (only SYSTEM_MANAGED is permitted)"
    )))
}

/// Destroying a `CryptoKeyVersion` (modelled as `DELETE`) requires it to be `DISABLED` first.
fn kms_destroy_requires_disabled(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(CRYPTO_KEY_VERSION, DELETE) {
        return Ok(None);
    }
    let state = request.resource.get("state").and_then(Value::as_str);
    Ok(
        (!state.is_some_and(|s| s.eq_ignore_ascii_case("DISABLED"))).then(|| {
            format!("CryptoKeyVersion destroy while state is {state:?}; it must be DISABLED first")
        }),
    )
}

/// The project-bootstrap default network is an auto-mode VPC named `default`; the constraint
/// skips creating it. Custom networks (any other name or custom-mode subnets) are unaffected.
fn default_network_creation(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(COMPUTE_NETWORK, CREATE) {
        return Ok(None);
    }
    let name = request.resource.get("name").and_then(Value::as_str);
    let auto = request
        .resource
        .get("autoCreateSubnetworks")
        .and_then(Value::as_bool);
    Ok((name == Some("default") && auto != Some(false))
        .then(|| "creation of the auto-mode `default` VPC network is skipped".to_owned()))
}

/// New VMs must enable Secure Boot, vTPM and Integrity Monitoring (`shieldedInstanceConfig`).
fn shielded_vm_required(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(COMPUTE_INSTANCE, CREATE) {
        return Ok(None);
    }
    let config = request.resource.get("shieldedInstanceConfig");
    let missing: Vec<&str> = [
        "enableSecureBoot",
        "enableVtpm",
        "enableIntegrityMonitoring",
    ]
    .into_iter()
    .filter(|flag| config.and_then(|c| c.get(*flag)).and_then(Value::as_bool) != Some(true))
    .collect();
    Ok((!missing.is_empty())
        .then(|| format!("Shielded VM option(s) not enabled: {}", missing.join(", "))))
}

/// Instance metadata `serial-port-enable` set to `true` / `1` enables interactive serial access.
fn serial_port_access(request: &GcpRequest<'_>) -> Result<Option<String>, String> {
    if !request.is(COMPUTE_INSTANCE, CREATE_OR_UPDATE) {
        return Ok(None);
    }
    let items = match request
        .resource
        .get("metadata")
        .and_then(|m| m.get("items"))
    {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(items)) => items,
        Some(other) => return Err(format!("metadata.items must be an array, got {other}")),
    };
    let enabled = items.iter().any(|item| {
        item.get("key").and_then(Value::as_str) == Some("serial-port-enable")
            && item
                .get("value")
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    });
    Ok(enabled.then(|| "instance metadata enables `serial-port-enable`".to_owned()))
}

/// `(policy value, request value) -> matches` for one managed list constraint.
type ValueMatcher = fn(&str, &str) -> bool;

/// What a managed list constraint checks on one request.
#[derive(Debug)]
enum ListCheck {
    /// The constraint does not govern this request (trace reason).
    NotApplicable(String),
    /// Every value must be allowed by the merged list rules.
    Values {
        subject: &'static str,
        values: Vec<String>,
        matcher: ValueMatcher,
        /// `in:` value groups are meaningful for this constraint.
        value_groups: bool,
    },
}

/// `None` = no simulation hook (not a modelled managed list constraint).
fn managed_list_check(
    constraint: &str,
    request: &GcpRequest<'_>,
) -> Option<Result<ListCheck, String>> {
    let check = match constraint {
        RESOURCE_LOCATIONS => locations_check(request),
        VM_EXTERNAL_IP_ACCESS => vm_external_ip_check(request),
        RESTRICT_SERVICE_USAGE => service_usage_check(request),
        ALLOWED_POLICY_MEMBER_DOMAINS => member_domains_check(request),
        _ => return None,
    };
    Some(check)
}

fn locations_check(request: &GcpRequest<'_>) -> Result<ListCheck, String> {
    if !request.method_is(CREATE) {
        return Ok(ListCheck::NotApplicable(
            "only enforced on CREATE".to_owned(),
        ));
    }
    let Some(location) = request.location else {
        return Ok(ListCheck::NotApplicable(
            "resource has no location; not applicable".to_owned(),
        ));
    };
    Ok(ListCheck::Values {
        subject: "location",
        values: vec![location.to_owned()],
        matcher: location_matches,
        value_groups: true,
    })
}

/// Only instances with at least one non-empty `networkInterfaces[*].accessConfigs` request an
/// external IP; the instance name is then checked against the list rules.
fn vm_external_ip_check(request: &GcpRequest<'_>) -> Result<ListCheck, String> {
    if !request.is(COMPUTE_INSTANCE, CREATE_OR_UPDATE) {
        return Ok(request.not_applicable());
    }
    let mut external = false;
    for nic in optional_array(request.resource, "networkInterfaces")? {
        external |= !optional_array(nic, "accessConfigs")?.is_empty();
    }
    if !external {
        return Ok(ListCheck::NotApplicable(
            "instance requests no external IP accessConfigs (compliant)".to_owned(),
        ));
    }
    let name = request
        .resource
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "instance requesting an external IP has no string `name`".to_owned())?;
    Ok(ListCheck::Values {
        subject: "instance",
        values: vec![name.to_owned()],
        matcher: instance_matches,
        value_groups: false,
    })
}

fn service_usage_check(request: &GcpRequest<'_>) -> Result<ListCheck, String> {
    if !request.is(SERVICE_USAGE_SERVICE, CREATE_OR_UPDATE) {
        return Ok(request.not_applicable());
    }
    let from_name = || {
        request
            .resource
            .get("name")
            .and_then(Value::as_str)
            .and_then(|n| n.rsplit_once("/services/"))
            .map(|(_, service)| service)
    };
    let service = request
        .resource
        .get("service")
        .and_then(Value::as_str)
        .or_else(from_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "service resource has neither `service` nor a `.../services/<name>` `name`".to_owned()
        })?;
    Ok(ListCheck::Values {
        subject: "service",
        values: vec![service.to_owned()],
        matcher: literal_matches,
        value_groups: false,
    })
}

fn member_domains_check(request: &GcpRequest<'_>) -> Result<ListCheck, String> {
    if !request.method_is(&["SET_IAM_POLICY"]) {
        return Ok(ListCheck::NotApplicable(
            "only enforced on SET_IAM_POLICY".to_owned(),
        ));
    }
    let ids = optional_array(request.resource, "memberCustomerIds")?
        .iter()
        .map(|id| {
            id.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("memberCustomerIds entries must be strings, got {id}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if ids.is_empty() {
        return Ok(ListCheck::NotApplicable(
            "IAM policy names no member customer IDs (compliant)".to_owned(),
        ));
    }
    Ok(ListCheck::Values {
        subject: "member customer ID",
        values: ids,
        matcher: literal_matches,
        value_groups: false,
    })
}

/// `object[key]` as an array; absent or `null` is empty, any other shape is an error.
fn optional_array<'a>(object: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(other) => Err(format!("`{key}` must be an array, got {other}")),
    }
}

fn evaluate_list(
    where_: &str,
    constraint: &str,
    chain: &[&GcpOrgPolicy],
    check: Result<ListCheck, String>,
    now: Instant,
    eval: &mut Evaluation,
) {
    let (subject, values, matcher, value_groups) = match check {
        Err(e) => {
            eval.unsimulated(format!("{where_}: {e}"));
            return;
        }
        Ok(ListCheck::NotApplicable(why)) => {
            eval.trace(format!("{where_}: {why}"));
            return;
        }
        Ok(ListCheck::Values {
            subject,
            values,
            matcher,
            value_groups,
        }) => (subject, values, matcher, value_groups),
    };
    let rules = match collect_list_rules(chain, now) {
        Ok(rules) => rules,
        Err(e) => {
            eval.unsimulated(format!("{where_}: {e}"));
            return;
        }
    };
    if !value_groups {
        let grouped = rules
            .iter()
            .flat_map(|r| r.allowed_values.iter().chain(&r.denied_values))
            .find(|v| has_group_prefix(v));
        if let Some(value) = grouped {
            eval.unsimulated(format!(
                "{where_}: value `{value}` uses an `in:`/`under:` prefix, not simulated for this constraint"
            ));
            return;
        }
    }
    let mut denied = false;
    for value in &values {
        match list_verdict(&rules, value, matcher) {
            Some(why) => {
                eval.trace(format!("{where_}: {subject} `{value}` DENIED — {why}"));
                denied = true;
            }
            None => eval.trace(format!("{where_}: {subject} `{value}` allowed")),
        }
    }
    if denied {
        eval.deny(format!("gcp:{}#{constraint}", chain[0].logical_id));
    }
}

/// Merged list rules of the effective chain: per policy, conditional rules whose condition
/// holds replace that policy's unconditional rules.
fn collect_list_rules<'a>(
    chain: &[&'a GcpOrgPolicy],
    now: Instant,
) -> Result<Vec<&'a GcpOrgPolicyRule>, String> {
    let mut rules = Vec::new();
    for policy in chain {
        let mut matched_conditional = false;
        for rule in policy.rules.iter().filter(|r| r.condition_cel.is_some()) {
            if condition_holds(rule, now)? {
                rules.push(rule);
                matched_conditional = true;
            }
        }
        if !matched_conditional {
            rules.extend(policy.rules.iter().filter(|r| r.condition_cel.is_none()));
        }
    }
    Ok(rules)
}

/// `Some(reason)` when the value is denied by the merged list rules.
fn list_verdict(rules: &[&GcpOrgPolicyRule], value: &str, matcher: ValueMatcher) -> Option<String> {
    if rules.iter().any(|r| r.deny_all == Some(true)) {
        return Some("denyAll".to_owned());
    }
    if rules.iter().any(|r| r.allow_all == Some(true)) {
        return None;
    }
    if let Some(hit) = rules
        .iter()
        .flat_map(|r| &r.denied_values)
        .find(|d| matcher(d, value))
    {
        return Some(format!("matches deniedValues entry `{hit}`"));
    }
    let allowed: Vec<&String> = rules.iter().flat_map(|r| &r.allowed_values).collect();
    if !allowed.is_empty() && !allowed.iter().any(|a| matcher(a, value)) {
        let list = allowed
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Some(format!("not in allowedValues [{list}]"));
    }
    None
}

fn has_group_prefix(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.starts_with("in:") || value.starts_with("under:")
}

/// Strip the optional `is:` literal prefix of an org policy list value.
fn literal(value: &str) -> &str {
    value.strip_prefix("is:").unwrap_or(value)
}

/// Exact, case-insensitive match of a literal list value (`is:` prefix optional).
pub fn literal_matches(value: &str, subject: &str) -> bool {
    literal(value).eq_ignore_ascii_case(subject)
}

/// Match a `compute.vmExternalIpAccess` value (`projects/P/zones/Z/instances/NAME`) against an
/// instance name. A full resource name must match exactly; a bare name matches the
/// `/instances/NAME` suffix (or an equal bare value).
pub fn instance_matches(value: &str, name: &str) -> bool {
    let value = literal(value).to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    value == name || (!name.contains('/') && value.ends_with(&format!("/instances/{name}")))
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
    use serde_json::json;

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
        assert!(list_verdict(&[&allow], "us-east1", location_matches).is_none());
        assert!(list_verdict(&[&allow], "asia-southeast1", location_matches).is_some());
        let deny = rule(&[], &["in:us-east1-locations"]);
        assert!(list_verdict(&[&deny], "us-east1-c", location_matches).is_some());
        assert!(list_verdict(&[&deny], "us-west2", location_matches).is_none());
        let mut deny_all = rule(&[], &[]);
        deny_all.deny_all = Some(true);
        assert!(list_verdict(&[&deny_all], "us-east1", location_matches).is_some());
        assert!(list_verdict(&[], "anywhere", location_matches).is_none());
    }

    fn request<'a>(resource_type: &'a str, method: &'a str, resource: &'a Value) -> GcpRequest<'a> {
        let now =
            crate::time::parse_rfc3339("2026-12-02T00:00:00Z").unwrap_or_else(|e| panic!("{e}"));
        GcpRequest {
            resource_type,
            method,
            location: None,
            resource,
            now,
        }
    }

    fn boolean(constraint: &str, req: &GcpRequest<'_>) -> Option<String> {
        match managed_boolean_violation(constraint, req) {
            Some(Ok(violation)) => violation,
            Some(Err(e)) => panic!("{e}"),
            None => panic!("no hook for {constraint}"),
        }
    }

    fn list_values(constraint: &str, req: &GcpRequest<'_>) -> Option<Vec<String>> {
        match managed_list_check(constraint, req) {
            Some(Ok(ListCheck::Values { values, .. })) => Some(values),
            Some(Ok(ListCheck::NotApplicable(_))) => None,
            Some(Err(e)) => panic!("{e}"),
            None => panic!("no hook for {constraint}"),
        }
    }

    #[test]
    fn v07_compute_and_kms_hooks() {
        let destroy = |state: &str| json!({"name": "k/1", "state": state});
        let enabled = destroy("ENABLED");
        let disabled = destroy("DISABLED");
        let kms = |method: &str, r: &Value| {
            boolean(
                KMS_DISABLE_BEFORE_DESTROY,
                &request(CRYPTO_KEY_VERSION, method, r),
            )
        };
        assert!(kms("DELETE", &enabled).is_some());
        assert!(kms("DELETE", &disabled).is_none());
        assert!(kms("UPDATE", &enabled).is_none());

        let net = |r: &Value| {
            boolean(
                SKIP_DEFAULT_NETWORK_CREATION,
                &request(COMPUTE_NETWORK, "CREATE", r),
            )
        };
        assert!(net(&json!({"name": "default", "autoCreateSubnetworks": true})).is_some());
        assert!(net(&json!({"name": "default"})).is_some());
        assert!(net(&json!({"name": "prod-vpc", "autoCreateSubnetworks": false})).is_none());

        let shielded = json!({"shieldedInstanceConfig": {"enableSecureBoot": true,
            "enableVtpm": true, "enableIntegrityMonitoring": true}});
        let partial = json!({"shieldedInstanceConfig": {"enableSecureBoot": false,
            "enableVtpm": true, "enableIntegrityMonitoring": true}});
        let vm = |method: &str, r: &Value| {
            boolean(REQUIRE_SHIELDED_VM, &request(COMPUTE_INSTANCE, method, r))
        };
        assert!(vm("CREATE", &shielded).is_none());
        assert!(vm("CREATE", &partial).is_some());
        assert!(vm("CREATE", &json!({})).is_some());
        assert!(vm("UPDATE", &partial).is_none());

        let serial = |value: &str| json!({"metadata": {"items": [{"key": "serial-port-enable", "value": value}]}});
        let port = |r: &Value| {
            boolean(
                DISABLE_SERIAL_PORT_ACCESS,
                &request(COMPUTE_INSTANCE, "CREATE", r),
            )
        };
        assert!(port(&serial("TRUE")).is_some());
        assert!(port(&serial("1")).is_some());
        assert!(port(&serial("false")).is_none());
        assert!(port(&json!({})).is_none());
        assert!(
            managed_boolean_violation(
                DISABLE_SERIAL_PORT_ACCESS,
                &request(
                    COMPUTE_INSTANCE,
                    "CREATE",
                    &json!({"metadata": {"items": 3}})
                )
            )
            .is_some_and(|r| r.is_err())
        );
    }

    #[test]
    fn sql_restrict_public_ip_hook() {
        let sql = |ip: Value| json!({"name": "db", "settings": {"ipConfiguration": ip}});
        let public = sql(json!({"ipv4Enabled": true}));
        let private = sql(json!({"ipv4Enabled": false}));
        let unset = sql(json!({"requireSsl": true}));
        let bogus = sql(json!({"ipv4Enabled": "yes"}));
        let check = |method: &str, resource: &Value| {
            boolean(
                SQL_RESTRICT_PUBLIC_IP,
                &request(SQL_INSTANCE, method, resource),
            )
        };
        assert!(check("CREATE", &public).is_some());
        assert!(check("update", &public).is_some());
        assert!(check("CREATE", &private).is_none());
        assert!(check("CREATE", &unset).is_some());
        assert!(check("UPDATE", &unset).is_none());
        assert!(check("DELETE", &public).is_none());
        let other = request("storage.googleapis.com/Bucket", "CREATE", &public);
        assert!(boolean(SQL_RESTRICT_PUBLIC_IP, &other).is_none());
        let bad = request(SQL_INSTANCE, "CREATE", &bogus);
        assert!(matches!(
            managed_boolean_violation(SQL_RESTRICT_PUBLIC_IP, &bad),
            Some(Err(_))
        ));
    }

    #[test]
    fn disable_service_account_key_creation_hook() {
        let check = |resource_type, method, resource: &Value| {
            boolean(
                DISABLE_SA_KEY_CREATION,
                &request(resource_type, method, resource),
            )
        };
        let user = json!({"keyType": "USER_MANAGED"});
        let system = json!({"keyType": "SYSTEM_MANAGED"});
        let unset = json!({"name": "projects/p/serviceAccounts/a/keys/k"});
        assert!(check(SERVICE_ACCOUNT_KEY, "CREATE", &user).is_some());
        assert!(check(SERVICE_ACCOUNT_KEY, "CREATE", &unset).is_some());
        assert!(check(SERVICE_ACCOUNT_KEY, "CREATE", &system).is_none());
        assert!(check(SERVICE_ACCOUNT_KEY, "DELETE", &user).is_none());
        assert!(check("iam.googleapis.com/ServiceAccount", "CREATE", &unset).is_none());
    }

    #[test]
    fn vm_external_ip_hook_extracts_instance_only_with_access_configs() {
        let vm = |nics: Value| json!({"name": "prod-vm", "networkInterfaces": nics});
        let external = vm(json!([{"accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]}]));
        let mixed =
            vm(json!([{"accessConfigs": []}, {"accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]}]));
        let private = vm(json!([{"accessConfigs": []}, {"network": "n"}]));
        let no_nics = json!({"name": "prod-vm"});
        let check = |method: &str, resource: &Value| {
            list_values(
                VM_EXTERNAL_IP_ACCESS,
                &request(COMPUTE_INSTANCE, method, resource),
            )
        };
        assert_eq!(check("CREATE", &external), Some(vec!["prod-vm".to_owned()]));
        assert_eq!(check("UPDATE", &mixed), Some(vec!["prod-vm".to_owned()]));
        assert_eq!(check("CREATE", &private), None);
        assert_eq!(check("CREATE", &no_nics), None);
        assert_eq!(check("DELETE", &external), None);
        let malformed = vm(json!({"accessConfigs": []}));
        let req = request(COMPUTE_INSTANCE, "CREATE", &malformed);
        assert!(matches!(
            managed_list_check(VM_EXTERNAL_IP_ACCESS, &req),
            Some(Err(_))
        ));
        let unnamed = json!({"networkInterfaces": [{"accessConfigs": [{}]}]});
        let req = request(COMPUTE_INSTANCE, "CREATE", &unnamed);
        assert!(matches!(
            managed_list_check(VM_EXTERNAL_IP_ACCESS, &req),
            Some(Err(_))
        ));
    }

    #[test]
    fn service_usage_hook_reads_service_or_name() {
        let check = |resource: &Value| {
            list_values(
                RESTRICT_SERVICE_USAGE,
                &request(SERVICE_USAGE_SERVICE, "CREATE", resource),
            )
        };
        let sql = vec!["sqladmin.googleapis.com".to_owned()];
        assert_eq!(
            check(&json!({"service": "sqladmin.googleapis.com"})),
            Some(sql.clone())
        );
        assert_eq!(
            check(&json!({"name": "projects/p/services/sqladmin.googleapis.com"})),
            Some(sql)
        );
        let missing = json!({"name": "projects/p"});
        let req = request(SERVICE_USAGE_SERVICE, "CREATE", &missing);
        assert!(matches!(
            managed_list_check(RESTRICT_SERVICE_USAGE, &req),
            Some(Err(_))
        ));
        let other = json!({"service": "x"});
        let req = request(SERVICE_USAGE_SERVICE, "DELETE", &other);
        assert_eq!(list_values(RESTRICT_SERVICE_USAGE, &req), None);
    }

    #[test]
    fn member_domains_hook_checks_every_customer_id() {
        let check = |method: &str, resource: &Value| {
            list_values(
                ALLOWED_POLICY_MEMBER_DOMAINS,
                &request(
                    "cloudresourcemanager.googleapis.com/Project",
                    method,
                    resource,
                ),
            )
        };
        let two = json!({"memberCustomerIds": ["C03abc123", "C0external9"]});
        assert_eq!(
            check("SET_IAM_POLICY", &two),
            Some(vec!["C03abc123".to_owned(), "C0external9".to_owned()])
        );
        assert_eq!(
            check("set_iam_policy", &json!({"memberCustomerIds": []})),
            None
        );
        assert_eq!(check("SET_IAM_POLICY", &json!({})), None);
        assert_eq!(check("CREATE", &two), None);
        let bad = json!({"memberCustomerIds": [7]});
        let req = request(
            "cloudresourcemanager.googleapis.com/Project",
            "SET_IAM_POLICY",
            &bad,
        );
        assert!(matches!(
            managed_list_check(ALLOWED_POLICY_MEMBER_DOMAINS, &req),
            Some(Err(_))
        ));
    }

    #[test]
    fn unknown_managed_constraints_have_no_hook() {
        let resource = json!({});
        let req = request(COMPUTE_INSTANCE, "CREATE", &resource);
        assert!(managed_boolean_violation("constraints/compute.requireOsLogin", &req).is_none());
        assert!(managed_list_check("constraints/compute.trustedImageProjects", &req).is_none());
    }

    #[test]
    fn literal_and_instance_matchers() {
        assert!(literal_matches("C03abc123", "c03ABC123"));
        assert!(literal_matches("is:C03abc123", "C03abc123"));
        assert!(!literal_matches("C03abc123", "C0external9"));
        assert!(instance_matches(
            "projects/p/zones/z/instances/prod-vm",
            "prod-vm"
        ));
        assert!(instance_matches(
            "is:projects/p/zones/z/instances/prod-vm",
            "prod-vm"
        ));
        assert!(instance_matches("prod-vm", "prod-vm"));
        assert!(!instance_matches(
            "projects/p/zones/z/instances/prod-vm2",
            "prod-vm"
        ));
        assert!(!instance_matches(
            "projects/p/zones/z/instances/xprod-vm",
            "prod-vm"
        ));
        assert!(instance_matches(
            "projects/p/zones/z/instances/vm",
            "projects/p/zones/z/instances/vm"
        ));
        assert!(!instance_matches(
            "projects/q/zones/z/instances/vm",
            "projects/p/zones/z/instances/vm"
        ));
        assert!(has_group_prefix("in:foo") && has_group_prefix("UNDER:organizations/1"));
        assert!(!has_group_prefix("is:foo"));
    }

    #[test]
    fn list_rules_with_literal_values() {
        let deny = rule(&[], &["sqladmin.googleapis.com"]);
        assert!(list_verdict(&[&deny], "sqladmin.googleapis.com", literal_matches).is_some());
        assert!(list_verdict(&[&deny], "storage.googleapis.com", literal_matches).is_none());
        let allow = rule(&["C03abc123"], &[]);
        assert!(list_verdict(&[&allow], "C03abc123", literal_matches).is_none());
        assert!(list_verdict(&[&allow], "C0external9", literal_matches).is_some());
        let mut allow_all = rule(&[], &[]);
        allow_all.allow_all = Some(true);
        assert!(
            list_verdict(
                &[&allow_all, &deny],
                "sqladmin.googleapis.com",
                literal_matches
            )
            .is_none()
        );
        let mut deny_all = rule(&[], &[]);
        deny_all.deny_all = Some(true);
        assert!(list_verdict(&[&allow_all, &deny_all], "x", literal_matches).is_some());
    }
}

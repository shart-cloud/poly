//! v0.2 control simulation hooks: every Azure / GCP vector of the five v0.2 conformance suites
//! runs against hand-built bundles that use the new Azure built-ins and GCP managed
//! constraints, plus edge cases for effects, inheritance, reset and time-bound rules.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use polyscript_ir::{
    AzureAssignment, AzureBundle, AzureCustomDefinition, Cloud, ConformanceSuite,
    ConformanceVector, ExpectedDecision, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    PolicyBundle,
};
use polyscript_sim::azure::{
    BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY, BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
    BUILTIN_STORAGE_DISABLE_PUBLIC_NETWORK, BUILTIN_STORAGE_HTTPS_ONLY_AUDIT,
    BUILTIN_STORAGE_MIN_TLS_AUDIT,
};
use polyscript_sim::gcp::{
    ALLOWED_POLICY_MEMBER_DOMAINS, DISABLE_SA_KEY_CREATION, RESTRICT_SERVICE_USAGE,
    SQL_RESTRICT_PUBLIC_IP, VM_EXTERNAL_IP_ACCESS,
};
use polyscript_sim::{SimResult, evaluate_vector};

const ORG: &str = "organizations/123456789";
const FOLDER: &str = "folders/987654321";
const GCP_PATH: [&str; 2] = [ORG, FOLDER];
const AZURE_PATH: [&str; 2] = ["mg-root", "mg-prod"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_json<T: serde::de::DeserializeOwned>(relative: &str) -> T {
    let path = repo_root().join(relative);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn suite(control: &str) -> ConformanceSuite {
    load_json(&format!("conformance/{control}.json"))
}

/// A valid bundle envelope (schema lock, coverage) with every cloud emptied.
fn empty_bundle() -> PolicyBundle {
    let mut bundle: PolicyBundle =
        load_json("tests/golden/01-restrict-regions/expected-bundle.json");
    bundle.aws = Default::default();
    bundle.azure = AzureBundle::default();
    bundle.gcp = GcpBundle::default();
    bundle
}

fn from<T: serde::de::DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("valid IR value")
}

fn builtin(logical_id: &str, scope: &str, guid: &str, params: Value) -> AzureAssignment {
    from(json!({
        "logicalId": logical_id, "name": logical_id, "displayName": logical_id,
        "scopeId": scope,
        "policyRef": {"kind": "builtin", "guid": guid,
                      "definitionId": format!("/providers/Microsoft.Authorization/policyDefinitions/{guid}")},
        "enforcementMode": "Default", "parameterValues": params,
        "sourcePolicyIds": ["v02"]
    }))
}

fn deny_effect() -> Value {
    json!({"effect": {"value": "Deny"}})
}

fn org_policy(logical_id: &str, parent: &str, constraint: &str, rules: Value) -> GcpOrgPolicy {
    from(json!({
        "logicalId": logical_id, "parentTarget": parent, "constraintName": constraint,
        "rules": rules, "sourcePolicyIds": ["v02"]
    }))
}

fn enforce(logical_id: &str, constraint: &str) -> GcpOrgPolicy {
    org_policy(logical_id, ORG, constraint, json!([{"enforce": true}]))
}

fn gcp_vector(method: &str, resource_type: &str, resource: Value, now: &str) -> ConformanceVector {
    from(json!({
        "id": "edge", "description": "edge case", "cloud": "gcp",
        "targetPath": GCP_PATH, "nowUtc": now, "expected": "deny",
        "input": {"kind": "gcp_resource_op", "resourceType": resource_type, "method": method,
                  "resource": resource}
    }))
}

fn azure_vector(resource_type: &str, properties: Value) -> ConformanceVector {
    from(json!({
        "id": "edge", "description": "edge case", "cloud": "azure",
        "targetPath": AZURE_PATH, "nowUtc": "2026-12-02T00:00:00Z", "expected": "deny",
        "input": {"kind": "azure_arm_resource", "resourceType": resource_type,
                  "location": "eastus", "properties": properties, "tags": {}}
    }))
}

fn decision(bundle: &PolicyBundle, vector: &ConformanceVector) -> ExpectedDecision {
    let result = evaluate_vector(bundle, vector);
    assert!(result.unsimulated.is_empty(), "{}", result.failure_report());
    result.decision
}

fn trace_contains(result: &SimResult, needle: &str) -> bool {
    result.trace.iter().any(|line| line.contains(needle))
}

// ---------------------------------------------------------------------------
// Hand-built bundles per v0.2 control
// ---------------------------------------------------------------------------

fn require_tls_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    b.azure.assignments = vec![
        builtin(
            "az_https",
            "mg-root",
            BUILTIN_STORAGE_HTTPS_ONLY_AUDIT,
            deny_effect(),
        ),
        builtin(
            "az_min_tls",
            "mg-root",
            BUILTIN_STORAGE_MIN_TLS_AUDIT,
            json!({"effect": {"value": "Deny"}, "minimumTlsVersion": {"value": "TLS1_2"}}),
        ),
    ];
    let custom: GcpCustomConstraint = from(json!({
        "logicalId": "gcp_cc_sql_ssl",
        "name": format!("{ORG}/customConstraints/custom.requireSqlSsl"),
        "parentOrg": ORG, "displayName": "Require SSL", "description": "Require SSL",
        "resourceTypes": ["sqladmin.googleapis.com/Instance"],
        "methodTypes": ["CREATE", "UPDATE"],
        "conditionCel": "resource.settings.ipConfiguration.requireSsl == true",
        "actionType": "ALLOW", "sourcePolicyId": "v02"
    }));
    b.gcp.custom_constraints = vec![custom];
    b.gcp.org_policies = vec![enforce("gcp_sql_ssl", "custom.requireSqlSsl")];
    b
}

fn block_public_network_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    b.azure.assignments = vec![builtin(
        "az_nic",
        "mg-root",
        BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY,
        json!({}),
    )];
    b.gcp.org_policies = vec![
        org_policy(
            "gcp_vm_ip",
            ORG,
            VM_EXTERNAL_IP_ACCESS,
            json!([{"denyAll": true}]),
        ),
        enforce("gcp_sql_ip", SQL_RESTRICT_PUBLIC_IP),
    ];
    b
}

fn restrict_static_credentials_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    b.azure.assignments = vec![builtin(
        "az_shared_key",
        "mg-root",
        BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
        deny_effect(),
    )];
    b.gcp.org_policies = vec![enforce("gcp_sa_keys", DISABLE_SA_KEY_CREATION)];
    b
}

fn restrict_services_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    let definition: AzureCustomDefinition = from(json!({
        "logicalId": "az_def_not_allowed_types", "name": "not-allowed-types",
        "displayName": "Not allowed resource types", "description": "deny listed types",
        "mode": "All", "managementGroupId": "mg-root",
        "policyRule": {"if": {"field": "type", "in": "[parameters('types')]"},
                       "then": {"effect": "deny"}},
        "parameters": {"types": {"type": "Array"}}, "sourcePolicyId": "v02"
    }));
    b.azure.custom_definitions = vec![definition];
    b.azure.assignments = vec![from(json!({
        "logicalId": "az_types", "name": "az_types", "displayName": "az_types",
        "scopeId": "mg-root",
        "policyRef": {"kind": "custom", "logicalId": "az_def_not_allowed_types"},
        "enforcementMode": "Default",
        "parameterValues": {"types": {"value": ["Microsoft.Sql/servers"]}},
        "sourcePolicyIds": ["v02"]
    }))];
    b.gcp.org_policies = vec![org_policy(
        "gcp_services",
        ORG,
        RESTRICT_SERVICE_USAGE,
        json!([{"deniedValues": ["sqladmin.googleapis.com"]}]),
    )];
    b
}

fn enforce_data_perimeter_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    b.azure.assignments = vec![builtin(
        "az_public_network",
        "mg-root",
        BUILTIN_STORAGE_DISABLE_PUBLIC_NETWORK,
        deny_effect(),
    )];
    b.gcp.org_policies = vec![org_policy(
        "gcp_domains",
        ORG,
        ALLOWED_POLICY_MEMBER_DOMAINS,
        json!([{"allowedValues": ["is:C03abc123"]}]),
    )];
    b
}

#[test]
fn every_azure_and_gcp_v02_vector_passes_against_hand_built_bundles() {
    let pairs: [(&str, PolicyBundle); 5] = [
        ("require_tls_in_transit", require_tls_bundle()),
        ("block_public_network", block_public_network_bundle()),
        (
            "restrict_static_credentials",
            restrict_static_credentials_bundle(),
        ),
        ("restrict_services", restrict_services_bundle()),
        ("enforce_data_perimeter", enforce_data_perimeter_bundle()),
    ];
    let mut failures = String::new();
    let mut simulated = 0;
    for (control, bundle) in &pairs {
        let suite = suite(control);
        let mut clouds = Vec::new();
        for vector in suite.vectors.iter().filter(|v| v.cloud != Cloud::Aws) {
            let result = evaluate_vector(bundle, vector);
            failures.push_str(&result.failure_report());
            clouds.push(vector.cloud);
            simulated += 1;
        }
        assert!(
            clouds.contains(&Cloud::Azure),
            "{control}: no Azure vectors"
        );
        assert!(clouds.contains(&Cloud::Gcp), "{control}: no GCP vectors");
    }
    assert!(failures.is_empty(), "v0.2 vector failures:\n{failures}");
    assert_eq!(simulated, 23, "v0.2 Azure+GCP vector count changed");
}

// ---------------------------------------------------------------------------
// Azure built-ins through the full assignment pipeline
// ---------------------------------------------------------------------------

#[test]
fn azure_storage_builtins_default_to_audit_and_allow() {
    let mut b = empty_bundle();
    b.azure.assignments = vec![
        builtin("a", "mg-root", BUILTIN_STORAGE_HTTPS_ONLY_AUDIT, json!({})),
        builtin("b", "mg-root", BUILTIN_STORAGE_MIN_TLS_AUDIT, json!({})),
        builtin(
            "c",
            "mg-root",
            BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
            json!({}),
        ),
    ];
    let v = azure_vector(
        "Microsoft.Storage/storageAccounts",
        json!({"supportsHttpsTrafficOnly": false, "minimumTlsVersion": "TLS1_0",
               "allowSharedKeyAccess": true}),
    );
    let result = evaluate_vector(&b, &v);
    assert_eq!(result.decision, ExpectedDecision::Allow);
    assert!(result.unsimulated.is_empty());
    let audits = result
        .trace
        .iter()
        .filter(|l| l.contains("effect `Audit` is not preventive"))
        .count();
    assert_eq!(audits, 3, "{:#?}", result.trace);
}

#[test]
fn azure_storage_builtins_with_deny_effect() {
    let mut b = empty_bundle();
    b.azure.assignments = vec![
        builtin(
            "https",
            "mg-root",
            BUILTIN_STORAGE_HTTPS_ONLY_AUDIT,
            deny_effect(),
        ),
        builtin(
            "tls",
            "mg-prod",
            BUILTIN_STORAGE_MIN_TLS_AUDIT,
            json!({"effect": {"value": "Deny"}, "minimumTlsVersion": {"value": "TLS1_3"}}),
        ),
        builtin(
            "key",
            "mg-root",
            BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
            deny_effect(),
        ),
    ];
    let storage = |props: Value| azure_vector("Microsoft.Storage/storageAccounts", props);
    let compliant = json!({"supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_3",
                           "allowSharedKeyAccess": false});
    assert_eq!(
        decision(&b, &storage(compliant.clone())),
        ExpectedDecision::Allow
    );
    for (field, bad) in [
        ("supportsHttpsTrafficOnly", json!(false)),
        ("minimumTlsVersion", json!("TLS1_2")),
        ("allowSharedKeyAccess", json!(true)),
    ] {
        let mut props = compliant.clone();
        props[field] = bad;
        let result = evaluate_vector(&b, &storage(props));
        assert_eq!(result.decision, ExpectedDecision::Deny, "{field}");
        assert_eq!(result.matched_artifacts.len(), 1, "{field}");
    }
    let unset = evaluate_vector(&b, &storage(json!({})));
    assert_eq!(unset.matched_artifacts.len(), 3, "{:#?}", unset.trace);
}

#[test]
fn azure_nic_builtin_denies_multi_nic_with_any_public_ip() {
    let b = block_public_network_bundle();
    let nic = |configs: Value| {
        azure_vector(
            "Microsoft.Network/networkInterfaces",
            json!({"ipConfigurations": configs}),
        )
    };
    let private = json!({"name": "a", "privateIpAddress": "10.0.0.4"});
    let public = json!({"name": "b", "publicIpAddress": {"id": "/subscriptions/s/pip"}});
    assert_eq!(
        decision(&b, &nic(json!([private, public]))),
        ExpectedDecision::Deny
    );
    assert_eq!(
        decision(&b, &nic(json!([private, private]))),
        ExpectedDecision::Allow
    );
    assert_eq!(decision(&b, &nic(json!([]))), ExpectedDecision::Allow);
}

// ---------------------------------------------------------------------------
// GCP managed list constraints: rules, inheritance, reset, conditions
// ---------------------------------------------------------------------------

const NOW: &str = "2026-12-02T00:00:00Z";

fn set_iam(ids: Value) -> ConformanceVector {
    gcp_vector(
        "SET_IAM_POLICY",
        "cloudresourcemanager.googleapis.com/Project",
        json!({"name": "projects/prod-app", "memberCustomerIds": ids}),
        NOW,
    )
}

fn vm(name: &str, external: bool, now: &str) -> ConformanceVector {
    let configs = if external {
        json!([{"type": "ONE_TO_ONE_NAT"}])
    } else {
        json!([])
    };
    gcp_vector(
        "CREATE",
        "compute.googleapis.com/Instance",
        json!({"name": name, "networkInterfaces": [{"accessConfigs": []}, {"accessConfigs": configs}]}),
        now,
    )
}

fn service(name: &str) -> ConformanceVector {
    gcp_vector(
        "CREATE",
        "serviceusage.googleapis.com/Service",
        json!({"name": format!("projects/prod-app/services/{name}")}),
        NOW,
    )
}

fn with_policies(policies: Vec<GcpOrgPolicy>) -> PolicyBundle {
    let mut b = empty_bundle();
    b.gcp.org_policies = policies;
    b
}

#[test]
fn member_domains_denies_if_any_customer_id_is_not_allowed() {
    let b = enforce_data_perimeter_bundle();
    assert_eq!(
        decision(&b, &set_iam(json!(["C03abc123"]))),
        ExpectedDecision::Allow
    );
    let mixed = evaluate_vector(&b, &set_iam(json!(["C03abc123", "C0external9"])));
    assert_eq!(mixed.decision, ExpectedDecision::Deny);
    assert!(trace_contains(
        &mixed,
        "member customer ID `C0external9` DENIED"
    ));
    assert!(trace_contains(
        &mixed,
        "member customer ID `C03abc123` allowed"
    ));
    assert_eq!(
        mixed.matched_artifacts,
        ["gcp:gcp_domains#constraints/iam.allowedPolicyMemberDomains"]
    );
    assert_eq!(decision(&b, &set_iam(json!([]))), ExpectedDecision::Allow);
}

#[test]
fn list_inheritance_merges_parent_values_and_reset_restores_default() {
    let org = || {
        org_policy(
            "org",
            ORG,
            ALLOWED_POLICY_MEMBER_DOMAINS,
            json!([{"allowedValues": ["C03abc123"]}]),
        )
    };
    let folder = |inherit: bool| {
        let mut p = org_policy(
            "folder",
            FOLDER,
            ALLOWED_POLICY_MEMBER_DOMAINS,
            json!([{"allowedValues": ["C0partner1"]}]),
        );
        p.inherit_from_parent = inherit;
        p
    };
    let merged = with_policies(vec![org(), folder(true)]);
    assert_eq!(
        decision(&merged, &set_iam(json!(["C03abc123", "C0partner1"]))),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&merged, &set_iam(json!(["C0external9"]))),
        ExpectedDecision::Deny
    );

    let replaced = with_policies(vec![org(), folder(false)]);
    assert_eq!(
        decision(&replaced, &set_iam(json!(["C0partner1"]))),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&replaced, &set_iam(json!(["C03abc123"]))),
        ExpectedDecision::Deny
    );

    let mut reset = folder(false);
    reset.reset = true;
    reset.rules.clear();
    let reset = with_policies(vec![org(), reset]);
    assert_eq!(
        decision(&reset, &set_iam(json!(["C0external9"]))),
        ExpectedDecision::Allow
    );
}

#[test]
fn vm_external_ip_allow_all_deny_all_and_allowed_values() {
    let deny_all = block_public_network_bundle();
    assert_eq!(
        decision(&deny_all, &vm("prod-vm", true, NOW)),
        ExpectedDecision::Deny
    );
    assert_eq!(
        decision(&deny_all, &vm("prod-vm", false, NOW)),
        ExpectedDecision::Allow
    );

    let allow_all = with_policies(vec![org_policy(
        "vm",
        ORG,
        VM_EXTERNAL_IP_ACCESS,
        json!([{"allowAll": true}]),
    )]);
    assert_eq!(
        decision(&allow_all, &vm("prod-vm", true, NOW)),
        ExpectedDecision::Allow
    );

    let allowed = with_policies(vec![org_policy(
        "vm",
        ORG,
        VM_EXTERNAL_IP_ACCESS,
        json!([{"allowedValues": ["projects/prod-app/zones/us-east1-b/instances/bastion"]}]),
    )]);
    assert_eq!(
        decision(&allowed, &vm("bastion", true, NOW)),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&allowed, &vm("prod-vm", true, NOW)),
        ExpectedDecision::Deny
    );

    // A folder allowAll without inheritance overrides the org denyAll.
    let mut folder = org_policy(
        "vm-f",
        FOLDER,
        VM_EXTERNAL_IP_ACCESS,
        json!([{"allowAll": true}]),
    );
    folder.inherit_from_parent = false;
    let mut b = block_public_network_bundle();
    b.gcp.org_policies.push(folder);
    assert_eq!(
        decision(&b, &vm("prod-vm", true, NOW)),
        ExpectedDecision::Allow
    );
}

#[test]
fn time_bound_conditional_list_rule() {
    let b = with_policies(vec![org_policy(
        "vm",
        ORG,
        VM_EXTERNAL_IP_ACCESS,
        json!([
            {"allowAll": true, "conditionCel": "request.time < timestamp('2027-01-01T00:00:00Z')"},
            {"denyAll": true}
        ]),
    )]);
    assert_eq!(
        decision(&b, &vm("prod-vm", true, NOW)),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&b, &vm("prod-vm", true, "2027-02-01T00:00:00Z")),
        ExpectedDecision::Deny
    );
}

#[test]
fn service_usage_allowed_values_and_deny_all() {
    let allowed = with_policies(vec![org_policy(
        "svc",
        ORG,
        RESTRICT_SERVICE_USAGE,
        json!([{"allowedValues": ["storage.googleapis.com", "compute.googleapis.com"]}]),
    )]);
    assert_eq!(
        decision(&allowed, &service("storage.googleapis.com")),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&allowed, &service("sqladmin.googleapis.com")),
        ExpectedDecision::Deny
    );

    let deny_all = with_policies(vec![org_policy(
        "svc",
        ORG,
        RESTRICT_SERVICE_USAGE,
        json!([{"denyAll": true}]),
    )]);
    assert_eq!(
        decision(&deny_all, &service("storage.googleapis.com")),
        ExpectedDecision::Deny
    );

    let denied = restrict_services_bundle();
    assert_eq!(
        decision(&denied, &service("SQLADMIN.googleapis.com")),
        ExpectedDecision::Deny
    );
}

// ---------------------------------------------------------------------------
// GCP managed boolean constraints
// ---------------------------------------------------------------------------

fn sql(ipv4: Value, now: &str) -> ConformanceVector {
    gcp_vector(
        "CREATE",
        "sqladmin.googleapis.com/Instance",
        json!({"name": "db", "settings": {"ipConfiguration": {"ipv4Enabled": ipv4}}}),
        now,
    )
}

#[test]
fn time_bound_conditional_boolean_rule() {
    let b = with_policies(vec![org_policy(
        "sql",
        ORG,
        SQL_RESTRICT_PUBLIC_IP,
        json!([
            {"enforce": false, "conditionCel": "request.time < timestamp('2027-01-01T00:00:00Z')"},
            {"enforce": true}
        ]),
    )]);
    let before = evaluate_vector(&b, &sql(json!(true), NOW));
    assert_eq!(before.decision, ExpectedDecision::Allow);
    assert!(trace_contains(&before, "enforce=false (conditional rule"));
    assert_eq!(
        decision(&b, &sql(json!(true), "2027-02-01T00:00:00Z")),
        ExpectedDecision::Deny
    );
}

#[test]
fn boolean_constraints_respect_folder_override_and_reset() {
    let mut folder = org_policy(
        "sql-f",
        FOLDER,
        SQL_RESTRICT_PUBLIC_IP,
        json!([{"enforce": false}]),
    );
    let mut b = block_public_network_bundle();
    b.gcp.org_policies.push(folder.clone());
    assert_eq!(
        decision(&b, &sql(json!(true), NOW)),
        ExpectedDecision::Allow
    );

    folder.reset = true;
    folder.rules.clear();
    let mut b = block_public_network_bundle();
    b.gcp.org_policies.push(folder);
    assert_eq!(
        decision(&b, &sql(json!(true), NOW)),
        ExpectedDecision::Allow
    );

    let b = block_public_network_bundle();
    assert_eq!(decision(&b, &sql(json!(true), NOW)), ExpectedDecision::Deny);
    assert_eq!(
        decision(&b, &sql(json!(false), NOW)),
        ExpectedDecision::Allow
    );
}

#[test]
fn service_account_key_creation_only_exempts_system_managed_keys() {
    let b = restrict_static_credentials_bundle();
    let key = |method: &str, resource: Value| {
        gcp_vector(
            method,
            "iam.googleapis.com/ServiceAccountKey",
            resource,
            NOW,
        )
    };
    assert_eq!(
        decision(&b, &key("CREATE", json!({"keyType": "USER_MANAGED"}))),
        ExpectedDecision::Deny
    );
    assert_eq!(
        decision(&b, &key("CREATE", json!({}))),
        ExpectedDecision::Deny
    );
    assert_eq!(
        decision(&b, &key("CREATE", json!({"keyType": "SYSTEM_MANAGED"}))),
        ExpectedDecision::Allow
    );
    assert_eq!(
        decision(&b, &key("DELETE", json!({"keyType": "USER_MANAGED"}))),
        ExpectedDecision::Allow
    );

    let mut unenforced = restrict_static_credentials_bundle();
    unenforced.gcp.org_policies[0].rules[0].enforce = Some(false);
    assert_eq!(
        decision(
            &unenforced,
            &key("CREATE", json!({"keyType": "USER_MANAGED"}))
        ),
        ExpectedDecision::Allow
    );
}

// ---------------------------------------------------------------------------
// Fail-closed
// ---------------------------------------------------------------------------

fn unsimulated(bundle: &PolicyBundle, vector: &ConformanceVector, needle: &str) {
    let result = evaluate_vector(bundle, vector);
    assert!(!result.passed);
    assert!(
        result.unsimulated.iter().any(|u| u.contains(needle)),
        "expected unsimulated `{needle}`, got {:?}",
        result.unsimulated
    );
}

#[test]
fn unmodelled_shapes_fail_closed() {
    let grouped = with_policies(vec![org_policy(
        "svc",
        ORG,
        RESTRICT_SERVICE_USAGE,
        json!([{"deniedValues": ["in:some-group"]}]),
    )]);
    unsimulated(
        &grouped,
        &service("sqladmin.googleapis.com"),
        "`in:some-group`",
    );

    let services = restrict_services_bundle();
    let nameless = gcp_vector(
        "CREATE",
        "serviceusage.googleapis.com/Service",
        json!({}),
        NOW,
    );
    unsimulated(&services, &nameless, "neither `service`");

    unsimulated(
        &enforce_data_perimeter_bundle(),
        &set_iam(json!([42])),
        "must be strings",
    );
    unsimulated(
        &block_public_network_bundle(),
        &sql(json!("yes"), NOW),
        "must be a boolean",
    );

    let unknown = with_policies(vec![enforce("os", "constraints/compute.requireOsLogin")]);
    unsimulated(
        &unknown,
        &vm("prod-vm", true, NOW),
        "no simulation hook for managed constraint",
    );
}

//! v0.2 / v0.7 control simulation hooks: every Azure / GCP vector of the five v0.2 conformance
//! suites, and every vector of the three v0.7 suites (`protect_kms_keys`, `require_imdsv2`,
//! `harden_compute_runtime`), runs against hand-built bundles that use the new SCP condition
//! operators, Azure built-ins and GCP managed constraints, plus edge cases for effects,
//! inheritance, reset and time-bound rules. (`poly-core` tests run the same suites against the
//! *compiled* bundles.)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use poly_ir::{
    AzureAssignment, AzureBundle, AzureCustomDefinition, Cloud, ConformanceSuite,
    ConformanceVector, ExpectedDecision, GcpBundle, GcpCustomConstraint, GcpOrgPolicy,
    PolicyBundle,
};
use poly_sim::azure::{
    BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS, BUILTIN_KEYVAULT_DELETION_PROTECTION,
    BUILTIN_NETWORK_PUBLIC_IP_NIC_DENY, BUILTIN_STORAGE_ALLOW_SHARED_KEY_AUDIT,
    BUILTIN_STORAGE_DISABLE_PUBLIC_NETWORK, BUILTIN_STORAGE_HTTPS_ONLY_AUDIT,
    BUILTIN_STORAGE_MIN_TLS_AUDIT,
};
use poly_sim::gcp::{
    ALLOWED_POLICY_MEMBER_DOMAINS, DISABLE_SA_KEY_CREATION, DISABLE_SERIAL_PORT_ACCESS,
    KMS_DISABLE_BEFORE_DESTROY, REQUIRE_SHIELDED_VM, RESTRICT_SERVICE_USAGE,
    SKIP_DEFAULT_NETWORK_CREATION, SQL_RESTRICT_PUBLIC_IP, VM_EXTERNAL_IP_ACCESS,
};
use poly_sim::{SimResult, evaluate_vector};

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

// ---------------------------------------------------------------------------
// v0.7 controls: protect_kms_keys, require_imdsv2, harden_compute_runtime
// ---------------------------------------------------------------------------

const BREAK_GLASS: &str = "arn:aws:iam::*:role/OrgBreakGlass*";
const SANDBOX_ORG_PATH: &str = "o-org1234567/r-ab12/ou-ab12-sand0002/*";
const SANDBOX_FOLDER: &str = "folders/111222333";
const V07_EXPIRY: &str = "2027-06-01T00:00:00Z";

/// A lowered SCP statement in its guarded form: the main `Deny` excludes break-glass and the
/// sandbox OU, and its `AfterWaiver` twin re-applies to the sandbox OU once the waiver expires.
fn guarded(sid: &str, actions: &[&str], resource: &str, condition: Value) -> [Value; 2] {
    let mut main = condition.clone();
    main["ArnNotLike"] = json!({"aws:PrincipalArn": [BREAK_GLASS]});
    main["StringNotLike"] = json!({"aws:PrincipalOrgPaths": [SANDBOX_ORG_PATH]});
    let mut after = condition;
    after["ArnNotLike"] = json!({"aws:PrincipalArn": [BREAK_GLASS]});
    after["StringLike"] = json!({"aws:PrincipalOrgPaths": [SANDBOX_ORG_PATH]});
    after["DateGreaterThan"] = json!({"aws:CurrentTime": V07_EXPIRY});
    let stmt = |sid: String, cond: Value| {
        json!({"Sid": sid, "Effect": "Deny", "Action": actions, "Resource": resource,
               "Condition": cond})
    };
    [
        stmt(sid.to_owned(), main),
        stmt(format!("{sid}AfterWaiver"), after),
    ]
}

/// One root-attached SCP slot holding `statements`.
fn with_root_scp(bundle: &mut PolicyBundle, statements: Vec<Value>) {
    let document = json!({"Version": "2012-10-17", "Statement": statements}).to_string();
    bundle.aws = from(json!({
        "scps": [{
            "logicalId": "aws_scp_r_ab12_slot_0", "name": "poly-r-ab12-0",
            "description": "v0.7", "policyType": "SERVICE_CONTROL_POLICY",
            "documentJson": document, "byteLen": document.len(),
            "sourcePolicyIds": ["v07"], "statementIds": []
        }],
        "rcps": [],
        "attachments": [{
            "logicalId": "aws_attach_r_ab12_scp_0", "policyLogicalId": "aws_scp_r_ab12_slot_0",
            "targetId": "r-ab12", "policyType": "SERVICE_CONTROL_POLICY"
        }]
    }));
}

/// Direct built-in assignment at `mg-root` plus the sandbox waiver's exemption.
fn with_azure_builtin(bundle: &mut PolicyBundle, logical_id: &str, guid: &str) {
    bundle
        .azure
        .assignments
        .push(builtin(logical_id, "mg-root", guid, deny_effect()));
    bundle.azure.exemptions.push(from(json!({
        "logicalId": format!("{logical_id}_exempt"), "name": format!("{logical_id}-exempt"),
        "scopeId": "mg-sandbox", "assignmentLogicalId": logical_id, "category": "Waiver",
        "expiresOn": V07_EXPIRY, "description": "sandbox waiver", "waiverId": "wv-sandbox"
    })));
}

/// Org-level `enforce: true` plus the sandbox folder's time-bound waiver override.
fn with_waived_constraint(bundle: &mut PolicyBundle, constraint: &str) {
    let id = constraint.replace(['/', '.'], "_");
    bundle.gcp.org_policies.push(enforce(&id, constraint));
    bundle.gcp.org_policies.push(org_policy(
        &format!("{id}_sandbox"),
        SANDBOX_FOLDER,
        constraint,
        json!([
            {"conditionCel": format!("request.time < timestamp('{V07_EXPIRY}')"), "enforce": false},
            {"enforce": true}
        ]),
    ));
}

const IMDS_MODIFY: &[&str] = &[
    "ec2:ModifyInstanceMetadataDefaults",
    "ec2:ModifyInstanceMetadataOptions",
];

fn tokens_not_required() -> Value {
    json!({"StringNotEquals": {"ec2:MetadataHttpTokens": "required"}})
}

/// Hand-built bundle carrying all three v0.7 controls on every cloud (mirrors the lowering).
fn v07_bundle() -> PolicyBundle {
    let mut b = empty_bundle();
    let instance = "arn:aws:ec2:*:*:instance/*";
    let mut scp = Vec::new();
    scp.extend(guarded(
        "DenyKmsKeyDestruction",
        &[
            "kms:DeleteImportedKeyMaterial",
            "kms:DisableKey",
            "kms:DisableKeyRotation",
            "kms:PutKeyPolicy",
            "kms:ScheduleKeyDeletion",
        ],
        "*",
        json!({}),
    ));
    scp.extend(guarded(
        "DenyImdsV1RunInstances",
        &["ec2:RunInstances"],
        instance,
        tokens_not_required(),
    ));
    scp.extend(guarded(
        "DenyImdsV1ModifyOptions",
        IMDS_MODIFY,
        "*",
        json!({"StringNotEquals": {"ec2:Attribute/HttpTokens": "required"},
               "Null": {"ec2:Attribute/HttpTokens": "false"}}),
    ));
    scp.extend(guarded(
        "DenyImdsHopLimitExceeded",
        &["ec2:RunInstances"],
        instance,
        json!({"NumericGreaterThan": {"ec2:MetadataHttpPutResponseHopLimit": "2"}}),
    ));
    scp.extend(guarded(
        "DenyImdsHopLimitRaised",
        IMDS_MODIFY,
        "*",
        json!({"NumericGreaterThan": {"ec2:Attribute/HttpPutResponseHopLimit": "2"},
               "Null": {"ec2:Attribute/HttpPutResponseHopLimit": "false"}}),
    ));
    scp.extend(guarded(
        "DenyCreateDefaultVpc",
        &["ec2:CreateDefaultVpc"],
        "*",
        json!({}),
    ));
    scp.extend(guarded(
        "DenyDisableSnapshotAndEbsDefaults",
        &[
            "ec2:DisableEbsEncryptionByDefault",
            "ec2:DisableSnapshotBlockPublicAccess",
        ],
        "*",
        json!({}),
    ));
    with_root_scp(&mut b, scp);
    with_azure_builtin(&mut b, "az_kv", BUILTIN_KEYVAULT_DELETION_PROTECTION);
    with_azure_builtin(
        &mut b,
        "az_disk",
        BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS,
    );
    for constraint in [
        KMS_DISABLE_BEFORE_DESTROY,
        SKIP_DEFAULT_NETWORK_CREATION,
        REQUIRE_SHIELDED_VM,
        DISABLE_SERIAL_PORT_ACCESS,
    ] {
        with_waived_constraint(&mut b, constraint);
    }
    b
}

#[test]
fn every_v07_vector_passes_against_a_hand_built_bundle() {
    let bundle = v07_bundle();
    let expected_counts = [
        ("protect_kms_keys", 21),
        ("require_imdsv2", 15),
        ("harden_compute_runtime", 24),
    ];
    let mut failures = String::new();
    let mut total = 0;
    for (control, count) in expected_counts {
        let suite = suite(control);
        assert_eq!(suite.control, control);
        assert_eq!(
            suite.vectors.len(),
            count,
            "{control}: vector count changed"
        );
        for vector in &suite.vectors {
            let result = evaluate_vector(&bundle, vector);
            assert!(
                result.unsimulated.is_empty(),
                "{control}/{}: {}",
                vector.id,
                result.failure_report()
            );
            failures.push_str(&result.failure_report());
            total += 1;
        }
    }
    assert!(failures.is_empty(), "v0.7 vector failures:\n{failures}");
    assert_eq!(total, 60);
}

#[test]
fn v07_suites_cover_every_supported_cloud_with_deny_allow_and_waiver_vectors() {
    for (control, clouds) in [
        (
            "protect_kms_keys",
            &[Cloud::Aws, Cloud::Azure, Cloud::Gcp][..],
        ),
        ("require_imdsv2", &[Cloud::Aws][..]),
        (
            "harden_compute_runtime",
            &[Cloud::Aws, Cloud::Azure, Cloud::Gcp][..],
        ),
    ] {
        let suite = suite(control);
        for cloud in clouds {
            let of_cloud: Vec<_> = suite.vectors.iter().filter(|v| v.cloud == *cloud).collect();
            for (needle, expected) in [
                ("-deny-", ExpectedDecision::Deny),
                ("-allow-", ExpectedDecision::Allow),
                ("sandbox-waiver-before-expiry", ExpectedDecision::Allow),
                ("sandbox-waiver-after-expiry", ExpectedDecision::Deny),
            ] {
                assert!(
                    of_cloud
                        .iter()
                        .any(|v| v.id.contains(needle) && v.expected == expected),
                    "{control}/{cloud:?}: no `{needle}` {expected:?} vector"
                );
            }
        }
        if *clouds == [Cloud::Aws] {
            assert!(suite.vectors.iter().all(|v| v.cloud == Cloud::Aws));
        }
    }
}

#[test]
fn imds_hop_limit_is_compared_numerically() {
    let mut b = empty_bundle();
    let mut scp = Vec::new();
    scp.extend(guarded(
        "DenyImdsHopLimitExceeded",
        &["ec2:RunInstances"],
        "arn:aws:ec2:*:*:instance/*",
        json!({"NumericGreaterThan": {"ec2:MetadataHttpPutResponseHopLimit": "2"}}),
    ));
    with_root_scp(&mut b, scp);
    let launch = |hop: Value| -> ConformanceVector {
        from(json!({
            "id": "hop", "description": "hop limit", "cloud": "aws",
            "targetPath": ["r-ab12", "ou-ab12-prod0001"], "nowUtc": "2026-12-02T00:00:00Z",
            "expected": "deny",
            "input": {"kind": "aws_api_call",
                      "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
                      "action": "ec2:RunInstances",
                      "resource": "arn:aws:ec2:us-east-1:111122223333:instance/*",
                      "context": {"ec2:MetadataHttpPutResponseHopLimit": hop},
                      "isRcpCheck": false}
        }))
    };
    // "10" > "2" numerically even though it sorts lower as a string.
    assert_eq!(decision(&b, &launch(json!(10))), ExpectedDecision::Deny);
    assert_eq!(decision(&b, &launch(json!("10"))), ExpectedDecision::Deny);
    assert_eq!(decision(&b, &launch(json!(2))), ExpectedDecision::Allow);
    assert_eq!(decision(&b, &launch(json!(1))), ExpectedDecision::Allow);
    // A non-numeric hop limit cannot be compared: fail closed as unsimulated.
    let result = evaluate_vector(&b, &launch(json!("two")));
    assert!(!result.unsimulated.is_empty(), "{:#?}", result.trace);
}

#[test]
fn v07_azure_builtins_default_to_audit_and_allow() {
    let mut b = empty_bundle();
    b.azure.assignments = vec![
        builtin(
            "kv",
            "mg-root",
            BUILTIN_KEYVAULT_DELETION_PROTECTION,
            json!({}),
        ),
        builtin(
            "disk",
            "mg-root",
            BUILTIN_COMPUTE_DISK_PUBLIC_NETWORK_ACCESS,
            json!({}),
        ),
    ];
    for (resource_type, props) in [
        (
            "Microsoft.KeyVault/vaults",
            json!({"enableSoftDelete": false}),
        ),
        (
            "Microsoft.Compute/disks",
            json!({"networkAccessPolicy": "AllowAll"}),
        ),
    ] {
        let result = evaluate_vector(&b, &azure_vector(resource_type, props));
        assert_eq!(result.decision, ExpectedDecision::Allow, "{resource_type}");
        assert!(result.unsimulated.is_empty());
        assert!(
            trace_contains(&result, "effect `Audit` is not preventive"),
            "{:#?}",
            result.trace
        );
    }
}

#[test]
fn v07_gcp_constraints_apply_only_to_their_resource_types() {
    let mut b = empty_bundle();
    for constraint in [
        KMS_DISABLE_BEFORE_DESTROY,
        SKIP_DEFAULT_NETWORK_CREATION,
        REQUIRE_SHIELDED_VM,
        DISABLE_SERIAL_PORT_ACCESS,
    ] {
        b.gcp
            .org_policies
            .push(enforce(&constraint.replace(['/', '.'], "_"), constraint));
    }
    let now = "2026-12-02T00:00:00Z";
    // Updating an unshielded VM is out of scope for requireShieldedVm (CREATE only).
    let update = gcp_vector(
        "UPDATE",
        "compute.googleapis.com/Instance",
        json!({"name": "vm"}),
        now,
    );
    assert_eq!(decision(&b, &update), ExpectedDecision::Allow);
    // Enabling the serial port on an existing VM is denied.
    let serial = gcp_vector(
        "UPDATE",
        "compute.googleapis.com/Instance",
        json!({"name": "vm", "metadata": {"items": [{"key": "serial-port-enable", "value": "1"}]}}),
        now,
    );
    assert_eq!(decision(&b, &serial), ExpectedDecision::Deny);
    // Disabling (not destroying) a key version is always allowed.
    let disable = gcp_vector(
        "UPDATE",
        "cloudkms.googleapis.com/CryptoKeyVersion",
        json!({"name": "k/1", "state": "DISABLED"}),
        now,
    );
    assert_eq!(decision(&b, &disable), ExpectedDecision::Allow);
    // Without the constraints bound, the same violations are allowed.
    let unbound = empty_bundle();
    assert_eq!(decision(&unbound, &serial), ExpectedDecision::Allow);
}

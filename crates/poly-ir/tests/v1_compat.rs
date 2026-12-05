//! `v1` IR wire backwards-compatibility suite (ticket v0.9-02).
//!
//! Pins frozen canonical JSON payloads written by earlier Poly releases (v0.1 through v0.5) for
//! every `v1` wire contract: `policy-spec.v1`, `policy-bundle.v1`, `coverage.v1`,
//! `policy-lock.v1`, and `conformance.v1`. Every fixture must keep deserializing and must
//! re-serialize to the same JSON (an explicit `null` on an optional field may canonicalize to
//! "absent"; nothing else may change), so a field rename, removal, new required field, or a new
//! default that is serialized unconditionally fails here before it breaks stored artifacts.
//!
//! The fixtures are inline and frozen: never regenerate them from the current code. A change that
//! makes one of these tests fail is a breaking `v1` wire change and needs a new schema version.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use poly_ir::{
    AzureTargetKind, CONFORMANCE_SUITE_VERSION, COVERAGE_REPORT_VERSION, ConformanceSuite,
    CoverageReport, EscapeHatch, LOCKFILE_VERSION, Lockfile, POLICY_BUNDLE_VERSION,
    POLICY_SPEC_VERSION, PolicyBundle, PolicySpec,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Deserialize `fixture`, assert it re-serializes to exactly the same JSON value, and assert the
/// serialized bytes are deterministic across a second round trip.
fn assert_round_trip<T>(label: &str, fixture: &str) -> T
where
    T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug,
{
    let expected: Value = serde_json::from_str(fixture)
        .unwrap_or_else(|e| panic!("{label}: fixture is not JSON: {e}"));
    let parsed: T = serde_json::from_str(fixture)
        .unwrap_or_else(|e| panic!("{label}: frozen v1 payload no longer deserializes: {e}"));
    let reserialized = serde_json::to_value(&parsed).unwrap();
    let mut diffs = Vec::new();
    json_diff("$", &expected, &reserialized, &mut diffs);
    assert!(
        diffs.is_empty(),
        "{label}: frozen v1 payload no longer re-serializes identically:\n{}",
        diffs.join("\n")
    );

    let bytes = serde_json::to_string_pretty(&parsed).unwrap();
    let reparsed: T = serde_json::from_str(&bytes).unwrap();
    assert_eq!(reparsed, parsed, "{label}: round trip is lossy");
    assert_eq!(
        serde_json::to_string_pretty(&reparsed).unwrap(),
        bytes,
        "{label}: serialization is not byte-deterministic"
    );
    parsed
}

/// Human-readable paths where `left` (frozen) and `right` (re-serialized) differ.
fn json_diff(path: &str, left: &Value, right: &Value, out: &mut Vec<String>) {
    match (left, right) {
        (Value::Object(l), Value::Object(r)) => {
            let keys: BTreeSet<&String> = l.keys().chain(r.keys()).collect();
            for key in keys {
                let child = format!("{path}.{key}");
                match (l.get(key), r.get(key)) {
                    (Some(lv), Some(rv)) => json_diff(&child, lv, rv, out),
                    // Canonical form omits absent optionals: an explicit `null` written by an
                    // older emitter (e.g. `"principal": null`) may round-trip to "absent".
                    (Some(Value::Null), None) => {}
                    (Some(lv), None) => out.push(format!("{child}: dropped (was {lv})")),
                    (None, Some(rv)) => out.push(format!("{child}: added ({rv})")),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(l), Value::Array(r)) if l.len() == r.len() => {
            for (i, (lv, rv)) in l.iter().zip(r).enumerate() {
                json_diff(&format!("{path}[{i}]"), lv, rv, out);
            }
        }
        _ if left == right => {}
        _ => out.push(format!("{path}: {left} -> {right}")),
    }
}

/// Every object key anywhere in `value`.
fn all_keys(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.clone());
                all_keys(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| all_keys(v, out)),
        _ => {}
    }
}

fn keys_of<T: Serialize>(value: &T) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    all_keys(&serde_json::to_value(value).unwrap(), &mut out);
    out
}

#[test]
fn v1_schema_version_strings_are_frozen() {
    assert_eq!(POLICY_SPEC_VERSION, "policy-spec.v1");
    assert_eq!(POLICY_BUNDLE_VERSION, "policy-bundle.v1");
    assert_eq!(COVERAGE_REPORT_VERSION, "coverage.v1");
    assert_eq!(LOCKFILE_VERSION, "policy-lock.v1");
    assert_eq!(CONFORMANCE_SUITE_VERSION, "conformance.v1");
}

// ---------------------------------------------------------------------------
// policy-spec.v1
// ---------------------------------------------------------------------------

#[test]
fn v0_1_minimal_spec_round_trips_without_later_optional_fields() {
    let spec: PolicySpec = assert_round_trip("spec v0.1 minimal", SPEC_V0_1_MINIMAL);
    assert_eq!(spec.schema_version, POLICY_SPEC_VERSION);
    assert_eq!(spec.org.aws_org_id, None);
    assert!(!spec.org.break_glass.protect_aws_role_creation);

    let hatch = spec
        .policies
        .iter()
        .find(|p| p.id == "gcp-ubla")
        .and_then(|p| p.escape_hatches.values().next())
        .unwrap();
    match hatch {
        EscapeHatch::GcpOrgPolicy {
            constraint,
            enforce,
            allowed_values,
            denied_values,
            rules,
        } => {
            assert_eq!(constraint, "constraints/storage.uniformBucketLevelAccess");
            assert_eq!(*enforce, Some(true));
            assert!(allowed_values.is_empty() && denied_values.is_empty());
            assert!(rules.is_empty(), "absent `rules` defaults to empty");
        }
        other => panic!("expected gcp_org_policy, got {other:?}"),
    }

    // Later optional fields stay absent on re-serialization.
    let keys = keys_of(&spec);
    for absent in ["awsOrgId", "protectAwsRoleCreation", "rules"] {
        assert!(!keys.contains(absent), "`{absent}` leaked into a v0.1 spec");
    }
}

#[test]
fn v0_1_golden_spec_round_trips() {
    let spec: PolicySpec = assert_round_trip("spec v0.1 golden 05", SPEC_V0_1_GOLDEN_05);
    assert_eq!(spec.org.aws_org_id.as_deref(), Some("o-org1234567"));
    assert_eq!(spec.policies.len(), 1);
}

#[test]
fn v0_5_spec_with_all_13_controls_round_trips() {
    let spec: PolicySpec = assert_round_trip("spec v0.5 all controls", SPEC_V0_5_ALL_13_CONTROLS);
    assert!(spec.org.break_glass.protect_aws_role_creation);
    let kinds: BTreeSet<&str> = spec
        .policies
        .iter()
        .filter_map(|p| p.intent.as_ref())
        .map(poly_ir::ControlIntent::slug)
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "block_public_network",
            "block_public_storage",
            "enforce_data_perimeter",
            "harden_compute_runtime",
            "protect_audit_logging",
            "protect_kms_keys",
            "require_cmk_encryption",
            "require_imdsv2",
            "require_tags_on_create",
            "require_tls_in_transit",
            "restrict_regions",
            "restrict_services",
            "restrict_static_credentials",
        ])
    );
}

// ---------------------------------------------------------------------------
// policy-bundle.v1
// ---------------------------------------------------------------------------

#[test]
fn v0_1_bundle_defaults_azure_scope_kind_to_management_group() {
    let bundle: PolicyBundle = assert_round_trip("bundle v0.1", BUNDLE_V0_1);
    assert_eq!(bundle.schema_version, POLICY_BUNDLE_VERSION);
    assert!(!bundle.azure.assignments.is_empty() && !bundle.azure.exemptions.is_empty());
    assert!(
        bundle
            .azure
            .assignments
            .iter()
            .all(|a| a.scope_kind == AzureTargetKind::ManagementGroup)
    );
    assert!(
        bundle
            .azure
            .exemptions
            .iter()
            .all(|e| e.scope_kind == AzureTargetKind::ManagementGroup)
    );
    assert!(
        !keys_of(&bundle).contains("scopeKind"),
        "management-group artifacts re-serialize without `scopeKind`"
    );
    assert!(
        bundle
            .gcp
            .org_policies
            .iter()
            .any(|p| p.rules.iter().any(|r| r.condition_cel.is_some())),
        "v0.1 GCP waiver override rules survive"
    );
}

#[test]
fn v0_4_subscription_bundle_preserves_scope_kind() {
    let bundle: PolicyBundle =
        assert_round_trip("bundle v0.4 subscription", BUNDLE_V0_4_SUBSCRIPTION);
    let azure = &bundle.azure;
    assert_eq!(
        azure.custom_definitions[0].scope_kind,
        AzureTargetKind::Subscription
    );
    let kinds: Vec<AzureTargetKind> = azure.assignments.iter().map(|a| a.scope_kind).collect();
    assert_eq!(
        kinds,
        [
            AzureTargetKind::Subscription,
            AzureTargetKind::ManagementGroup
        ]
    );
    assert_eq!(
        azure.exemptions[0].scope_kind,
        AzureTargetKind::Subscription
    );

    let value = serde_json::to_value(&bundle).unwrap();
    assert_eq!(
        value["azure"]["assignments"][0]["scopeKind"],
        "subscription"
    );
    assert!(
        value["azure"]["assignments"][1].get("scopeKind").is_none(),
        "the management-group assignment still omits `scopeKind`"
    );
}

// ---------------------------------------------------------------------------
// coverage.v1, policy-lock.v1, conformance.v1
// ---------------------------------------------------------------------------

#[test]
fn v0_2_coverage_report_round_trips() {
    let report: CoverageReport = assert_round_trip("coverage v0.2", COVERAGE_V0_2);
    assert_eq!(report.schema_version, COVERAGE_REPORT_VERSION);
    assert!(!report.entries.is_empty());
}

#[test]
fn v0_3_lockfile_round_trips() {
    let lock: Lockfile = assert_round_trip("lockfile v0.3", LOCKFILE_V0_3);
    assert_eq!(lock.schema_version, LOCKFILE_VERSION);
    assert_eq!(lock.aws_scp_slots["r-ab12"].len(), 2);
    assert_eq!(lock.aws_rcp_slots["r-ab12"].len(), 1);
}

#[test]
fn v0_1_minimal_lockfile_defaults_slot_maps() {
    let lock: Lockfile = serde_json::from_str(r#"{ "schemaVersion": "policy-lock.v1" }"#).unwrap();
    assert_eq!(lock, Lockfile::default());
}

#[test]
fn conformance_suites_round_trip() {
    let v01: ConformanceSuite = assert_round_trip("conformance v0.1", CONFORMANCE_V0_1);
    assert_eq!(v01.schema_version, CONFORMANCE_SUITE_VERSION);
    assert_eq!(v01.control, "restrict_regions");
    let v05: ConformanceSuite = assert_round_trip("conformance v0.5", CONFORMANCE_V0_5);
    assert_eq!(v05.control, "require_imdsv2");
    assert_eq!(v05.vectors.len(), 3);
}

// ---------------------------------------------------------------------------
// Frozen fixtures (never regenerate from current code)
// ---------------------------------------------------------------------------

/// v0.1 (`dbafc24`) minimal spec shape: no `awsOrgId`, no `protectAwsRoleCreation`, and a shorthand `gcp_org_policy` escape hatch without `rules`.
const SPEC_V0_1_MINIMAL: &str = r##"{
  "schemaVersion": "policy-spec.v1",
  "org": {
    "breakGlass": {
      "awsPrincipalArns": [
        "arn:aws:iam::*:role/OrgBreakGlass*"
      ],
      "azurePrincipalIds": [],
      "gcpPrincipals": [
        "serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"
      ]
    },
    "scopes": {
      "root": {
        "parent": null,
        "targets": {
          "aws": [
            {
              "kind": "root",
              "id": "r-ab12"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-root"
            }
          ],
          "gcp": [
            {
              "kind": "organization",
              "id": "organizations/123456789"
            }
          ]
        }
      }
    }
  },
  "policies": [
    {
      "id": "restrict-regions-global",
      "description": "Restrict organization root deployments to approved US and EU regions",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-GEO-01"
        ],
        "owner": "cloud-sec@example.com",
        "tags": {}
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "restrict_regions",
        "regions": [
          "us-east-1",
          "eu-west-1"
        ],
        "exemptGlobalServices": true
      },
      "escapeHatches": {},
      "waivers": [],
      "sourceSpan": {
        "file": "policies/01-restrict-regions.ts",
        "line": 12,
        "col": 5
      }
    },
    {
      "id": "gcp-ubla",
      "description": "Enforce uniform bucket-level access via a native GCP org policy",
      "metadata": {
        "frameworks": [],
        "owner": null,
        "tags": {}
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "escapeHatches": {
        "gcp": {
          "kind": "gcp_org_policy",
          "constraint": "constraints/storage.uniformBucketLevelAccess",
          "enforce": true,
          "allowedValues": [],
          "deniedValues": []
        }
      },
      "waivers": [],
      "sourceSpan": null
    }
  ]
}"##;

/// v0.1 (`dbafc24`) `tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json`, verbatim.
const SPEC_V0_1_GOLDEN_05: &str = r##"{
  "schemaVersion": "policy-spec.v1",
  "org": {
    "awsOrgId": "o-org1234567",
    "breakGlass": {
      "awsPrincipalArns": [
        "arn:aws:iam::*:role/OrgBreakGlass*"
      ],
      "azurePrincipalIds": [
        "11111111-2222-3333-4444-555555555555"
      ],
      "gcpPrincipals": [
        "serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"
      ]
    },
    "scopes": {
      "root": {
        "parent": null,
        "targets": {
          "aws": [
            {
              "kind": "root",
              "id": "r-ab12"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-root"
            }
          ],
          "gcp": [
            {
              "kind": "organization",
              "id": "organizations/123456789"
            }
          ]
        }
      },
      "prod": {
        "parent": "root",
        "targets": {
          "aws": [
            {
              "kind": "ou",
              "id": "ou-ab12-prod0001"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-prod"
            }
          ],
          "gcp": [
            {
              "kind": "folder",
              "id": "folders/987654321"
            }
          ]
        }
      },
      "sandbox": {
        "parent": "root",
        "targets": {
          "aws": [
            {
              "kind": "ou",
              "id": "ou-ab12-sand0002"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-sandbox"
            }
          ],
          "gcp": [
            {
              "kind": "folder",
              "id": "folders/111222333"
            }
          ]
        }
      }
    }
  },
  "policies": [
    {
      "id": "protect-audit-logging",
      "description": "Prevent tampering with org audit logging trails and organization membership with break-glass safety and active sandbox waiver",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-LOG-01",
          "CIS-AWS-3.1",
          "CIS-AZURE-5.1",
          "CIS-GCP-2.2"
        ],
        "owner": "secops@example.com",
        "tags": {
          "domain": "audit"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "protect_audit_logging",
        "targets": [
          "cloud_trail",
          "activity_log",
          "audit_log_sink",
          "org_membership"
        ]
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandbox-audit-test",
          "scope": "sandbox",
          "principal": null,
          "owner": "secops@example.com",
          "reason": "Temporary sandbox log-sink rotation testing",
          "expiresAt": "2027-03-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/05-edge-cases.ts",
        "line": 72,
        "col": 5
      }
    }
  ]
}"##;

/// v0.5.0 spec covering all 13 controls, assembled verbatim from the v0.5.0 goldens, `tests/v02-controls/spec-all-five.json`, and `tests/v07-controls/spec-soc2-and-v07.json` (break glass with `protectAwsRoleCreation`).
const SPEC_V0_5_ALL_13_CONTROLS: &str = r##"{
  "schemaVersion": "policy-spec.v1",
  "org": {
    "breakGlass": {
      "awsPrincipalArns": [
        "arn:aws:iam::*:role/OrgBreakGlass*"
      ],
      "azurePrincipalIds": [],
      "gcpPrincipals": [],
      "protectAwsRoleCreation": true
    },
    "scopes": {
      "root": {
        "parent": null,
        "targets": {
          "aws": [
            {
              "kind": "root",
              "id": "r-ab12"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-root"
            }
          ],
          "gcp": [
            {
              "kind": "organization",
              "id": "organizations/123456789"
            }
          ]
        }
      },
      "prod": {
        "parent": "root",
        "targets": {
          "aws": [
            {
              "kind": "ou",
              "id": "ou-ab12-prod0001"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-prod"
            }
          ],
          "gcp": [
            {
              "kind": "folder",
              "id": "folders/987654321"
            }
          ]
        }
      },
      "sandbox": {
        "parent": "root",
        "targets": {
          "aws": [
            {
              "kind": "ou",
              "id": "ou-ab12-sand0002"
            }
          ],
          "azure": [
            {
              "kind": "management_group",
              "id": "mg-sandbox"
            }
          ],
          "gcp": [
            {
              "kind": "folder",
              "id": "folders/111222333"
            }
          ]
        }
      }
    },
    "awsOrgId": "o-org1234567"
  },
  "policies": [
    {
      "id": "restrict-regions-global",
      "description": "Restrict organization root deployments to approved US and EU regions",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-GEO-01",
          "ISO-27001-A.5.31"
        ],
        "owner": "cloud-sec@example.com",
        "tags": {
          "tier": "baseline"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "restrict_regions",
        "regions": [
          "us-east-1",
          "us-west-2",
          "eu-west-1"
        ],
        "exemptGlobalServices": true
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandbox-regions",
          "scope": "sandbox",
          "owner": "platform-sec@example.com",
          "reason": "Sandbox APAC region testing window",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/01-restrict-regions.ts",
        "line": 12,
        "col": 5
      }
    },
    {
      "id": "block-public-storage",
      "description": "Prevent public object storage access and enforce S3 organization perimeter RCP",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-OBJ-01",
          "CIS-AWS-2.1.5",
          "CIS-AZURE-3.7",
          "CIS-GCP-5.1"
        ],
        "owner": "storage-sec@example.com",
        "tags": {
          "domain": "data-protection"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "block_public_storage",
        "storageTypes": [
          "object"
        ],
        "requireOrgPerimeterRcp": true
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandbox-demo",
          "scope": "sandbox",
          "principal": null,
          "owner": "platform-sec@example.com",
          "reason": "Public static demo assets in isolated sandbox scope",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/02-block-public-storage.ts",
        "line": 18,
        "col": 5
      }
    },
    {
      "id": "require-tags-on-create",
      "description": "Require mandatory owner and env tags at resource creation time; skip GCP where unsupported",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-GOV-03"
        ],
        "owner": "finops-platform@example.com",
        "tags": {
          "domain": "governance"
        }
      },
      "scopes": [
        "prod"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "skip",
      "intent": {
        "kind": "require_tags_on_create",
        "requiredTags": {
          "env": {
            "allowedValues": [
              "prod"
            ]
          },
          "owner": {}
        },
        "resourceTypes": [
          "ec2_instance",
          "storage_bucket"
        ]
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandboxdev-tags",
          "principal": "arn:aws:iam::222233334444:role/SandboxDev",
          "owner": "finops-platform@example.com",
          "reason": "Legacy SandboxDev role migration window for mandatory create tags",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/03-require-tags-on-create.ts",
        "line": 14,
        "col": 5
      }
    },
    {
      "id": "require-cmk-encryption",
      "description": "Require customer-managed KMS encryption keys for production object and block storage",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-ENC-02",
          "PCI-DSS-3.5"
        ],
        "owner": "crypto-sec@example.com",
        "tags": {
          "domain": "encryption"
        }
      },
      "scopes": [
        "prod"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "require_cmk_encryption",
        "scopes": [
          "object_storage",
          "block_storage"
        ],
        "kmsKeyPattern": "arn:aws:kms:us-east-1:111122223333:key/*"
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandboxdev-cmk",
          "principal": "arn:aws:iam::222233334444:role/SandboxDev",
          "owner": "crypto-sec@example.com",
          "reason": "Legacy SandboxDev role migration window for EBS/S3 CMK enforcement",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/04-require-cmk-encryption.ts",
        "line": 16,
        "col": 5
      }
    },
    {
      "id": "protect-audit-logging",
      "description": "Prevent tampering with org audit logging trails and organization membership with break-glass safety and active sandbox waiver",
      "metadata": {
        "frameworks": [
          "FINOS-CCC-LOG-01",
          "CIS-AWS-3.1",
          "CIS-AZURE-5.1",
          "CIS-GCP-2.2"
        ],
        "owner": "secops@example.com",
        "tags": {
          "domain": "audit"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "protect_audit_logging",
        "targets": [
          "cloud_trail",
          "activity_log",
          "audit_log_sink",
          "org_membership"
        ]
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "wv-sandbox-audit-test",
          "scope": "sandbox",
          "principal": null,
          "owner": "secops@example.com",
          "reason": "Temporary sandbox log-sink rotation testing",
          "expiresAt": "2027-03-01T00:00:00Z"
        }
      ],
      "sourceSpan": {
        "file": "policies/05-edge-cases.ts",
        "line": 72,
        "col": 5
      }
    },
    {
      "id": "v02-require-tls-in-transit",
      "description": "Require TLS >= 1.2 in transit across object storage and databases.",
      "metadata": {
        "frameworks": [
          "FINOS-CCC",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.2"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "require_tls_in_transit",
        "services": [
          "object_storage",
          "database"
        ],
        "minTlsVersion": "1.2",
        "enforceRcp": true
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "waive-sandbox-tls",
          "scope": "sandbox",
          "owner": "platform-security",
          "reason": "Legacy sandbox demo site migration",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ]
    },
    {
      "id": "v02-block-public-network",
      "description": "Block public network exposure across VMs, databases, and IGWs.",
      "metadata": {
        "frameworks": [
          "FINOS-CCC",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.2"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "block_public_network",
        "targets": [
          "compute_vm",
          "database",
          "internet_gateway"
        ]
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "waive-sandbox-net",
          "scope": "sandbox",
          "owner": "platform-security",
          "reason": "Temporary sandbox egress lab",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ]
    },
    {
      "id": "v02-restrict-static-creds",
      "description": "Block root usage, long-lived keys, and storage shared keys.",
      "metadata": {
        "frameworks": [
          "FINOS-CCC",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.2"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "restrict_static_credentials",
        "blockRootUsage": true,
        "blockLongLivedKeys": true,
        "blockStorageSharedKeys": true
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "waive-sandbox-creds",
          "scope": "sandbox",
          "owner": "platform-security",
          "reason": "Temporary sandbox migration key",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ]
    },
    {
      "id": "v02-restrict-services",
      "description": "Deny unapproved relational database services across clouds.",
      "metadata": {
        "frameworks": [
          "FINOS-CCC"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.2"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "restrict_services",
        "deniedServices": [
          "relational_database"
        ],
        "allowedServices": []
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "waive-sandbox-svc",
          "scope": "sandbox",
          "owner": "platform-security",
          "reason": "Sandbox DB prototyping",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ]
    },
    {
      "id": "v02-enforce-data-perimeter",
      "description": "Enforce organization identity and storage network data perimeter.",
      "metadata": {
        "frameworks": [
          "FINOS-CCC"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.2"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "enforce_data_perimeter",
        "allowedOrgIds": [
          "o-org1234567"
        ],
        "allowedDomains": [
          "C03abc123"
        ],
        "services": [],
        "requireSecureTransport": true
      },
      "escapeHatches": {},
      "waivers": []
    },
    {
      "id": "v07-protect-kms-keys",
      "description": "Prevent key destruction, disabling, rotation bypass, and key-policy tampering.",
      "metadata": {
        "frameworks": [
          "SOC2-CC6.1",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.7"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "protect_kms_keys",
        "protectKeyPolicy": true
      },
      "escapeHatches": {},
      "waivers": [
        {
          "id": "waive-sandbox-kms",
          "scope": "sandbox",
          "owner": "platform-security",
          "reason": "Sandbox key-rotation lab teardown",
          "expiresAt": "2027-06-01T00:00:00Z"
        }
      ]
    },
    {
      "id": "v07-require-imdsv2",
      "description": "Require token-authenticated instance metadata with a bounded hop limit.",
      "metadata": {
        "frameworks": [
          "SOC2-CC6.6",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.7"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "skip",
      "intent": {
        "kind": "require_imdsv2",
        "maxHopLimit": 2
      },
      "escapeHatches": {},
      "waivers": []
    },
    {
      "id": "v07-harden-compute-runtime",
      "description": "Block default VPCs and public snapshots, and require Shielded VMs.",
      "metadata": {
        "frameworks": [
          "SOC2-CC6.6",
          "CIS-v3"
        ],
        "owner": "platform-security",
        "tags": {
          "tier": "v0.7"
        }
      },
      "scopes": [
        "root"
      ],
      "clouds": [
        "aws",
        "azure",
        "gcp"
      ],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "harden_compute_runtime",
        "blockDefaultVpc": true,
        "blockPublicSnapshots": true,
        "requireShieldedVm": true
      },
      "escapeHatches": {},
      "waivers": []
    }
  ]
}"##;

/// v0.1 (`dbafc24`) `tests/golden/02-block-public-storage/expected-bundle.json`, verbatim (Azure artifacts carry no `scopeKind`).
const BUNDLE_V0_1: &str = r##"{
  "schemaVersion": "policy-bundle.v1",
  "schemaLock": {
    "schemaPackVersion": "schema-pack.v1",
    "digestSha256": "01acb4eb6c35a7185d204c746cfde0c1407912e2e47d036ddae712633fca847e",
    "fetchedAtUtc": "2026-12-02T15:01:11Z"
  },
  "aws": {
    "scps": [
      {
        "logicalId": "aws_scp_r_ab12_slot_0",
        "name": "polyscript-r-ab12-0",
        "description": "Polyscript managed SCP slot 0 for r-ab12",
        "policyType": "SERVICE_CONTROL_POLICY",
        "documentJson": "{\"Statement\":[{\"Action\":[\"s3:PutAccessPointPublicAccessBlock\",\"s3:PutAccountPublicAccessBlock\",\"s3:PutBucketPublicAccessBlock\"],\"Condition\":{\"ArnNotLike\":{\"aws:PrincipalArn\":[\"arn:aws:iam::*:role/OrgBreakGlass*\"]},\"StringNotLike\":{\"aws:PrincipalOrgPaths\":[\"o-org1234567/r-ab12/ou-ab12-sand0002/*\"]}},\"Effect\":\"Deny\",\"Resource\":\"*\",\"Sid\":\"DenyDisableS3PublicAccessBlock\"},{\"Action\":[\"s3:PutAccessPointPublicAccessBlock\",\"s3:PutAccountPublicAccessBlock\",\"s3:PutBucketPublicAccessBlock\"],\"Condition\":{\"ArnNotLike\":{\"aws:PrincipalArn\":[\"arn:aws:iam::*:role/OrgBreakGlass*\"]},\"DateGreaterThan\":{\"aws:CurrentTime\":\"2027-06-01T00:00:00Z\"},\"StringLike\":{\"aws:PrincipalOrgPaths\":[\"o-org1234567/r-ab12/ou-ab12-sand0002/*\"]}},\"Effect\":\"Deny\",\"Resource\":\"*\",\"Sid\":\"DenyDisableS3PublicAccessBlockAfterWaiver\"},{\"Action\":[\"s3:PutBucketAcl\",\"s3:PutObjectAcl\"],\"Condition\":{\"ArnNotLike\":{\"aws:PrincipalArn\":[\"arn:aws:iam::*:role/OrgBreakGlass*\"]},\"StringEquals\":{\"s3:x-amz-acl\":[\"authenticated-read\",\"public-read\",\"public-read-write\"]},\"StringNotLike\":{\"aws:PrincipalOrgPaths\":[\"o-org1234567/r-ab12/ou-ab12-sand0002/*\"]}},\"Effect\":\"Deny\",\"Resource\":\"*\",\"Sid\":\"DenyS3PublicCannedAcl\"},{\"Action\":[\"s3:PutBucketAcl\",\"s3:PutObjectAcl\"],\"Condition\":{\"ArnNotLike\":{\"aws:PrincipalArn\":[\"arn:aws:iam::*:role/OrgBreakGlass*\"]},\"DateGreaterThan\":{\"aws:CurrentTime\":\"2027-06-01T00:00:00Z\"},\"StringEquals\":{\"s3:x-amz-acl\":[\"authenticated-read\",\"public-read\",\"public-read-write\"]},\"StringLike\":{\"aws:PrincipalOrgPaths\":[\"o-org1234567/r-ab12/ou-ab12-sand0002/*\"]}},\"Effect\":\"Deny\",\"Resource\":\"*\",\"Sid\":\"DenyS3PublicCannedAclAfterWaiver\"}],\"Version\":\"2012-10-17\"}",
        "byteLen": 1632,
        "sourcePolicyIds": [
          "block-public-storage"
        ],
        "statementIds": [
          "DenyDisableS3PublicAccessBlock",
          "DenyDisableS3PublicAccessBlockAfterWaiver",
          "DenyS3PublicCannedAcl",
          "DenyS3PublicCannedAclAfterWaiver"
        ]
      }
    ],
    "rcps": [
      {
        "logicalId": "aws_rcp_r_ab12_slot_0",
        "name": "polyscript-rcp-r-ab12-0",
        "description": "Polyscript managed RCP slot 0 for r-ab12",
        "policyType": "RESOURCE_CONTROL_POLICY",
        "documentJson": "{\"Statement\":[{\"Action\":[\"s3:*\"],\"Condition\":{\"BoolIfExists\":{\"aws:PrincipalIsAWSService\":\"false\"},\"StringNotEqualsIfExists\":{\"aws:PrincipalOrgID\":\"o-org1234567\"}},\"Effect\":\"Deny\",\"Principal\":\"*\",\"Resource\":\"*\",\"Sid\":\"EnforceS3OrgPerimeter\"}],\"Version\":\"2012-10-17\"}",
        "byteLen": 266,
        "sourcePolicyIds": [
          "block-public-storage"
        ],
        "statementIds": [
          "EnforceS3OrgPerimeter"
        ]
      }
    ],
    "attachments": [
      {
        "logicalId": "aws_attach_r_ab12_scp_0",
        "policyLogicalId": "aws_scp_r_ab12_slot_0",
        "targetId": "r-ab12",
        "policyType": "SERVICE_CONTROL_POLICY"
      },
      {
        "logicalId": "aws_attach_r_ab12_rcp_0",
        "policyLogicalId": "aws_rcp_r_ab12_slot_0",
        "targetId": "r-ab12",
        "policyType": "RESOURCE_CONTROL_POLICY"
      }
    ]
  },
  "azure": {
    "customDefinitions": [],
    "initiatives": [],
    "assignments": [
      {
        "logicalId": "az_assign_mg_root_block_public_storage",
        "name": "ps-block-public-storage",
        "displayName": "Storage accounts should disable public network access",
        "scopeId": "mg-root",
        "policyRef": {
          "kind": "builtin",
          "definitionId": "/providers/Microsoft.Authorization/policyDefinitions/b2982f36-99f2-4db5-8eff-283140c09693",
          "guid": "b2982f36-99f2-4db5-8eff-283140c09693"
        },
        "enforcementMode": "Default",
        "parameterValues": {
          "effect": {
            "value": "Deny"
          }
        },
        "sourcePolicyIds": [
          "block-public-storage"
        ]
      }
    ],
    "exemptions": [
      {
        "logicalId": "az_exempt_wv_sandbox_demo",
        "name": "ps-exempt-wv-sandbox-demo",
        "scopeId": "mg-sandbox",
        "assignmentLogicalId": "az_assign_mg_root_block_public_storage",
        "category": "Waiver",
        "expiresOn": "2027-06-01T00:00:00Z",
        "description": "Public static demo assets in isolated sandbox scope (owner: platform-sec@example.com)",
        "waiverId": "wv-sandbox-demo"
      }
    ]
  },
  "gcp": {
    "customConstraints": [],
    "orgPolicies": [
      {
        "logicalId": "gcp_orgpol_folders_111222333_storage_public_access_prevention",
        "parentTarget": "folders/111222333",
        "constraintName": "constraints/storage.publicAccessPrevention",
        "inheritFromParent": false,
        "reset": false,
        "rules": [
          {
            "enforce": false,
            "allowedValues": [],
            "deniedValues": [],
            "conditionCel": "request.time < timestamp('2027-06-01T00:00:00Z')"
          },
          {
            "enforce": true,
            "allowedValues": [],
            "deniedValues": []
          }
        ],
        "sourcePolicyIds": [
          "block-public-storage"
        ]
      },
      {
        "logicalId": "gcp_orgpol_organizations_123456789_storage_public_access_prevention",
        "parentTarget": "organizations/123456789",
        "constraintName": "constraints/storage.publicAccessPrevention",
        "inheritFromParent": false,
        "reset": false,
        "rules": [
          {
            "enforce": true,
            "allowedValues": [],
            "deniedValues": []
          }
        ],
        "sourcePolicyIds": [
          "block-public-storage"
        ]
      }
    ]
  },
  "coverage": {
    "schemaVersion": "coverage.v1",
    "generatedAtUtc": "2026-12-02T00:00:00Z",
    "entries": [
      {
        "policyId": "block-public-storage",
        "cloud": "aws",
        "scope": "root",
        "fidelity": "preventive_partial",
        "status": "enforced",
        "rationale": "AWS SCP prevents disabling S3 Public Access Block and applying public canned ACLs, and RCP restricts cross-org S3 access, but cannot retroactively remediate pre-existing public bucket policies.",
        "artifactLogicalIds": [
          "aws_scp_r_ab12_slot_0",
          "aws_rcp_r_ab12_slot_0",
          "aws_attach_r_ab12_scp_0",
          "aws_attach_r_ab12_rcp_0"
        ]
      },
      {
        "policyId": "block-public-storage",
        "cloud": "azure",
        "scope": "root",
        "fidelity": "preventive_full",
        "status": "enforced",
        "artifactLogicalIds": [
          "az_assign_mg_root_block_public_storage",
          "az_exempt_wv_sandbox_demo"
        ]
      },
      {
        "policyId": "block-public-storage",
        "cloud": "gcp",
        "scope": "root",
        "fidelity": "preventive_full",
        "status": "enforced",
        "artifactLogicalIds": [
          "gcp_orgpol_organizations_123456789_storage_public_access_prevention",
          "gcp_orgpol_folders_111222333_storage_public_access_prevention"
        ]
      }
    ]
  }
}"##;

/// v0.4 subscription-scoped Azure bundle (`scopeKind: "subscription"` on definitions, assignments, and exemptions) next to a management-group assignment that omits `scopeKind`.
const BUNDLE_V0_4_SUBSCRIPTION: &str = r##"{
  "schemaVersion": "policy-bundle.v1",
  "schemaLock": {
    "schemaPackVersion": "schema-pack.v1",
    "digestSha256": "01acb4eb6c35a7185d204c746cfde0c1407912e2e47d036ddae712633fca847e",
    "fetchedAtUtc": "2026-12-02T15:01:11Z"
  },
  "aws": {
    "scps": [],
    "rcps": [],
    "attachments": []
  },
  "azure": {
    "customDefinitions": [
      {
        "logicalId": "az_def_sub_app_require_tags",
        "name": "poly-require-tags-on-create",
        "displayName": "Require tags on resource creation",
        "description": "Deny resource creation without required tags",
        "mode": "Indexed",
        "managementGroupId": "00000000-0000-0000-0000-00000000a11c",
        "scopeKind": "subscription",
        "policyRule": {
          "if": {
            "field": "tags['CostCenter']",
            "exists": "false"
          },
          "then": {
            "effect": "deny"
          }
        },
        "parameters": {},
        "sourcePolicyId": "require-tags-on-create"
      }
    ],
    "initiatives": [],
    "assignments": [
      {
        "logicalId": "az_assign_sub_app_require_tags",
        "name": "poly-require-tags",
        "displayName": "Require tags on resource creation",
        "scopeId": "00000000-0000-0000-0000-00000000a11c",
        "scopeKind": "subscription",
        "policyRef": {
          "kind": "custom",
          "logicalId": "az_def_sub_app_require_tags"
        },
        "enforcementMode": "Default",
        "parameterValues": {},
        "sourcePolicyIds": [
          "require-tags-on-create"
        ]
      },
      {
        "logicalId": "az_assign_mg_root_block_public_storage",
        "name": "poly-block-public-st",
        "displayName": "Storage accounts should disable public network access",
        "scopeId": "mg-root",
        "policyRef": {
          "kind": "builtin",
          "definitionId": "/providers/Microsoft.Authorization/policyDefinitions/b2982f36-99f2-4db5-8eff-283140c09693",
          "guid": "b2982f36-99f2-4db5-8eff-283140c09693"
        },
        "enforcementMode": "Default",
        "parameterValues": {
          "effect": {
            "value": "Deny"
          }
        },
        "sourcePolicyIds": [
          "block-public-storage"
        ]
      }
    ],
    "exemptions": [
      {
        "logicalId": "az_exempt_wv_sub_app",
        "name": "poly-exempt-wv-sub-app",
        "scopeId": "00000000-0000-0000-0000-00000000a11c",
        "scopeKind": "subscription",
        "assignmentLogicalId": "az_assign_mg_root_block_public_storage",
        "category": "Waiver",
        "expiresOn": "2027-06-01T00:00:00Z",
        "description": "Legacy app migration window (owner: platform-sec@example.com)",
        "waiverId": "wv-sub-app"
      }
    ]
  },
  "gcp": {
    "customConstraints": [],
    "orgPolicies": []
  },
  "coverage": {
    "schemaVersion": "coverage.v1",
    "generatedAtUtc": "2026-12-02T00:00:00Z",
    "entries": [
      {
        "policyId": "require-tags-on-create",
        "cloud": "azure",
        "scope": "app",
        "fidelity": "preventive_full",
        "status": "enforced",
        "artifactLogicalIds": [
          "az_def_sub_app_require_tags",
          "az_assign_sub_app_require_tags"
        ]
      }
    ]
  }
}"##;

/// v0.2 (`614b39f`) `coverage.v1` report from `tests/golden/04-require-cmk-encryption/expected-bundle.json`, verbatim.
const COVERAGE_V0_2: &str = r##"{
  "schemaVersion": "coverage.v1",
  "generatedAtUtc": "2026-12-02T00:00:00Z",
  "entries": [
    {
      "policyId": "require-cmk-encryption",
      "cloud": "aws",
      "scope": "prod",
      "fidelity": "preventive_partial",
      "status": "enforced",
      "rationale": "AWS SCP enforces SSE-KMS and approved KMS key pattern on s3:PutObject and ec2:Encrypted on EBS creation, but does not retroactively re-encrypt existing objects or volumes.",
      "artifactLogicalIds": [
        "aws_scp_ou_ab12_prod0001_slot_0",
        "aws_attach_ou_ab12_prod0001_scp_0"
      ]
    },
    {
      "policyId": "require-cmk-encryption",
      "cloud": "azure",
      "scope": "prod",
      "fidelity": "preventive_partial",
      "status": "enforced",
      "rationale": "Custom Deny Azure Policy enforces CMK on Microsoft.Storage/storageAccounts; block storage, database, and secrets CMK aliases are not yet covered in v0.1.",
      "artifactLogicalIds": [
        "az_def_require_cmk_encryption",
        "az_assign_mg_prod_require_cmk_encryption"
      ]
    },
    {
      "policyId": "require-cmk-encryption",
      "cloud": "gcp",
      "scope": "prod",
      "fidelity": "preventive_partial",
      "status": "enforced",
      "rationale": "GCP Custom Org Policy CEL enforces CMEK on storage.googleapis.com/Bucket; Compute Engine disk custom constraint schema is not in v0.1 SchemaPack.",
      "artifactLogicalIds": [
        "gcp_cc_require_cmk_encryption",
        "gcp_orgpol_folders_987654321_custom_require_cmk_storage_bucket"
      ]
    }
  ]
}"##;

/// v0.3 `policy-lock.v1` lockfile with sticky SCP and RCP slots.
const LOCKFILE_V0_3: &str = r##"{
  "schemaVersion": "policy-lock.v1",
  "awsScpSlots": {
    "r-ab12": [
      {
        "slotId": "aws_scp_r_ab12_slot_0",
        "statementIds": [
          "DenyOutsideApprovedRegions",
          "DenyRootUser"
        ]
      },
      {
        "slotId": "aws_scp_r_ab12_slot_1",
        "statementIds": [
          "DenyDisableS3PublicAccessBlock"
        ]
      }
    ]
  },
  "awsRcpSlots": {
    "r-ab12": [
      {
        "slotId": "aws_rcp_r_ab12_slot_0",
        "statementIds": [
          "EnforceS3OrgPerimeter"
        ]
      }
    ]
  }
}"##;

/// v0.1 (`dbafc24`) `conformance/restrict_regions.json` (first 3 vectors, otherwise verbatim).
const CONFORMANCE_V0_1: &str = r##"{
  "schemaVersion": "conformance.v1",
  "control": "restrict_regions",
  "vectors": [
    {
      "id": "aws-allow-approved-region",
      "description": "Allow EC2 RunInstances in approved region us-east-1",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "allow",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "ec2:RunInstances",
        "resource": "*",
        "context": {
          "aws:RequestedRegion": "us-east-1"
        },
        "isRcpCheck": false
      }
    },
    {
      "id": "aws-deny-disallowed-region",
      "description": "Deny EC2 RunInstances in unapproved region ap-southeast-1",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "deny",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "ec2:RunInstances",
        "resource": "*",
        "context": {
          "aws:RequestedRegion": "ap-southeast-1"
        },
        "isRcpCheck": false
      }
    },
    {
      "id": "aws-allow-global-service-exemption",
      "description": "Allow global IAM service calls regardless of requested region when exemptGlobalServices=true",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "allow",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "iam:CreateRole",
        "resource": "*",
        "context": {
          "aws:RequestedRegion": "ap-southeast-1"
        },
        "isRcpCheck": false
      }
    }
  ]
}"##;

/// v0.5.0 `conformance/require_imdsv2.json` (first 3 vectors, otherwise verbatim).
const CONFORMANCE_V0_5: &str = r##"{
  "schemaVersion": "conformance.v1",
  "control": "require_imdsv2",
  "vectors": [
    {
      "id": "aws-deny-run-instances-imdsv1",
      "description": "Deny launching an instance with IMDSv1 (MetadataHttpTokens=optional)",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "deny",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "ec2:RunInstances",
        "resource": "arn:aws:ec2:us-east-1:111122223333:instance/*",
        "context": {
          "aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-prod0001/111122223333",
          "ec2:MetadataHttpTokens": "optional",
          "ec2:MetadataHttpPutResponseHopLimit": 1
        },
        "isRcpCheck": false
      }
    },
    {
      "id": "aws-deny-run-instances-tokens-unspecified",
      "description": "Deny launching an instance that does not request IMDSv2 tokens",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "deny",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "ec2:RunInstances",
        "resource": "arn:aws:ec2:us-east-1:111122223333:instance/*",
        "context": {
          "aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-prod0001/111122223333"
        },
        "isRcpCheck": false
      }
    },
    {
      "id": "aws-allow-run-instances-imdsv2-hop-1",
      "description": "Allow launching an IMDSv2-only instance with hop limit 1",
      "cloud": "aws",
      "targetPath": [
        "r-ab12",
        "ou-ab12-prod0001"
      ],
      "nowUtc": "2026-12-02T00:00:00Z",
      "expected": "allow",
      "input": {
        "kind": "aws_api_call",
        "principalArn": "arn:aws:iam::111122223333:role/AppDeployer",
        "action": "ec2:RunInstances",
        "resource": "arn:aws:ec2:us-east-1:111122223333:instance/*",
        "context": {
          "aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-prod0001/111122223333",
          "ec2:MetadataHttpTokens": "required",
          "ec2:MetadataHttpPutResponseHopLimit": 1
        },
        "isRcpCheck": false
      }
    }
  ]
}"##;

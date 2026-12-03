//! Cross-cloud service normalization for `restrict_services` and `enforce_data_perimeter`.
//!
//! Accepts both portable canonical slugs (e.g., `"relational_database"`, `"object_storage"`)
//! and provider-native identifiers:
//! - AWS IAM service prefix (e.g., `"rds"`, `"s3"`, `"kms"`)
//! - Azure ARM resource type containing `'/'` (e.g., `"Microsoft.Sql/servers"`)
//! - GCP API service ending with `".googleapis.com"` (e.g., `"sqladmin.googleapis.com"`)
//!
//! When a multi-cloud policy lists provider-native names for multiple clouds in one array,
//! each cloud resolves canonical slugs plus identifiers shaped for that cloud. If zero
//! identifiers resolve for a target cloud, lowering fails closed.

use std::collections::BTreeSet;

use polyscript_ir::Cloud;

/// One canonical portable service slug mapped to its per-cloud native identifier.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ServiceMapping {
    pub canonical: &'static str,
    pub aws_prefix: &'static str,
    pub azure_resource_type: &'static str,
    pub gcp_service: &'static str,
}

impl ServiceMapping {
    pub const fn for_cloud(&self, cloud: Cloud) -> &'static str {
        match cloud {
            Cloud::Aws => self.aws_prefix,
            Cloud::Azure => self.azure_resource_type,
            Cloud::Gcp => self.gcp_service,
        }
    }
}

/// Canonical portable service mappings, sorted by `canonical`.
pub const SERVICE_TABLE: &[ServiceMapping] = &[
    ServiceMapping {
        canonical: "audit_logging",
        aws_prefix: "cloudtrail",
        azure_resource_type: "Microsoft.Insights/diagnosticSettings",
        gcp_service: "logging.googleapis.com",
    },
    ServiceMapping {
        canonical: "compute",
        aws_prefix: "ec2",
        azure_resource_type: "Microsoft.Compute/virtualMachines",
        gcp_service: "compute.googleapis.com",
    },
    ServiceMapping {
        canonical: "iam",
        aws_prefix: "iam",
        azure_resource_type: "Microsoft.Authorization/*",
        gcp_service: "iam.googleapis.com",
    },
    ServiceMapping {
        canonical: "kms",
        aws_prefix: "kms",
        azure_resource_type: "Microsoft.KeyVault/vaults",
        gcp_service: "cloudkms.googleapis.com",
    },
    ServiceMapping {
        canonical: "logs",
        aws_prefix: "logs",
        azure_resource_type: "Microsoft.OperationalInsights/workspaces",
        gcp_service: "logging.googleapis.com",
    },
    ServiceMapping {
        canonical: "object_storage",
        aws_prefix: "s3",
        azure_resource_type: "Microsoft.Storage/storageAccounts",
        gcp_service: "storage.googleapis.com",
    },
    ServiceMapping {
        canonical: "relational_database",
        aws_prefix: "rds",
        azure_resource_type: "Microsoft.Sql/servers",
        gcp_service: "sqladmin.googleapis.com",
    },
];

/// Look up a canonical service slug.
pub fn resolve_canonical(slug: &str) -> Option<ServiceMapping> {
    SERVICE_TABLE.iter().copied().find(|m| m.canonical == slug)
}

/// Returns true if `entry` looks like an Azure ARM resource type (`Provider/type`).
pub fn is_azure_resource_type(entry: &str) -> bool {
    entry.contains('/')
}

/// Returns true if `entry` looks like a GCP API service name (`*.googleapis.com`).
pub fn is_gcp_service(entry: &str) -> bool {
    entry.ends_with(".googleapis.com")
}

/// Resolve a list of canonical and/or provider-native service identifiers for `cloud`.
/// Returns a deterministically sorted, deduplicated list of native identifiers.
pub fn resolve_services_for_cloud(entries: &[String], cloud: Cloud) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some(mapping) = resolve_canonical(entry) {
            out.insert(mapping.for_cloud(cloud).to_owned());
            continue;
        }
        match cloud {
            Cloud::Aws => {
                if !is_azure_resource_type(entry) && !is_gcp_service(entry) {
                    out.insert(entry.to_ascii_lowercase());
                }
            }
            Cloud::Azure => {
                if is_azure_resource_type(entry) {
                    out.insert(entry.to_owned());
                }
            }
            Cloud::Gcp => {
                if is_gcp_service(entry) {
                    out.insert(entry.to_ascii_lowercase());
                }
            }
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_canonical_slugs_across_all_three_clouds() {
        let input = vec!["relational_database".to_owned(), "object_storage".to_owned()];
        assert_eq!(
            resolve_services_for_cloud(&input, Cloud::Aws),
            vec!["rds", "s3"]
        );
        assert_eq!(
            resolve_services_for_cloud(&input, Cloud::Azure),
            vec!["Microsoft.Sql/servers", "Microsoft.Storage/storageAccounts"]
        );
        assert_eq!(
            resolve_services_for_cloud(&input, Cloud::Gcp),
            vec!["sqladmin.googleapis.com", "storage.googleapis.com"]
        );
    }

    #[test]
    fn resolves_mixed_native_identifiers_per_cloud() {
        let input = vec![
            "rds".to_owned(),
            "Microsoft.Sql/servers".to_owned(),
            "sqladmin.googleapis.com".to_owned(),
        ];
        assert_eq!(resolve_services_for_cloud(&input, Cloud::Aws), vec!["rds"]);
        assert_eq!(
            resolve_services_for_cloud(&input, Cloud::Azure),
            vec!["Microsoft.Sql/servers"]
        );
        assert_eq!(
            resolve_services_for_cloud(&input, Cloud::Gcp),
            vec!["sqladmin.googleapis.com"]
        );
    }
}

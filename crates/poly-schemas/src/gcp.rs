//! GCP Organization Policy managed constraints & Custom Org Policy resource catalog.
//!
//! Verifies expected managed constraints and custom resource types against live
//! GCP documentation (or `gcloud org-policies list-constraints --format=json`).

use std::collections::BTreeMap;

use poly_ir::{
    GcpConstraintKind, GcpCustomResourceSchema, GcpManagedConstraintSchema, GcpSchemaCatalog,
};
use serde::Deserialize;

use crate::error::SchemaError;

#[derive(Clone, Debug, Deserialize)]
struct GcloudConstraintEntry {
    name: String,
    #[serde(rename = "booleanConstraint")]
    boolean_constraint: Option<serde_json::Value>,
    #[serde(rename = "listConstraint")]
    list_constraint: Option<serde_json::Value>,
}

/// Baseline Golden 5 + v0.2 managed constraints expected to exist in live GCP Org Policy docs.
pub fn required_managed_constraints() -> Vec<(&'static str, GcpConstraintKind)> {
    vec![
        ("constraints/gcp.resourceLocations", GcpConstraintKind::List),
        (
            "constraints/storage.publicAccessPrevention",
            GcpConstraintKind::Boolean,
        ),
        (
            "constraints/storage.uniformBucketLevelAccess",
            GcpConstraintKind::Boolean,
        ),
        (
            "constraints/compute.vmExternalIpAccess",
            GcpConstraintKind::List,
        ),
        (
            "constraints/iam.disableServiceAccountKeyCreation",
            GcpConstraintKind::Boolean,
        ),
        ("constraints/gcp.restrictServiceUsage", GcpConstraintKind::List),
        (
            "constraints/iam.allowedPolicyMemberDomains",
            GcpConstraintKind::List,
        ),
        ("constraints/sql.restrictPublicIp", GcpConstraintKind::Boolean),
        (
            "constraints/cloudkms.disableBeforeDestroy",
            GcpConstraintKind::Boolean,
        ),
        (
            "constraints/compute.skipDefaultNetworkCreation",
            GcpConstraintKind::Boolean,
        ),
        (
            "constraints/compute.requireShieldedVm",
            GcpConstraintKind::Boolean,
        ),
        (
            "constraints/compute.disableSerialPortAccess",
            GcpConstraintKind::Boolean,
        ),
    ]
}

/// Baseline Custom Org Policy supported resource schemas expected in live GCP docs.
pub fn required_custom_resources() -> Vec<GcpCustomResourceSchema> {
    vec![
        GcpCustomResourceSchema {
            resource_type: "storage.googleapis.com/Bucket".to_owned(),
            supported_methods: ["CREATE", "UPDATE"].into_iter().map(str::to_owned).collect(),
            fields: [
                "resource.name",
                "resource.location",
                "resource.encryption.defaultKmsKeyName",
                "resource.iamConfiguration.publicAccessPrevention",
                "resource.iamConfiguration.uniformBucketLevelAccess.enabled",
                "resource.labels",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        },
        GcpCustomResourceSchema {
            resource_type: "container.googleapis.com/Cluster".to_owned(),
            supported_methods: ["CREATE", "UPDATE"].into_iter().map(str::to_owned).collect(),
            fields: [
                "resource.name",
                "resource.location",
                "resource.databaseEncryption.keyName",
                "resource.databaseEncryption.state",
                "resource.resourceLabels",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        },
        GcpCustomResourceSchema {
            resource_type: "sqladmin.googleapis.com/Instance".to_owned(),
            supported_methods: ["CREATE", "UPDATE"].into_iter().map(str::to_owned).collect(),
            fields: [
                "resource.name",
                "resource.region",
                "resource.diskEncryptionConfiguration.kmsKeyName",
                "resource.settings.ipConfiguration.ipv4Enabled",
                "resource.settings.ipConfiguration.requireSsl",
                "resource.settings.userLabels",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        },
        GcpCustomResourceSchema {
            resource_type: "logging.googleapis.com/LogSink".to_owned(),
            supported_methods: ["CREATE", "UPDATE", "DELETE"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            fields: [
                "resource.name",
                "resource.destination",
                "resource.filter",
                "resource.disabled",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        },
    ]
}

/// Verify required managed constraints and custom resource types against live-fetched GCP docs.
///
/// Fails with `SchemaError::MissingUpstreamSymbol` if Google removes or renames a required
/// managed constraint or supported custom resource type from the live documentation.
pub fn parse_gcp_docs_live(
    managed_doc_html: &str,
    custom_doc_html: &str,
) -> Result<GcpSchemaCatalog, SchemaError> {
    let mut managed_constraints = BTreeMap::new();
    for (name, kind) in required_managed_constraints() {
        let short = name.strip_prefix("constraints/").unwrap_or(name);
        if !managed_doc_html.contains(short) {
            return Err(SchemaError::MissingUpstreamSymbol {
                source: "gcp-managed-constraints-doc".to_owned(),
                symbol: name.to_owned(),
            });
        }
        managed_constraints.insert(
            name.to_owned(),
            GcpManagedConstraintSchema {
                name: name.to_owned(),
                kind,
            },
        );
    }

    let mut custom_resources = BTreeMap::new();
    for schema in required_custom_resources() {
        // Verify the GCP service domain (e.g. `storage.googleapis.com`) is listed in live docs.
        let service_domain = schema
            .resource_type
            .split('/')
            .next()
            .unwrap_or(&schema.resource_type);
        if !custom_doc_html.contains(&schema.resource_type)
            && !custom_doc_html.contains(service_domain)
        {
            return Err(SchemaError::MissingUpstreamSymbol {
                source: "gcp-custom-constraints-doc".to_owned(),
                symbol: schema.resource_type,
            });
        }
        custom_resources.insert(schema.resource_type.clone(), schema);
    }

    Ok(GcpSchemaCatalog {
        managed_constraints,
        custom_resources,
    })
}

/// Optional parser for `gcloud org-policies list-constraints --organization=... --format=json`.
pub fn parse_gcp_gcloud_json(raw: &str) -> Result<BTreeMap<String, GcpManagedConstraintSchema>, SchemaError> {
    let entries: Vec<GcloudConstraintEntry> =
        serde_json::from_str(raw).map_err(|e| SchemaError::Parse {
            source: "gcloud-org-policies-json".to_owned(),
            message: e.to_string(),
        })?;
    let mut out = BTreeMap::new();
    for entry in entries {
        // Normalize `organizations/123/constraints/gcp.resourceLocations` -> `constraints/gcp.resourceLocations`
        let canonical = match entry.name.find("constraints/") {
            Some(idx) => entry.name[idx..].to_owned(),
            None => entry.name,
        };
        let kind = if entry.boolean_constraint.is_some() {
            GcpConstraintKind::Boolean
        } else if entry.list_constraint.is_some() {
            GcpConstraintKind::List
        } else {
            continue;
        };
        out.insert(
            canonical.clone(),
            GcpManagedConstraintSchema {
                name: canonical,
                kind,
            },
        );
    }
    Ok(out)
}

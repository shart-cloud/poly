//! Canonical cross-cloud region normalization table (pure, Sans-IO).
//!
//! `restrict_regions` intents name regions with canonical AWS-style codes (e.g., `"us-east-1"`).
//! Each code maps deterministically onto its AWS region, Azure location, and GCP
//! `constraints/gcp.resourceLocations` value-group. GCP mappings follow the GCP region whose
//! name mirrors the AWS code where one exists (`us-east-1` -> `us-east1`, `us-west-2` ->
//! `us-west2`, `eu-west-1` -> `europe-west1`), otherwise the geographically co-located region.
//! The table is the single source of truth documented in `SPEC.md` §4.

use std::collections::BTreeSet;

use polyscript_ir::Cloud;

/// One canonical region and its per-cloud native identifiers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegionMapping {
    /// Canonical (AWS-style) region code used in `PolicySpec`.
    pub canonical: &'static str,
    /// AWS region name for `aws:RequestedRegion`.
    pub aws: &'static str,
    /// Azure location name for the `Allowed locations` built-in.
    pub azure: &'static str,
    /// GCP `gcp.resourceLocations` value-group (`in:<region>-locations`).
    pub gcp_location: &'static str,
}

impl RegionMapping {
    /// Native identifier of this region on `cloud`.
    pub const fn for_cloud(&self, cloud: Cloud) -> &'static str {
        match cloud {
            Cloud::Aws => self.aws,
            Cloud::Azure => self.azure,
            Cloud::Gcp => self.gcp_location,
        }
    }
}

const fn region(
    canonical: &'static str,
    azure: &'static str,
    gcp_location: &'static str,
) -> RegionMapping {
    RegionMapping {
        canonical,
        aws: canonical,
        azure,
        gcp_location,
    }
}

/// Canonical region table, sorted by `canonical` code.
pub const REGION_TABLE: &[RegionMapping] = &[
    region(
        "ap-northeast-1",
        "japaneast",
        "in:asia-northeast1-locations",
    ),
    region(
        "ap-southeast-1",
        "southeastasia",
        "in:asia-southeast1-locations",
    ),
    region(
        "ca-central-1",
        "canadacentral",
        "in:northamerica-northeast1-locations",
    ),
    region(
        "eu-central-1",
        "germanywestcentral",
        "in:europe-west3-locations",
    ),
    region("eu-west-1", "westeurope", "in:europe-west1-locations"),
    region("eu-west-2", "uksouth", "in:europe-west2-locations"),
    region("us-east-1", "eastus", "in:us-east1-locations"),
    region("us-east-2", "eastus2", "in:us-east5-locations"),
    region("us-west-1", "westus", "in:us-west1-locations"),
    region("us-west-2", "westus2", "in:us-west2-locations"),
];

/// Resolve a canonical region code (e.g., `"us-east-1"`) to its per-cloud mapping.
pub fn resolve_region(code: &str) -> Result<RegionMapping, String> {
    match REGION_TABLE.iter().find(|m| m.canonical == code) {
        Some(mapping) => {
            assert!(
                mapping.aws == mapping.canonical,
                "canonical region codes are AWS region names"
            );
            Ok(*mapping)
        }
        None => {
            let supported: Vec<&str> = REGION_TABLE.iter().map(|m| m.canonical).collect();
            Err(format!(
                "unknown canonical region `{code}`; supported regions: {}",
                supported.join(", ")
            ))
        }
    }
}

/// Resolve canonical region codes into the sorted, de-duplicated native identifiers for `cloud`.
pub fn resolve_regions_for_cloud(regions: &[String], cloud: Cloud) -> Result<Vec<String>, String> {
    if regions.is_empty() {
        return Err("region list is empty".to_owned());
    }
    let mut out = BTreeSet::new();
    for code in regions {
        out.insert(resolve_region(code)?.for_cloud(cloud).to_owned());
    }
    assert!(
        !out.is_empty() && out.len() <= regions.len(),
        "resolved native regions are non-empty and never exceed the canonical input count"
    );
    Ok(out.into_iter().collect())
}

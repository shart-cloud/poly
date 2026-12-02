//! Typed parser for `schemas/sources.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use polyscript_ir::AwsQuotas;
use serde::Deserialize;

use crate::error::SchemaError;

/// Top-level `schemas/sources.toml` manifest.
#[derive(Clone, Debug, Deserialize)]
pub struct SchemaSourcesConfig {
    pub schema_version: String,
    pub aws: AwsSourcesConfig,
    pub azure: AzureSourcesConfig,
    pub gcp: GcpSourcesConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AwsSourcesConfig {
    pub sar: AwsSarSourceConfig,
    pub quotas: AwsQuotasConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AwsSarSourceConfig {
    pub index_url: String,
    pub services: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AwsQuotasConfig {
    pub scp_max_bytes: usize,
    pub rcp_max_bytes: usize,
    pub max_scps_per_target: usize,
    pub default_reserved_scps: usize,
}

impl From<&AwsQuotasConfig> for AwsQuotas {
    fn from(q: &AwsQuotasConfig) -> Self {
        Self {
            scp_max_bytes: q.scp_max_bytes,
            rcp_max_bytes: q.rcp_max_bytes,
            max_scps_per_target: q.max_scps_per_target,
            default_reserved_scps: q.default_reserved_scps,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct AzureSourcesConfig {
    pub builtins: AzureBuiltinsSourceConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AzureBuiltinsSourceConfig {
    pub repo: String,
    pub branch: String,
    pub entries: BTreeMap<String, String>,
}

impl AzureBuiltinsSourceConfig {
    /// Constructs the raw GitHub HTTPS URL for a built-in policy path.
    pub fn raw_url(&self, rel_path: &str) -> String {
        format!(
            "https://raw.githubusercontent.com/{}/{}/{}",
            self.repo.trim_end_matches('/'),
            self.branch,
            rel_path.trim_start_matches('/')
        )
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct GcpSourcesConfig {
    pub org_policy: GcpOrgPolicySourceConfig,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GcpOrgPolicySourceConfig {
    pub managed_constraints_doc: String,
    pub custom_constraints_doc: String,
}

impl SchemaSourcesConfig {
    /// Load and parse `schemas/sources.toml` from disk.
    pub fn load(path: &Path) -> Result<Self, SchemaError> {
        let raw = fs::read_to_string(path).map_err(|e| SchemaError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        Self::parse_toml(&raw)
    }

    /// Parse TOML source text into `SchemaSourcesConfig`.
    pub fn parse_toml(raw: &str) -> Result<Self, SchemaError> {
        let cfg: Self = toml::from_str(raw).map_err(|e| SchemaError::Config(e.to_string()))?;
        if cfg.schema_version != "schema-sources.v1" {
            return Err(SchemaError::Config(format!(
                "unsupported schema_version `{}`; expected `schema-sources.v1`",
                cfg.schema_version
            )));
        }
        if cfg.aws.sar.services.is_empty() {
            return Err(SchemaError::Config(
                "aws.sar.services must list at least one service".to_owned(),
            ));
        }
        if cfg.azure.builtins.entries.is_empty() {
            return Err(SchemaError::Config(
                "azure.builtins.entries must list at least one built-in policy".to_owned(),
            ));
        }
        Ok(cfg)
    }
}

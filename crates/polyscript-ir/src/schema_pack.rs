//! Normalized live upstream cloud schema snapshot (`schema-pack.v1`, ADR 0003).

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Schema version for `SchemaPack`.
pub const SCHEMA_PACK_VERSION: &str = "schema-pack.v1";

/// Normalized, content-addressed upstream cloud schema truth document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchemaPack {
    pub schema_version: String,
    pub fetched_at_utc: String,
    pub digest_sha256: String,
    #[serde(default)]
    pub sources: BTreeMap<String, SchemaSourceMeta>,
    pub aws: AwsSchemaCatalog,
    pub azure: AzureSchemaCatalog,
    pub gcp: GcpSchemaCatalog,
}

/// Provenance metadata for one fetched upstream source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SchemaSourceMeta {
    pub url: String,
    pub fetched_at_utc: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// AWS Service Authorization Reference (SAR), RCP support, and Organizations quotas.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsSchemaCatalog {
    #[serde(default)]
    pub global_condition_keys: BTreeSet<String>,
    /// Service prefix (e.g., `"s3"`, `"ec2"`) -> actions & condition keys.
    #[serde(default)]
    pub services: BTreeMap<String, AwsServiceSchema>,
    /// Services supported by AWS Resource Control Policies (RCPs).
    #[serde(default)]
    pub rcp_supported_services: BTreeMap<String, AwsRcpServiceSchema>,
    /// Global service prefixes exempt from `aws:RequestedRegion` restrictions.
    #[serde(default)]
    pub global_service_prefixes: BTreeSet<String>,
    pub quotas: AwsQuotas,
}

/// Valid IAM actions and condition keys for a single AWS service prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsServiceSchema {
    pub prefix: String,
    /// Full lowercase/canonical action names (e.g., `"s3:PutBucketPublicAccessBlock"`).
    #[serde(default)]
    pub actions: BTreeSet<String>,
    #[serde(default)]
    pub condition_keys: BTreeSet<String>,
}

/// Valid actions and condition keys for an AWS RCP-supported service.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsRcpServiceSchema {
    #[serde(default)]
    pub actions: BTreeSet<String>,
    #[serde(default)]
    pub condition_keys: BTreeSet<String>,
}

/// AWS Organizations policy size and attachment quotas.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsQuotas {
    pub scp_max_bytes: usize,
    pub rcp_max_bytes: usize,
    pub max_scps_per_target: usize,
    pub default_reserved_scps: usize,
}

impl Default for AwsQuotas {
    fn default() -> Self {
        Self {
            scp_max_bytes: 5120,
            rcp_max_bytes: 5120,
            max_scps_per_target: 5,
            default_reserved_scps: 1,
        }
    }
}

/// Azure built-in Policy Definitions and ARM property aliases.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureSchemaCatalog {
    /// Logical key (e.g., `"allowed_locations"`) -> verified built-in policy metadata.
    #[serde(default)]
    pub builtins: BTreeMap<String, AzureBuiltinPolicy>,
    /// Verified ARM policy field aliases (e.g., `"Microsoft.Storage/storageAccounts/allowBlobPublicAccess"`).
    #[serde(default)]
    pub aliases: BTreeSet<String>,
}

/// Verified Azure built-in Policy Definition metadata from `Azure/azure-policy`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureBuiltinPolicy {
    pub guid: String,
    pub definition_id: String,
    pub display_name: String,
    pub mode: String,
    #[serde(default)]
    pub parameters: BTreeSet<String>,
}

/// GCP Org Policy managed constraints and Custom Org Policy supported resource schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpSchemaCatalog {
    /// Constraint name (e.g., `"constraints/gcp.resourceLocations"`) -> metadata.
    #[serde(default)]
    pub managed_constraints: BTreeMap<String, GcpManagedConstraintSchema>,
    /// Custom Org Policy resource type (e.g., `"storage.googleapis.com/Bucket"`) -> schema.
    #[serde(default)]
    pub custom_resources: BTreeMap<String, GcpCustomResourceSchema>,
}

/// GCP managed constraint evaluation type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GcpConstraintKind {
    Boolean,
    List,
}

/// Metadata for one GCP managed Org Policy constraint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpManagedConstraintSchema {
    pub name: String,
    pub kind: GcpConstraintKind,
}

/// Schema for a GCP Custom Org Policy supported resource type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpCustomResourceSchema {
    pub resource_type: String,
    #[serde(default)]
    pub supported_methods: BTreeSet<String>,
    /// Valid top-level/dotted CEL field paths on `resource` (e.g., `"resource.encryption.defaultKmsKeyName"`).
    #[serde(default)]
    pub fields: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// Pure, WASM-safe conformance matching helpers shared by `polyscript-core`
// (Pass 6 schema gate) and `polyscript-schemas` (live drift validation).
// ---------------------------------------------------------------------------

/// Check if an AWS condition key matches a catalog key (supporting `${...}` template suffixes
/// such as `aws:RequestTag/${TagKey}` matching `aws:RequestTag/owner`).
pub fn aws_condition_key_matches(catalog_key: &str, candidate: &str) -> bool {
    if catalog_key.eq_ignore_ascii_case(candidate) {
        return true;
    }
    let Some((prefix, _)) = catalog_key.split_once("${") else {
        return false;
    };
    !prefix.is_empty()
        && candidate.len() > prefix.len()
        && candidate
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
}

fn aws_action_matches_set(actions: &BTreeSet<String>, prefix: &str, raw_op: &str) -> bool {
    let target = format!("{prefix}:{raw_op}");
    if let Some(wild_prefix) = target.strip_suffix('*') {
        let lower_prefix = wild_prefix.to_ascii_lowercase();
        return actions
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with(&lower_prefix));
    }
    actions.iter().any(|a| a.eq_ignore_ascii_case(&target))
}

impl SchemaPack {
    /// Validate an AWS IAM action string (exact, `*`-suffixed, or service wildcard like `s3:*`).
    ///
    /// `is_rcp` validates against RCP-supported services instead of the full SAR catalog.
    pub fn validate_aws_action(&self, action: &str, is_rcp: bool) -> Result<(), String> {
        if action == "*" && !is_rcp {
            return Ok(());
        }
        let Some((raw_prefix, raw_op)) = action.split_once(':') else {
            return Err(format!(
                "invalid AWS action `{action}` (expected `service:Action`)"
            ));
        };
        let prefix = raw_prefix.to_ascii_lowercase();

        if is_rcp {
            let Some(rcp_svc) = self.aws.rcp_supported_services.get(&prefix) else {
                return Err(format!(
                    "AWS service `{prefix}` is not supported by AWS RCPs in active SchemaPack"
                ));
            };
            if raw_op == "*" || aws_action_matches_set(&rcp_svc.actions, &prefix, raw_op) {
                return Ok(());
            }
            return Err(format!(
                "AWS RCP action `{action}` does not exist in active SchemaPack"
            ));
        }

        let Some(svc) = self.aws.services.get(&prefix) else {
            // Known global service wildcards like `route53:*` are valid in `NotAction`.
            if raw_op == "*" && self.aws.global_service_prefixes.contains(&prefix) {
                return Ok(());
            }
            return Err(format!(
                "AWS service `{prefix}` (from action `{action}`) is missing from active SchemaPack"
            ));
        };

        if raw_op == "*" || aws_action_matches_set(&svc.actions, &prefix, raw_op) {
            return Ok(());
        }
        Err(format!(
            "AWS action `{action}` does not exist in active SchemaPack for service `{prefix}`"
        ))
    }

    /// Validate an AWS condition key against global keys + service-scoped keys (or RCP keys).
    pub fn validate_aws_condition_key(&self, key: &str, is_rcp: bool) -> Result<(), String> {
        if is_rcp {
            let matched = self.aws.rcp_supported_services.values().any(|svc| {
                svc.condition_keys
                    .iter()
                    .any(|k| aws_condition_key_matches(k, key))
            });
            return if matched {
                Ok(())
            } else {
                Err(format!(
                    "AWS RCP condition key `{key}` is not supported in active SchemaPack"
                ))
            };
        }

        let matched = self
            .aws
            .global_condition_keys
            .iter()
            .any(|k| aws_condition_key_matches(k, key))
            || self.aws.services.values().any(|svc| {
                svc.condition_keys
                    .iter()
                    .any(|k| aws_condition_key_matches(k, key))
            });
        if matched {
            Ok(())
        } else {
            Err(format!(
                "AWS condition key `{key}` does not exist in active SchemaPack"
            ))
        }
    }

    /// Validate an Azure built-in Policy Definition GUID and every referenced parameter name.
    pub fn validate_azure_builtin<'a, I>(&self, guid: &str, params: I) -> Result<(), String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let Some(builtin) = self
            .azure
            .builtins
            .values()
            .find(|b| b.guid.eq_ignore_ascii_case(guid))
        else {
            return Err(format!(
                "Azure built-in Policy GUID `{guid}` not found in active SchemaPack"
            ));
        };
        for param in params {
            if !builtin.parameters.contains(param) {
                return Err(format!(
                    "Azure built-in `{}` ({guid}) does not declare parameter `{param}`",
                    builtin.display_name
                ));
            }
        }
        Ok(())
    }

    /// Validate an Azure ARM policy `field` alias (supports `tags['...']` dynamic tag syntax).
    pub fn validate_azure_alias(&self, alias: &str) -> Result<(), String> {
        let is_tag_alias =
            alias.starts_with("tags['") && alias.ends_with("']") && alias.len() > "tags['']".len();
        if is_tag_alias && self.azure.aliases.contains("tags['*']") {
            return Ok(());
        }
        if self
            .azure
            .aliases
            .iter()
            .any(|a| a.eq_ignore_ascii_case(alias))
        {
            return Ok(());
        }
        Err(format!(
            "Azure ARM policy alias `{alias}` is missing from active SchemaPack"
        ))
    }

    /// Validate a GCP managed Org Policy constraint name.
    pub fn validate_gcp_managed_constraint(&self, constraint_name: &str) -> Result<(), String> {
        if self.gcp.managed_constraints.contains_key(constraint_name) {
            return Ok(());
        }
        Err(format!(
            "GCP managed constraint `{constraint_name}` not found in active SchemaPack"
        ))
    }

    /// Validate a GCP Custom Org Policy resource type and every requested method type.
    pub fn validate_gcp_custom_resource<'a, I>(
        &self,
        resource_type: &str,
        method_types: I,
    ) -> Result<(), String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let Some(schema) = self.gcp.custom_resources.get(resource_type) else {
            return Err(format!(
                "GCP Custom Org Policy resource type `{resource_type}` is not supported in active SchemaPack"
            ));
        };
        for method in method_types {
            if !schema.supported_methods.contains(method) {
                return Err(format!(
                    "GCP resource `{resource_type}` does not support Custom Org Policy method `{method}`"
                ));
            }
        }
        Ok(())
    }
}

//! Official `Azure/azure-policy` built-in policy parser & ARM alias extractor.

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{AzureBuiltinPolicy, AzureSchemaCatalog};
use serde::Deserialize;
use serde_json::Value;

use crate::error::SchemaError;

#[derive(Clone, Debug, Deserialize)]
struct RawAzureBuiltin {
    id: String,
    name: String,
    properties: RawAzureProperties,
}

#[derive(Clone, Debug, Deserialize)]
struct RawAzureProperties {
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    parameters: BTreeMap<String, Value>,
    #[serde(rename = "policyRule", default)]
    policy_rule: Value,
}

/// Recursively extract every `"field": "..."` ARM alias referenced in an Azure `policyRule`.
pub fn extract_arm_aliases(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(field)) = map.get("field")
                && !field.is_empty()
                && !field.starts_with('[')
            {
                out.insert(field.clone());
            }
            for v in map.values() {
                extract_arm_aliases(v, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                extract_arm_aliases(item, out);
            }
        }
        _ => {}
    }
}

/// Parse one live `Azure/azure-policy` built-in JSON file into `(AzureBuiltinPolicy, aliases)`.
pub fn parse_azure_builtin_json(
    source_name: &str,
    raw: &str,
) -> Result<(AzureBuiltinPolicy, BTreeSet<String>), SchemaError> {
    let doc: RawAzureBuiltin = serde_json::from_str(raw).map_err(|e| SchemaError::Parse {
        source: source_name.to_owned(),
        message: e.to_string(),
    })?;

    if doc.name.is_empty() || doc.id.is_empty() {
        return Err(SchemaError::Parse {
            source: source_name.to_owned(),
            message: "Azure built-in policy missing `id` or `name` GUID".to_owned(),
        });
    }

    let mut aliases = BTreeSet::new();
    extract_arm_aliases(&doc.properties.policy_rule, &mut aliases);

    let parameters: BTreeSet<String> = doc.properties.parameters.into_keys().collect();
    let mode = if doc.properties.mode.is_empty() {
        "Indexed".to_owned()
    } else {
        doc.properties.mode
    };

    Ok((
        AzureBuiltinPolicy {
            guid: doc.name,
            definition_id: doc.id,
            display_name: doc.properties.display_name,
            mode,
            parameters,
        },
        aliases,
    ))
}

/// Standard universal Azure Resource Manager fields valid on every policy rule.
pub fn universal_arm_aliases() -> BTreeSet<String> {
    [
        "name",
        "fullName",
        "kind",
        "type",
        "location",
        "id",
        "identity.type",
        "tags",
        "tags['*']",
        "Microsoft.Storage/storageAccounts/allowBlobPublicAccess",
        "Microsoft.Storage/storageAccounts/publicNetworkAccess",
        "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
        "Microsoft.Storage/storageAccounts/encryption.keySource",
        "Microsoft.Storage/storageAccounts/encryption.keyvaultproperties.keyvaulturi",
        "Microsoft.Insights/diagnosticSettings/logs[*].enabled",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Build the normalized `AzureSchemaCatalog`.
pub fn build_azure_catalog(
    builtins: BTreeMap<String, AzureBuiltinPolicy>,
    mut extracted_aliases: BTreeSet<String>,
) -> AzureSchemaCatalog {
    extracted_aliases.extend(universal_arm_aliases());
    AzureSchemaCatalog {
        builtins,
        aliases: extracted_aliases,
    }
}

//! AWS Service Authorization Reference (SAR) parser & normalizer.

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{AwsQuotas, AwsRcpServiceSchema, AwsSchemaCatalog, AwsServiceSchema};
use serde::Deserialize;

use crate::error::SchemaError;

/// One entry in the AWS SAR index (`https://servicereference.us-east-1.amazonaws.com/`).
#[derive(Clone, Debug, Deserialize)]
pub struct AwsSarIndexEntry {
    pub service: String,
    pub url: String,
}

#[derive(Clone, Debug, Deserialize)]
struct RawAwsServiceDoc {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Actions", default)]
    actions: Vec<RawAwsAction>,
    #[serde(rename = "ConditionKeys", default)]
    condition_keys: Vec<RawAwsConditionKey>,
}

#[derive(Clone, Debug, Deserialize)]
struct RawAwsAction {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "ActionConditionKeys", default)]
    action_condition_keys: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct RawAwsConditionKey {
    #[serde(rename = "Name")]
    name: String,
}

/// Parse the AWS SAR index JSON into `service_prefix -> url`.
pub fn parse_aws_sar_index(raw: &str) -> Result<BTreeMap<String, String>, SchemaError> {
    let entries: Vec<AwsSarIndexEntry> = serde_json::from_str(raw).map_err(|e| SchemaError::Parse {
        source: "aws-sar-index".to_owned(),
        message: e.to_string(),
    })?;
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(entry.service.to_ascii_lowercase(), entry.url);
    }
    if map.is_empty() {
        return Err(SchemaError::Parse {
            source: "aws-sar-index".to_owned(),
            message: "AWS SAR index contained zero services".to_owned(),
        });
    }
    Ok(map)
}

/// Parse a single AWS SAR service JSON document into an `AwsServiceSchema`.
pub fn parse_aws_service_json(raw: &str) -> Result<AwsServiceSchema, SchemaError> {
    let doc: RawAwsServiceDoc = serde_json::from_str(raw).map_err(|e| SchemaError::Parse {
        source: "aws-sar-service".to_owned(),
        message: e.to_string(),
    })?;
    let prefix = doc.name.to_ascii_lowercase();
    if prefix.is_empty() {
        return Err(SchemaError::Parse {
            source: "aws-sar-service".to_owned(),
            message: "AWS SAR service document had empty Name".to_owned(),
        });
    }

    let mut actions = BTreeSet::new();
    let mut condition_keys = BTreeSet::new();

    for key in doc.condition_keys {
        if !key.name.is_empty() {
            condition_keys.insert(key.name);
        }
    }

    for action in doc.actions {
        if !action.name.is_empty() {
            actions.insert(format!("{prefix}:{}", action.name));
        }
        for key in action.action_condition_keys {
            if !key.is_empty() {
                condition_keys.insert(key);
            }
        }
    }

    Ok(AwsServiceSchema {
        prefix,
        actions,
        condition_keys,
    })
}

/// Canonical AWS global condition keys valid across SCP/RCP policies.
pub fn canonical_global_condition_keys() -> BTreeSet<String> {
    [
        "aws:CalledVia",
        "aws:CalledViaFirst",
        "aws:CalledViaLast",
        "aws:CurrentTime",
        "aws:MultiFactorAuthPresent",
        "aws:PrincipalAccount",
        "aws:PrincipalArn",
        "aws:PrincipalIsAWSService",
        "aws:PrincipalOrgID",
        "aws:PrincipalOrgPaths",
        "aws:PrincipalTag/${TagKey}",
        "aws:PrincipalType",
        "aws:RequestedRegion",
        "aws:RequestTag/${TagKey}",
        "aws:ResourceAccount",
        "aws:ResourceOrgID",
        "aws:ResourceOrgPaths",
        "aws:ResourceTag/${TagKey}",
        "aws:SecureTransport",
        "aws:SourceAccount",
        "aws:SourceArn",
        "aws:SourceIp",
        "aws:SourceOrgID",
        "aws:SourceVpc",
        "aws:SourceVpce",
        "aws:TagKeys",
        "aws:ViaAWSService",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Canonical AWS global service prefixes commonly exempted from `aws:RequestedRegion` deny SCPs.
pub fn canonical_global_service_prefixes() -> BTreeSet<String> {
    [
        "budgets",
        "ce",
        "cloudfront",
        "globalaccelerator",
        "iam",
        "organizations",
        "route53",
        "shield",
        "sts",
        "support",
        "waf",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Build the normalized `AwsSchemaCatalog` from fetched live SAR services,
/// deriving RCP support from verified SAR actions for RCP-supported services.
pub fn build_aws_catalog(
    services: BTreeMap<String, AwsServiceSchema>,
    quotas: AwsQuotas,
) -> AwsSchemaCatalog {
    let global_condition_keys = canonical_global_condition_keys();
    let global_service_prefixes = canonical_global_service_prefixes();

    // AWS RCPs officially support S3, STS, KMS, SQS, Secrets Manager (subset present in fetched SAR).
    let rcp_prefixes = ["s3", "sts", "kms", "sqs", "secretsmanager"];
    let mut rcp_supported_services = BTreeMap::new();
    for prefix in rcp_prefixes {
        if let Some(svc) = services.get(prefix) {
            let mut rcp_keys = BTreeSet::new();
            for k in [
                "aws:PrincipalOrgID",
                "aws:PrincipalOrgPaths",
                "aws:PrincipalAccount",
                "aws:PrincipalIsAWSService",
                "aws:SecureTransport",
                "aws:SourceAccount",
                "aws:SourceArn",
                "aws:SourceIp",
                "aws:SourceOrgID",
                "aws:SourceVpc",
                "aws:SourceVpce",
                "aws:ViaAWSService",
            ] {
                rcp_keys.insert(k.to_owned());
            }
            // Include service-specific keys (e.g., s3:TlsVersion)
            for k in &svc.condition_keys {
                rcp_keys.insert(k.clone());
            }
            rcp_supported_services.insert(
                prefix.to_owned(),
                AwsRcpServiceSchema {
                    actions: svc.actions.clone(),
                    condition_keys: rcp_keys,
                },
            );
        }
    }

    AwsSchemaCatalog {
        global_condition_keys,
        services,
        rcp_supported_services,
        global_service_prefixes,
        quotas,
    }
}

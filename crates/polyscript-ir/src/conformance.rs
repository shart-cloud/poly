//! Cloud-agnostic behavioral conformance vector schema (`conformance.v1`).
//!
//! Executed offline by `polyscript-sim` against compiled `PolicyBundle` artifacts.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::Cloud;

/// Schema version for `ConformanceSuite`.
pub const CONFORMANCE_SUITE_VERSION: &str = "conformance.v1";

/// Expected evaluation outcome for a behavioral test vector.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedDecision {
    Allow,
    Deny,
}

/// Collection of behavioral test vectors for one `ControlIntent`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConformanceSuite {
    pub schema_version: String,
    pub control: String,
    pub vectors: Vec<ConformanceVector>,
}

/// One positive or negative behavioral simulation test case.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConformanceVector {
    pub id: String,
    pub description: String,
    pub cloud: Cloud,
    /// Ordered hierarchy path from org root down to the evaluated target ID.
    pub target_path: Vec<String>,
    /// Injected RFC 3339 UTC timestamp for deterministic waiver-expiry testing.
    pub now_utc: String,
    pub expected: ExpectedDecision,
    pub input: SimInput,
}

/// Cloud-specific simulated request or resource payload evaluated by `polyscript-sim`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SimInput {
    #[serde(rename_all = "camelCase")]
    AwsApiCall {
        principal_arn: String,
        action: String,
        resource: String,
        #[serde(default)]
        context: BTreeMap<String, Value>,
        #[serde(default)]
        is_rcp_check: bool,
    },
    #[serde(rename_all = "camelCase")]
    AzureArmResource {
        resource_type: String,
        location: String,
        properties: Value,
        #[serde(default)]
        tags: BTreeMap<String, String>,
    },
    #[serde(rename_all = "camelCase")]
    GcpResourceOp {
        resource_type: String,
        method: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        location: Option<String>,
        resource: Value,
    },
}

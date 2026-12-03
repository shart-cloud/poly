//! Sticky AWS SCP/RCP bin-packing lockfile (`policy-lock.v1`, ADR 0005).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Schema version for `Lockfile`.
pub const LOCKFILE_VERSION: &str = "policy-lock.v1";

/// Locked statement placement inside one AWS SCP/RCP slot for a given target ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsScpSlotLock {
    /// Stable slot logical ID (e.g., `aws_scp_ou_ab12_prod0001_slot_0`).
    pub slot_id: String,
    /// Ordered statement IDs pinned to this slot.
    pub statement_ids: Vec<String>,
}

/// State-stability lockfile preventing unnecessary SCP/RCP slot churn across compiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lockfile {
    pub schema_version: String,
    /// Map from AWS target ID (root/OU/account) to its locked SCP slots.
    #[serde(default)]
    pub aws_scp_slots: BTreeMap<String, Vec<AwsScpSlotLock>>,
    /// Map from AWS target ID to its locked RCP slots.
    #[serde(default)]
    pub aws_rcp_slots: BTreeMap<String, Vec<AwsScpSlotLock>>,
}

impl Default for Lockfile {
    fn default() -> Self {
        Self {
            schema_version: LOCKFILE_VERSION.to_owned(),
            aws_scp_slots: BTreeMap::new(),
            aws_rcp_slots: BTreeMap::new(),
        }
    }
}

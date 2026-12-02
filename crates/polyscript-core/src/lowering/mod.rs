//! Cloud lowering backend hooks (implemented in tickets `08`, `09`, `10`).

pub mod aws;
pub mod azure;
pub mod gcp;

use std::collections::BTreeMap;

use polyscript_ir::{Diagnostic, Lockfile, PolicySpec, SchemaPack, Waiver};

use crate::capability::LoweringItem;

/// Immutable context handed to every cloud lowering backend.
#[derive(Debug)]
pub struct LoweringContext<'a> {
    pub spec: &'a PolicySpec,
    pub schemas: &'a SchemaPack,
    pub lockfile: &'a Lockfile,
    pub active_waivers: &'a BTreeMap<String, Vec<Waiver>>,
    pub repack: bool,
    pub max_scps_per_target: usize,
}

/// Artifact logical IDs attributed to each `(policy_id, scope)` by a cloud backend.
pub type ArtifactAttribution = BTreeMap<(String, String), Vec<String>>;

/// Result returned by a single cloud lowering backend.
#[derive(Debug)]
pub struct CloudLoweringResult<B> {
    pub bundle: B,
    pub attribution: ArtifactAttribution,
    pub diagnostics: Vec<Diagnostic>,
}

impl<B: Default> Default for CloudLoweringResult<B> {
    fn default() -> Self {
        Self {
            bundle: B::default(),
            attribution: BTreeMap::new(),
            diagnostics: Vec::new(),
        }
    }
}

/// Filter approved lowering items for one cloud.
pub fn items_for_cloud(items: &[LoweringItem], cloud: polyscript_ir::Cloud) -> Vec<&LoweringItem> {
    items.iter().filter(|it| it.cloud == cloud).collect()
}

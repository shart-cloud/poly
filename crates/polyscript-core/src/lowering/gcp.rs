//! GCP Managed Org Policy & Custom CEL lowering backend (implemented in ticket `10-gcp-lowering-and-cel`).

use polyscript_ir::GcpBundle;

use crate::capability::LoweringItem;
use crate::lowering::{CloudLoweringResult, LoweringContext};

/// Lower approved GCP items into merged Org Policies and validated Custom Org Policy CEL constraints.
pub fn lower_gcp(
    _ctx: &LoweringContext<'_>,
    _items: &[&LoweringItem],
) -> CloudLoweringResult<GcpBundle> {
    CloudLoweringResult::default()
}

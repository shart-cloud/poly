//! Azure Policy & Initiative lowering backend (implemented in ticket `09-azure-lowering-and-initiatives`).

use polyscript_ir::AzureBundle;

use crate::capability::LoweringItem;
use crate::lowering::{CloudLoweringResult, LoweringContext};

/// Lower approved Azure items into built-in/custom definitions, Initiatives, assignments, and exemptions.
pub fn lower_azure(
    _ctx: &LoweringContext<'_>,
    _items: &[&LoweringItem],
) -> CloudLoweringResult<AzureBundle> {
    CloudLoweringResult::default()
}

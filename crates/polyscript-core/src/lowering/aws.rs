//! AWS SCP/RCP lowering backend (implemented in ticket `08-aws-lowering-and-packer`).

use polyscript_ir::{AwsBundle, Lockfile};

use crate::capability::LoweringItem;
use crate::lowering::{CloudLoweringResult, LoweringContext};

/// Lower approved AWS items into packed SCPs/RCPs + updated lockfile slots.
pub fn lower_aws(
    ctx: &LoweringContext<'_>,
    _items: &[&LoweringItem],
) -> (CloudLoweringResult<AwsBundle>, Lockfile) {
    (CloudLoweringResult::default(), ctx.lockfile.clone())
}

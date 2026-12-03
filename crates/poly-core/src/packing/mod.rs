//! Target-specific optimization and packing passes (e.g., sticky AWS SCP/RCP ≤5120B bin-packer).
//!
//! Owned by ticket `08-aws-lowering-and-packer`.

pub mod aws_scp;

pub use aws_scp::{
    PackOutput, PackRequest, PackStatement, PackedDoc, canonical_json, coalesce_statements,
    pack_aws_policies, pascal_case,
};

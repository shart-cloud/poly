//! Live upstream cloud schema fetcher, normalizer, and conformance validator (ADR 0003).
//!
//! Fetches real upstream truth documents from AWS SAR, `Azure/azure-policy`, and
//! GCP Organization Policy catalogs into a content-addressed `SchemaPack`, and
//! validates emitted cloud symbols with `E_SCHEMA_DRIFT` on any mismatch.

pub mod aws;
pub mod azure;
pub mod config;
pub mod error;
pub mod fetch;
pub mod gcp;
pub mod validate;

pub use config::SchemaSourcesConfig;
pub use error::SchemaError;
pub use fetch::{
    FetchedDoc, HttpFetcher, SchemasLockfile, UreqFetcher, fetch_live_schema_pack,
    fetch_schema_pack, load_schema_snapshot, parse_schema_snapshot, sha256_hex,
    write_schema_snapshot,
};
pub use poly_ir::SCHEMA_PACK_VERSION;
pub use validate::{
    aws_condition_key_matches, validate_aws_action, validate_aws_condition_key,
    validate_azure_alias, validate_azure_builtin, validate_gcp_custom_resource,
    validate_gcp_managed_constraint,
};

//! Live HTTP schema fetcher, SHA-256 provenance tracker, and snapshot writer/loader.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use poly_ir::{AwsQuotas, SCHEMA_PACK_VERSION, SchemaPack, SchemaSourceMeta};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::aws::{build_aws_catalog, parse_aws_sar_index, parse_aws_service_json};
use crate::azure::{build_azure_catalog, parse_azure_builtin_json};
use crate::config::SchemaSourcesConfig;
use crate::error::SchemaError;
use crate::gcp::parse_gcp_docs_live;

/// Response from fetching one upstream URL.
#[derive(Clone, Debug)]
pub struct FetchedDoc {
    pub body: String,
    pub etag: Option<String>,
}

/// Abstract HTTP fetcher so unit tests run 100% offline with mock upstream payloads.
pub trait HttpFetcher {
    fn get_text(&self, url: &str) -> Result<FetchedDoc, SchemaError>;
}

/// Production synchronous HTTP fetcher backed by `ureq`.
#[derive(Debug)]
pub struct UreqFetcher {
    agent: ureq::Agent,
}

impl Default for UreqFetcher {
    fn default() -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .user_agent(concat!("poly-schemas/", env!("CARGO_PKG_VERSION")))
            .build();
        Self { agent }
    }
}

impl HttpFetcher for UreqFetcher {
    fn get_text(&self, url: &str) -> Result<FetchedDoc, SchemaError> {
        let resp = self
            .agent
            .get(url)
            .call()
            .map_err(|e| SchemaError::Http {
                url: url.to_owned(),
                message: e.to_string(),
            })?;
        let etag = resp.header("etag").map(str::to_owned);
        let body = resp.into_string().map_err(|e| SchemaError::Http {
            url: url.to_owned(),
            message: format!("failed reading response body: {e}"),
        })?;
        Ok(FetchedDoc { body, etag })
    }
}

/// Compact provenance lockfile written alongside `schema-pack.v1.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemasLockfile {
    pub schema_pack_version: String,
    pub fetched_at_utc: String,
    pub digest_sha256: String,
    pub sources: BTreeMap<String, SchemaSourceMeta>,
}

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Fetch all live upstream cloud schemas declared in `cfg` and normalize them into a `SchemaPack`.
pub fn fetch_schema_pack<F: HttpFetcher>(
    cfg: &SchemaSourcesConfig,
    fetcher: &F,
    fetched_at_utc: String,
) -> Result<SchemaPack, SchemaError> {
    let mut sources: BTreeMap<String, SchemaSourceMeta> = BTreeMap::new();

    // 1. AWS Service Authorization Reference (live index + required services)
    let index_doc = fetcher.get_text(&cfg.aws.sar.index_url)?;
    sources.insert(
        "aws:sar:index".to_owned(),
        SchemaSourceMeta {
            url: cfg.aws.sar.index_url.clone(),
            fetched_at_utc: fetched_at_utc.clone(),
            sha256: sha256_hex(index_doc.body.as_bytes()),
            etag: index_doc.etag,
        },
    );
    let sar_index = parse_aws_sar_index(&index_doc.body)?;

    let mut aws_services = BTreeMap::new();
    for service_name in &cfg.aws.sar.services {
        let key = service_name.to_ascii_lowercase();
        let url = sar_index
            .get(&key)
            .ok_or_else(|| SchemaError::MissingUpstreamSymbol {
                source: "aws-sar-index".to_owned(),
                symbol: key.clone(),
            })?;
        let doc = fetcher.get_text(url)?;
        sources.insert(
            format!("aws:sar:{key}"),
            SchemaSourceMeta {
                url: url.clone(),
                fetched_at_utc: fetched_at_utc.clone(),
                sha256: sha256_hex(doc.body.as_bytes()),
                etag: doc.etag,
            },
        );
        let svc_schema = parse_aws_service_json(&doc.body)?;
        aws_services.insert(svc_schema.prefix.clone(), svc_schema);
    }
    let aws_catalog = build_aws_catalog(aws_services, AwsQuotas::from(&cfg.aws.quotas));

    // 2. Azure official built-in policies + extracted ARM aliases
    let mut azure_builtins = BTreeMap::new();
    let mut azure_aliases = BTreeSet::new();
    for (logical_key, rel_path) in &cfg.azure.builtins.entries {
        let url = cfg.azure.builtins.raw_url(rel_path);
        let doc = fetcher.get_text(&url)?;
        sources.insert(
            format!("azure:builtin:{logical_key}"),
            SchemaSourceMeta {
                url: url.clone(),
                fetched_at_utc: fetched_at_utc.clone(),
                sha256: sha256_hex(doc.body.as_bytes()),
                etag: doc.etag,
            },
        );
        let (builtin, aliases) = parse_azure_builtin_json(logical_key, &doc.body)?;
        azure_builtins.insert(logical_key.clone(), builtin);
        azure_aliases.extend(aliases);
    }
    let azure_catalog = build_azure_catalog(azure_builtins, azure_aliases);

    // 3. GCP Organization Policy managed constraints & Custom Org Policy docs
    let gcp_managed_doc = fetcher.get_text(&cfg.gcp.org_policy.managed_constraints_doc)?;
    sources.insert(
        "gcp:org_policy:managed".to_owned(),
        SchemaSourceMeta {
            url: cfg.gcp.org_policy.managed_constraints_doc.clone(),
            fetched_at_utc: fetched_at_utc.clone(),
            sha256: sha256_hex(gcp_managed_doc.body.as_bytes()),
            etag: gcp_managed_doc.etag,
        },
    );
    let gcp_custom_doc = fetcher.get_text(&cfg.gcp.org_policy.custom_constraints_doc)?;
    sources.insert(
        "gcp:org_policy:custom".to_owned(),
        SchemaSourceMeta {
            url: cfg.gcp.org_policy.custom_constraints_doc.clone(),
            fetched_at_utc: fetched_at_utc.clone(),
            sha256: sha256_hex(gcp_custom_doc.body.as_bytes()),
            etag: gcp_custom_doc.etag,
        },
    );
    let gcp_catalog = parse_gcp_docs_live(&gcp_managed_doc.body, &gcp_custom_doc.body)?;

    // Compute canonical content digest over the normalized catalogs (excluding timestamps).
    let canonical_catalog_bytes = serde_json::to_vec(&(&aws_catalog, &azure_catalog, &gcp_catalog))
        .map_err(|e| SchemaError::Parse {
            source: "schema-pack-canonical".to_owned(),
            message: e.to_string(),
        })?;
    let digest_sha256 = sha256_hex(&canonical_catalog_bytes);

    Ok(SchemaPack {
        schema_version: SCHEMA_PACK_VERSION.to_owned(),
        fetched_at_utc,
        digest_sha256,
        sources,
        aws: aws_catalog,
        azure: azure_catalog,
        gcp: gcp_catalog,
    })
}

/// Convenience entry point fetching live schemas with the current UTC timestamp.
pub fn fetch_live_schema_pack(cfg: &SchemaSourcesConfig) -> Result<SchemaPack, SchemaError> {
    let fetcher = UreqFetcher::default();
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    fetch_schema_pack(cfg, &fetcher, now)
}

/// Persist `schema-pack.v1.json` and `schemas.lock.json` deterministically to `out_dir`.
pub fn write_schema_snapshot(pack: &SchemaPack, out_dir: &Path) -> Result<(), SchemaError> {
    fs::create_dir_all(out_dir).map_err(|e| SchemaError::Io {
        path: out_dir.display().to_string(),
        message: e.to_string(),
    })?;

    let pack_path = out_dir.join("schema-pack.v1.json");
    let mut pack_json = serde_json::to_string_pretty(pack).map_err(|e| SchemaError::Parse {
        source: "schema-pack".to_owned(),
        message: e.to_string(),
    })?;
    pack_json.push('\n');
    fs::write(&pack_path, pack_json).map_err(|e| SchemaError::Io {
        path: pack_path.display().to_string(),
        message: e.to_string(),
    })?;

    let lock = SchemasLockfile {
        schema_pack_version: pack.schema_version.clone(),
        fetched_at_utc: pack.fetched_at_utc.clone(),
        digest_sha256: pack.digest_sha256.clone(),
        sources: pack.sources.clone(),
    };
    let lock_path = out_dir.join("schemas.lock.json");
    let mut lock_json = serde_json::to_string_pretty(&lock).map_err(|e| SchemaError::Parse {
        source: "schemas-lockfile".to_owned(),
        message: e.to_string(),
    })?;
    lock_json.push('\n');
    fs::write(&lock_path, lock_json).map_err(|e| SchemaError::Io {
        path: lock_path.display().to_string(),
        message: e.to_string(),
    })?;

    Ok(())
}

/// Load a cached `SchemaPack` from disk and verify its schema version.
pub fn load_schema_snapshot(path: &Path) -> Result<SchemaPack, SchemaError> {
    let raw = fs::read_to_string(path).map_err(|e| SchemaError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    parse_schema_snapshot(&raw, &path.display().to_string())
}

/// Parse `SchemaPack` JSON text (e.g. a snapshot embedded at build time) and verify its
/// schema version; `source` names the input in errors.
pub fn parse_schema_snapshot(raw: &str, source: &str) -> Result<SchemaPack, SchemaError> {
    let pack: SchemaPack = serde_json::from_str(raw).map_err(|e| SchemaError::Parse {
        source: source.to_owned(),
        message: e.to_string(),
    })?;
    if pack.schema_version != SCHEMA_PACK_VERSION {
        return Err(SchemaError::Parse {
            source: source.to_owned(),
            message: format!(
                "unsupported SchemaPack version `{}`; expected `{SCHEMA_PACK_VERSION}`",
                pack.schema_version
            ),
        });
    }
    Ok(pack)
}

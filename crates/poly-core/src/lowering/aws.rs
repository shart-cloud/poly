//! AWS SCP/RCP lowering backend (ticket `08-aws-lowering-and-packer`).
//!
//! Lowers approved AWS `LoweringItem`s (Golden 5 + v0.2 `ControlIntent`s and `aws_scp` /
//! `aws_rcp` escape hatches) into IAM statements, injects break-glass anti-lockout exclusions and
//! active waivers onto every SCP `Deny`, then hands each target's statements to the sticky
//! packer (`packing::aws_scp`).
//!
//! Waivers AWS cannot honour (RCP statements, waived scopes without AWS targets) emit one
//! `W_WAIVER_NOT_ENFORCEABLE` per `(policy, waiver)`. The opt-in
//! `breakGlass.protectAwsRoleCreation` adds a `ProtectBreakGlassRoles` SCP on the top-most
//! compiled AWS targets.

use std::collections::{BTreeMap, BTreeSet};

use poly_ir::{
    AuditTarget, AwsBundle, AwsPolicyType, AwsTargetKind, Cloud, ControlIntent, Diagnostic,
    DiagnosticCode, DiagnosticSeverity, EncryptionScope, EscapeHatch, LOCKFILE_VERSION, Lockfile,
    OrgGraph, PolicyDefinition, PublicNetworkTarget, ScopeNode, StorageType, TagConstraint,
    TlsService, Waiver,
};
use serde_json::{Map, Value};

use crate::capability::LoweringItem;
use crate::lowering::{ArtifactAttribution, CloudLoweringResult, LoweringContext};
use crate::packing::aws_scp::{self, PackOutput, PackRequest, PackStatement, pascal_case};
use crate::regions;

const KEY_PRINCIPAL_ARN: &str = "aws:PrincipalArn";
const KEY_ORG_PATHS: &str = "aws:PrincipalOrgPaths";
const KEY_ACCOUNT: &str = "aws:PrincipalAccount";
const KEY_CURRENT_TIME: &str = "aws:CurrentTime";

/// A lowered statement before break-glass / waiver injection (`body` excludes `Sid`).
#[derive(Clone, Debug)]
struct RawStatement {
    sid: String,
    body: Map<String, Value>,
}

#[derive(Clone, Debug, Default)]
struct PolicyStatements {
    scp: Vec<RawStatement>,
    rcp: Vec<RawStatement>,
}

// ---------------------------------------------------------------------------
// Diagnostics & small builders
// ---------------------------------------------------------------------------

fn diag(
    code: DiagnosticCode,
    severity: DiagnosticSeverity,
    policy: &PolicyDefinition,
    scope: Option<&str>,
    message: String,
    remediation: &str,
) -> Diagnostic {
    Diagnostic {
        code,
        severity,
        policy_id: Some(policy.id.clone()),
        cloud: Some(Cloud::Aws),
        scope: scope.map(str::to_owned),
        source_span: policy.source_span.clone(),
        message,
        remediation: Some(remediation.to_owned()),
    }
}

fn err<T>(d: Diagnostic) -> Result<T, Box<Diagnostic>> {
    Err(Box::new(d))
}

fn str_array<I, S>(values: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let set: BTreeSet<String> = values.into_iter().map(Into::into).collect();
    Value::Array(set.into_iter().map(Value::String).collect())
}

fn text(s: &str) -> Value {
    Value::String(s.to_owned())
}

/// Build an IAM `Condition` block from `(operator, key, value)` triples.
fn condition(entries: Vec<(&str, String, Value)>) -> Map<String, Value> {
    let mut cond = Map::new();
    for (op, key, value) in entries {
        let slot = cond
            .entry(op.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(keys) = slot {
            keys.insert(key, value);
        }
    }
    cond
}

/// `Effect: Deny`, `Resource: "*"` statement over `actions` (or `NotAction` when `not_action`).
fn deny(actions: Value, not_action: bool, cond: Map<String, Value>) -> Map<String, Value> {
    deny_on_resources(actions, not_action, text("*"), cond)
}

/// `Effect: Deny` statement over `actions` scoped to `resources` (a string or array of ARNs).
fn deny_on_resources(
    actions: Value,
    not_action: bool,
    resources: Value,
    cond: Map<String, Value>,
) -> Map<String, Value> {
    let mut body = Map::new();
    body.insert("Effect".to_owned(), text("Deny"));
    body.insert(
        if not_action { "NotAction" } else { "Action" }.to_owned(),
        actions,
    );
    body.insert("Resource".to_owned(), resources);
    if !cond.is_empty() {
        body.insert("Condition".to_owned(), Value::Object(cond));
    }
    body
}

/// EC2 resource ARNs that carry `aws:RequestTag/*` on `ec2:RunInstances` / `ec2:CreateVolume`.
/// `RunInstances` also authorizes the subnet, security group, AMI, ENI and key pair, which never
/// carry request tags, so a `Resource: "*"` tag Deny would block every launch (mirrors AWS's
/// "require tag on EC2 launch" SCP example).
const EC2_TAGGED_RESOURCES: [&str; 2] = ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:volume/*"];

/// The only EC2 resource that carries `ec2:Encrypted` for EBS encryption on launch / create.
const EC2_VOLUME_RESOURCE: &str = "arn:aws:ec2:*:*:volume/*";

fn raw(sid: &str, body: Map<String, Value>) -> RawStatement {
    RawStatement {
        sid: sid.to_owned(),
        body,
    }
}

// ---------------------------------------------------------------------------
// Portable ControlIntent lowering
// ---------------------------------------------------------------------------

fn lower_restrict_regions(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    region_codes: &[String],
    exempt_global_services: bool,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let native = regions::resolve_regions_for_cloud(region_codes, Cloud::Aws).map_err(|msg| {
        Box::new(diag(
            DiagnosticCode::E_INVALID_SPEC,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!("policy `{}` restrict_regions: {msg}", policy.id),
            "Use canonical AWS-style region codes from the SPEC.md §4 region table.",
        ))
    })?;
    let cond = condition(vec![(
        "StringNotEquals",
        "aws:RequestedRegion".to_owned(),
        str_array(native),
    )]);

    let globals = &ctx.schemas.aws.global_service_prefixes;
    let body = if exempt_global_services {
        if globals.is_empty() {
            return err(diag(
                DiagnosticCode::E_SCHEMA_DRIFT,
                DiagnosticSeverity::Error,
                policy,
                None,
                "active SchemaPack lists no AWS global service prefixes, so `exemptGlobalServices` cannot be lowered".to_owned(),
                "Refresh the SchemaPack (`make schemas-live`) so `aws.globalServicePrefixes` is populated.",
            ));
        }
        deny(
            str_array(globals.iter().map(|p| format!("{p}:*"))),
            true,
            cond,
        )
    } else {
        deny(str_array(["*"]), false, cond)
    };

    Ok(PolicyStatements {
        scp: vec![raw(&pascal_case(&policy.id), body)],
        rcp: Vec::new(),
    })
}

fn lower_block_public_storage(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    storage_types: &[StorageType],
    require_org_perimeter_rcp: bool,
    warnings: &mut Vec<Diagnostic>,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut out = PolicyStatements::default();
    let unlowered: Vec<&str> = storage_types
        .iter()
        .filter_map(|t| match t {
            StorageType::Object => None,
            StorageType::Block => Some("block"),
            StorageType::File => Some("file"),
        })
        .collect();
    if !unlowered.is_empty() {
        warnings.push(diag(
            DiagnosticCode::W_PARTIAL_ENFORCEMENT,
            DiagnosticSeverity::Warning,
            policy,
            None,
            format!(
                "policy `{}` block_public_storage: AWS SCP lowering covers S3 (object) only; storage type(s) {} are not enforced on AWS",
                policy.id,
                unlowered.join(", ")
            ),
            "Remove the unsupported storage types for AWS or add an `aws_scp` escape hatch.",
        ));
    }

    if storage_types.contains(&StorageType::Object) {
        out.scp.push(raw(
            "DenyDisableS3PublicAccessBlock",
            deny(
                str_array([
                    "s3:PutAccessPointPublicAccessBlock",
                    "s3:PutAccountPublicAccessBlock",
                    "s3:PutBucketPublicAccessBlock",
                ]),
                false,
                Map::new(),
            ),
        ));
        out.scp.push(raw(
            "DenyS3PublicCannedAcl",
            deny(
                str_array(["s3:PutBucketAcl", "s3:PutObjectAcl"]),
                false,
                condition(vec![(
                    "StringEquals",
                    "s3:x-amz-acl".to_owned(),
                    str_array(["authenticated-read", "public-read", "public-read-write"]),
                )]),
            ),
        ));
        out.scp.extend(s3_public_grant_statements(ctx, policy)?);

        if require_org_perimeter_rcp {
            let Some(org_id) = ctx.spec.org.aws_org_id.as_deref() else {
                return err(diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    DiagnosticSeverity::Error,
                    policy,
                    None,
                    format!(
                        "policy `{}` requires `org.awsOrgId` for the AWS org-perimeter RCP",
                        policy.id
                    ),
                    "Pass `awsOrgId: \"o-...\"` to `defineOrg({ ... })`.",
                ));
            };
            let mut body = deny(
                str_array(["s3:*"]),
                false,
                condition(vec![
                    (
                        "BoolIfExists",
                        "aws:PrincipalIsAWSService".to_owned(),
                        text("false"),
                    ),
                    (
                        "StringNotEqualsIfExists",
                        "aws:PrincipalOrgID".to_owned(),
                        text(org_id),
                    ),
                ]),
            );
            body.insert("Principal".to_owned(), text("*"));
            out.rcp.push(raw("EnforceS3OrgPerimeter", body));
        }
    }
    Ok(out)
}

/// S3 explicit-grant headers (`x-amz-grant-*`) and the `Sid` suffix of the statement that
/// denies public grantees through each one.
const S3_GRANT_HEADERS: [(&str, &str); 5] = [
    ("s3:x-amz-grant-full-control", "FullControl"),
    ("s3:x-amz-grant-read", "Read"),
    ("s3:x-amz-grant-read-acp", "ReadAcp"),
    ("s3:x-amz-grant-write", "Write"),
    ("s3:x-amz-grant-write-acp", "WriteAcp"),
];

/// S3 APIs that accept `x-amz-grant-*` headers on existing buckets / objects.
const S3_GRANT_ACTIONS: [&str; 3] = ["s3:PutBucketAcl", "s3:PutObject", "s3:PutObjectAcl"];

/// Public S3 ACL grantee groups (`uri="http://acs.amazonaws.com/groups/global/AllUsers"`, …).
const S3_PUBLIC_GRANTEES: [&str; 2] = ["*AllUsers*", "*AuthenticatedUsers*"];

/// One `Deny` per `x-amz-grant-*` header naming a public grantee group.
///
/// Keys inside one `Condition` block are ANDed, so a single statement listing every header would
/// only match requests that send *all* of them; a request carrying just `x-amz-grant-read`
/// would slip through. One statement per header keeps each header independently denied.
fn s3_public_grant_statements(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
) -> Result<Vec<RawStatement>, Box<Diagnostic>> {
    for action in S3_GRANT_ACTIONS {
        if let Err(msg) = ctx.schemas.validate_aws_action(action, false) {
            return err(schema_drift(policy, msg));
        }
    }
    let mut out = Vec::with_capacity(S3_GRANT_HEADERS.len());
    for (key, suffix) in S3_GRANT_HEADERS {
        if let Err(msg) = ctx.schemas.validate_aws_condition_key(key, false) {
            return err(schema_drift(policy, msg));
        }
        out.push(raw(
            &format!("DenyS3PublicGrant{suffix}"),
            deny(
                str_array(S3_GRANT_ACTIONS),
                false,
                condition(vec![(
                    "StringLike",
                    key.to_owned(),
                    str_array(S3_PUBLIC_GRANTEES),
                )]),
            ),
        ));
    }
    Ok(out)
}

fn schema_drift(policy: &PolicyDefinition, msg: String) -> Diagnostic {
    diag(
        DiagnosticCode::E_SCHEMA_DRIFT,
        DiagnosticSeverity::Error,
        policy,
        None,
        format!("policy `{}`: {msg}", policy.id),
        "Refresh the SchemaPack (`make schemas-live`) so the AWS IAM catalog lists the action / condition key.",
    )
}

/// Portable `resourceTypes` -> AWS creation API actions that accept `aws:RequestTag`.
fn tag_create_actions(resource_type: &str) -> Option<&'static [&'static str]> {
    match resource_type {
        "ec2_instance" => Some(&["ec2:RunInstances", "ec2:CreateVolume"]),
        "storage_bucket" => Some(&["s3:CreateBucket"]),
        "rds_instance" => Some(&["rds:CreateDBInstance"]),
        _ => None,
    }
}

fn lower_require_tags(
    policy: &PolicyDefinition,
    required_tags: &BTreeMap<String, TagConstraint>,
    resource_types: &[String],
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut actions: BTreeSet<&str> = BTreeSet::new();
    for rt in resource_types {
        let Some(mapped) = tag_create_actions(rt) else {
            return err(diag(
                DiagnosticCode::E_UNSUPPORTED_CONTROL,
                DiagnosticSeverity::Error,
                policy,
                None,
                format!(
                    "policy `{}` require_tags_on_create: resource type `{rt}` has no AWS creation-API mapping (supported: ec2_instance, storage_bucket, rds_instance)",
                    policy.id
                ),
                "Use a supported portable resource type or add an `aws_scp` escape hatch.",
            ));
        };
        actions.extend(mapped.iter().copied());
    }

    // EC2 creation APIs authorize several resource types per call; only instances and volumes
    // carry request tags, so their Deny is resource-scoped. Other services stay on `*`.
    let (ec2_actions, other_actions): (BTreeSet<&str>, BTreeSet<&str>) =
        actions.iter().partition(|a| a.starts_with("ec2:"));

    let mut out = PolicyStatements::default();
    for (tag, constraint) in required_tags {
        let key = format!("aws:RequestTag/{tag}");
        let cond = match constraint.allowed_values.as_deref() {
            Some(values) if !values.is_empty() => condition(vec![(
                "StringNotEquals",
                key,
                str_array(values.iter().cloned()),
            )]),
            _ => condition(vec![("Null", key, text("true"))]),
        };
        let tag_sid = pascal_case(tag);
        if !other_actions.is_empty() {
            out.scp.push(raw(
                &format!("RequireTag{tag_sid}OnCreate"),
                deny(
                    str_array(other_actions.iter().copied()),
                    false,
                    cond.clone(),
                ),
            ));
        }
        if !ec2_actions.is_empty() {
            out.scp.push(raw(
                &format!("RequireTag{tag_sid}OnEc2Create"),
                deny_on_resources(
                    str_array(ec2_actions.iter().copied()),
                    false,
                    str_array(EC2_TAGGED_RESOURCES),
                    cond,
                ),
            ));
        }
    }
    Ok(out)
}

fn lower_require_cmk(
    policy: &PolicyDefinition,
    scopes: &[EncryptionScope],
    kms_key_pattern: Option<&str>,
    warnings: &mut Vec<Diagnostic>,
) -> PolicyStatements {
    let mut out = PolicyStatements::default();
    if scopes.contains(&EncryptionScope::BlockStorage) {
        // Scoped to volumes: `RunInstances` also authorizes subnets/AMIs/SGs/ENIs, and
        // `CreateVolume` may authorize a source snapshot, none of which are the new volume's
        // encryption state. `Bool` (not `BoolIfExists`) per AWS's EBS-encryption SCP example.
        out.scp.push(raw(
            "RequireEbsEncryption",
            deny_on_resources(
                str_array(["ec2:CreateVolume", "ec2:RunInstances"]),
                false,
                text(EC2_VOLUME_RESOURCE),
                condition(vec![("Bool", "ec2:Encrypted".to_owned(), text("false"))]),
            ),
        ));
    }
    if scopes.contains(&EncryptionScope::ObjectStorage) {
        out.scp.push(raw(
            "RequireS3KmsEncryption",
            deny(
                str_array(["s3:PutObject"]),
                false,
                condition(vec![(
                    "StringNotEquals",
                    "s3:x-amz-server-side-encryption".to_owned(),
                    text("aws:kms"),
                )]),
            ),
        ));
        if let Some(pattern) = kms_key_pattern {
            out.scp.push(raw(
                "RequireS3ApprovedKmsKey",
                deny(
                    str_array(["s3:PutObject"]),
                    false,
                    condition(vec![(
                        "StringNotLike",
                        "s3:x-amz-server-side-encryption-aws-kms-key-id".to_owned(),
                        text(pattern),
                    )]),
                ),
            ));
        }
    }
    if scopes.contains(&EncryptionScope::Database) {
        out.scp.push(raw(
            "RequireRdsStorageEncryption",
            deny(
                str_array(["rds:CreateDBCluster", "rds:CreateDBInstance"]),
                false,
                condition(vec![(
                    "BoolIfExists",
                    "rds:StorageEncrypted".to_owned(),
                    text("false"),
                )]),
            ),
        ));
    }
    if scopes.contains(&EncryptionScope::Secrets) {
        warnings.push(diag(
            DiagnosticCode::W_PARTIAL_ENFORCEMENT,
            DiagnosticSeverity::Warning,
            policy,
            None,
            format!(
                "policy `{}` require_cmk_encryption: the `secrets` scope has no verified AWS SCP lowering in the active SchemaPack and is not enforced on AWS",
                policy.id
            ),
            "Add an `aws_scp` escape hatch for AWS Secrets Manager or remove `secrets` for AWS.",
        ));
    }
    out
}

fn lower_protect_audit_logging(targets: &[AuditTarget]) -> PolicyStatements {
    // `cloud_trail` protects the trail itself; `audit_log_sink` protects the CloudWatch Logs
    // log groups that audit events land in (deletion or retention stripping). Both are
    // audit-logging protection and share one Sid family. `activity_log` is Azure-only.
    let trail = targets.contains(&AuditTarget::CloudTrail);
    let sink = targets.contains(&AuditTarget::AuditLogSink);
    let audit = trail || sink;
    let org = targets.contains(&AuditTarget::OrgMembership);

    let mut actions: Vec<&str> = Vec::new();
    if trail {
        actions.extend([
            "cloudtrail:DeleteTrail",
            "cloudtrail:PutEventSelectors",
            "cloudtrail:StopLogging",
            "cloudtrail:UpdateTrail",
        ]);
    }
    if sink {
        actions.extend(["logs:DeleteLogGroup", "logs:DeleteRetentionPolicy"]);
    }
    if org {
        actions.push("organizations:LeaveOrganization");
    }
    assert!(actions.is_empty() == !(audit || org));
    let sid = match (audit, org) {
        (true, true) => "ProtectAuditLoggingAndOrg",
        (true, false) => "ProtectAuditLogging",
        (false, true) => "ProtectOrgMembership",
        (false, false) => return PolicyStatements::default(),
    };
    PolicyStatements {
        scp: vec![raw(sid, deny(str_array(actions), false, Map::new()))],
        rcp: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// v0.2 preventive controls
// ---------------------------------------------------------------------------

/// `Principal: "*"` RCP `Deny` statement (RCPs never receive SCP break-glass injection).
fn rcp_deny(actions: Value, cond: Map<String, Value>) -> Map<String, Value> {
    let mut body = deny(actions, false, cond);
    body.insert("Principal".to_owned(), text("*"));
    body
}

fn secure_transport_false() -> Map<String, Value> {
    condition(vec![(
        "Bool",
        "aws:SecureTransport".to_owned(),
        text("false"),
    )])
}

fn service_wildcards<'a, I>(prefixes: I) -> Value
where
    I: IntoIterator<Item = &'a String>,
{
    str_array(prefixes.into_iter().map(|p| format!("{p}:*")))
}

/// Resolve portable/native service names to AWS IAM prefixes that exist in the live catalog
/// (`rcp`: the RCP-supported catalog, else the SAR service catalog). Fails closed.
fn resolve_aws_prefixes(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    entries: &[String],
    field: &str,
    rcp: bool,
) -> Result<BTreeSet<String>, Box<Diagnostic>> {
    let resolved = crate::services::resolve_services_for_cloud(entries, Cloud::Aws);
    if resolved.is_empty() {
        return err(diag(
            DiagnosticCode::E_INVALID_SPEC,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` {} `{field}` resolves to no AWS IAM service prefixes",
                policy.id,
                policy.intent.as_ref().map_or("", ControlIntent::slug)
            ),
            "List AWS IAM service prefixes (e.g. `s3`, `rds`) or canonical service slugs for AWS.",
        ));
    }
    let aws = &ctx.schemas.aws;
    let unknown: Vec<&str> = resolved
        .iter()
        .filter(|p| {
            if rcp {
                !aws.rcp_supported_services.contains_key(p.as_str())
            } else {
                !aws.services.contains_key(p.as_str())
            }
        })
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        let (catalog, remediation) = if rcp {
            (
                "AWS RCP-supported services",
                "Use services listed in `aws.rcpSupportedServices` (live AWS RCP docs) or refresh the SchemaPack (`make schemas-live`).",
            )
        } else {
            (
                "live AWS Service Authorization Reference",
                "Fix the service prefix or widen `[aws.sar].services` in `schemas/sources.toml` and run `make schemas-live`.",
            )
        };
        return err(diag(
            DiagnosticCode::E_SCHEMA_DRIFT,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` `{field}`: AWS service prefix(es) {} are not in the active SchemaPack {catalog}",
                policy.id,
                unknown.join(", ")
            ),
            remediation,
        ));
    }
    Ok(resolved.into_iter().collect())
}

fn lower_require_tls(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    services: &[TlsService],
    min_tls_version: Option<&str>,
    enforce_rcp: bool,
    warnings: &mut Vec<Diagnostic>,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let object = services.contains(&TlsService::ObjectStorage);
    let database = services.contains(&TlsService::Database);
    let api = services.contains(&TlsService::Api);
    let mut out = PolicyStatements::default();
    if !(object || database || api) {
        return Ok(out);
    }

    let scp_actions = if api {
        str_array(["*"])
    } else {
        let mut actions: BTreeSet<&str> = BTreeSet::new();
        if object {
            actions.insert("s3:*");
        }
        if database {
            actions.insert("rds:*");
        }
        str_array(actions)
    };
    out.scp.push(raw(
        "RequireTlsInTransit",
        deny(scp_actions, false, secure_transport_false()),
    ));

    if let Some(version) = min_tls_version {
        if version.trim().parse::<f64>().is_err() {
            return err(diag(
                DiagnosticCode::E_INVALID_SPEC,
                DiagnosticSeverity::Error,
                policy,
                None,
                format!(
                    "policy `{}` require_tls_in_transit: `minTlsVersion` `{version}` is not numeric",
                    policy.id
                ),
                "Set `minTlsVersion` to \"1.2\" or \"1.3\".",
            ));
        }
        if object {
            out.scp.push(raw(
                "RequireS3MinTlsVersion",
                deny(
                    str_array(["s3:*"]),
                    false,
                    condition(vec![(
                        "NumericLessThan",
                        "s3:TlsVersion".to_owned(),
                        text(version.trim()),
                    )]),
                ),
            ));
        } else {
            warnings.push(diag(
                DiagnosticCode::W_PARTIAL_ENFORCEMENT,
                DiagnosticSeverity::Warning,
                policy,
                None,
                format!(
                    "policy `{}` require_tls_in_transit: `minTlsVersion` is enforced on AWS only through `s3:TlsVersion` (object_storage); it is not enforced for the configured services",
                    policy.id
                ),
                "Add `object_storage` to `services` or enforce the TLS floor via service configuration.",
            ));
        }
    }

    if enforce_rcp {
        let rcp_catalog = &ctx.schemas.aws.rcp_supported_services;
        let mut prefixes: BTreeSet<String> = BTreeSet::new();
        if api {
            prefixes.extend(rcp_catalog.keys().cloned());
        }
        if object {
            if !rcp_catalog.contains_key("s3") {
                return err(diag(
                    DiagnosticCode::E_SCHEMA_DRIFT,
                    DiagnosticSeverity::Error,
                    policy,
                    None,
                    format!(
                        "policy `{}` require_tls_in_transit: `enforceRcp` needs S3 in the active SchemaPack's AWS RCP-supported services",
                        policy.id
                    ),
                    "Refresh the SchemaPack (`make schemas-live`) so `aws.rcpSupportedServices` lists `s3`.",
                ));
            }
            prefixes.insert("s3".to_owned());
        }
        if database {
            if rcp_catalog.contains_key("rds") {
                prefixes.insert("rds".to_owned());
            } else {
                warnings.push(diag(
                    DiagnosticCode::W_PARTIAL_ENFORCEMENT,
                    DiagnosticSeverity::Warning,
                    policy,
                    None,
                    format!(
                        "policy `{}` require_tls_in_transit: RDS is not an AWS RCP-supported service, so `enforceRcp` does not cover `database`",
                        policy.id
                    ),
                    "Rely on the SCP statement and RDS parameter groups (`rds.force_ssl`) for database TLS.",
                ));
            }
        }
        if api && rcp_catalog.is_empty() {
            return err(diag(
                DiagnosticCode::E_SCHEMA_DRIFT,
                DiagnosticSeverity::Error,
                policy,
                None,
                format!(
                    "policy `{}` require_tls_in_transit: `enforceRcp` with `api` needs AWS RCP-supported services, but the active SchemaPack lists none",
                    policy.id
                ),
                "Refresh the SchemaPack (`make schemas-live`) or disable `enforceRcp`.",
            ));
        }
        // Empty only for `database` alone, which already warned above; the SCP still applies.
        if !prefixes.is_empty() {
            out.rcp.push(raw(
                "RequireTlsInTransitRcp",
                rcp_deny(service_wildcards(&prefixes), secure_transport_false()),
            ));
        }
    }
    Ok(out)
}

fn lower_block_public_network(
    policy: &PolicyDefinition,
    targets: &[PublicNetworkTarget],
    warnings: &mut Vec<Diagnostic>,
) -> PolicyStatements {
    let mut actions: BTreeSet<&str> = BTreeSet::new();
    if targets.contains(&PublicNetworkTarget::InternetGateway) {
        actions.extend(["ec2:AttachInternetGateway", "ec2:CreateInternetGateway"]);
    }
    if targets.contains(&PublicNetworkTarget::ComputeVm) {
        actions.extend(["ec2:AllocateAddress", "ec2:AssociateAddress"]);
    }
    if actions.is_empty() {
        // `database` alone: no verified SCP condition key; the fail-closed guard reports it.
        return PolicyStatements::default();
    }
    if targets.contains(&PublicNetworkTarget::Database) {
        warnings.push(diag(
            DiagnosticCode::W_PARTIAL_ENFORCEMENT,
            DiagnosticSeverity::Warning,
            policy,
            None,
            format!(
                "policy `{}` block_public_network: AWS has no verified SCP condition key for RDS `PubliclyAccessible`; the `database` target is not enforced on AWS",
                policy.id
            ),
            "Remove `database` for AWS or add an `aws_scp` escape hatch.",
        ));
    }
    PolicyStatements {
        scp: vec![raw(
            "BlockPublicNetwork",
            deny(str_array(actions), false, Map::new()),
        )],
        rcp: Vec::new(),
    }
}

fn lower_restrict_static_credentials(
    block_root_usage: bool,
    block_long_lived_keys: bool,
) -> PolicyStatements {
    let mut out = PolicyStatements::default();
    if block_root_usage {
        out.scp.push(raw(
            "DenyRootUserUsage",
            deny(
                str_array(["*"]),
                false,
                condition(vec![(
                    "ArnLike",
                    KEY_PRINCIPAL_ARN.to_owned(),
                    text("arn:aws:iam::*:root"),
                )]),
            ),
        ));
    }
    if block_long_lived_keys {
        out.scp.push(raw(
            "DenyLongLivedAccessKeys",
            deny(str_array(["iam:CreateAccessKey"]), false, Map::new()),
        ));
    }
    out
}

fn lower_restrict_services(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    denied_services: &[String],
    allowed_services: &[String],
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut out = PolicyStatements::default();
    let modes = [
        (
            denied_services,
            false,
            "DenyRestrictedServices",
            "deniedServices",
        ),
        (
            allowed_services,
            true,
            "DenyNonAllowedServices",
            "allowedServices",
        ),
    ];
    for (entries, not_action, sid, field) in modes {
        if entries.is_empty() {
            continue;
        }
        let prefixes = resolve_aws_prefixes(ctx, policy, entries, field, false)?;
        out.scp.push(raw(
            sid,
            deny(service_wildcards(&prefixes), not_action, Map::new()),
        ));
    }
    if out.scp.is_empty() {
        return err(diag(
            DiagnosticCode::E_INVALID_SPEC,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` restrict_services sets neither `deniedServices` nor `allowedServices`",
                policy.id
            ),
            "Set exactly one of `deniedServices` / `allowedServices`.",
        ));
    }
    Ok(out)
}

/// The only STS action the data-perimeter RCP governs. `sts:*` would also deny the
/// unauthenticated federation calls (`sts:AssumeRoleWithSAML`, `sts:AssumeRoleWithWebIdentity`)
/// whose callers carry no `aws:PrincipalOrgID`, locking out IAM Identity Center, EKS IRSA and
/// OIDC CI roles.
const PERIMETER_STS_ACTION: &str = "sts:AssumeRole";

/// RCP actions for the data perimeter: `<prefix>:*` per service, except STS, which is narrowed
/// to [`PERIMETER_STS_ACTION`] (validated against the live RCP catalog; fails closed).
fn perimeter_actions(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    prefixes: &BTreeSet<String>,
) -> Result<Value, Box<Diagnostic>> {
    let mut actions: BTreeSet<String> = BTreeSet::new();
    for prefix in prefixes {
        if prefix == "sts" {
            if let Err(msg) = ctx.schemas.validate_aws_action(PERIMETER_STS_ACTION, true) {
                return err(diag(
                    DiagnosticCode::E_SCHEMA_DRIFT,
                    DiagnosticSeverity::Error,
                    policy,
                    None,
                    format!("policy `{}` enforce_data_perimeter: {msg}", policy.id),
                    "Refresh the SchemaPack (`make schemas-live`) so `aws.rcpSupportedServices.sts` lists `sts:AssumeRole`.",
                ));
            }
            actions.insert(PERIMETER_STS_ACTION.to_owned());
        } else {
            actions.insert(format!("{prefix}:*"));
        }
    }
    Ok(str_array(actions))
}

fn lower_enforce_data_perimeter(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    allowed_org_ids: &[String],
    services: &[String],
    require_secure_transport: bool,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    // The spec's own organization is always inside its perimeter: listing partner orgs in
    // `allowedOrgIds` must never lock the home org out of its own data.
    let org_ids: BTreeSet<String> = allowed_org_ids
        .iter()
        .map(|id| id.trim().to_owned())
        .chain(
            ctx.spec
                .org
                .aws_org_id
                .iter()
                .map(|id| id.trim().to_owned()),
        )
        .collect();
    if org_ids.is_empty() || org_ids.iter().any(|id| !id.starts_with("o-")) {
        return err(diag(
            DiagnosticCode::E_INVALID_SPEC,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` enforce_data_perimeter needs valid AWS Organization IDs (`o-...`) from `allowedOrgIds` or `org.awsOrgId`",
                policy.id
            ),
            "Set `allowedOrgIds` or pass `awsOrgId: \"o-...\"` to `defineOrg({ ... })`.",
        ));
    }

    let prefixes: BTreeSet<String> = if services.is_empty() {
        ctx.schemas
            .aws
            .rcp_supported_services
            .keys()
            .cloned()
            .collect()
    } else {
        resolve_aws_prefixes(ctx, policy, services, "services", true)?
    };
    if prefixes.is_empty() {
        return err(diag(
            DiagnosticCode::E_SCHEMA_DRIFT,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` enforce_data_perimeter: the active SchemaPack lists no AWS RCP-supported services",
                policy.id
            ),
            "Refresh the SchemaPack (`make schemas-live`) so `aws.rcpSupportedServices` is populated.",
        ));
    }
    let actions = perimeter_actions(ctx, policy, &prefixes)?;

    // Scalar for a single org, matching `block_public_storage`'s org-perimeter RCP.
    let org_value = match org_ids.iter().next() {
        Some(only) if org_ids.len() == 1 => text(only),
        _ => str_array(org_ids.iter().cloned()),
    };
    let mut out = PolicyStatements::default();
    out.rcp.push(raw(
        "EnforceDataPerimeterOrgIdentity",
        rcp_deny(
            actions.clone(),
            condition(vec![
                (
                    "BoolIfExists",
                    "aws:PrincipalIsAWSService".to_owned(),
                    text("false"),
                ),
                (
                    "StringNotEqualsIfExists",
                    "aws:PrincipalOrgID".to_owned(),
                    org_value,
                ),
            ]),
        ),
    ));
    if require_secure_transport {
        out.rcp.push(raw(
            "EnforceDataPerimeterSecureTransport",
            rcp_deny(actions, secure_transport_false()),
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// v0.7 preventive controls
// ---------------------------------------------------------------------------

/// Fail closed (`E_SCHEMA_DRIFT`) unless every action / condition key is in the live SCP catalog.
fn validate_scp_catalog(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    actions: &[&str],
    keys: &[&str],
) -> Result<(), Box<Diagnostic>> {
    for action in actions {
        if let Err(msg) = ctx.schemas.validate_aws_action(action, false) {
            return err(schema_drift(policy, msg));
        }
    }
    for key in keys {
        if let Err(msg) = ctx.schemas.validate_aws_condition_key(key, false) {
            return err(schema_drift(policy, msg));
        }
    }
    Ok(())
}

/// KMS key-destruction actions denied by `protect_kms_keys` (`kms:PutKeyPolicy` is opt-in).
const KMS_DESTRUCTION_ACTIONS: [&str; 4] = [
    "kms:DeleteImportedKeyMaterial",
    "kms:DisableKey",
    "kms:DisableKeyRotation",
    "kms:ScheduleKeyDeletion",
];
const KMS_PUT_KEY_POLICY: &str = "kms:PutKeyPolicy";

fn lower_protect_kms_keys(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    protect_key_policy: bool,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut actions: Vec<&str> = KMS_DESTRUCTION_ACTIONS.to_vec();
    if protect_key_policy {
        actions.push(KMS_PUT_KEY_POLICY);
    }
    validate_scp_catalog(ctx, policy, &actions, &[])?;
    Ok(PolicyStatements {
        scp: vec![raw(
            "DenyKmsKeyDestruction",
            deny(str_array(actions), false, Map::new()),
        )],
        rcp: Vec::new(),
    })
}

const KEY_IMDS_TOKENS: &str = "ec2:MetadataHttpTokens";
const KEY_IMDS_HOP_LIMIT: &str = "ec2:MetadataHttpPutResponseHopLimit";
/// Requested-value keys on `ec2:ModifyInstanceMetadata{Options,Defaults}` (SAR
/// `ec2:Attribute/${AttributeName}`); absent when the call leaves that attribute unchanged.
const KEY_ATTR_HTTP_TOKENS: &str = "ec2:Attribute/HttpTokens";
const KEY_ATTR_HOP_LIMIT: &str = "ec2:Attribute/HttpPutResponseHopLimit";
/// `ec2:MetadataHttp*` keys are only present on the instance resource of `ec2:RunInstances`.
const EC2_INSTANCE_RESOURCE: &str = "arn:aws:ec2:*:*:instance/*";
/// Post-launch IMDS weakening paths: per-instance options and account-level defaults.
const IMDS_MODIFY_ACTIONS: [&str; 2] = [
    "ec2:ModifyInstanceMetadataDefaults",
    "ec2:ModifyInstanceMetadataOptions",
];

fn lower_require_imdsv2(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    max_hop_limit: Option<u32>,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut keys = vec![KEY_IMDS_TOKENS, KEY_ATTR_HTTP_TOKENS];
    if max_hop_limit.is_some() {
        keys.push(KEY_IMDS_HOP_LIMIT);
        keys.push(KEY_ATTR_HOP_LIMIT);
    }
    let mut actions = vec!["ec2:RunInstances"];
    actions.extend(IMDS_MODIFY_ACTIONS);
    validate_scp_catalog(ctx, policy, &actions, &keys)?;
    let mut out = PolicyStatements::default();
    out.scp.push(raw(
        "DenyImdsV1RunInstances",
        deny_on_resources(
            str_array(["ec2:RunInstances"]),
            false,
            text(EC2_INSTANCE_RESOURCE),
            condition(vec![(
                "StringNotEquals",
                KEY_IMDS_TOKENS.to_owned(),
                text("required"),
            )]),
        ),
    ));
    // `Null: false` scopes the deny to calls that actually set HttpTokens, so unrelated
    // option changes and `optional -> required` remediation stay allowed.
    out.scp.push(raw(
        "DenyImdsV1ModifyOptions",
        deny(
            str_array(IMDS_MODIFY_ACTIONS),
            false,
            condition(vec![
                (
                    "StringNotEquals",
                    KEY_ATTR_HTTP_TOKENS.to_owned(),
                    text("required"),
                ),
                ("Null", KEY_ATTR_HTTP_TOKENS.to_owned(), text("false")),
            ]),
        ),
    ));
    if let Some(limit) = max_hop_limit {
        out.scp.push(raw(
            "DenyImdsHopLimitExceeded",
            deny_on_resources(
                str_array(["ec2:RunInstances"]),
                false,
                text(EC2_INSTANCE_RESOURCE),
                condition(vec![(
                    "NumericGreaterThan",
                    KEY_IMDS_HOP_LIMIT.to_owned(),
                    Value::String(limit.to_string()),
                )]),
            ),
        ));
        out.scp.push(raw(
            "DenyImdsHopLimitRaised",
            deny(
                str_array(IMDS_MODIFY_ACTIONS),
                false,
                condition(vec![
                    (
                        "NumericGreaterThan",
                        KEY_ATTR_HOP_LIMIT.to_owned(),
                        Value::String(limit.to_string()),
                    ),
                    ("Null", KEY_ATTR_HOP_LIMIT.to_owned(), text("false")),
                ]),
            ),
        ));
    }
    Ok(out)
}

/// Snapshot / EBS account-default weakening actions denied by `blockPublicSnapshots`.
const EBS_DEFAULT_WEAKENING_ACTIONS: [&str; 2] = [
    "ec2:DisableEbsEncryptionByDefault",
    "ec2:DisableSnapshotBlockPublicAccess",
];

/// `require_shielded_vm` has no AWS SCP equivalent; the capability matrix reports it as partial.
fn lower_harden_compute_runtime(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    block_default_vpc: bool,
    block_public_snapshots: bool,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    let mut out = PolicyStatements::default();
    if block_default_vpc {
        validate_scp_catalog(ctx, policy, &["ec2:CreateDefaultVpc"], &[])?;
        out.scp.push(raw(
            "DenyCreateDefaultVpc",
            deny(str_array(["ec2:CreateDefaultVpc"]), false, Map::new()),
        ));
    }
    if block_public_snapshots {
        validate_scp_catalog(ctx, policy, &EBS_DEFAULT_WEAKENING_ACTIONS, &[])?;
        out.scp.push(raw(
            "DenyDisableSnapshotAndEbsDefaults",
            deny(str_array(EBS_DEFAULT_WEAKENING_ACTIONS), false, Map::new()),
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Escape hatches
// ---------------------------------------------------------------------------

fn is_valid_sid(sid: &str) -> bool {
    !sid.is_empty() && sid.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn lower_escape_statements(
    policy: &PolicyDefinition,
    statements: &[Value],
    kind: &str,
) -> Result<Vec<RawStatement>, Box<Diagnostic>> {
    let mut out = Vec::with_capacity(statements.len());
    for (n, value) in statements.iter().enumerate() {
        let Some(obj) = value.as_object() else {
            return err(diag(
                DiagnosticCode::E_INVALID_SPEC,
                DiagnosticSeverity::Error,
                policy,
                None,
                format!(
                    "policy `{}` {kind} escape hatch statement #{} is not a JSON object",
                    policy.id,
                    n + 1
                ),
                "Each escape-hatch statement must be an IAM statement object.",
            ));
        };
        let mut body = obj.clone();
        let sid = match body.remove("Sid") {
            Some(Value::String(s)) if is_valid_sid(&s) => s,
            _ => format!("{}Stmt{}", pascal_case(&policy.id), n + 1),
        };
        match body.get("Effect").and_then(Value::as_str) {
            Some("Allow" | "Deny") => {}
            _ => {
                return err(diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    DiagnosticSeverity::Error,
                    policy,
                    None,
                    format!(
                        "policy `{}` {kind} escape hatch statement `{sid}` must declare `Effect` as \"Allow\" or \"Deny\"",
                        policy.id
                    ),
                    "Set `Effect` on every escape-hatch statement.",
                ));
            }
        }
        aws_scp::normalize_action_lists(&mut body);
        out.push(RawStatement { sid, body });
    }
    Ok(out)
}

/// Lower one policy's AWS statements (escape hatch overrides the portable intent).
fn lower_policy(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    warnings: &mut Vec<Diagnostic>,
) -> Result<PolicyStatements, Box<Diagnostic>> {
    if let Some(hatch) = policy.escape_hatches.get(&Cloud::Aws) {
        return match hatch {
            EscapeHatch::AwsScp { statements } => Ok(PolicyStatements {
                scp: lower_escape_statements(policy, statements, "aws_scp")?,
                rcp: Vec::new(),
            }),
            EscapeHatch::AwsRcp { statements } => Ok(PolicyStatements {
                scp: Vec::new(),
                rcp: lower_escape_statements(policy, statements, "aws_rcp")?,
            }),
            _ => err(diag(
                DiagnosticCode::E_INVALID_SPEC,
                DiagnosticSeverity::Error,
                policy,
                None,
                format!(
                    "policy `{}` binds a non-AWS escape hatch kind under the `aws` key",
                    policy.id
                ),
                "Use `aws_scp` or `aws_rcp` escape hatches for AWS.",
            )),
        };
    }

    let Some(intent) = &policy.intent else {
        return err(diag(
            DiagnosticCode::E_UNSUPPORTED_CONTROL,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` has neither an intent nor an AWS escape hatch",
                policy.id
            ),
            "Attach a portable control or an `aws_scp` / `aws_rcp` escape hatch.",
        ));
    };

    let lowered = match intent {
        ControlIntent::RestrictRegions {
            regions,
            exempt_global_services,
        } => lower_restrict_regions(ctx, policy, regions, *exempt_global_services)?,
        ControlIntent::BlockPublicStorage {
            storage_types,
            require_org_perimeter_rcp,
        } => lower_block_public_storage(
            ctx,
            policy,
            storage_types,
            *require_org_perimeter_rcp,
            warnings,
        )?,
        ControlIntent::RequireTagsOnCreate {
            required_tags,
            resource_types,
        } => lower_require_tags(policy, required_tags, resource_types)?,
        ControlIntent::RequireCmkEncryption {
            scopes,
            kms_key_pattern,
        } => lower_require_cmk(policy, scopes, kms_key_pattern.as_deref(), warnings),
        ControlIntent::ProtectAuditLogging { targets } => lower_protect_audit_logging(targets),
        ControlIntent::RequireTlsInTransit {
            services,
            min_tls_version,
            enforce_rcp,
        } => lower_require_tls(
            ctx,
            policy,
            services,
            min_tls_version.as_deref(),
            *enforce_rcp,
            warnings,
        )?,
        ControlIntent::BlockPublicNetwork { targets } => {
            lower_block_public_network(policy, targets, warnings)
        }
        // `block_storage_shared_keys` is Azure-only.
        ControlIntent::RestrictStaticCredentials {
            block_root_usage,
            block_long_lived_keys,
            ..
        } => lower_restrict_static_credentials(*block_root_usage, *block_long_lived_keys),
        ControlIntent::RestrictServices {
            denied_services,
            allowed_services,
        } => lower_restrict_services(ctx, policy, denied_services, allowed_services)?,
        // `allowed_domains` is GCP-only.
        ControlIntent::EnforceDataPerimeter {
            allowed_org_ids,
            services,
            require_secure_transport,
            ..
        } => lower_enforce_data_perimeter(
            ctx,
            policy,
            allowed_org_ids,
            services,
            *require_secure_transport,
        )?,
        ControlIntent::ProtectKmsKeys { protect_key_policy } => {
            lower_protect_kms_keys(ctx, policy, *protect_key_policy)?
        }
        ControlIntent::RequireImdsv2 { max_hop_limit } => {
            lower_require_imdsv2(ctx, policy, *max_hop_limit)?
        }
        // `require_shielded_vm` is GCP-only.
        ControlIntent::HardenComputeRuntime {
            block_default_vpc,
            block_public_snapshots,
            ..
        } => {
            lower_harden_compute_runtime(ctx, policy, *block_default_vpc, *block_public_snapshots)?
        }
    };

    // Fail closed (ADR 0004): an approved AWS item must never lower to nothing.
    if lowered.scp.is_empty() && lowered.rcp.is_empty() {
        return err(diag(
            DiagnosticCode::E_UNSUPPORTED_CONTROL,
            DiagnosticSeverity::Error,
            policy,
            None,
            format!(
                "policy `{}` ({}) lowers to no AWS statements for its configured parameters",
                policy.id,
                intent.slug()
            ),
            "Adjust the control parameters for AWS, add an `aws_scp` escape hatch, or remove `aws` from `.clouds(...)`.",
        ));
    }
    Ok(lowered)
}

// ---------------------------------------------------------------------------
// Waivers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Exclusions {
    principals: BTreeSet<String>,
    org_paths: BTreeSet<String>,
    accounts: BTreeSet<String>,
}

impl Exclusions {
    fn extend(&mut self, other: &Self) {
        self.principals.extend(other.principals.iter().cloned());
        self.org_paths.extend(other.org_paths.iter().cloned());
        self.accounts.extend(other.accounts.iter().cloned());
    }
}

#[derive(Clone, Debug)]
enum Matcher {
    Principal(String),
    OrgPaths(BTreeSet<String>),
    Accounts(BTreeSet<String>),
}

#[derive(Clone, Debug)]
struct WaiverEntry {
    waiver_id: String,
    sid_suffix: String,
    expires_at: String,
    matcher: Matcher,
}

#[derive(Clone, Debug, Default)]
struct WaiverPlan {
    entries: Vec<WaiverEntry>,
}

impl WaiverPlan {
    /// Exclusions contributed by every waiver except `skip_waiver_id`.
    fn exclusions_except(&self, skip_waiver_id: Option<&str>) -> Exclusions {
        let mut out = Exclusions::default();
        for e in &self.entries {
            if Some(e.waiver_id.as_str()) == skip_waiver_id {
                continue;
            }
            let mut one = Exclusions::default();
            match &e.matcher {
                Matcher::Principal(p) => {
                    one.principals.insert(p.clone());
                }
                Matcher::OrgPaths(paths) => one.org_paths.extend(paths.iter().cloned()),
                Matcher::Accounts(accts) => one.accounts.extend(accts.iter().cloned()),
            }
            out.extend(&one);
        }
        out
    }
}

fn is_ancestor_or_self(org: &OrgGraph, ancestor: &str, scope: &str) -> bool {
    let mut current = Some(scope);
    let mut budget = org.scopes.len() + 1;
    while let Some(name) = current {
        if name == ancestor {
            return true;
        }
        if budget == 0 {
            return false;
        }
        budget -= 1;
        current = org.scopes.get(name).and_then(|n| n.parent.as_deref());
    }
    false
}

fn org_path_segment(node: &ScopeNode) -> Option<&str> {
    let ids: Vec<&str> = node
        .targets
        .aws
        .iter()
        .filter(|t| t.kind != AwsTargetKind::Account)
        .map(|t| t.id.as_str())
        .collect();
    match ids.as_slice() {
        [] => None,
        [one] => Some(one),
        _ => Some("*"),
    }
}

/// `aws:PrincipalOrgPaths` pattern (`<org>/<root>/<ou>.../<target>/*`) for an OU/root target.
fn org_path(org: &OrgGraph, org_id: &str, scope: &str, target_id: &str) -> String {
    let mut chain: Vec<&str> = Vec::new();
    let mut current = org.scopes.get(scope).and_then(|n| n.parent.as_deref());
    let mut budget = org.scopes.len();
    while let Some(name) = current {
        if budget == 0 {
            break;
        }
        budget -= 1;
        let Some(node) = org.scopes.get(name) else {
            break;
        };
        if let Some(seg) = org_path_segment(node) {
            chain.push(seg);
        }
        current = node.parent.as_deref();
    }
    chain.reverse();
    let mut parts = vec![org_id];
    parts.extend(chain);
    parts.push(target_id);
    parts.push("*");
    parts.join("/")
}

fn waiver_plan(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    item_scope: &str,
    waivers: &[Waiver],
) -> Result<WaiverPlan, Box<Diagnostic>> {
    let org = &ctx.spec.org;
    let mut relevant: Vec<(&Waiver, Vec<Matcher>)> = Vec::new();

    for waiver in waivers {
        match (&waiver.scope, &waiver.principal) {
            (Some(_), Some(_)) => {
                return err(diag(
                    DiagnosticCode::E_UNSUPPORTED_CONTROL,
                    DiagnosticSeverity::Error,
                    policy,
                    waiver.scope.as_deref(),
                    format!(
                        "waiver `{}` on policy `{}` sets both `scope` and `principal`; AWS SCP lowering cannot express a scope-and-principal conjunction exemption",
                        waiver.id, policy.id
                    ),
                    "Split the waiver into a scope waiver or a principal waiver.",
                ));
            }
            (None, Some(principal)) => {
                relevant.push((waiver, vec![Matcher::Principal(principal.clone())]));
            }
            (Some(waived_scope), None) => {
                let related = is_ancestor_or_self(org, item_scope, waived_scope)
                    || is_ancestor_or_self(org, waived_scope, item_scope);
                let Some(node) = org.scopes.get(waived_scope) else {
                    continue;
                };
                if !related || node.targets.aws.is_empty() {
                    continue;
                }
                let Some(org_id) = org.aws_org_id.as_deref() else {
                    return err(diag(
                        DiagnosticCode::E_INVALID_SPEC,
                        DiagnosticSeverity::Error,
                        policy,
                        Some(waived_scope),
                        format!(
                            "waiver `{}` on policy `{}` is OU-scoped but `org.awsOrgId` is not set",
                            waiver.id, policy.id
                        ),
                        "Pass `awsOrgId: \"o-...\"` to `defineOrg({ ... })`.",
                    ));
                };
                let mut paths = BTreeSet::new();
                let mut accounts = BTreeSet::new();
                for target in &node.targets.aws {
                    if target.kind == AwsTargetKind::Account {
                        accounts.insert(target.id.clone());
                    } else {
                        paths.insert(org_path(org, org_id, waived_scope, &target.id));
                    }
                }
                let mut matchers = Vec::new();
                if !paths.is_empty() {
                    matchers.push(Matcher::OrgPaths(paths));
                }
                if !accounts.is_empty() {
                    matchers.push(Matcher::Accounts(accounts));
                }
                relevant.push((waiver, matchers));
            }
            (None, None) => {}
        }
    }

    let single = relevant.len() == 1;
    let mut plan = WaiverPlan::default();
    for (waiver, matchers) in relevant {
        let base = if single {
            "AfterWaiver".to_owned()
        } else {
            format!("AfterWaiver{}", pascal_case(&waiver.id))
        };
        let mixed = matchers.len() > 1;
        for matcher in matchers {
            let sid_suffix = match (&matcher, mixed) {
                (Matcher::Accounts(_), true) => format!("{base}Accounts"),
                _ => base.clone(),
            };
            plan.entries.push(WaiverEntry {
                waiver_id: waiver.id.clone(),
                sid_suffix,
                expires_at: waiver.expires_at.clone(),
                matcher,
            });
        }
    }
    Ok(plan)
}

/// `(policy_id, waiver_id)` -> reasons the waiver is not (fully) enforced on AWS.
type WaiverGaps = BTreeMap<(String, String), BTreeSet<String>>;

/// Record active waivers that AWS lowering cannot honour for one `(policy, scope)` item.
///
/// Scope-and-principal waivers are rejected by `waiver_plan`, so they are not reported here.
fn record_waiver_gaps(
    ctx: &LoweringContext<'_>,
    policy: &PolicyDefinition,
    item_scope: &str,
    waivers: &[Waiver],
    statements: &PolicyStatements,
    gaps: &mut WaiverGaps,
) {
    let org = &ctx.spec.org;
    let rcp_sids: Vec<&str> = statements.rcp.iter().map(|s| s.sid.as_str()).collect();
    for waiver in waivers {
        let reason = match (&waiver.scope, &waiver.principal) {
            (None, Some(_)) => {
                if rcp_sids.is_empty() {
                    continue;
                }
                format!(
                    "RCP statement(s) {} are not exempted (RCPs never receive SCP-style principal waivers)",
                    rcp_sids.join(", ")
                )
            }
            (Some(waived_scope), None) => {
                let related = is_ancestor_or_self(org, item_scope, waived_scope)
                    || is_ancestor_or_self(org, waived_scope, item_scope);
                if !related {
                    continue;
                }
                match org.scopes.get(waived_scope) {
                    Some(node) if node.targets.aws.is_empty() => format!(
                        "scope `{waived_scope}` binds no AWS targets, so there is nothing to exempt on AWS"
                    ),
                    Some(_) if !rcp_sids.is_empty() => format!(
                        "RCP statement(s) {} are not exempted (RCPs never receive SCP-style scope waivers)",
                        rcp_sids.join(", ")
                    ),
                    _ => continue,
                }
            }
            _ => continue,
        };
        gaps.entry((policy.id.clone(), waiver.id.clone()))
            .or_default()
            .insert(reason);
    }
}

fn waiver_gap_diagnostics(ctx: &LoweringContext<'_>, gaps: &WaiverGaps) -> Vec<Diagnostic> {
    let mut out = Vec::with_capacity(gaps.len());
    for ((policy_id, waiver_id), reasons) in gaps {
        let Some(policy) = ctx.spec.policies.iter().find(|p| &p.id == policy_id) else {
            continue;
        };
        let scope = policy
            .waivers
            .iter()
            .find(|w| &w.id == waiver_id)
            .and_then(|w| w.scope.as_deref());
        let reasons: Vec<&str> = reasons.iter().map(String::as_str).collect();
        out.push(diag(
            DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE,
            DiagnosticSeverity::Warning,
            policy,
            scope,
            format!(
                "waiver `{waiver_id}` on policy `{policy_id}` is not fully enforceable on AWS and stays fail-closed there: {}",
                reasons.join("; ")
            ),
            "Narrow the waiver to a scope with AWS targets, rely on the SCP exemption only, or exclude the waived resources with an `aws_rcp` escape hatch.",
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Break-glass role protection
// ---------------------------------------------------------------------------

/// IAM role mutations denied on break-glass roles to non-break-glass principals.
const PROTECT_ROLE_ACTIONS: [&str; 9] = [
    "iam:AttachRolePolicy",
    "iam:CreateRole",
    "iam:DeleteRole",
    "iam:DeleteRolePermissionsBoundary",
    "iam:DeleteRolePolicy",
    "iam:DetachRolePolicy",
    "iam:PutRolePermissionsBoundary",
    "iam:PutRolePolicy",
    "iam:UpdateAssumeRolePolicy",
];

const PROTECT_ROLE_SID: &str = "ProtectBreakGlassRoles";

/// Synthetic source ID for org-level statements that no single policy owns.
const ORG_BREAK_GLASS_SOURCE: &str = "org.breakGlass";

/// `ProtectBreakGlassRoles` (opt-in via `breakGlass.protectAwsRoleCreation`): only break-glass
/// principals may create or mutate roles matching the break-glass ARNs, so nobody can mint a
/// `role/OrgBreakGlass*` lookalike that would inherit every SCP exclusion.
fn protect_break_glass_statement(
    ctx: &LoweringContext<'_>,
    break_glass: &BTreeSet<String>,
) -> Result<Option<PackStatement>, Box<Diagnostic>> {
    if !ctx.spec.org.break_glass.protect_aws_role_creation || break_glass.is_empty() {
        return Ok(None);
    }
    for action in PROTECT_ROLE_ACTIONS {
        if let Err(msg) = ctx.schemas.validate_aws_action(action, false) {
            return Err(Box::new(Diagnostic {
                code: DiagnosticCode::E_SCHEMA_DRIFT,
                severity: DiagnosticSeverity::Error,
                policy_id: None,
                cloud: Some(Cloud::Aws),
                scope: None,
                source_span: None,
                message: format!("`breakGlass.protectAwsRoleCreation`: {msg}"),
                remediation: Some(
                    "Refresh the SchemaPack (`make schemas-live`) so the IAM catalog lists every role-mutation action."
                        .to_owned(),
                ),
            }));
        }
    }
    let body = deny_on_resources(
        str_array(PROTECT_ROLE_ACTIONS),
        false,
        str_array(break_glass.iter().cloned()),
        condition(vec![(
            "ArnNotLike",
            KEY_PRINCIPAL_ARN.to_owned(),
            str_array(break_glass.iter().cloned()),
        )]),
    );
    Ok(Some(PackStatement {
        sid: PROTECT_ROLE_SID.to_owned(),
        body,
        source_policy_ids: BTreeSet::from([ORG_BREAK_GLASS_SOURCE.to_owned()]),
    }))
}

/// AWS targets of the top-most compiled scopes (SCPs inherit down the OU tree).
fn top_most_targets(org: &OrgGraph, scopes: &BTreeSet<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for &scope in scopes {
        let shadowed = scopes
            .iter()
            .any(|&other| other != scope && is_ancestor_or_self(org, other, scope));
        if shadowed {
            continue;
        }
        if let Some(node) = org.scopes.get(scope) {
            out.extend(node.targets.aws.iter().map(|t| t.id.clone()));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Break-glass + waiver injection
// ---------------------------------------------------------------------------

fn operator_map<'a>(
    body: &'a mut Map<String, Value>,
    op: &str,
) -> Result<&'a mut Map<String, Value>, String> {
    let cond = body
        .entry("Condition".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(cond) = cond else {
        return Err("`Condition` is not a JSON object".to_owned());
    };
    let op_map = cond
        .entry(op.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    match op_map {
        Value::Object(m) => Ok(m),
        _ => Err(format!("`Condition.{op}` is not a JSON object")),
    }
}

/// Union `values` into `Condition.<op>.<key>` (negated operators: more values = more exclusions).
fn add_union(
    body: &mut Map<String, Value>,
    op: &str,
    key: &str,
    values: &BTreeSet<String>,
) -> Result<(), String> {
    if values.is_empty() {
        return Ok(());
    }
    let op_map = operator_map(body, op)?;
    let mut merged: BTreeSet<String> = match op_map.get(key) {
        None => BTreeSet::new(),
        Some(Value::String(s)) => BTreeSet::from([s.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<BTreeSet<String>>>()
            .ok_or_else(|| format!("`Condition.{op}.{key}` contains non-string values"))?,
        Some(_) => {
            return Err(format!(
                "`Condition.{op}.{key}` is not a string or string array"
            ));
        }
    };
    merged.extend(values.iter().cloned());
    op_map.insert(key.to_owned(), str_array(merged));
    Ok(())
}

/// Set `Condition.<op>.<key>` for a positive match; refuses to widen an existing constraint.
fn add_exclusive(
    body: &mut Map<String, Value>,
    op: &str,
    key: &str,
    value: Value,
) -> Result<(), String> {
    let op_map = operator_map(body, op)?;
    if op_map.contains_key(key) {
        return Err(format!(
            "statement already constrains `Condition.{op}.{key}`, so the waiver expiry statement cannot be expressed"
        ));
    }
    op_map.insert(key.to_owned(), value);
    Ok(())
}

fn apply_exclusions(
    body: &mut Map<String, Value>,
    break_glass: &BTreeSet<String>,
    excl: &Exclusions,
) -> Result<(), String> {
    let mut principals = break_glass.clone();
    principals.extend(excl.principals.iter().cloned());
    add_union(body, "ArnNotLike", KEY_PRINCIPAL_ARN, &principals)?;
    add_union(body, "StringNotLike", KEY_ORG_PATHS, &excl.org_paths)?;
    add_union(body, "StringNotEquals", KEY_ACCOUNT, &excl.accounts)?;
    Ok(())
}

/// Expand one SCP statement into its guarded main statement plus `*AfterWaiver` statements.
fn guard_scp_statement(
    stmt: &RawStatement,
    break_glass: &BTreeSet<String>,
    plan: &WaiverPlan,
) -> Result<Vec<RawStatement>, String> {
    if stmt.body.get("Effect").and_then(Value::as_str) != Some("Deny") {
        return Ok(vec![stmt.clone()]);
    }
    let mut out = Vec::with_capacity(1 + plan.entries.len());

    let mut main = stmt.body.clone();
    apply_exclusions(&mut main, break_glass, &plan.exclusions_except(None))?;
    out.push(raw(&stmt.sid, main));

    for entry in &plan.entries {
        let mut after = stmt.body.clone();
        apply_exclusions(
            &mut after,
            break_glass,
            &plan.exclusions_except(Some(&entry.waiver_id)),
        )?;
        match &entry.matcher {
            Matcher::Principal(p) => {
                add_exclusive(
                    &mut after,
                    "ArnLike",
                    KEY_PRINCIPAL_ARN,
                    str_array([p.clone()]),
                )?;
            }
            Matcher::OrgPaths(paths) => {
                add_exclusive(
                    &mut after,
                    "StringLike",
                    KEY_ORG_PATHS,
                    str_array(paths.iter().cloned()),
                )?;
            }
            Matcher::Accounts(accts) => {
                add_exclusive(
                    &mut after,
                    "StringEquals",
                    KEY_ACCOUNT,
                    str_array(accts.iter().cloned()),
                )?;
            }
        }
        add_exclusive(
            &mut after,
            "DateGreaterThan",
            KEY_CURRENT_TIME,
            text(&entry.expires_at),
        )?;
        out.push(raw(&format!("{}{}", stmt.sid, entry.sid_suffix), after));
    }
    Ok(out)
}

/// Programmer invariant: a `Deny` SCP statement must exclude every break-glass principal.
fn excludes_break_glass(stmt: &Value, break_glass: &BTreeSet<String>) -> bool {
    if stmt.get("Effect").and_then(Value::as_str) != Some("Deny") {
        return true;
    }
    let excluded: BTreeSet<&str> = match stmt
        .get("Condition")
        .and_then(|c| c.get("ArnNotLike"))
        .and_then(|m| m.get(KEY_PRINCIPAL_ARN))
    {
        Some(Value::String(s)) => BTreeSet::from([s.as_str()]),
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => BTreeSet::new(),
    };
    break_glass
        .iter()
        .all(|arn| excluded.contains(arn.as_str()))
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn to_pack(stmts: &[RawStatement], policy_id: &str) -> Vec<PackStatement> {
    stmts
        .iter()
        .map(|s| PackStatement {
            sid: s.sid.clone(),
            body: s.body.clone(),
            source_policy_ids: BTreeSet::from([policy_id.to_owned()]),
        })
        .collect()
}

fn attribution_for(
    items: &[&LoweringItem],
    org: &OrgGraph,
    scp: &PackOutput,
    rcp: &PackOutput,
) -> ArtifactAttribution {
    let mut attribution = ArtifactAttribution::new();
    for item in items {
        let targets: BTreeSet<&str> = org
            .scopes
            .get(&item.scope)
            .map(|n| n.targets.aws.iter().map(|t| t.id.as_str()).collect())
            .unwrap_or_default();
        let owned = |out: &PackOutput| -> Vec<(String, String)> {
            out.docs
                .iter()
                .filter(|d| {
                    targets.contains(d.target_id.as_str())
                        && d.doc.source_policy_ids.contains(&item.policy_id)
                })
                .map(|d| (d.doc.logical_id.clone(), d.attachment.logical_id.clone()))
                .collect()
        };
        let scp_ids = owned(scp);
        let rcp_ids = owned(rcp);
        let mut ids: Vec<String> = Vec::new();
        ids.extend(scp_ids.iter().map(|(doc, _)| doc.clone()));
        ids.extend(rcp_ids.iter().map(|(doc, _)| doc.clone()));
        ids.extend(scp_ids.iter().map(|(_, att)| att.clone()));
        ids.extend(rcp_ids.iter().map(|(_, att)| att.clone()));
        attribution.insert((item.policy_id.clone(), item.scope.clone()), ids);
    }
    attribution
}

/// Lower approved AWS items into packed SCPs/RCPs + updated lockfile slots (sticky FFD packing).
pub fn lower_aws(
    ctx: &LoweringContext<'_>,
    items: &[&LoweringItem],
) -> (CloudLoweringResult<AwsBundle>, Lockfile) {
    lower_aws_with(ctx, items, false)
}

/// [`lower_aws`] with `balance` selecting balanced SCP/RCP packing (`--balance`).
pub fn lower_aws_with(
    ctx: &LoweringContext<'_>,
    items: &[&LoweringItem],
    balance: bool,
) -> (CloudLoweringResult<AwsBundle>, Lockfile) {
    let mut result = CloudLoweringResult::<AwsBundle>::default();
    if items.is_empty() {
        return (result, ctx.lockfile.clone());
    }

    let org = &ctx.spec.org;
    let break_glass: BTreeSet<String> =
        org.break_glass.aws_principal_arns.iter().cloned().collect();
    let mut lowered: BTreeMap<&str, Option<PolicyStatements>> = BTreeMap::new();
    let mut scp_targets: BTreeMap<String, Vec<PackStatement>> = BTreeMap::new();
    let mut rcp_targets: BTreeMap<String, Vec<PackStatement>> = BTreeMap::new();
    let mut waiver_gaps = WaiverGaps::new();
    let mut compiled_scopes: BTreeSet<&str> = BTreeSet::new();

    for item in items {
        assert!(
            item.cloud == Cloud::Aws,
            "AWS backend only receives AWS lowering items"
        );
        let policy = ctx.spec.policies.iter().find(|p| p.id == item.policy_id);
        assert!(
            policy.is_some(),
            "every lowering item references a policy in the spec"
        );
        let Some(policy) = policy else { continue };

        let statements = lowered
            .entry(policy.id.as_str())
            .or_insert_with(
                || match lower_policy(ctx, policy, &mut result.diagnostics) {
                    Ok(s) => Some(s),
                    Err(d) => {
                        result.diagnostics.push(*d);
                        None
                    }
                },
            )
            .clone();
        let Some(statements) = statements else {
            continue;
        };

        let waivers = ctx
            .active_waivers
            .get(&policy.id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        record_waiver_gaps(
            ctx,
            policy,
            &item.scope,
            waivers,
            &statements,
            &mut waiver_gaps,
        );
        let plan = match waiver_plan(ctx, policy, &item.scope, waivers) {
            Ok(plan) => plan,
            Err(d) => {
                result.diagnostics.push(*d);
                continue;
            }
        };

        let mut guarded: Vec<RawStatement> = Vec::new();
        for stmt in &statements.scp {
            match guard_scp_statement(stmt, &break_glass, &plan) {
                Ok(expanded) => guarded.extend(expanded),
                Err(msg) => result.diagnostics.push(diag(
                    DiagnosticCode::E_INVALID_SPEC,
                    DiagnosticSeverity::Error,
                    policy,
                    Some(&item.scope),
                    format!("policy `{}` SCP statement `{}`: {msg}", policy.id, stmt.sid),
                    "Simplify the escape-hatch `Condition` block so break-glass and waiver conditions can be injected.",
                )),
            }
        }

        let scp_pack = to_pack(&guarded, &policy.id);
        let rcp_pack = to_pack(&statements.rcp, &policy.id);
        if let Some(node) = org.scopes.get(&item.scope) {
            if !node.targets.aws.is_empty() {
                compiled_scopes.insert(item.scope.as_str());
            }
            for target in &node.targets.aws {
                scp_targets
                    .entry(target.id.clone())
                    .or_default()
                    .extend(scp_pack.iter().cloned());
                if !rcp_pack.is_empty() {
                    rcp_targets
                        .entry(target.id.clone())
                        .or_default()
                        .extend(rcp_pack.iter().cloned());
                }
            }
        }
    }

    result
        .diagnostics
        .extend(waiver_gap_diagnostics(ctx, &waiver_gaps));

    match protect_break_glass_statement(ctx, &break_glass) {
        Ok(Some(protect)) => {
            for target in top_most_targets(org, &compiled_scopes) {
                scp_targets.entry(target).or_default().push(protect.clone());
            }
        }
        Ok(None) => {}
        Err(d) => result.diagnostics.push(*d),
    }

    if result.diagnostics.iter().any(Diagnostic::is_error) {
        return (result, ctx.lockfile.clone());
    }

    for stmts in scp_targets.values() {
        for s in stmts {
            assert!(
                excludes_break_glass(&Value::Object(s.body.clone()), &break_glass),
                "every AWS deny SCP statement excludes break-glass principals"
            );
        }
    }

    let quotas = &ctx.schemas.aws.quotas;
    let scp_out = aws_scp::pack_aws_policies(&PackRequest {
        policy_type: AwsPolicyType::ServiceControlPolicy,
        targets: &scp_targets,
        locks: &ctx.lockfile.aws_scp_slots,
        repack: ctx.repack,
        balance,
        max_bytes: quotas.scp_max_bytes,
        max_slots: ctx.max_scps_per_target,
    });
    let rcp_out = aws_scp::pack_aws_policies(&PackRequest {
        policy_type: AwsPolicyType::ResourceControlPolicy,
        targets: &rcp_targets,
        locks: &ctx.lockfile.aws_rcp_slots,
        repack: ctx.repack,
        balance,
        max_bytes: quotas.rcp_max_bytes,
        max_slots: ctx.max_scps_per_target,
    });

    result
        .diagnostics
        .extend(scp_out.diagnostics.iter().cloned());
    result
        .diagnostics
        .extend(rcp_out.diagnostics.iter().cloned());
    if result.diagnostics.iter().any(Diagnostic::is_error) {
        return (result, ctx.lockfile.clone());
    }

    // Post-condition on the final packed documents (not just the pre-pack statements).
    for packed in &scp_out.docs {
        let parsed: Value = serde_json::from_str(&packed.doc.document_json).unwrap_or(Value::Null);
        let stmts = parsed.get("Statement").and_then(Value::as_array);
        assert!(
            stmts.is_some(),
            "packed AWS SCP documents are valid IAM JSON"
        );
        for stmt in stmts.into_iter().flatten() {
            assert!(
                excludes_break_glass(stmt, &break_glass),
                "every AWS deny SCP statement excludes break-glass principals"
            );
        }
    }

    result.attribution = attribution_for(items, org, &scp_out, &rcp_out);
    result.bundle = AwsBundle {
        scps: scp_out.docs.iter().map(|d| d.doc.clone()).collect(),
        rcps: rcp_out.docs.iter().map(|d| d.doc.clone()).collect(),
        attachments: scp_out
            .docs
            .iter()
            .chain(rcp_out.docs.iter())
            .map(|d| d.attachment.clone())
            .collect(),
    };

    let lockfile = Lockfile {
        schema_version: LOCKFILE_VERSION.to_owned(),
        aws_scp_slots: scp_out.slots,
        aws_rcp_slots: rcp_out.slots,
    };
    (result, lockfile)
}

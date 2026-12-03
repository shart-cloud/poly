//! AWS SCP/RCP lowering backend (ticket `08-aws-lowering-and-packer`).
//!
//! Lowers approved AWS `LoweringItem`s (Golden 5 `ControlIntent`s and `aws_scp` / `aws_rcp`
//! escape hatches) into IAM statements, injects break-glass anti-lockout exclusions and
//! active waivers onto every SCP `Deny`, then hands each target's statements to the sticky
//! packer (`packing::aws_scp`).

use std::collections::{BTreeMap, BTreeSet};

use polyscript_ir::{
    AuditTarget, AwsBundle, AwsPolicyType, AwsTargetKind, Cloud, ControlIntent, Diagnostic,
    DiagnosticCode, DiagnosticSeverity, EncryptionScope, EscapeHatch, LOCKFILE_VERSION, Lockfile,
    OrgGraph, PolicyDefinition, ScopeNode, StorageType, TagConstraint, Waiver,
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
    let mut body = Map::new();
    body.insert("Effect".to_owned(), text("Deny"));
    body.insert(
        if not_action { "NotAction" } else { "Action" }.to_owned(),
        actions,
    );
    body.insert("Resource".to_owned(), text("*"));
    if !cond.is_empty() {
        body.insert("Condition".to_owned(), Value::Object(cond));
    }
    body
}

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
        out.scp.push(raw(
            &format!("RequireTag{}OnCreate", pascal_case(tag)),
            deny(str_array(actions.iter().copied()), false, cond),
        ));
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
        out.scp.push(raw(
            "RequireEbsEncryption",
            deny(
                str_array(["ec2:CreateVolume", "ec2:RunInstances"]),
                false,
                condition(vec![(
                    "BoolIfExists",
                    "ec2:Encrypted".to_owned(),
                    text("false"),
                )]),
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
        // v0.2 Wave 2A placeholders: Wave 2B implements AWS lowering. Until then these lower
        // to no statements and hit the fail-closed `E_UNSUPPORTED_CONTROL` guard below.
        ControlIntent::RequireTlsInTransit { .. }
        | ControlIntent::BlockPublicNetwork { .. }
        | ControlIntent::RestrictStaticCredentials { .. }
        | ControlIntent::RestrictServices { .. }
        | ControlIntent::EnforceDataPerimeter { .. } => PolicyStatements::default(),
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

/// Lower approved AWS items into packed SCPs/RCPs + updated lockfile slots.
pub fn lower_aws(
    ctx: &LoweringContext<'_>,
    items: &[&LoweringItem],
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
        max_bytes: quotas.scp_max_bytes,
        max_slots: ctx.max_scps_per_target,
    });
    let rcp_out = aws_scp::pack_aws_policies(&PackRequest {
        policy_type: AwsPolicyType::ResourceControlPolicy,
        targets: &rcp_targets,
        locks: &ctx.lockfile.aws_rcp_slots,
        repack: ctx.repack,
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

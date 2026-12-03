//! Day-2 governance health checks: waiver expiry forecast & SCP budget headroom (`poly check`, ticket `v0.3-02`).
//!
//! Pure and deterministic: inspects a `PolicySpec`, an optional compiled `PolicyBundle`, the
//! active `SchemaPack` quotas, and an injected `now_utc`. Zero IO, zero wall-clock access.

use std::fmt::Write as _;

use poly_ir::{
    AwsPolicyDoc, AwsPolicyType, Cloud, Diagnostic, DiagnosticCode, DiagnosticSeverity,
    PolicyBundle, PolicySpec, SchemaPack,
};
use serde::{Deserialize, Serialize};

use crate::time::UtcTimestamp;

const SECONDS_PER_DAY: i64 = 86_400;

/// Thresholds for `check_spec_and_bundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckOptions {
    /// Warn when an active waiver expires within this many days of `now_utc`.
    pub warn_expiring_days: u32,
    /// Warn when an AWS SCP/RCP uses at least this percentage of its byte budget.
    pub warn_budget_pct: u8,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            warn_expiring_days: 30,
            warn_budget_pct: 85,
        }
    }
}

/// Health classification of one waiver relative to `now_utc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverHealth {
    /// `expires_at <= now_utc`: compilation fails with `E_WAIVER_EXPIRED`.
    Expired,
    /// Active, but expires within `warn_expiring_days`.
    ExpiringSoon,
    /// Active and outside the forecast window.
    Healthy,
}

impl WaiverHealth {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::ExpiringSoon => "expiring_soon",
            Self::Healthy => "healthy",
        }
    }
}

/// Forecast row for one waiver declared in the spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaiverStatus {
    pub waiver_id: String,
    pub policy_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub owner: String,
    pub expires_at: String,
    /// Whole days until expiry (floored); negative once expired.
    pub days_remaining: i64,
    pub status: WaiverHealth,
}

/// Health classification of one AWS SCP/RCP relative to its byte budget.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetHealth {
    /// `byte_len > max_bytes`.
    Exceeded,
    /// `utilization_pct >= warn_budget_pct`.
    High,
    /// Below the warning threshold.
    Healthy,
}

impl BudgetHealth {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exceeded => "exceeded",
            Self::High => "high",
            Self::Healthy => "healthy",
        }
    }
}

/// Byte-budget headroom for one compiled AWS SCP or RCP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwsBudgetStatus {
    pub logical_id: String,
    pub policy_type: AwsPolicyType,
    pub byte_len: usize,
    pub max_bytes: usize,
    pub remaining_bytes: usize,
    /// `floor(byte_len * 100 / max_bytes)`.
    pub utilization_pct: u64,
    pub status: BudgetHealth,
}

/// Result of a Day-2 governance health check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckReport {
    pub now_utc: String,
    pub warn_expiring_days: u32,
    pub warn_budget_pct: u8,
    /// Every parseable waiver, soonest expiry first.
    pub waivers: Vec<WaiverStatus>,
    /// Every AWS SCP/RCP in the bundle, highest utilization first.
    pub aws_budgets: Vec<AwsBudgetStatus>,
    pub diagnostics: Vec<Diagnostic>,
    pub has_warnings: bool,
    pub has_errors: bool,
}

/// Run all Day-2 health checks against `spec`, the optional compiled `bundle`, and `now_utc`.
pub fn check_spec_and_bundle(
    spec: &PolicySpec,
    bundle: Option<&PolicyBundle>,
    schemas: &SchemaPack,
    now_utc: &str,
    opts: &CheckOptions,
) -> CheckReport {
    let mut diagnostics = Vec::new();
    let mut waivers = Vec::new();

    match UtcTimestamp::parse_rfc3339_utc(now_utc) {
        Ok(now) => {
            let now_secs = epoch_seconds(now);
            waivers = forecast_waivers(spec, now_secs, opts, &mut diagnostics);
        }
        Err(err) => diagnostics.push(Diagnostic {
            code: DiagnosticCode::E_INVALID_SPEC,
            severity: DiagnosticSeverity::Error,
            policy_id: None,
            cloud: None,
            scope: None,
            source_span: None,
            message: format!("invalid `now_utc` for health check: {err}"),
            remediation: Some("Pass an RFC 3339 UTC timestamp ending in `Z`.".to_owned()),
        }),
    }

    let aws_budgets = bundle.map_or_else(Vec::new, |b| {
        check_aws_budgets(b, schemas, opts, &mut diagnostics)
    });

    let has_warnings = diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Warning);
    let has_errors = diagnostics.iter().any(Diagnostic::is_error);

    CheckReport {
        now_utc: now_utc.to_owned(),
        warn_expiring_days: opts.warn_expiring_days,
        warn_budget_pct: opts.warn_budget_pct,
        waivers,
        aws_budgets,
        diagnostics,
        has_warnings,
        has_errors,
    }
}

/// Seconds since the Unix epoch for a validated UTC calendar timestamp (proleptic Gregorian).
fn epoch_seconds(ts: UtcTimestamp) -> i64 {
    // Howard Hinnant's `days_from_civil`.
    let month = i64::from(ts.month);
    let year = i64::from(ts.year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(ts.day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * SECONDS_PER_DAY
        + i64::from(ts.hour) * 3_600
        + i64::from(ts.minute) * 60
        + i64::from(ts.second)
}

fn forecast_waivers(
    spec: &PolicySpec,
    now_secs: i64,
    opts: &CheckOptions,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<WaiverStatus> {
    let window_secs = i64::from(opts.warn_expiring_days) * SECONDS_PER_DAY;
    // (expiry epoch seconds, row, diagnostic) so the table and diagnostics share one order.
    let mut rows: Vec<(i64, WaiverStatus, Option<Diagnostic>)> = Vec::new();

    for pol in &spec.policies {
        for waiver in &pol.waivers {
            let expires = match UtcTimestamp::parse_rfc3339_utc(&waiver.expires_at) {
                Ok(ts) => epoch_seconds(ts),
                Err(err) => {
                    diagnostics.push(Diagnostic {
                        code: DiagnosticCode::E_INVALID_SPEC,
                        severity: DiagnosticSeverity::Error,
                        policy_id: Some(pol.id.clone()),
                        cloud: None,
                        scope: waiver.scope.clone(),
                        source_span: pol.source_span.clone(),
                        message: format!(
                            "waiver `{}` has an invalid `expiresAt`: {err}",
                            waiver.id
                        ),
                        remediation: Some(
                            "Set `expiresAt` to an RFC 3339 UTC timestamp ending in `Z`."
                                .to_owned(),
                        ),
                    });
                    continue;
                }
            };
            let remaining_secs = expires - now_secs;
            let days_remaining = remaining_secs.div_euclid(SECONDS_PER_DAY);
            let status = if remaining_secs <= 0 {
                WaiverHealth::Expired
            } else if remaining_secs <= window_secs {
                WaiverHealth::ExpiringSoon
            } else {
                WaiverHealth::Healthy
            };
            let scope_note = waiver
                .scope
                .as_ref()
                .map_or_else(String::new, |s| format!(" (scope `{s}`)"));
            let diag = match status {
                WaiverHealth::Healthy => None,
                WaiverHealth::ExpiringSoon => Some(Diagnostic {
                    code: DiagnosticCode::W_WAIVER_EXPIRING_SOON,
                    severity: DiagnosticSeverity::Warning,
                    policy_id: Some(pol.id.clone()),
                    cloud: None,
                    scope: waiver.scope.clone(),
                    source_span: pol.source_span.clone(),
                    message: format!(
                        "waiver `{}` on policy `{}`{scope_note} expires in {days_remaining} day(s) \
                         at `{}` (owner: {})",
                        waiver.id, pol.id, waiver.expires_at, waiver.owner
                    ),
                    remediation: Some(format!(
                        "Renew or retire waiver `{}` before `{}` to avoid a hard \
                         `E_WAIVER_EXPIRED` compilation failure.",
                        waiver.id, waiver.expires_at
                    )),
                }),
                WaiverHealth::Expired => Some(Diagnostic {
                    code: DiagnosticCode::E_WAIVER_EXPIRED,
                    severity: DiagnosticSeverity::Error,
                    policy_id: Some(pol.id.clone()),
                    cloud: None,
                    scope: waiver.scope.clone(),
                    source_span: pol.source_span.clone(),
                    message: format!(
                        "waiver `{}` on policy `{}`{scope_note} expired at `{}` (owner: {})",
                        waiver.id, pol.id, waiver.expires_at, waiver.owner
                    ),
                    remediation: Some(
                        "Remove the expired waiver or renew `expiresAt` after security review."
                            .to_owned(),
                    ),
                }),
            };
            rows.push((
                expires,
                WaiverStatus {
                    waiver_id: waiver.id.clone(),
                    policy_id: pol.id.clone(),
                    scope: waiver.scope.clone(),
                    owner: waiver.owner.clone(),
                    expires_at: waiver.expires_at.clone(),
                    days_remaining,
                    status,
                },
                diag,
            ));
        }
    }

    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.policy_id.cmp(&b.1.policy_id))
            .then_with(|| a.1.waiver_id.cmp(&b.1.waiver_id))
    });

    rows.into_iter()
        .map(|(_, row, diag)| {
            diagnostics.extend(diag);
            row
        })
        .collect()
}

fn check_aws_budgets(
    bundle: &PolicyBundle,
    schemas: &SchemaPack,
    opts: &CheckOptions,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<AwsBudgetStatus> {
    let quotas = &schemas.aws.quotas;
    let mut rows: Vec<(AwsBudgetStatus, &AwsPolicyDoc)> = bundle
        .aws
        .scps
        .iter()
        .map(|d| (budget_status(d, quotas.scp_max_bytes, opts), d))
        .chain(
            bundle
                .aws
                .rcps
                .iter()
                .map(|d| (budget_status(d, quotas.rcp_max_bytes, opts), d)),
        )
        .collect();

    rows.sort_by(|a, b| {
        b.0.utilization_pct
            .cmp(&a.0.utilization_pct)
            .then_with(|| b.0.byte_len.cmp(&a.0.byte_len))
            .then_with(|| a.0.logical_id.cmp(&b.0.logical_id))
    });

    rows.into_iter()
        .map(|(row, doc)| {
            if let Some(diag) = budget_diagnostic(&row, doc) {
                diagnostics.push(diag);
            }
            row
        })
        .collect()
}

fn budget_status(doc: &AwsPolicyDoc, max_bytes: usize, opts: &CheckOptions) -> AwsBudgetStatus {
    let byte_len = doc.byte_len as u64;
    let max = max_bytes as u64;
    // A zero budget means any non-empty document is fully utilized.
    let utilization_pct = (byte_len * 100)
        .checked_div(max)
        .unwrap_or(if byte_len == 0 { 0 } else { 100 });
    let status = if doc.byte_len > max_bytes {
        BudgetHealth::Exceeded
    } else if utilization_pct >= u64::from(opts.warn_budget_pct) {
        BudgetHealth::High
    } else {
        BudgetHealth::Healthy
    };
    AwsBudgetStatus {
        logical_id: doc.logical_id.clone(),
        policy_type: doc.policy_type,
        byte_len: doc.byte_len,
        max_bytes,
        remaining_bytes: max_bytes.saturating_sub(doc.byte_len),
        utilization_pct,
        status,
    }
}

fn policy_type_label(t: AwsPolicyType) -> &'static str {
    match t {
        AwsPolicyType::ServiceControlPolicy => "SCP",
        AwsPolicyType::ResourceControlPolicy => "RCP",
    }
}

fn budget_diagnostic(row: &AwsBudgetStatus, doc: &AwsPolicyDoc) -> Option<Diagnostic> {
    let kind = policy_type_label(row.policy_type);
    let policy_id = match doc.source_policy_ids.as_slice() {
        [only] => Some(only.clone()),
        _ => None,
    };
    let sources = doc.source_policy_ids.join(", ");
    match row.status {
        BudgetHealth::Healthy => None,
        BudgetHealth::High => Some(Diagnostic {
            code: DiagnosticCode::W_SCP_BUDGET_HIGH,
            severity: DiagnosticSeverity::Warning,
            policy_id,
            cloud: Some(Cloud::Aws),
            scope: None,
            source_span: None,
            message: format!(
                "AWS {kind} slot `{}` uses {} / {} bytes ({}%), {} bytes remaining \
                 (source policies: {sources})",
                row.logical_id,
                row.byte_len,
                row.max_bytes,
                row.utilization_pct,
                row.remaining_bytes
            ),
            remediation: Some(format!(
                "Consider splitting policies across slots (`--repack`) or consolidating \
                 statements before hitting the {}-byte AWS limit.",
                group_thousands(row.max_bytes)
            )),
        }),
        BudgetHealth::Exceeded => Some(Diagnostic {
            code: DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED,
            severity: DiagnosticSeverity::Error,
            policy_id,
            cloud: Some(Cloud::Aws),
            scope: None,
            source_span: None,
            message: format!(
                "AWS {kind} slot `{}` is {} bytes, exceeding the {}-byte limit (source policies: \
                 {sources})",
                row.logical_id,
                row.byte_len,
                group_thousands(row.max_bytes)
            ),
            remediation: Some(
                "Recompile with `--repack` or split the source policies across more slots."
                    .to_owned(),
            ),
        }),
    }
}

/// `5120` -> `"5,120"`.
fn group_thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn severity_label(s: DiagnosticSeverity) -> &'static str {
    match s {
        DiagnosticSeverity::Error => "error",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Info => "info",
    }
}

fn code_label(code: DiagnosticCode) -> String {
    format!("{code:?}")
}

fn summary_line(report: &CheckReport) -> String {
    let errors = report.diagnostics.iter().filter(|d| d.is_error()).count();
    let warnings = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Warning)
        .count();
    let verdict = if report.has_errors {
        "FAIL"
    } else if report.has_warnings {
        "WARN"
    } else {
        "OK"
    };
    format!("{verdict}: {errors} error(s), {warnings} warning(s)")
}

/// Render a plain-text report for terminals and CI logs.
pub fn format_check_text(report: &CheckReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "poly check @ {}", report.now_utc);
    let _ = writeln!(
        out,
        "thresholds: waivers expiring within {} day(s), AWS budget >= {}%",
        report.warn_expiring_days, report.warn_budget_pct
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "Waivers ({}):", report.waivers.len());
    if report.waivers.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for w in &report.waivers {
        let _ = writeln!(
            out,
            "  [{}] {} (policy {}, scope {}) expires {} ({} day(s)), owner {}",
            w.status.as_str(),
            w.waiver_id,
            w.policy_id,
            w.scope.as_deref().unwrap_or("-"),
            w.expires_at,
            w.days_remaining,
            w.owner
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "AWS SCP/RCP budgets ({}):", report.aws_budgets.len());
    if report.aws_budgets.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for b in &report.aws_budgets {
        let _ = writeln!(
            out,
            "  [{}] {} {} {}/{} bytes ({}%), {} bytes remaining",
            b.status.as_str(),
            policy_type_label(b.policy_type),
            b.logical_id,
            b.byte_len,
            b.max_bytes,
            b.utilization_pct,
            b.remaining_bytes
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "Diagnostics ({}):", report.diagnostics.len());
    if report.diagnostics.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for d in &report.diagnostics {
        let _ = writeln!(
            out,
            "  {} {}: {}",
            severity_label(d.severity),
            code_label(d.code),
            d.message
        );
        if let Some(fix) = &d.remediation {
            let _ = writeln!(out, "    fix: {fix}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", summary_line(report));
    out
}

/// Escape characters that would break a Markdown table cell.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Render a GitHub-flavored Markdown report (PR comments, job summaries).
pub fn format_check_markdown(report: &CheckReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## poly check");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "**{}** at `{}` (waiver window {} day(s), AWS budget threshold {}%)",
        summary_line(report),
        report.now_utc,
        report.warn_expiring_days,
        report.warn_budget_pct
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "### Waivers");
    let _ = writeln!(out);
    if report.waivers.is_empty() {
        let _ = writeln!(out, "_No waivers declared._");
    } else {
        let _ = writeln!(
            out,
            "| Status | Waiver | Policy | Scope | Expires | Days left | Owner |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---:|---|");
        for w in &report.waivers {
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} | `{}` | {} | {} |",
                w.status.as_str(),
                md_cell(&w.waiver_id),
                md_cell(&w.policy_id),
                md_cell(w.scope.as_deref().unwrap_or("-")),
                md_cell(&w.expires_at),
                w.days_remaining,
                md_cell(&w.owner)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### AWS SCP/RCP budgets");
    let _ = writeln!(out);
    if report.aws_budgets.is_empty() {
        let _ = writeln!(out, "_No AWS policy documents checked._");
    } else {
        let _ = writeln!(
            out,
            "| Status | Type | Slot | Bytes | Max | Used | Remaining |"
        );
        let _ = writeln!(out, "|---|---|---|---:|---:|---:|---:|");
        for b in &report.aws_budgets {
            let _ = writeln!(
                out,
                "| {} | {} | `{}` | {} | {} | {}% | {} |",
                b.status.as_str(),
                policy_type_label(b.policy_type),
                md_cell(&b.logical_id),
                b.byte_len,
                b.max_bytes,
                b.utilization_pct,
                b.remaining_bytes
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "### Diagnostics");
    let _ = writeln!(out);
    if report.diagnostics.is_empty() {
        let _ = writeln!(out, "_No diagnostics._");
    } else {
        for d in &report.diagnostics {
            let _ = writeln!(
                out,
                "- **{}** `{}`: {}",
                severity_label(d.severity),
                code_label(d.code),
                md_cell(&d.message)
            );
            if let Some(fix) = &d.remediation {
                let _ = writeln!(out, "  - Fix: {}", md_cell(fix));
            }
        }
    }
    out
}

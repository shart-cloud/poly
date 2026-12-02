//! Human-readable rendering of diagnostics, coverage tables, and simulation reports.

use std::fmt::Write as _;

use polyscript_ir::{CoverageReport, Diagnostic, DiagnosticSeverity};
use polyscript_sim::SuiteReport;
use serde::Serialize;

/// Serde wire name of a unit enum value (e.g. `Fidelity::PreventiveFull` -> `preventive_full`).
pub fn wire_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "<unserializable>".to_owned(),
    }
}

/// Pretty-printed JSON with a trailing newline (deterministic artifact encoding).
pub fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, String> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("JSON serialization failed: {e}"))?;
    text.push('\n');
    Ok(text)
}

/// `error[E_CODE]: message` block with location, context, and remediation lines.
pub fn diagnostic_text(diag: &Diagnostic) -> String {
    let severity = match diag.severity {
        DiagnosticSeverity::Error => "error",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Info => "info",
    };
    // `Debug` yields the canonical code name (`E_SCHEMA_DRIFT`) independent of serde renaming.
    let mut out = format!("{severity}[{:?}]: {}\n", diag.code, diag.message);
    if let Some(span) = &diag.source_span {
        let _ = writeln!(out, "  --> {}:{}:{}", span.file, span.line, span.col);
    }
    let mut context = Vec::new();
    if let Some(policy) = &diag.policy_id {
        context.push(format!("policy: {policy}"));
    }
    if let Some(cloud) = diag.cloud {
        context.push(format!("cloud: {}", cloud.as_str()));
    }
    if let Some(scope) = &diag.scope {
        context.push(format!("scope: {scope}"));
    }
    if !context.is_empty() {
        let _ = writeln!(out, "   = {}", context.join(", "));
    }
    if let Some(help) = &diag.remediation {
        let _ = writeln!(out, "   = help: {help}");
    }
    out
}

/// Count `(errors, warnings)`.
pub fn severity_counts(diags: &[Diagnostic]) -> (usize, usize) {
    let errors = diags.iter().filter(|d| d.is_error()).count();
    let warnings = diags
        .iter()
        .filter(|d| d.severity == DiagnosticSeverity::Warning)
        .count();
    (errors, warnings)
}

const COVERAGE_HEADERS: [&str; 6] = [
    "Policy",
    "Cloud",
    "Scope",
    "Fidelity",
    "Status",
    "Artifacts",
];

fn coverage_rows(report: &CoverageReport) -> Vec<[String; 6]> {
    report
        .entries
        .iter()
        .map(|e| {
            let artifacts = if e.artifact_logical_ids.is_empty() {
                "-".to_owned()
            } else {
                e.artifact_logical_ids.join(", ")
            };
            [
                e.policy_id.clone(),
                e.cloud.as_str().to_owned(),
                e.scope.clone(),
                wire_name(&e.fidelity),
                wire_name(&e.status),
                artifacts,
            ]
        })
        .collect()
}

fn coverage_footer(report: &CoverageReport) -> String {
    let mut out = format!(
        "{} coverage entries (generated {})\n",
        report.entries.len(),
        report.generated_at_utc
    );
    for e in &report.entries {
        if let Some(rationale) = &e.rationale {
            let _ = writeln!(
                out,
                "  note {}/{}/{}: {rationale}",
                e.policy_id,
                e.cloud.as_str(),
                e.scope
            );
        }
    }
    out
}

/// Column-aligned plain-text coverage table.
pub fn coverage_text(report: &CoverageReport) -> String {
    let rows = coverage_rows(report);
    let mut widths = COVERAGE_HEADERS.map(str::len);
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| -> String {
        let padded: Vec<String> = cells
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        format!("{}\n", padded.join("  ").trim_end())
    };
    let header: Vec<String> = COVERAGE_HEADERS.iter().map(|h| (*h).to_owned()).collect();
    let mut out = render(&header);
    let rule: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push_str(&render(&rule));
    for row in &rows {
        out.push_str(&render(row));
    }
    out.push('\n');
    out.push_str(&coverage_footer(report));
    out
}

fn md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ")
}

/// GitHub-flavoured Markdown coverage table.
pub fn coverage_markdown(report: &CoverageReport) -> String {
    let mut out = format!("| {} |\n", COVERAGE_HEADERS.join(" | "));
    out.push_str(&format!("|{}\n", "---|".repeat(COVERAGE_HEADERS.len())));
    for row in coverage_rows(report) {
        let cells: Vec<String> = row.iter().map(|c| md_cell(c)).collect();
        let _ = writeln!(out, "| {} |", cells.join(" | "));
    }
    out
}

/// One-line suite verdict plus failure traces.
pub fn suite_text(source: &str, report: &SuiteReport) -> String {
    let verdict = if report.all_passed() { "PASS" } else { "FAIL" };
    let mut out = format!(
        "{verdict} {} ({source}): {}/{} vectors passed\n",
        report.control, report.passed, report.total
    );
    for line in report.failure_report().lines() {
        let _ = writeln!(out, "    {line}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use polyscript_ir::{
        COVERAGE_REPORT_VERSION, Cloud, CoverageEntry, CoverageStatus, DiagnosticCode, Fidelity,
        SourceSpan,
    };

    fn report() -> CoverageReport {
        CoverageReport {
            schema_version: COVERAGE_REPORT_VERSION.to_owned(),
            generated_at_utc: "2026-12-02T00:00:00Z".to_owned(),
            entries: vec![CoverageEntry {
                policy_id: "p|1".to_owned(),
                cloud: Cloud::Aws,
                scope: "root".to_owned(),
                fidelity: Fidelity::PreventivePartial,
                status: CoverageStatus::Enforced,
                rationale: Some("cannot remediate existing buckets".to_owned()),
                artifact_logical_ids: vec!["a".to_owned(), "b".to_owned()],
            }],
        }
    }

    #[test]
    fn coverage_tables_render_wire_names_and_escape_pipes() {
        let md = coverage_markdown(&report());
        assert!(md.starts_with("| Policy | Cloud | Scope | Fidelity | Status | Artifacts |\n"));
        assert!(md.contains("| p\\|1 | aws | root | preventive_partial | enforced | a, b |"));
        let text = coverage_text(&report());
        assert!(text.contains("preventive_partial"));
        assert!(text.contains("note p|1/aws/root: cannot remediate existing buckets"));
    }

    #[test]
    fn diagnostic_text_includes_code_span_context_and_help() {
        let diag = Diagnostic {
            code: DiagnosticCode::E_PREVENTIVE_ONLY,
            severity: DiagnosticSeverity::Error,
            policy_id: Some("p".to_owned()),
            cloud: Some(Cloud::Gcp),
            scope: None,
            source_span: Some(SourceSpan {
                file: "policies.ts".to_owned(),
                line: 3,
                col: 5,
            }),
            message: "audit mode unsupported".to_owned(),
            remediation: Some("use enforce".to_owned()),
        };
        let text = diagnostic_text(&diag);
        assert!(text.starts_with("error[E_PREVENTIVE_ONLY]: audit mode unsupported\n"));
        assert!(text.contains("--> policies.ts:3:5"));
        assert!(text.contains("policy: p, cloud: gcp"));
        assert!(text.contains("help: use enforce"));
    }
}

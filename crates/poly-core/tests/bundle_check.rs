//! Day-2 governance health check tests (`poly_core::check`, ticket `v0.3-02`).

use poly_core::check::{
    AwsBudgetStatus, BudgetHealth, CheckOptions, CheckReport, WaiverHealth, check_spec_and_bundle,
    format_check_markdown, format_check_text,
};
use poly_core::{CompileOptions, compile};
use poly_ir::{
    AwsPolicyDoc, AwsPolicyType, Cloud, DiagnosticCode, DiagnosticSeverity, Lockfile, PolicyBundle,
    PolicySpec, SchemaPack, Waiver,
};

fn read_json<T: serde::de::DeserializeOwned>(rel: &str) -> T {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("failed to read {}: {e}", path.display()),
    };
    match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => panic!("failed to parse {}: {e}", path.display()),
    }
}

fn schema_pack() -> SchemaPack {
    read_json("../../schemas/snapshots/schema-pack.v1.json")
}

fn finos_spec() -> PolicySpec {
    read_json("../../tests/v02-controls/spec-finos-ccc-baseline.json")
}

fn finos_bundle(spec: &PolicySpec, schemas: &SchemaPack, now: &str) -> PolicyBundle {
    let out = compile(
        spec,
        schemas,
        &Lockfile::default(),
        now,
        &CompileOptions::default(),
    );
    match out.bundle {
        Some(b) => b,
        None => panic!("FINOS baseline failed to compile: {:#?}", out.diagnostics),
    }
}

/// FINOS spec with every waiver stripped and a single waiver on the first policy.
fn spec_with_waiver(expires_at: &str) -> PolicySpec {
    let mut spec = finos_spec();
    for pol in &mut spec.policies {
        pol.waivers.clear();
    }
    spec.policies[0].waivers.push(Waiver {
        id: "wv-test".to_owned(),
        scope: Some("sandbox".to_owned()),
        principal: None,
        owner: "owner@example.com".to_owned(),
        reason: "test".to_owned(),
        expires_at: expires_at.to_owned(),
    });
    spec
}

fn codes(report: &CheckReport) -> Vec<DiagnosticCode> {
    report.diagnostics.iter().map(|d| d.code).collect()
}

fn scp_doc(logical_id: &str, byte_len: usize) -> AwsPolicyDoc {
    AwsPolicyDoc {
        logical_id: logical_id.to_owned(),
        name: logical_id.to_owned(),
        description: "test".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: "{}".to_owned(),
        byte_len,
        source_policy_ids: vec!["pol-a".to_owned()],
        statement_ids: Vec::new(),
    }
}

fn bundle_with_scps(docs: Vec<AwsPolicyDoc>) -> PolicyBundle {
    let spec = finos_spec();
    let schemas = schema_pack();
    let mut bundle = finos_bundle(&spec, &schemas, "2026-12-02T00:00:00Z");
    bundle.aws.scps = docs;
    bundle.aws.rcps.clear();
    bundle
}

// ---------------------------------------------------------------------------
// Waiver forecast
// ---------------------------------------------------------------------------

#[test]
fn waiver_expiring_in_10_days_warns() {
    let spec = spec_with_waiver("2027-01-11T00:00:00Z");
    let report = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    );

    assert_eq!(report.waivers.len(), 1);
    let w = &report.waivers[0];
    assert_eq!(w.status, WaiverHealth::ExpiringSoon);
    assert_eq!(w.days_remaining, 10);
    assert_eq!(w.scope.as_deref(), Some("sandbox"));

    assert_eq!(codes(&report), vec![DiagnosticCode::W_WAIVER_EXPIRING_SOON]);
    let d = &report.diagnostics[0];
    assert_eq!(d.severity, DiagnosticSeverity::Warning);
    assert_eq!(d.policy_id.as_deref(), Some(spec.policies[0].id.as_str()));
    assert_eq!(d.scope.as_deref(), Some("sandbox"));
    assert!(d.message.contains("10 day(s)"), "{}", d.message);
    assert!(d.message.contains("owner@example.com"), "{}", d.message);
    assert!(d.message.contains("2027-01-11T00:00:00Z"), "{}", d.message);
    assert_eq!(
        d.remediation.as_deref(),
        Some(
            "Renew or retire waiver `wv-test` before `2027-01-11T00:00:00Z` to avoid a hard \
             `E_WAIVER_EXPIRED` compilation failure."
        )
    );
    assert!(report.has_warnings);
    assert!(!report.has_errors);
}

#[test]
fn waiver_expiring_in_90_days_is_healthy() {
    let spec = spec_with_waiver("2027-04-01T00:00:00Z");
    let report = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    );
    assert_eq!(report.waivers[0].status, WaiverHealth::Healthy);
    assert_eq!(report.waivers[0].days_remaining, 90);
    assert!(report.diagnostics.is_empty());
    assert!(!report.has_warnings);
    assert!(!report.has_errors);
}

#[test]
fn waiver_window_boundary_is_inclusive() {
    let spec = spec_with_waiver("2027-01-31T00:00:00Z");
    let schemas = schema_pack();
    let now = "2027-01-01T00:00:00Z";
    let at_30 = check_spec_and_bundle(&spec, None, &schemas, now, &CheckOptions::default());
    assert_eq!(at_30.waivers[0].status, WaiverHealth::ExpiringSoon);

    let opts = CheckOptions {
        warn_expiring_days: 29,
        ..CheckOptions::default()
    };
    let at_29 = check_spec_and_bundle(&spec, None, &schemas, now, &opts);
    assert_eq!(at_29.waivers[0].status, WaiverHealth::Healthy);
}

#[test]
fn waiver_already_expired() {
    let spec = spec_with_waiver("2026-12-01T12:00:00Z");
    let report = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2026-12-02T00:00:00Z",
        &CheckOptions::default(),
    );
    assert_eq!(report.waivers[0].status, WaiverHealth::Expired);
    assert_eq!(report.waivers[0].days_remaining, -1);
    assert_eq!(codes(&report), vec![DiagnosticCode::E_WAIVER_EXPIRED]);
    assert!(report.has_errors);

    // Expiring exactly at `now` is expired, matching compile's `expires_at <= now` rule.
    let exact = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2026-12-01T12:00:00Z",
        &CheckOptions::default(),
    );
    assert_eq!(exact.waivers[0].status, WaiverHealth::Expired);
    assert_eq!(exact.waivers[0].days_remaining, 0);
}

#[test]
fn utc_day_math_across_month_year_and_leap_boundaries() {
    let schemas = schema_pack();
    let opts = CheckOptions {
        warn_expiring_days: 400,
        ..CheckOptions::default()
    };
    let cases = [
        ("2027-05-15T00:00:00Z", "2027-06-01T00:00:00Z", 17),
        ("2028-02-28T00:00:00Z", "2028-03-01T00:00:00Z", 2), // leap year
        ("2027-02-28T00:00:00Z", "2027-03-01T00:00:00Z", 1), // common year
        ("2100-02-28T00:00:00Z", "2100-03-01T00:00:00Z", 1), // century, not leap
        ("2000-02-28T00:00:00Z", "2000-03-01T00:00:00Z", 2), // 400-year leap
        ("2026-12-31T23:59:59Z", "2027-01-01T00:00:00Z", 0), // 1 second left
        ("2028-01-01T00:00:00Z", "2029-01-01T00:00:00Z", 366),
        ("2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z", 365),
        ("2027-06-01T12:00:00Z", "2027-06-11T11:59:59Z", 9),
    ];
    for (now, expires, days) in cases {
        let report = check_spec_and_bundle(&spec_with_waiver(expires), None, &schemas, now, &opts);
        assert_eq!(report.waivers[0].days_remaining, days, "{now} -> {expires}");
        assert_eq!(report.waivers[0].status, WaiverHealth::ExpiringSoon);
    }
}

#[test]
fn waivers_sorted_soonest_first() {
    let mut spec = spec_with_waiver("2027-09-01T00:00:00Z");
    spec.policies[1].waivers.push(Waiver {
        id: "wv-soon".to_owned(),
        scope: None,
        principal: None,
        owner: "a@example.com".to_owned(),
        reason: "r".to_owned(),
        expires_at: "2027-01-05T00:00:00Z".to_owned(),
    });
    spec.policies[2].waivers.push(Waiver {
        id: "wv-mid".to_owned(),
        scope: None,
        principal: None,
        owner: "b@example.com".to_owned(),
        reason: "r".to_owned(),
        expires_at: "2027-03-01T00:00:00Z".to_owned(),
    });
    let report = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    );
    let ids: Vec<&str> = report
        .waivers
        .iter()
        .map(|w| w.waiver_id.as_str())
        .collect();
    assert_eq!(ids, vec!["wv-soon", "wv-mid", "wv-test"]);
}

#[test]
fn invalid_now_is_an_error_not_a_panic() {
    let report = check_spec_and_bundle(
        &finos_spec(),
        None,
        &schema_pack(),
        "not-a-time",
        &CheckOptions::default(),
    );
    assert!(report.has_errors);
    assert_eq!(codes(&report), vec![DiagnosticCode::E_INVALID_SPEC]);
    assert!(report.waivers.is_empty());
}

// ---------------------------------------------------------------------------
// AWS byte budget
// ---------------------------------------------------------------------------

#[test]
fn scp_budget_high_warns_and_low_does_not() {
    // 88% of 5,120 = 4,505.6 bytes; 40% = 2,048 bytes.
    let bundle = bundle_with_scps(vec![scp_doc("scp-low", 2_048), scp_doc("scp-high", 4_506)]);
    let report = check_spec_and_bundle(
        &spec_with_waiver("2030-01-01T00:00:00Z"),
        Some(&bundle),
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    );

    assert_eq!(
        report.aws_budgets,
        vec![
            AwsBudgetStatus {
                logical_id: "scp-high".to_owned(),
                policy_type: AwsPolicyType::ServiceControlPolicy,
                byte_len: 4_506,
                max_bytes: 5_120,
                remaining_bytes: 614,
                utilization_pct: 88,
                status: BudgetHealth::High,
            },
            AwsBudgetStatus {
                logical_id: "scp-low".to_owned(),
                policy_type: AwsPolicyType::ServiceControlPolicy,
                byte_len: 2_048,
                max_bytes: 5_120,
                remaining_bytes: 3_072,
                utilization_pct: 40,
                status: BudgetHealth::Healthy,
            },
        ]
    );

    assert_eq!(codes(&report), vec![DiagnosticCode::W_SCP_BUDGET_HIGH]);
    let d = &report.diagnostics[0];
    assert_eq!(d.severity, DiagnosticSeverity::Warning);
    assert_eq!(d.cloud, Some(Cloud::Aws));
    assert!(d.message.contains("`scp-high`"), "{}", d.message);
    assert!(
        d.message.contains("4506 / 5120 bytes (88%)"),
        "{}",
        d.message
    );
    assert_eq!(
        d.remediation.as_deref(),
        Some(
            "Consider splitting policies across slots (`--repack`) or consolidating statements \
             before hitting the 5,120-byte AWS limit."
        )
    );
    assert!(report.has_warnings);
    assert!(!report.has_errors);
}

#[test]
fn scp_budget_threshold_is_configurable_and_exceeded_is_error() {
    let bundle = bundle_with_scps(vec![scp_doc("scp-mid", 4_096), scp_doc("scp-over", 5_200)]);
    let opts = CheckOptions {
        warn_budget_pct: 80,
        ..CheckOptions::default()
    };
    let report = check_spec_and_bundle(
        &spec_with_waiver("2030-01-01T00:00:00Z"),
        Some(&bundle),
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &opts,
    );
    let statuses: Vec<(&str, BudgetHealth, u64)> = report
        .aws_budgets
        .iter()
        .map(|b| (b.logical_id.as_str(), b.status, b.utilization_pct))
        .collect();
    assert_eq!(
        statuses,
        vec![
            ("scp-over", BudgetHealth::Exceeded, 101),
            ("scp-mid", BudgetHealth::High, 80),
        ]
    );
    assert_eq!(report.aws_budgets[0].remaining_bytes, 0);
    assert_eq!(
        codes(&report),
        vec![
            DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED,
            DiagnosticCode::W_SCP_BUDGET_HIGH
        ]
    );
    assert!(report.has_errors);
}

// ---------------------------------------------------------------------------
// Full FINOS CCC baseline
// ---------------------------------------------------------------------------

#[test]
fn finos_baseline_healthy_today() {
    let spec = finos_spec();
    let schemas = schema_pack();
    let now = "2026-12-02T00:00:00Z";
    let bundle = finos_bundle(&spec, &schemas, now);
    let report = check_spec_and_bundle(
        &spec,
        Some(&bundle),
        &schemas,
        now,
        &CheckOptions::default(),
    );

    assert_eq!(report.waivers.len(), 10);
    assert!(
        report
            .waivers
            .iter()
            .all(|w| w.status == WaiverHealth::Healthy && w.days_remaining == 181)
    );
    assert_eq!(
        report.aws_budgets.len(),
        bundle.aws.scps.len() + bundle.aws.rcps.len()
    );
    assert!(!report.aws_budgets.is_empty());
    assert!(
        report
            .aws_budgets
            .windows(2)
            .all(|w| w[0].utilization_pct >= w[1].utilization_pct)
    );
    // Waivers are healthy. The packer fills the root SCP slot close to the 5,120-byte limit,
    // which is exactly the headroom signal `poly check` exists to surface.
    assert!(
        report
            .diagnostics
            .iter()
            .all(|d| d.code == DiagnosticCode::W_SCP_BUDGET_HIGH),
        "{:#?}",
        report.diagnostics
    );
    let high: Vec<&str> = report
        .aws_budgets
        .iter()
        .filter(|b| b.status == BudgetHealth::High)
        .map(|b| b.logical_id.as_str())
        .collect();
    assert!(!high.is_empty());
    assert!(high.contains(&"aws_scp_r_ab12_slot_0"));
    assert!(report.aws_budgets[0].utilization_pct >= 85);
    assert_eq!(report.diagnostics.len(), high.len());
    assert!(!report.has_errors);
}

#[test]
fn finos_baseline_sandbox_waivers_expiring_in_12_days() {
    let spec = finos_spec();
    let schemas = schema_pack();
    let now = "2027-05-20T00:00:00Z";
    let bundle = finos_bundle(&spec, &schemas, now);
    let report = check_spec_and_bundle(
        &spec,
        Some(&bundle),
        &schemas,
        now,
        &CheckOptions::default(),
    );

    assert_eq!(report.waivers.len(), 10);
    for w in &report.waivers {
        assert_eq!(w.status, WaiverHealth::ExpiringSoon, "{}", w.waiver_id);
        assert_eq!(w.days_remaining, 12, "{}", w.waiver_id);
        assert_eq!(w.scope.as_deref(), Some("sandbox"));
    }
    let expiring: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::W_WAIVER_EXPIRING_SOON)
        .collect();
    assert_eq!(expiring.len(), 10);
    assert!(expiring.iter().all(|d| d.message.contains("12 day(s)")));
    assert!(report.has_warnings);
    assert!(!report.has_errors);

    // Deterministic: same inputs, same report.
    let again = check_spec_and_bundle(
        &spec,
        Some(&bundle),
        &schemas,
        now,
        &CheckOptions::default(),
    );
    assert_eq!(report, again);
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

fn mixed_report() -> CheckReport {
    let bundle = bundle_with_scps(vec![scp_doc("scp-high", 4_506), scp_doc("scp-low", 2_048)]);
    check_spec_and_bundle(
        &spec_with_waiver("2027-01-11T00:00:00Z"),
        Some(&bundle),
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    )
}

#[test]
fn text_format() {
    let text = format_check_text(&mixed_report());
    assert!(
        text.starts_with("poly check @ 2027-01-01T00:00:00Z\n"),
        "{text}"
    );
    assert!(text.contains("Waivers (1):"), "{text}");
    assert!(
        text.contains("[expiring_soon] wv-test (policy ccc-restrict-regions, scope sandbox)"),
        "{text}"
    );
    assert!(
        text.contains("[high] SCP scp-high 4506/5120 bytes (88%), 614 bytes remaining"),
        "{text}"
    );
    assert!(text.contains("[healthy] SCP scp-low"), "{text}");
    assert!(text.contains("warning W_WAIVER_EXPIRING_SOON:"), "{text}");
    assert!(text.contains("warning W_SCP_BUDGET_HIGH:"), "{text}");
    assert!(
        text.contains("    fix: Renew or retire waiver `wv-test`"),
        "{text}"
    );
    assert!(
        text.trim_end().ends_with("WARN: 0 error(s), 2 warning(s)"),
        "{text}"
    );
}

#[test]
fn markdown_format() {
    let md = format_check_markdown(&mixed_report());
    assert!(md.starts_with("## poly check\n"), "{md}");
    assert!(md.contains("**WARN: 0 error(s), 2 warning(s)**"), "{md}");
    assert!(
        md.contains("| Status | Waiver | Policy | Scope | Expires | Days left | Owner |"),
        "{md}"
    );
    assert!(
        md.contains(
            "| expiring_soon | `wv-test` | `ccc-restrict-regions` | sandbox | \
             `2027-01-11T00:00:00Z` | 10 | owner@example.com |"
        ),
        "{md}"
    );
    assert!(
        md.contains("| high | SCP | `scp-high` | 4506 | 5120 | 88% | 614 |"),
        "{md}"
    );
    assert!(md.contains("- **warning** `W_SCP_BUDGET_HIGH`:"), "{md}");
}

#[test]
fn empty_report_formats_cleanly() {
    let mut spec = finos_spec();
    for pol in &mut spec.policies {
        pol.waivers.clear();
    }
    let report = check_spec_and_bundle(
        &spec,
        None,
        &schema_pack(),
        "2027-01-01T00:00:00Z",
        &CheckOptions::default(),
    );
    let text = format_check_text(&report);
    assert!(text.contains("Waivers (0):\n  (none)"), "{text}");
    assert!(
        text.trim_end().ends_with("OK: 0 error(s), 0 warning(s)"),
        "{text}"
    );
    let md = format_check_markdown(&report);
    assert!(md.contains("_No waivers declared._"), "{md}");
    assert!(md.contains("_No AWS policy documents checked._"), "{md}");
    assert!(md.contains("_No diagnostics._"), "{md}");
}

#[test]
fn json_round_trip_uses_camel_case() {
    let report = mixed_report();
    let value = match serde_json::to_value(&report) {
        Ok(v) => v,
        Err(e) => panic!("serialize: {e}"),
    };
    assert_eq!(value["nowUtc"], "2027-01-01T00:00:00Z");
    assert_eq!(value["warnExpiringDays"], 30);
    assert_eq!(value["warnBudgetPct"], 85);
    assert_eq!(value["hasWarnings"], true);
    assert_eq!(value["hasErrors"], false);
    assert_eq!(value["waivers"][0]["waiverId"], "wv-test");
    assert_eq!(value["waivers"][0]["daysRemaining"], 10);
    assert_eq!(value["waivers"][0]["status"], "expiring_soon");
    assert_eq!(value["awsBudgets"][0]["utilizationPct"], 88);
    assert_eq!(value["awsBudgets"][0]["remainingBytes"], 614);
    assert_eq!(
        value["awsBudgets"][0]["policyType"],
        "SERVICE_CONTROL_POLICY"
    );
    assert_eq!(value["diagnostics"][0]["code"], "W_WAIVER_EXPIRING_SOON");

    let back: CheckReport = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => panic!("deserialize: {e}"),
    };
    assert_eq!(back, report);
}

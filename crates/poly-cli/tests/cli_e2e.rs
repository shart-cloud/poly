//! End-to-end tests driving the compiled `poly` binary:
//! `.ts` DSL -> Bun -> `PolicySpec` -> core -> `PolicyBundle` / `coverage.json` / Terraform,
//! fail-closed diagnostics, simulation of the Golden 5 conformance suites, coverage tables,
//! semantic bundle diffs with behavior flips (`poly diff`), Day-2 health checks (`poly check`),
//! legacy AWS SCP/RCP, Azure Policy, and GCP Org Policy import -> generated `@poly/dsl` ->
//! compile round trips (`poly import --cloud aws|azure|gcp`), desired-vs-observed drift
//! detection (`poly drift`), policy unit tests (`poly test`), compliance evidence / SARIF /
//! OSCAL reports (`poly report`), step-by-step evaluation traces (`poly explain`), and a
//! standalone copy of the binary run outside the repo (embedded SchemaPack + evaluator).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use poly_ir::{CoverageReport, Diagnostic, DiagnosticCode, PolicyBundle};

const NOW: &str = "2026-12-02T00:00:00Z";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fresh_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-e2e-{label}-{}-{n}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|e| panic!("clean {}: {e}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    dir
}

fn run(args: &[&str], cwd: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_poly"))
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn poly {args:?}: {e}"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_exit(out: &Output, code: i32, context: &str) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "{context}: unexpected exit status\n--- stdout ---\n{}\n--- stderr ---\n{}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> T {
    let raw = fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn path_str(path: &Path) -> String {
    path.display().to_string()
}

/// Expose the workspace `@poly/dsl` package to a temp policy project.
fn link_dsl_package(project: &Path) {
    let scope = project.join("node_modules/@poly");
    fs::create_dir_all(&scope).unwrap_or_else(|e| panic!("create {}: {e}", scope.display()));
    let target = repo_root().join("packages/dsl");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, scope.join("dsl"))
        .unwrap_or_else(|e| panic!("symlink @poly/dsl: {e}"));
    #[cfg(not(unix))]
    panic!("cli_e2e requires a unix symlink for {}", target.display());
}

const POLICIES_TS: &str = r#"import { controls, defineOrg, definePolicySet, policy } from "@poly/dsl";

export const org = defineOrg({
  breakGlass: {
    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
    azurePrincipalIds: ["11111111-2222-3333-4444-555555555555"],
    gcpPrincipals: ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"],
  },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
    prod: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],
      azure: [{ kind: "management_group", id: "mg-prod" }],
      gcp: [{ kind: "folder", id: "folders/987654321" }],
    },
  },
});

export default definePolicySet({
  org,
  policies: [
    policy("restrict-regions")
      .description("Restrict deployments to approved US regions")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "us-west-2"] })),
    policy("block-public-storage")
      .description("Block public object storage")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),
    policy("require-cmk-encryption")
      .description("Require customer-managed keys for production storage")
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.requireCmkEncryption({ scopes: ["object_storage", "block_storage"] })),
  ],
});
"#;

#[test]
fn compile_real_ts_policy_emits_bundle_coverage_lockfile_and_terraform() {
    let project = fresh_dir("ts");
    link_dsl_package(&project);
    fs::write(project.join("policies.ts"), POLICIES_TS)
        .unwrap_or_else(|e| panic!("write policies.ts: {e}"));

    let out = run(
        &["compile", "policies.ts", "--out", "dist", "--now", NOW],
        &project,
    );
    assert_exit(&out, 0, "compile policies.ts");

    let dist = project.join("dist");
    let bundle: PolicyBundle = read_json(&dist.join("policy-bundle.v1.json"));
    assert_eq!(bundle.schema_version, poly_ir::POLICY_BUNDLE_VERSION);
    assert_eq!(
        bundle.coverage.entries.len(),
        9,
        "3 policies x 3 clouds x 1 scope"
    );

    let coverage: CoverageReport = read_json(&dist.join("coverage.json"));
    assert_eq!(coverage, bundle.coverage);
    assert_eq!(coverage.generated_at_utc, NOW);

    let lock: poly_ir::Lockfile = read_json(&dist.join("policy.lock.json"));
    assert!(
        !lock.aws_scp_slots.is_empty(),
        "sticky SCP slots are recorded"
    );

    for cloud in ["aws", "azure", "gcp"] {
        let tf: serde_json::Value = read_json(&dist.join("tf").join(cloud).join("main.tf.json"));
        assert!(
            tf.get("resource").is_some(),
            "{cloud} main.tf.json declares resources"
        );
    }

    // Recompiling with the emitted lockfile is byte-for-byte deterministic.
    let first = fs::read(dist.join("policy-bundle.v1.json")).unwrap_or_default();
    let again = run(
        &["compile", "policies.ts", "--out", "dist", "--now", NOW],
        &project,
    );
    assert_exit(&again, 0, "recompile policies.ts");
    let second = fs::read(dist.join("policy-bundle.v1.json")).unwrap_or_default();
    assert!(
        !first.is_empty() && first == second,
        "bundle is deterministic"
    );
}

#[test]
fn compile_fails_closed_with_structured_diagnostics_and_still_writes_coverage() {
    let root = repo_root();
    let cases = [
        (
            "spec-audit-rejected.json",
            DiagnosticCode::E_PREVENTIVE_ONLY,
            "E_PREVENTIVE_ONLY",
        ),
        (
            "spec-scp-overflow.json",
            DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED,
            "E_AWS_SCP_BUDGET_EXCEEDED",
        ),
    ];
    for (file, code, code_name) in cases {
        let spec = root.join("tests/golden/05-org-edge-cases").join(file);
        let dist = fresh_dir("fail");

        // Text mode: human-readable diagnostics on stderr.
        let out = run(
            &[
                "compile",
                &path_str(&spec),
                "--out",
                &path_str(&dist),
                "--now",
                NOW,
            ],
            &root,
        );
        assert_exit(&out, 1, file);
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains(&format!("error[{code_name}]")),
            "{file}: stderr names {code_name}:\n{stderr}"
        );
        assert!(
            dist.join("coverage.json").is_file(),
            "{file}: coverage.json written on failure"
        );
        let _: CoverageReport = read_json(&dist.join("coverage.json"));
        assert!(
            !dist.join("policy-bundle.v1.json").exists(),
            "{file}: no bundle on failure"
        );
        assert!(!dist.join("tf").exists(), "{file}: no Terraform on failure");

        // JSON mode: machine-readable envelope on stdout.
        let out = run(
            &[
                "compile",
                &path_str(&spec),
                "--out",
                &path_str(&dist),
                "--now",
                NOW,
                "--format",
                "json",
            ],
            &root,
        );
        assert_exit(&out, 1, file);
        let envelope: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{file}: stdout is not JSON: {e}"));
        assert_eq!(envelope["ok"], serde_json::Value::Bool(false));
        let diags: Vec<Diagnostic> = serde_json::from_value(envelope["diagnostics"].clone())
            .unwrap_or_else(|e| panic!("{file}: diagnostics are not Diagnostic[]: {e}"));
        assert!(
            diags.iter().any(|d| d.code == code && d.is_error()),
            "{file}: expected {code_name} in {diags:#?}"
        );
    }
}

#[test]
fn simulate_passes_golden_02_and_all_golden_5_conformance_suites() {
    let root = repo_root();
    let pairs = [
        (
            "restrict_regions",
            "tests/golden/01-restrict-regions/spec.json",
            0usize,
        ),
        (
            "block_public_storage",
            "tests/golden/02-block-public-storage/spec.json",
            16,
        ),
        (
            "require_tags_on_create",
            "tests/golden/03-require-tags-on-create/spec.json",
            0,
        ),
        (
            "require_cmk_encryption",
            "tests/golden/04-require-cmk-encryption/spec.json",
            0,
        ),
        (
            "protect_audit_logging",
            "tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json",
            0,
        ),
    ];
    let mut total = 0u64;
    for (control, spec_rel, expected_vectors) in pairs {
        let dist = fresh_dir(control);
        let out = run(
            &[
                "compile",
                spec_rel,
                "--out",
                &path_str(&dist),
                "--now",
                NOW,
                "--emit",
                "bundle",
            ],
            &root,
        );
        assert_exit(&out, 0, spec_rel);
        let bundle = dist.join("policy-bundle.v1.json");
        assert!(!dist.join("tf").exists(), "--emit bundle skips Terraform");

        let suite = format!("conformance/{control}.json");
        let text_out = run(&["simulate", &path_str(&bundle), &suite], &root);
        assert_exit(&text_out, 0, &suite);
        assert!(text(&text_out.stdout).contains(&format!("PASS {control}")));

        let json_out = run(
            &["simulate", &path_str(&bundle), &suite, "--format", "json"],
            &root,
        );
        assert_exit(&json_out, 0, &suite);
        let report: serde_json::Value = serde_json::from_slice(&json_out.stdout)
            .unwrap_or_else(|e| panic!("{suite}: simulate JSON: {e}"));
        let passed = report["passed"].as_u64().unwrap_or_default();
        assert_eq!(
            report["total"].as_u64(),
            Some(passed),
            "{suite}: every vector passes"
        );
        assert_eq!(report["failed"].as_u64(), Some(0));
        if expected_vectors > 0 {
            assert_eq!(passed, expected_vectors as u64, "{suite}: vector count");
            assert!(text(&text_out.stdout).contains(&format!(
                "{expected_vectors}/{expected_vectors} vectors passed"
            )));
        }
        total += passed;
    }
    assert_eq!(total, 69, "Golden 5 conformance vectors");
}

#[test]
fn simulate_exits_non_zero_when_vectors_fail() {
    let root = repo_root();
    let dist = fresh_dir("mismatch");
    let out = run(
        &[
            "compile",
            "tests/golden/01-restrict-regions/spec.json",
            "--out",
            &path_str(&dist),
            "--now",
            NOW,
        ],
        &root,
    );
    assert_exit(&out, 0, "compile golden 01");
    // A directory of suites: restrict_regions passes, the other controls' deny vectors cannot.
    let out = run(
        &[
            "simulate",
            &path_str(&dist.join("policy-bundle.v1.json")),
            "conformance",
        ],
        &root,
    );
    assert_exit(&out, 1, "simulate mismatched suites");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("PASS restrict_regions"), "{stdout}");
    assert!(stdout.contains("FAIL block_public_storage"), "{stdout}");
    assert!(
        stdout.contains("expected Deny, simulated Allow"),
        "rich failure trace:\n{stdout}"
    );
}

#[test]
fn coverage_prints_markdown_text_and_json_tables() {
    let root = repo_root();
    let dist = fresh_dir("coverage");
    let out = run(
        &[
            "compile",
            "tests/golden/02-block-public-storage/spec.json",
            "--out",
            &path_str(&dist),
            "--now",
            NOW,
        ],
        &root,
    );
    assert_exit(&out, 0, "compile golden 02");
    let bundle = path_str(&dist.join("policy-bundle.v1.json"));

    let md = run(&["coverage", &bundle, "--format", "markdown"], &root);
    assert_exit(&md, 0, "coverage markdown");
    let md = text(&md.stdout);
    let lines: Vec<&str> = md.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("| Policy | Cloud | Scope | Fidelity | Status | Artifacts |")
    );
    assert_eq!(lines.get(1).copied(), Some("|---|---|---|---|---|---|"));
    assert_eq!(
        lines.len(),
        2 + 3,
        "one row per (policy, cloud, scope):\n{md}"
    );
    assert!(md.contains("| block-public-storage | aws | root | preventive_partial | enforced | aws_scp_r_ab12_slot_0"));
    assert!(md.contains("| block-public-storage | gcp | root | preventive_full | enforced |"));

    let txt = run(&["coverage", &path_str(&dist.join("coverage.json"))], &root);
    assert_exit(&txt, 0, "coverage text");
    assert!(text(&txt.stdout).starts_with("Policy "));

    let json = run(&["coverage", &bundle, "--format", "json"], &root);
    assert_exit(&json, 0, "coverage json");
    let report: CoverageReport = serde_json::from_slice(&json.stdout)
        .unwrap_or_else(|e| panic!("coverage JSON is not a CoverageReport: {e}"));
    assert_eq!(report.entries.len(), 3);
}

#[test]
fn usage_errors_exit_2_and_operating_errors_exit_1() {
    let root = repo_root();
    let help = run(&["--help"], &root);
    assert_exit(&help, 0, "--help");
    assert!(text(&help.stdout).contains("Usage: poly <command>"));
    assert!(text(&help.stdout).contains("diff <old-bundle.json> <new-bundle.json>"));
    assert!(text(&help.stdout).contains("check <input.ts|spec.json>"));
    let version = run(&["--version"], &root);
    assert_exit(&version, 0, "--version");
    assert!(text(&version.stdout).contains(env!("CARGO_PKG_VERSION")));

    assert_exit(&run(&["frobnicate"], &root), 2, "unknown command");
    assert_exit(&run(&["compile"], &root), 2, "missing input");
    assert_exit(
        &run(&["diff", "old.json"], &root),
        2,
        "diff missing new bundle",
    );
    assert_exit(&run(&["check"], &root), 2, "check missing input");
    assert_exit(
        &run(&["check", "x.json", "--warn-budget-pct", "101"], &root),
        2,
        "check --warn-budget-pct 101",
    );
    assert_exit(
        &run(&["check", "x.json", "--now", "yesterday"], &root),
        2,
        "check bad --now",
    );
    assert_exit(
        &run(&["compile", "x.json", "--now", "yesterday"], &root),
        2,
        "bad --now",
    );

    let missing = run(
        &["compile", "does-not-exist.json", "--format", "json"],
        &root,
    );
    assert_exit(&missing, 1, "missing spec");
    let envelope: serde_json::Value = serde_json::from_slice(&missing.stdout)
        .unwrap_or_else(|e| panic!("error envelope is not JSON: {e}"));
    assert_eq!(envelope["error"]["kind"], serde_json::Value::from("io"));
}

// ---------------------------------------------------------------------------
// poly diff
// ---------------------------------------------------------------------------

const GOLDEN_01_BUNDLE: &str = "tests/golden/01-restrict-regions/expected-bundle.json";
const GOLDEN_02_BUNDLE: &str = "tests/golden/02-block-public-storage/expected-bundle.json";

#[test]
fn diff_identical_bundles_reports_no_changes() {
    let root = repo_root();
    let out = run(&["diff", GOLDEN_01_BUNDLE, GOLDEN_01_BUNDLE], &root);
    assert_exit(&out, 0, "diff identical");
    assert_eq!(text(&out.stdout).trim(), "No policy changes.");

    // A full suite directory finds no flips between identical bundles.
    let out = run(
        &[
            "diff",
            GOLDEN_01_BUNDLE,
            GOLDEN_01_BUNDLE,
            "--suite",
            "conformance",
            "--fail-on-regression",
            "--format",
            "json",
        ],
        &root,
    );
    assert_exit(&out, 0, "diff identical json");
    let diff: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("diff JSON: {e}"));
    assert_eq!(diff["hasChanges"], serde_json::Value::Bool(false));
    assert_eq!(diff["behaviorFlips"], serde_json::json!([]));
}

#[test]
fn diff_golden_01_vs_02_in_text_markdown_and_json() {
    let root = repo_root();
    let old: PolicyBundle = read_json(&root.join(GOLDEN_01_BUNDLE));
    let new: PolicyBundle = read_json(&root.join(GOLDEN_02_BUNDLE));
    let aws_bytes = |b: &PolicyBundle| -> usize {
        b.aws
            .scps
            .iter()
            .chain(&b.aws.rcps)
            .map(|p| p.byte_len)
            .sum()
    };
    let (old_bytes, new_bytes) = (aws_bytes(&old), aws_bytes(&new));
    assert_eq!(new_bytes - old_bytes, 4544, "independent AWS byte delta");

    let txt = run(&["diff", GOLDEN_01_BUNDLE, GOLDEN_02_BUNDLE], &root);
    assert_exit(&txt, 0, "diff text");
    let txt = text(&txt.stdout);
    assert!(txt.starts_with("Policy diff: "), "{txt}");
    assert!(txt.contains("AWS policy bytes +4,544B"), "{txt}");
    assert!(txt.contains("~ aws_scp_r_ab12_slot_0"), "{txt}");
    assert!(txt.contains("+ aws_scp_r_ab12_slot_1"), "{txt}");
    assert!(
        txt.contains("+ sid DenyS3PublicCannedAclAfterWaiver"),
        "{txt}"
    );
    assert!(txt.contains("- sid RestrictRegionsGlobal"), "{txt}");
    assert!(txt.contains("+ aws_rcp_r_ab12_slot_0"), "{txt}");

    let md = run(
        &[
            "diff",
            GOLDEN_01_BUNDLE,
            GOLDEN_02_BUNDLE,
            "--format",
            "markdown",
        ],
        &root,
    );
    assert_exit(&md, 0, "diff markdown");
    let md = text(&md.stdout);
    assert!(md.starts_with("## Poly policy diff\n"), "{md}");
    assert!(
        md.contains("| Added | Removed | Modified | Coverage changes | AWS bytes Δ |"),
        "{md}"
    );
    assert!(md.contains("| 8 | 6 | 1 | 10 | +4,544B |"), "{md}");
    assert!(md.contains("| ~ | `aws_scp_r_ab12_slot_0` |"), "{md}");

    let json = run(
        &[
            "diff",
            GOLDEN_01_BUNDLE,
            GOLDEN_02_BUNDLE,
            "--format",
            "json",
        ],
        &root,
    );
    assert_exit(&json, 0, "diff json");
    let diff: serde_json::Value =
        serde_json::from_slice(&json.stdout).unwrap_or_else(|e| panic!("diff JSON: {e}"));
    assert_eq!(diff["hasChanges"], serde_json::Value::Bool(true));
    assert_eq!(diff["summary"]["awsByteDelta"].as_i64(), Some(4544));
    assert_eq!(diff["summary"]["added"].as_u64(), Some(8));
    assert_eq!(diff["summary"]["removed"].as_u64(), Some(6));
    assert_eq!(diff["summary"]["modified"].as_u64(), Some(1));
    let scps = diff["aws"]["scps"].as_array().map_or(0, Vec::len);
    assert_eq!(scps, 3, "{diff:#}");
    assert_eq!(
        diff["behaviorFlips"],
        serde_json::json!([]),
        "no --suite, no flips"
    );
}

#[test]
fn diff_suite_detects_regression_when_a_deny_policy_is_removed() {
    let root = repo_root();
    let spec_rel = "tests/golden/01-restrict-regions/spec.json";

    let old_dist = fresh_dir("diff-old");
    let out = run(
        &[
            "compile",
            spec_rel,
            "--out",
            &path_str(&old_dist),
            "--now",
            NOW,
            "--emit",
            "bundle",
        ],
        &root,
    );
    assert_exit(&out, 0, "compile old spec");

    // New spec: drop the org-wide region restriction so its deny vectors open up.
    let mut spec: serde_json::Value = read_json(&root.join(spec_rel));
    let Some(policies) = spec["policies"].as_array_mut() else {
        panic!("spec.policies must be an array");
    };
    let before = policies.len();
    policies.retain(|p| p["id"] != "restrict-regions-global");
    assert_eq!(
        policies.len(),
        before - 1,
        "removed restrict-regions-global"
    );
    let new_dist = fresh_dir("diff-new");
    let new_spec = new_dist.join("spec.json");
    fs::write(
        &new_spec,
        serde_json::to_string_pretty(&spec).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("write modified spec: {e}"));
    let out = run(
        &[
            "compile",
            &path_str(&new_spec),
            "--out",
            &path_str(&new_dist),
            "--now",
            NOW,
            "--emit",
            "bundle",
        ],
        &root,
    );
    assert_exit(&out, 0, "compile modified spec");

    let old_bundle = path_str(&old_dist.join("policy-bundle.v1.json"));
    let new_bundle = path_str(&new_dist.join("policy-bundle.v1.json"));
    let suite = "conformance/restrict_regions.json";

    // Without --fail-on-regression the flips are reported but the exit code stays 0.
    let out = run(&["diff", &old_bundle, &new_bundle, "--suite", suite], &root);
    assert_exit(&out, 0, "diff without --fail-on-regression");
    assert!(
        text(&out.stdout).contains("REGRESSION"),
        "{}",
        text(&out.stdout)
    );

    let out = run(
        &[
            "diff",
            &old_bundle,
            &new_bundle,
            "--suite",
            suite,
            "--fail-on-regression",
        ],
        &root,
    );
    assert_exit(&out, 1, "diff --fail-on-regression");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Behavior flips ("), "{stdout}");
    assert!(stdout.contains("deny -> allow (expected deny)"), "{stdout}");
    assert!(stdout.contains("- sid RestrictRegionsGlobal"), "{stdout}");

    let out = run(
        &[
            "diff",
            &old_bundle,
            &new_bundle,
            "--suite",
            "conformance",
            "--fail-on-regression",
            "--format",
            "json",
        ],
        &root,
    );
    assert_exit(&out, 1, "diff --fail-on-regression json");
    let diff: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("diff JSON: {e}"));
    let flips = diff["behaviorFlips"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        flips.iter().any(|f| f["suite"] == "restrict_regions"
            && f["oldDecision"] == "deny"
            && f["newDecision"] == "allow"
            && f["expected"] == "deny"
            && f["regression"] == true),
        "expected a deny -> allow regression: {flips:#?}"
    );
}

#[test]
fn diff_rejects_missing_or_invalid_bundles() {
    let root = repo_root();
    let out = run(&["diff", "does-not-exist.json", GOLDEN_01_BUNDLE], &root);
    assert_exit(&out, 1, "diff missing old bundle");
    assert!(
        text(&out.stderr).contains("error[io]"),
        "{}",
        text(&out.stderr)
    );

    let out = run(
        &[
            "diff",
            GOLDEN_01_BUNDLE,
            "tests/golden/01-restrict-regions/spec.json",
        ],
        &root,
    );
    assert_exit(&out, 1, "diff spec as bundle");
    assert!(
        text(&out.stderr).contains("not a valid PolicyBundle"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn diff_fail_on_regression_without_suite_is_a_usage_error() {
    let root = repo_root();
    let out = run(
        &[
            "diff",
            GOLDEN_01_BUNDLE,
            GOLDEN_02_BUNDLE,
            "--fail-on-regression",
        ],
        &root,
    );
    assert_exit(&out, 2, "diff --fail-on-regression without --suite");
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("--fail-on-regression requires --suite <file|dir>"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty(), "no diff report is printed");
}

// ---------------------------------------------------------------------------
// poly check
// ---------------------------------------------------------------------------

const FINOS_SPEC: &str = "tests/v02-controls/spec-finos-ccc-baseline.json";
const FINOS_NOW: &str = "2027-05-20T00:00:00Z";

#[test]
fn check_finos_baseline_warns_and_strict_fails() {
    let root = repo_root();
    let base = [
        "check",
        FINOS_SPEC,
        "--now",
        FINOS_NOW,
        "--warn-expiring-days",
        "30",
    ];

    let out = run(&base, &root);
    assert_exit(&out, 0, "check finos (non-strict)");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("W_WAIVER_EXPIRING_SOON"), "{stdout}");
    assert!(stdout.contains("W_SCP_BUDGET_HIGH"), "{stdout}");
    assert!(stdout.contains("WARN: 0 error(s)"), "{stdout}");

    let strict: Vec<&str> = base.iter().copied().chain(["--strict"]).collect();
    assert_exit(&run(&strict, &root), 1, "check finos --strict");

    let json_args: Vec<&str> = base.iter().copied().chain(["--format", "json"]).collect();
    let out = run(&json_args, &root);
    assert_exit(&out, 0, "check finos json");
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("check JSON: {e}"));
    assert_eq!(report["nowUtc"], FINOS_NOW);
    assert_eq!(report["hasWarnings"], true);
    assert_eq!(report["hasErrors"], false);
    assert_eq!(report["warnExpiringDays"].as_u64(), Some(30));
    assert_eq!(report["warnBudgetPct"].as_u64(), Some(85));
    let diags: Vec<Diagnostic> = serde_json::from_value(report["diagnostics"].clone())
        .unwrap_or_else(|e| panic!("diagnostics: {e}"));
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::W_WAIVER_EXPIRING_SOON)
    );
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::W_SCP_BUDGET_HIGH)
    );
    let waivers = report["waivers"].as_array().cloned().unwrap_or_default();
    assert!(!waivers.is_empty());
    assert!(
        waivers.iter().all(|w| w["status"] == "expiring_soon"),
        "{waivers:#?}"
    );
    assert!(
        report["awsBudgets"]
            .as_array()
            .is_some_and(|b| b.iter().any(|row| row["status"] == "high")),
        "{report:#}"
    );

    let md_args: Vec<&str> = base
        .iter()
        .copied()
        .chain(["--format", "markdown"])
        .collect();
    let out = run(&md_args, &root);
    assert_exit(&out, 0, "check finos markdown");
    let md = text(&out.stdout);
    assert!(md.contains('|'), "markdown tables:\n{md}");
    assert!(md.contains("W_WAIVER_EXPIRING_SOON"), "{md}");
    assert!(md.contains("W_SCP_BUDGET_HIGH"), "{md}");

    // Raising the budget threshold to 100% silences the SCP warning.
    let lenient: Vec<&str> = base
        .iter()
        .copied()
        .chain(["--warn-budget-pct", "100", "--warn-expiring-days", "0"])
        .collect();
    let out = run(&lenient, &root);
    assert_exit(&out, 0, "check finos lenient");
    let stdout = text(&out.stdout);
    assert!(!stdout.contains("W_SCP_BUDGET_HIGH"), "{stdout}");
    assert!(!stdout.contains("W_WAIVER_EXPIRING_SOON"), "{stdout}");
}

#[test]
fn balance_flag_spreads_finos_scps_and_silences_budget_warning() {
    let root = repo_root();
    let base = [
        "check",
        FINOS_SPEC,
        "--now",
        FINOS_NOW,
        "--warn-expiring-days",
        "0",
        "--format",
        "json",
    ];
    let budgets = |out: &Output| -> (serde_json::Value, Vec<Diagnostic>) {
        let report: serde_json::Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("check JSON: {e}"));
        let diags = serde_json::from_value(report["diagnostics"].clone())
            .unwrap_or_else(|e| panic!("diagnostics: {e}"));
        (report["awsBudgets"].clone(), diags)
    };

    // Default sticky FFD packing leaves near-full slots.
    let out = run(&base, &root);
    assert_exit(&out, 0, "check finos default");
    let (_, diags) = budgets(&out);
    assert!(
        diags
            .iter()
            .any(|d| d.code == DiagnosticCode::W_SCP_BUDGET_HIGH),
        "{diags:#?}"
    );

    // `poly check --balance` keeps every slot under the 85% threshold.
    let balanced: Vec<&str> = base.iter().copied().chain(["--balance"]).collect();
    let out = run(&balanced, &root);
    assert_exit(&out, 0, "check finos --balance");
    let (rows, diags) = budgets(&out);
    assert!(
        !diags
            .iter()
            .any(|d| d.code == DiagnosticCode::W_SCP_BUDGET_HIGH),
        "{diags:#?}"
    );
    let rows = rows.as_array().cloned().unwrap_or_default();
    assert!(!rows.is_empty());
    assert!(
        rows.iter()
            .all(|r| r["status"] == "healthy" && r["utilizationPct"].as_u64() <= Some(80)),
        "{rows:#?}"
    );
    let strict: Vec<&str> = balanced.iter().copied().chain(["--strict"]).collect();
    assert_exit(&run(&strict, &root), 0, "check finos --balance --strict");

    // `poly compile --balance` emits the same balanced slots and a stable lockfile.
    let dir = fresh_dir("balance");
    let out_dir = path_str(&dir.join("out"));
    let compile_args = [
        "compile",
        FINOS_SPEC,
        "--out",
        &out_dir,
        "--emit",
        "bundle",
        "--now",
        FINOS_NOW,
        "--balance",
    ];
    assert_exit(&run(&compile_args, &root), 0, "compile finos --balance");
    let bundle: PolicyBundle = read_json(&dir.join("out/policy-bundle.v1.json"));
    assert!(bundle.aws.scps.len() >= 2);
    assert!(
        bundle
            .aws
            .scps
            .iter()
            .all(|d| d.byte_len * 100 <= 5120 * 80),
        "{:?}",
        bundle
            .aws
            .scps
            .iter()
            .map(|d| d.byte_len)
            .collect::<Vec<_>>()
    );
    let lock_before = fs::read_to_string(dir.join("out/policy.lock.json"))
        .unwrap_or_else(|e| panic!("lockfile: {e}"));
    assert_exit(&run(&compile_args, &root), 0, "recompile finos --balance");
    let again: PolicyBundle = read_json(&dir.join("out/policy-bundle.v1.json"));
    assert_eq!(again.aws, bundle.aws, "balanced packing is deterministic");
    let lock_after = fs::read_to_string(dir.join("out/policy.lock.json"))
        .unwrap_or_else(|e| panic!("lockfile: {e}"));
    assert_eq!(lock_before, lock_after, "balanced lockfile is stable");
}

#[test]
fn check_clean_golden_spec_passes_strict() {
    let root = repo_root();
    let out = run(
        &[
            "check",
            "tests/golden/01-restrict-regions/spec.json",
            "--now",
            NOW,
            "--strict",
        ],
        &root,
    );
    assert_exit(&out, 0, "check golden 01 --strict");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("OK: 0 error(s), 0 warning(s)"), "{stdout}");
}

#[test]
fn check_surfaces_expired_waivers_and_compile_errors() {
    let root = repo_root();
    let out = run(
        &[
            "check",
            "tests/golden/05-org-edge-cases/spec-expired-waiver.json",
            "--now",
            NOW,
            "--format",
            "json",
        ],
        &root,
    );
    assert_exit(&out, 1, "check expired waiver");
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("check JSON: {e}"));
    assert_eq!(report["hasErrors"], true);
    let diags: Vec<Diagnostic> = serde_json::from_value(report["diagnostics"].clone())
        .unwrap_or_else(|e| panic!("diagnostics: {e}"));
    let expired = diags
        .iter()
        .filter(|d| d.code == DiagnosticCode::E_WAIVER_EXPIRED)
        .count();
    assert_eq!(
        expired, 1,
        "compile + check expiry deduplicated: {diags:#?}"
    );

    // Compile-only errors (no waiver involved) are folded into the report.
    let out = run(
        &[
            "check",
            "tests/golden/05-org-edge-cases/spec-scp-overflow.json",
            "--now",
            NOW,
        ],
        &root,
    );
    assert_exit(&out, 1, "check scp overflow");
    let stdout = text(&out.stdout);
    assert!(stdout.contains("E_AWS_SCP_BUDGET_EXCEEDED"), "{stdout}");
    assert!(stdout.contains("FAIL: "), "{stdout}");
}

// ---------------------------------------------------------------------------
// poly import
// ---------------------------------------------------------------------------

const BREAK_GLASS: &str = "arn:aws:iam::*:role/OrgBreakGlass*";

/// Write one legacy AWS Organizations policy document (`Version` + `Statement`) to `dir/name`.
fn write_policy_doc(dir: &Path, name: &str, statements: serde_json::Value) -> PathBuf {
    let doc = serde_json::json!({ "Version": "2012-10-17", "Statement": statements });
    let path = dir.join(name);
    let raw = serde_json::to_string_pretty(&doc).unwrap_or_else(|e| panic!("encode {name}: {e}"));
    fs::write(&path, raw).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    path
}

fn import_json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "import JSON report: {e}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            text(&out.stdout),
            text(&out.stderr)
        )
    })
}

fn finding_kinds(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|f| f["kind"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn sum_documents(report: &serde_json::Value, field: &str) -> u64 {
    report["documents"]
        .as_array()
        .map(|docs| docs.iter().filter_map(|d| d[field].as_u64()).sum())
        .unwrap_or_default()
}

/// True when an IAM statement's `Condition` excludes `principal` via `aws:PrincipalArn`.
fn excludes_principal(stmt: &serde_json::Value, principal: &str) -> bool {
    let Some(ops) = stmt["Condition"].as_object() else {
        return false;
    };
    ops.values().any(|keys| match &keys["aws:PrincipalArn"] {
        serde_json::Value::String(s) => s == principal,
        serde_json::Value::Array(items) => items.iter().any(|v| v == principal),
        _ => false,
    })
}

#[test]
fn import_legacy_scps_and_compile_generated_ts_end_to_end() {
    let project = fresh_dir("import-roundtrip");
    link_dsl_package(&project);
    let legacy = project.join("legacy-scps");
    fs::create_dir_all(&legacy).unwrap_or_else(|e| panic!("create legacy dir: {e}"));
    write_policy_doc(
        &legacy,
        "01-regions.json",
        serde_json::json!([{
            "Sid": "DenyOutsideApprovedRegions",
            "Effect": "Deny",
            "NotAction": [
                "budgets:*",
                "ce:*",
                "cloudfront:*",
                "globalaccelerator:*",
                "iam:*",
                "organizations:*",
                "route53:*",
                "shield:*",
                "sts:*",
                "support:*",
                "waf:*"
            ],
            "Resource": "*",
            "Condition": {
                "StringNotEquals": { "aws:RequestedRegion": ["us-east-1", "us-west-2"] },
                "ArnNotLike": { "aws:PrincipalArn": [BREAK_GLASS] }
            }
        }]),
    );
    write_policy_doc(
        &legacy,
        "02-audit-and-custom.json",
        serde_json::json!([
            { "Sid": "FullAWSAccess", "Effect": "Allow", "Action": "*", "Resource": "*" },
            {
                "Sid": "ProtectCloudTrail",
                "Effect": "Deny",
                "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"],
                "Resource": "*",
                "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
            },
            {
                "Sid": "DenyLargeInstances",
                "Effect": "Deny",
                "Action": "ec2:RunInstances",
                "Resource": "arn:aws:ec2:*:*:instance/*",
                "Condition": {
                    "StringNotEquals": { "ec2:InstanceType": ["t3.micro", "t3.small"] },
                    "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS }
                }
            }
        ]),
    );
    // Non-JSON files in the directory are ignored.
    fs::write(legacy.join("README.md"), "legacy SCP export\n")
        .unwrap_or_else(|e| panic!("write README.md: {e}"));

    let migrated = project.join("migrated.ts");
    let out = run(
        &[
            "import",
            "legacy-scps",
            "--out",
            &path_str(&migrated),
            "--target-id",
            "r-ab12",
            "--org-id",
            "o-org1234567",
            "--format",
            "json",
        ],
        &project,
    );
    assert_exit(&out, 0, "import legacy-scps");
    let report = import_json(&out);
    assert_eq!(report["hasErrors"], false);
    assert_eq!(report["hasWarnings"], false);
    let names: Vec<&str> = report["documents"]
        .as_array()
        .map(|docs| docs.iter().filter_map(|d| d["name"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names, ["01-regions.json", "02-audit-and-custom.json"]);
    assert!(sum_documents(&report, "liftedControls") >= 2, "{report:#}");
    assert!(sum_documents(&report, "escapeHatches") >= 1, "{report:#}");
    assert_eq!(finding_kinds(&report), ["full_aws_access_allow"]);

    let ts = fs::read_to_string(&migrated).unwrap_or_else(|e| panic!("read migrated.ts: {e}"));
    assert_eq!(report["generatedTs"].as_str(), Some(ts.as_str()));
    assert!(ts.contains("awsOrgId: \"o-org1234567\""), "{ts}");
    assert!(
        ts.contains("aws: [{ kind: \"root\", id: \"r-ab12\" }]"),
        "{ts}"
    );
    assert!(ts.contains("controls.restrictRegions("), "{ts}");
    assert!(ts.contains("controls.protectAuditLogging("), "{ts}");
    assert!(ts.contains("escapeHatch.awsScp("), "{ts}");

    // The generated file is a real @poly/dsl module: compile it through Bun.
    let dist = project.join("dist");
    let out = run(
        &[
            "compile",
            &path_str(&migrated),
            "--now",
            NOW,
            "--emit",
            "all",
            "--out",
            &path_str(&dist),
        ],
        &project,
    );
    assert_exit(&out, 0, "compile migrated.ts");
    let bundle: PolicyBundle = read_json(&dist.join("policy-bundle.v1.json"));
    let tf_main = dist.join("tf/aws/main.tf.json");
    assert!(tf_main.is_file(), "missing {}", tf_main.display());
    let tf = fs::read_to_string(&tf_main).unwrap_or_else(|e| panic!("read main.tf.json: {e}"));
    assert!(tf.contains("OrgBreakGlass*"), "{tf}");

    assert!(!bundle.aws.scps.is_empty(), "no SCPs compiled");
    let mut denies = 0usize;
    for scp in &bundle.aws.scps {
        let doc: serde_json::Value = serde_json::from_str(&scp.document_json)
            .unwrap_or_else(|e| panic!("SCP document JSON: {e}"));
        let statements = doc["Statement"].as_array().cloned().unwrap_or_default();
        for stmt in statements.iter().filter(|s| s["Effect"] == "Deny") {
            denies += 1;
            assert!(
                excludes_principal(stmt, BREAK_GLASS),
                "SCP Deny statement lacks break-glass exclusion: {stmt:#}"
            );
        }
    }
    assert!(
        denies >= 3,
        "expected >= 3 compiled Deny statements, got {denies}"
    );
    assert!(
        bundle
            .aws
            .scps
            .iter()
            .any(|scp| scp.document_json.contains("DenyLargeInstances")),
        "escape-hatch Sid survives compilation"
    );
}

#[test]
fn import_missing_break_glass_warns_and_strict_fails() {
    let dir = fresh_dir("import-warn");
    let doc = write_policy_doc(
        &dir,
        "trail.json",
        serde_json::json!([{
            "Sid": "ProtectTrail",
            "Effect": "Deny",
            "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"],
            "Resource": "*"
        }]),
    );
    let doc = path_str(&doc);

    let out = run(&["import", &doc], &dir);
    assert_exit(&out, 0, "import missing break-glass (text)");
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("poly import: 1 document(s)"), "{stdout}");
    assert!(
        stdout.contains("[warning] missing_break_glass trail.json#ProtectTrail"),
        "{stdout}"
    );

    let out = run(&["import", &doc, "--format", "markdown"], &dir);
    assert_exit(&out, 0, "import missing break-glass (markdown)");
    let md = text(&out.stdout);
    assert!(md.starts_with("# Poly AWS import report\n"), "{md}");
    assert!(md.contains("| warning | `missing_break_glass` |"), "{md}");

    let out = run(&["import", &doc, "--strict"], &dir);
    assert_exit(&out, 1, "import missing break-glass --strict");

    // A custom break-glass principal replaces the default in the generated org.
    let migrated = dir.join("custom-bg.ts");
    let out = run(
        &[
            "import",
            &doc,
            "--break-glass",
            "arn:aws:iam::*:role/EmergencyA",
            "--break-glass",
            "arn:aws:iam::*:role/EmergencyB",
            "--scope",
            "security",
            "--out",
            &path_str(&migrated),
        ],
        &dir,
    );
    assert_exit(&out, 0, "import --break-glass --scope");
    let ts = fs::read_to_string(&migrated).unwrap_or_else(|e| panic!("read custom-bg.ts: {e}"));
    assert!(
        ts.contains("\"arn:aws:iam::*:role/EmergencyA\", \"arn:aws:iam::*:role/EmergencyB\""),
        "{ts}"
    );
    assert!(!ts.contains("OrgBreakGlass"), "{ts}");
    assert!(ts.contains(".in(org.scopes.security)"), "{ts}");
}

#[test]
fn import_lockout_risk_exits_1_but_still_writes_migrated_ts() {
    let dir = fresh_dir("import-lockout");
    link_dsl_package(&dir);
    let doc = write_policy_doc(
        &dir,
        "lockout.json",
        serde_json::json!([{
            "Sid": "DenyOutsideEu",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1"] } }
        }]),
    );
    let migrated = dir.join("out/nested/migrated.ts");
    let out = run(
        &[
            "import",
            &path_str(&doc),
            "--out",
            &path_str(&migrated),
            "--format",
            "json",
        ],
        &dir,
    );
    assert_exit(&out, 1, "import lockout risk");
    let report = import_json(&out);
    assert_eq!(report["hasErrors"], true);
    assert!(
        finding_kinds(&report).iter().any(|k| k == "lockout_risk"),
        "{report:#}"
    );
    let ts = fs::read_to_string(&migrated)
        .unwrap_or_else(|e| panic!("--out must still be written on lockout risk: {e}"));
    assert!(
        ts.contains(&format!("awsPrincipalArns: [\"{BREAK_GLASS}\"]")),
        "migrated file configures break-glass:\n{ts}"
    );
    assert!(ts.contains("controls.restrictRegions("), "{ts}");

    // Compiling the migrated file remediates the legacy lockout: every Deny gains break-glass.
    let dist = dir.join("dist");
    let out = run(
        &[
            "compile",
            &path_str(&migrated),
            "--now",
            NOW,
            "--emit",
            "bundle",
            "--out",
            &path_str(&dist),
        ],
        &dir,
    );
    assert_exit(&out, 0, "compile migrated lockout.ts");
    let bundle: PolicyBundle = read_json(&dist.join("policy-bundle.v1.json"));
    let denies: Vec<serde_json::Value> = bundle
        .aws
        .scps
        .iter()
        .filter_map(|scp| serde_json::from_str::<serde_json::Value>(&scp.document_json).ok())
        .flat_map(|doc| doc["Statement"].as_array().cloned().unwrap_or_default())
        .filter(|stmt| stmt["Effect"] == "Deny")
        .collect();
    assert!(!denies.is_empty(), "no compiled Deny statements");
    assert!(
        denies
            .iter()
            .all(|stmt| excludes_principal(stmt, BREAK_GLASS)),
        "{denies:#?}"
    );
}

#[test]
fn import_schema_drift_is_reported_unless_no_schemas() {
    let dir = fresh_dir("import-drift");
    let doc = write_policy_doc(
        &dir,
        "coffee.json",
        serde_json::json!([{
            "Sid": "DenyCoffee",
            "Effect": "Deny",
            "Action": "s3:MakeCoffee",
            "Resource": "*",
            "Condition": { "ArnNotLike": { "aws:PrincipalArn": BREAK_GLASS } }
        }]),
    );
    let doc = path_str(&doc);

    let out = run(&["import", &doc, "--format", "json"], &dir);
    assert_exit(&out, 0, "import schema drift");
    let report = import_json(&out);
    assert_eq!(report["hasWarnings"], true);
    assert!(
        finding_kinds(&report).iter().any(|k| k == "schema_drift"),
        "{report:#}"
    );
    let drift = report["findings"]
        .as_array()
        .and_then(|items| items.iter().find(|f| f["kind"] == "schema_drift"))
        .cloned()
        .unwrap_or_default();
    assert!(
        drift["message"]
            .as_str()
            .is_some_and(|m| m.contains("s3:MakeCoffee")),
        "{drift:#}"
    );
    assert_exit(
        &run(&["import", &doc, "--strict"], &dir),
        1,
        "import schema drift --strict",
    );

    let out = run(&["import", &doc, "--no-schemas", "--format", "json"], &dir);
    assert_exit(&out, 0, "import --no-schemas");
    let report = import_json(&out);
    assert!(
        !finding_kinds(&report).iter().any(|k| k == "schema_drift"),
        "{report:#}"
    );
    assert_exit(
        &run(&["import", &doc, "--no-schemas", "--strict"], &dir),
        0,
        "import --no-schemas --strict",
    );

    // An explicit --schemas path that does not exist is an operating error.
    assert_exit(
        &run(&["import", &doc, "--schemas", "missing-pack.json"], &dir),
        1,
        "import --schemas missing",
    );
}

#[test]
fn import_rcp_lifts_enforce_data_perimeter() {
    let dir = fresh_dir("import-rcp");
    let doc = write_policy_doc(
        &dir,
        "perimeter.json",
        serde_json::json!([{
            "Sid": "EnforceOrgIdentities",
            "Effect": "Deny",
            "Principal": "*",
            "Action": ["s3:*", "kms:*"],
            "Resource": "*",
            "Condition": {
                "StringNotEqualsIfExists": { "aws:PrincipalOrgID": "o-a1b2c3d4e5" },
                "BoolIfExists": { "aws:PrincipalIsAWSService": "false" }
            }
        }]),
    );
    let migrated = dir.join("perimeter.ts");
    let out = run(
        &[
            "import",
            &path_str(&doc),
            "--rcp",
            "--out",
            &path_str(&migrated),
            "--format",
            "json",
        ],
        &dir,
    );
    assert_exit(&out, 0, "import --rcp");
    let report = import_json(&out);
    assert_eq!(report["documents"][0]["isRcp"], true);
    assert_eq!(
        report["policies"][0]["mapping"],
        serde_json::json!({ "type": "portable_control", "slug": "enforce_data_perimeter" })
    );
    let ts = fs::read_to_string(&migrated).unwrap_or_else(|e| panic!("read perimeter.ts: {e}"));
    assert!(ts.contains("awsOrgId: \"o-a1b2c3d4e5\""), "{ts}");
    assert!(ts.contains("controls.enforceDataPerimeter("), "{ts}");
}

#[test]
fn import_malformed_json_and_bad_paths_fail_clearly() {
    let dir = fresh_dir("import-bad");
    fs::write(dir.join("broken.json"), "{ \"Version\": \"2012-10-17\", ")
        .unwrap_or_else(|e| panic!("write broken.json: {e}"));
    let migrated = dir.join("never.ts");
    let out = run(
        &["import", "broken.json", "--out", &path_str(&migrated)],
        &dir,
    );
    assert_exit(&out, 1, "import malformed JSON");
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("[error] invalid_document broken.json"),
        "{stdout}"
    );
    assert!(stdout.contains("is not valid JSON"), "{stdout}");
    assert!(
        !migrated.exists(),
        "--out is skipped when nothing could be imported"
    );
    assert!(
        text(&out.stderr).contains("not writing"),
        "{}",
        text(&out.stderr)
    );

    let empty = dir.join("empty");
    fs::create_dir_all(&empty).unwrap_or_else(|e| panic!("create empty dir: {e}"));
    let out = run(&["import", "empty", "--format", "json"], &dir);
    assert_exit(&out, 1, "import empty dir");
    let envelope = import_json(&out);
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["kind"], "io");
    assert!(
        envelope["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("no *.json")),
        "{envelope:#}"
    );

    let out = run(&["import", "does-not-exist.json"], &dir);
    assert_exit(&out, 1, "import missing file");
    assert!(
        text(&out.stderr).contains("error[io]"),
        "{}",
        text(&out.stderr)
    );

    assert_exit(&run(&["import"], &dir), 2, "import without inputs");
    assert_exit(
        &run(&["import", "broken.json", "--bogus"], &dir),
        2,
        "import unknown flag",
    );
    let help = run(&["import", "--help"], &dir);
    assert_exit(&help, 0, "import --help");
    assert!(text(&help.stdout).contains("Usage: poly import <file-or-dir>..."));
}

// ---------------------------------------------------------------------------
// standalone single binary (no repo checkout on disk)
// ---------------------------------------------------------------------------

/// A fresh directory under the system temp dir whose cwd/parent chain holds no `schemas/` or
/// `packages/` directory, so `poly` must fall back to its embedded SchemaPack and evaluator.
fn standalone_dir() -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("poly-standalone-test-{}-{n}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap_or_else(|e| panic!("clean {}: {e}", dir.display()));
    }
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    for ancestor in dir.ancestors() {
        for rel in ["schemas", "packages"] {
            assert!(
                !ancestor.join(rel).exists(),
                "standalone dir {} must not see {}",
                dir.display(),
                ancestor.join(rel).display()
            );
        }
    }
    dir
}

#[test]
fn standalone_binary_outside_repo_uses_embedded_schemas_and_inline_evaluator() {
    let dir = standalone_dir();
    let poly = dir.join("poly");
    fs::copy(env!("CARGO_BIN_EXE_poly"), &poly).unwrap_or_else(|e| panic!("copy poly binary: {e}"));
    let run_standalone = |args: &[&str]| -> Output {
        // On Linux, copying an executable while sibling test threads fork() can transiently
        // return ETXTBSY (ExecutableFileBusy) until the forked child completes exec().
        for attempt in 0..10 {
            match Command::new(&poly)
                .args(args)
                .current_dir(&dir)
                .env_remove("POLY_DSL_EVAL")
                .output()
            {
                Ok(out) => return out,
                Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 9 => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(err) => panic!("failed to spawn standalone poly {args:?}: {err}"),
            }
        }
        unreachable!("retry loop always returns or panics")
    };

    let version = run_standalone(&["--version"]);
    assert_exit(&version, 0, "standalone --version");
    let version = text(&version.stdout);
    assert!(
        version.starts_with(concat!("poly ", env!("CARGO_PKG_VERSION"), " (")),
        "{version}"
    );

    let spec_json =
        fs::read_to_string(repo_root().join("tests/golden/01-restrict-regions/spec.json"))
            .unwrap_or_else(|e| panic!("read golden 01 spec: {e}"));
    fs::write(dir.join("spec.json"), &spec_json).unwrap_or_else(|e| panic!("write spec.json: {e}"));

    let out = run_standalone(&[
        "compile",
        "spec.json",
        "--now",
        NOW,
        "--emit",
        "all",
        "--out",
        "out",
    ]);
    assert_exit(&out, 0, "standalone compile spec.json --emit all");
    let json_bundle: PolicyBundle = read_json(&dir.join("out/policy-bundle.v1.json"));
    assert!(dir.join("out/tf").is_dir(), "--emit all writes Terraform");

    let out = run_standalone(&["check", "spec.json", "--now", NOW]);
    assert_exit(&out, 0, "standalone check spec.json");

    write_policy_doc(
        &dir,
        "legacy.json",
        serde_json::json!([{
            "Sid": "DenyOutsideApprovedRegions",
            "Effect": "Deny",
            "NotAction": ["iam:*", "organizations:*", "sts:*"],
            "Resource": "*",
            "Condition": {
                "StringNotEquals": { "aws:RequestedRegion": ["us-east-1"] },
                "ArnNotLike": { "aws:PrincipalArn": [BREAK_GLASS] }
            }
        }]),
    );
    let out = run_standalone(&["import", "legacy.json", "--format", "json"]);
    assert_exit(&out, 0, "standalone import legacy.json");
    let report = import_json(&out);
    assert_eq!(report["hasErrors"], false, "{report:#}");
    assert!(
        report["policies"].as_array().is_some_and(|p| !p.is_empty()),
        "{report:#}"
    );

    // A plain `.ts` module (no @poly/dsl on disk) via the inline `bun -e` evaluator; the
    // canonical spec it prints must compile to exactly the JSON-input bundle.
    fs::write(
        dir.join("sample.ts"),
        format!("const spec = {spec_json};\nexport default spec;\n"),
    )
    .unwrap_or_else(|e| panic!("write sample.ts: {e}"));
    let out = run_standalone(&[
        "compile",
        "sample.ts",
        "--now",
        NOW,
        "--emit",
        "bundle",
        "--out",
        "out-ts",
    ]);
    assert_exit(&out, 0, "standalone compile sample.ts via inline evaluator");
    let ts_bundle: PolicyBundle = read_json(&dir.join("out-ts/policy-bundle.v1.json"));
    assert_eq!(ts_bundle, json_bundle);

    // The inline evaluator still rejects non-PolicySpec default exports.
    fs::write(
        dir.join("bad.ts"),
        "export default { schemaVersion: \"nope\" };\n",
    )
    .unwrap_or_else(|e| panic!("write bad.ts: {e}"));
    let out = run_standalone(&["compile", "bad.ts", "--out", "out-bad"]);
    assert_exit(&out, 1, "standalone compile bad.ts");
    assert!(
        text(&out.stderr).contains("not a valid PolicySpec"),
        "{}",
        text(&out.stderr)
    );

    fs::remove_dir_all(&dir).unwrap_or_else(|e| panic!("clean {}: {e}", dir.display()));
}

// ---------------------------------------------------------------------------
// poly import --cloud azure|gcp
// ---------------------------------------------------------------------------

const AZURE_BREAK_GLASS: &str = "11111111-2222-3333-4444-555555555555";
const AZURE_MG_SCOPE: &str = "/providers/Microsoft.Management/managementGroups/mg-corp";
const GCP_ORG: &str = "organizations/123456789012";
const GCP_BREAK_GLASS: &str =
    "serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com";

fn write_json_file(dir: &Path, name: &str, value: &serde_json::Value) -> PathBuf {
    let path = dir.join(name);
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|e| panic!("encode {name}: {e}"));
    fs::write(&path, raw).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    path
}

/// Flattened `az policy assignment list` entry at the `mg-corp` management group.
fn azure_assignment(
    name: &str,
    definition_id: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "displayName": name,
        "type": "Microsoft.Authorization/policyAssignments",
        "id": format!("{AZURE_MG_SCOPE}/providers/Microsoft.Authorization/policyAssignments/{name}"),
        "scope": AZURE_MG_SCOPE,
        "policyDefinitionId": definition_id,
        "enforcementMode": "Default",
        "parameters": params,
    })
}

fn azure_custom_id(name: &str) -> String {
    format!("{AZURE_MG_SCOPE}/providers/Microsoft.Authorization/policyDefinitions/{name}")
}

/// ARM-shaped custom `deny` definition on storage accounts.
fn azure_storage_deny(name: &str, condition: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "id": azure_custom_id(name),
        "type": "Microsoft.Authorization/policyDefinitions",
        "properties": {
            "displayName": name,
            "policyType": "Custom",
            "mode": "Indexed",
            "parameters": {},
            "policyRule": {
                "if": { "allOf": [
                    { "field": "type", "equals": "Microsoft.Storage/storageAccounts" },
                    condition
                ]},
                "then": { "effect": "deny" }
            }
        }
    })
}

fn write_azure_export(dir: &Path) {
    fs::create_dir_all(dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    write_json_file(
        dir,
        "01-assignments.json",
        &serde_json::json!({ "value": [
            azure_assignment(
                "allowed-regions",
                "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c",
                serde_json::json!({ "listOfAllowedLocations": { "value": ["eastus", "westus2"] } }),
            ),
            azure_assignment("deny-http-storage", &azure_custom_id("deny-http-storage"), serde_json::json!({})),
            azure_assignment("deny-legacy-tls", &azure_custom_id("DenyLegacyTls"), serde_json::json!({})),
        ]}),
    );
    write_json_file(
        dir,
        "02-definitions.json",
        &serde_json::json!([
            azure_storage_deny(
                "deny-http-storage",
                serde_json::json!({
                    "field": "Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly",
                    "notEquals": true
                }),
            ),
            azure_storage_deny(
                "DenyLegacyTls",
                serde_json::json!({
                    "field": "Microsoft.Storage/storageAccounts/minimumTlsVersion",
                    "notEquals": "TLS1_2"
                }),
            ),
        ]),
    );
    fs::write(dir.join("NOTES.txt"), "az policy export\n")
        .unwrap_or_else(|e| panic!("write NOTES.txt: {e}"));
}

fn compile_generated(project: &Path, ts: &Path, dist: &Path) -> PolicyBundle {
    let out = run(
        &[
            "compile",
            &path_str(ts),
            "--now",
            NOW,
            "--emit",
            "all",
            "--out",
            &path_str(dist),
        ],
        project,
    );
    assert_exit(&out, 0, &format!("compile {}", ts.display()));
    let bundle: PolicyBundle = read_json(&dist.join("policy-bundle.v1.json"));
    assert_eq!(bundle.schema_version, poly_ir::POLICY_BUNDLE_VERSION);
    bundle
}

#[test]
fn import_azure_policies_and_compile_generated_ts_end_to_end() {
    let project = fresh_dir("import-azure-roundtrip");
    link_dsl_package(&project);
    let export = project.join("azure-export");
    write_azure_export(&export);

    let migrated = project.join("migrated-az.ts");
    let out = run(
        &[
            "import",
            "--cloud",
            "azure",
            "azure-export",
            "--out",
            "migrated-az.ts",
            "--break-glass",
            AZURE_BREAK_GLASS,
            "--format",
            "markdown",
        ],
        &project,
    );
    assert_exit(&out, 0, "import --cloud azure");
    let md = text(&out.stdout);
    assert!(md.starts_with("# Poly Azure import report"), "{md}");
    assert!(md.contains("| 01-assignments.json |"), "{md}");
    assert!(md.contains("| 02-definitions.json |"), "{md}");
    assert!(
        !md.contains("NOTES.txt"),
        "non-JSON files are ignored: {md}"
    );
    assert!(md.contains("`restrict-regions`"), "{md}");
    assert!(md.contains("`require-tls-in-transit`"), "{md}");
    assert!(md.contains("escape hatch `azure_policy`"), "{md}");
    assert!(md.contains("0 error(s), 0 warning(s)"), "{md}");
    assert!(text(&out.stderr).contains("wrote migrated-az.ts"));

    let ts = fs::read_to_string(&migrated).unwrap_or_else(|e| panic!("read migrated-az.ts: {e}"));
    assert!(ts.contains("poly import --cloud azure"), "{ts}");
    assert!(
        ts.contains(&format!("azurePrincipalIds: [\"{AZURE_BREAK_GLASS}\"]")),
        "{ts}"
    );
    assert!(
        ts.contains("{ kind: \"management_group\", id: \"mg-corp\" }"),
        "{ts}"
    );
    assert!(ts.contains("controls.restrictRegions("), "{ts}");
    assert!(ts.contains("escapeHatch.azurePolicy("), "{ts}");

    let dist = project.join("dist");
    let bundle = compile_generated(&project, &migrated, &dist);
    assert!(!bundle.azure.assignments.is_empty(), "no Azure assignments");
    assert!(
        bundle
            .azure
            .custom_definitions
            .iter()
            .any(|d| d.policy_rule.to_string().contains("minimumTlsVersion")),
        "escape-hatch rule survives compilation"
    );
    let tf_main = dist.join("tf/azure/main.tf.json");
    let tf: serde_json::Value = read_json(&tf_main);
    assert!(tf.get("resource").is_some(), "{tf:#}");
    assert!(!dist.join("tf/aws").exists() && !dist.join("tf/gcp").exists());

    // Exit-code parity: malformed input is an audit error (exit 1) and `--strict` fails on
    // warnings (a `DoNotEnforce` assignment), but plain runs with warnings still pass.
    let broken = project.join("broken");
    fs::create_dir_all(&broken).unwrap_or_else(|e| panic!("create broken: {e}"));
    fs::write(broken.join("bad.json"), "{ not json").unwrap_or_else(|e| panic!("write: {e}"));
    let out = run(
        &["import", "--cloud", "azure", "broken", "--format", "json"],
        &project,
    );
    assert_exit(&out, 1, "import --cloud azure malformed JSON");
    let report = import_json(&out);
    assert_eq!(report["summary"]["hasErrors"], true, "{report:#}");
    assert_eq!(finding_kinds(&report), ["invalid_document"]);

    let mut dne = azure_assignment(
        "tags",
        "/providers/Microsoft.Authorization/policyDefinitions/871b6d14-10aa-478d-b590-94f262ecfa99",
        serde_json::json!({ "tagName": { "value": "env" } }),
    );
    dne["enforcementMode"] = serde_json::json!("DoNotEnforce");
    let dne_path = write_json_file(&project, "dne.json", &serde_json::json!([dne]));
    let args = [
        "import",
        "--cloud",
        "azure",
        &path_str(&dne_path),
        "--format",
        "json",
    ];
    let out = run(&args, &project);
    assert_exit(&out, 0, "import --cloud azure DoNotEnforce (warning)");
    assert_eq!(finding_kinds(&import_json(&out)), ["non_preventive_effect"]);
    let strict = [&args[..], &["--strict"]].concat();
    assert_exit(&run(&strict, &project), 1, "import --cloud azure --strict");

    // AWS-only flags are usage errors for other clouds.
    let out = run(
        &["import", "--cloud", "azure", "azure-export", "--rcp"],
        &project,
    );
    assert_exit(&out, 2, "--rcp with --cloud azure");
    assert!(text(&out.stderr).contains("only supported with --cloud aws"));
    let out = run(
        &["import", "--cloud", "gcp", "x.json", "--org-id", "o-1"],
        &project,
    );
    assert_exit(&out, 2, "--org-id with --cloud gcp");
    assert_exit(
        &run(&["import", "--cloud", "oci", "x.json"], &project),
        2,
        "unknown --cloud",
    );
}

#[test]
fn import_gcp_policies_and_compile_generated_ts_end_to_end() {
    let project = fresh_dir("import-gcp-roundtrip");
    link_dsl_package(&project);
    let export = project.join("gcp-export");
    fs::create_dir_all(&export).unwrap_or_else(|e| panic!("create gcp-export: {e}"));
    let policy = |constraint: &str, rules: serde_json::Value| {
        serde_json::json!({
            "name": format!("{GCP_ORG}/policies/{constraint}"),
            "etag": "BwYabc123=",
            "spec": { "rules": rules },
        })
    };
    write_json_file(
        &export,
        "01-org-policies.json",
        &serde_json::json!([
            policy(
                "gcp.resourceLocations",
                serde_json::json!([{ "values": { "allowedValues": ["in:us-east1-locations"] } }])
            ),
            policy(
                "storage.publicAccessPrevention",
                serde_json::json!([{ "enforce": true }])
            ),
            policy(
                "custom.requireCmk",
                serde_json::json!([{ "enforce": true }])
            ),
            policy(
                "custom.gkeTeamLabel",
                serde_json::json!([{ "enforce": true }])
            ),
        ]),
    );
    write_json_file(
        &export,
        "02-custom-constraints.json",
        &serde_json::json!({ "customConstraints": [
            {
                "name": format!("{GCP_ORG}/customConstraints/custom.requireCmk"),
                "resourceTypes": ["storage.googleapis.com/Bucket"],
                "methodTypes": ["CREATE", "UPDATE"],
                "condition": "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == \"\"",
                "actionType": "DENY",
                "displayName": "Require CMK"
            },
            {
                "name": format!("{GCP_ORG}/customConstraints/custom.gkeTeamLabel"),
                "resourceTypes": ["container.googleapis.com/Cluster"],
                "methodTypes": ["CREATE"],
                "condition": "!('team' in resource.resourceLabels)",
                "actionType": "DENY",
                "displayName": "GKE team label"
            }
        ]}),
    );

    let migrated = project.join("migrated-gcp.ts");
    let out = run(
        &[
            "import",
            "--cloud=gcp",
            "gcp-export",
            "--out",
            "migrated-gcp.ts",
            "--break-glass",
            GCP_BREAK_GLASS,
            "--format",
            "json",
        ],
        &project,
    );
    assert_exit(&out, 0, "import --cloud gcp");
    let report = import_json(&out);
    assert_eq!(report["summary"]["hasErrors"], false, "{report:#}");
    assert_eq!(report["summary"]["hasWarnings"], false, "{report:#}");
    assert_eq!(report["summary"]["policiesRead"], 4, "{report:#}");
    assert_eq!(report["summary"]["customConstraintsRead"], 2, "{report:#}");
    assert_eq!(report["summary"]["liftedControls"], 3, "{report:#}");
    assert_eq!(report["summary"]["escapeHatches"], 1, "{report:#}");
    let names: Vec<&str> = report["documents"]
        .as_array()
        .map(|docs| docs.iter().filter_map(|d| d["name"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(
        names,
        ["01-org-policies.json", "02-custom-constraints.json"]
    );
    assert_eq!(finding_kinds(&report), ["unsupported_pattern"]);

    let ts = fs::read_to_string(&migrated).unwrap_or_else(|e| panic!("read migrated-gcp.ts: {e}"));
    assert_eq!(report["generatedTs"].as_str(), Some(ts.as_str()));
    assert!(
        ts.contains(&format!("gcpPrincipals: [\"{GCP_BREAK_GLASS}\"]")),
        "{ts}"
    );
    assert!(
        ts.contains(&format!("{{ kind: \"organization\", id: \"{GCP_ORG}\" }}")),
        "{ts}"
    );
    assert!(ts.contains("controls.restrictRegions("), "{ts}");
    assert!(ts.contains("controls.requireCmkEncryption("), "{ts}");

    let dist = project.join("dist");
    let bundle = compile_generated(&project, &migrated, &dist);
    assert!(!bundle.gcp.org_policies.is_empty(), "no GCP org policies");
    assert!(
        bundle
            .gcp
            .custom_constraints
            .iter()
            .any(|c| c.condition_cel.contains("resourceLabels")),
        "escape-hatch CEL survives compilation"
    );
    let tf: serde_json::Value = read_json(&dist.join("tf/gcp/main.tf.json"));
    assert!(tf.get("resource").is_some(), "{tf:#}");
    assert!(!dist.join("tf/aws").exists() && !dist.join("tf/azure").exists());

    // --target overrides the fallback organization for parentless documents; bad targets
    // are usage errors.
    let out = run(
        &[
            "import",
            "--cloud",
            "gcp",
            "gcp-export",
            "--target",
            "folders/42",
            "--format",
            "text",
        ],
        &project,
    );
    assert_exit(&out, 0, "import --cloud gcp --target folders/42");
    let out = run(
        &[
            "import",
            "--cloud",
            "gcp",
            "gcp-export",
            "--target",
            "billingAccounts/1",
        ],
        &project,
    );
    assert_exit(&out, 2, "import --cloud gcp bad --target");

    // dryRunSpec-only policies warn: exit 0 by default, exit 1 with --strict.
    let dry = write_json_file(
        &project,
        "dry-run.json",
        &serde_json::json!([{
            "name": format!("{GCP_ORG}/policies/storage.publicAccessPrevention"),
            "dryRunSpec": { "rules": [{ "enforce": true }] },
        }]),
    );
    let args = [
        "import",
        "--cloud",
        "gcp",
        &path_str(&dry),
        "--format",
        "json",
    ];
    let out = run(&args, &project);
    assert_exit(&out, 0, "import --cloud gcp dryRunSpec (warning)");
    assert_eq!(finding_kinds(&import_json(&out)), ["dry_run_only"]);
    let strict = [&args[..], &["--strict"]].concat();
    assert_exit(&run(&strict, &project), 1, "import --cloud gcp --strict");
}

// ---------------------------------------------------------------------------
// poly drift
// ---------------------------------------------------------------------------

#[test]
fn drift_in_sync_and_tampered_snapshots_with_fail_on_drift() {
    use poly_core::drift::{LiveOrgSnapshot, ObservedAwsPolicy};
    use poly_ir::{AwsPolicyType, AzureEnforcementMode};

    let dir = fresh_dir("drift");
    let golden = repo_root().join(GOLDEN_02_BUNDLE);
    let bundle: PolicyBundle = read_json(&golden);
    let golden = path_str(&golden);

    // In sync: a snapshot generated from the bundle itself.
    let mut snapshot = LiveOrgSnapshot::from_bundle(&bundle);
    snapshot.captured_at_utc = Some(NOW.to_owned());
    let clean = dir.join("snapshot-clean.json");
    write_json_file(
        &dir,
        "snapshot-clean.json",
        &serde_json::to_value(&snapshot).unwrap_or_default(),
    );
    let out = run(
        &["drift", &golden, &path_str(&clean), "--fail-on-drift"],
        &dir,
    );
    assert_exit(&out, 0, "drift in-sync --fail-on-drift");
    assert!(
        text(&out.stdout).starts_with("No drift detected"),
        "{}",
        text(&out.stdout)
    );

    // Tamper: drop an AWS SCP, stop enforcing the Azure assignment, add a shadow SCP.
    let dropped = bundle
        .aws
        .scps
        .last()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| panic!("golden 02 has AWS SCPs"));
    snapshot.aws.policies.retain(|p| p.name != dropped);
    let assignment = snapshot
        .azure
        .assignments
        .first_mut()
        .unwrap_or_else(|| panic!("golden 02 has an Azure assignment"));
    assignment.enforcement_mode = AzureEnforcementMode::DoNotEnforce;
    let assignment_name = assignment.name.clone();
    snapshot.aws.policies.push(ObservedAwsPolicy {
        name: "ShadowClickOpsDenyAll".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#.to_owned(),
        attached_target_ids: vec!["ou-shadow-0001".to_owned()],
    });
    let tampered = path_str(&write_json_file(
        &dir,
        "snapshot-tampered.json",
        &serde_json::to_value(&snapshot).unwrap_or_default(),
    ));

    let out = run(&["drift", &golden, &tampered, "--format", "text"], &dir);
    assert_exit(&out, 0, "drift tampered (report only)");
    let txt = text(&out.stdout);
    assert!(txt.starts_with("Drift detected:"), "{txt}");
    assert!(txt.contains("missing_in_cloud"), "{txt}");
    assert!(txt.contains(&dropped), "{txt}");
    assert!(txt.contains("content_drifted"), "{txt}");
    assert!(txt.contains(&assignment_name), "{txt}");
    assert!(txt.contains("DoNotEnforce"), "{txt}");
    assert!(txt.contains("unmanaged_in_cloud"), "{txt}");
    assert!(txt.contains("ShadowClickOpsDenyAll"), "{txt}");
    assert!(txt.contains(&format!("observed at {NOW}")), "{txt}");

    let out = run(&["drift", &golden, &tampered, "--format", "markdown"], &dir);
    assert_exit(&out, 0, "drift tampered markdown");
    let md = text(&out.stdout);
    assert!(md.starts_with("## Poly drift report"), "{md}");
    assert!(md.contains("[!CAUTION]"), "{md}");
    assert!(md.contains("ShadowClickOpsDenyAll"), "{md}");

    let out = run(&["drift", &golden, &tampered, "--format", "json"], &dir);
    assert_exit(&out, 0, "drift tampered json");
    let report = import_json(&out);
    assert_eq!(report["hasDrift"], true, "{report:#}");
    assert_eq!(report["hasCriticalDrift"], true, "{report:#}");
    assert_eq!(report["summary"]["missing"], 1, "{report:#}");
    assert_eq!(report["summary"]["unmanaged"], 1, "{report:#}");
    assert!(
        report["summary"]["contentDrifted"].as_u64() >= Some(1),
        "{report:#}"
    );

    let out = run(&["drift", &golden, &tampered, "--fail-on-drift"], &dir);
    assert_exit(&out, 1, "drift tampered --fail-on-drift");

    // --no-unmanaged omits the shadow policy but still reports managed drift.
    let out = run(
        &[
            "drift",
            &golden,
            &tampered,
            "--no-unmanaged",
            "--format",
            "json",
        ],
        &dir,
    );
    assert_exit(&out, 0, "drift --no-unmanaged");
    let report = import_json(&out);
    assert_eq!(report["summary"]["unmanaged"], 0, "{report:#}");
    assert!(!text(&out.stdout).contains("ShadowClickOpsDenyAll"));
    assert!(
        !finding_kinds(&report).contains(&"unmanaged_in_cloud".to_owned()),
        "{report:#}"
    );
    assert_eq!(report["hasDrift"], true, "{report:#}");

    // Only shadow policies: drift with defaults, no drift with --no-unmanaged.
    let mut shadow_only = LiveOrgSnapshot::from_bundle(&bundle);
    shadow_only.aws.policies.extend(
        snapshot
            .aws
            .policies
            .iter()
            .filter(|p| p.name == "ShadowClickOpsDenyAll")
            .cloned(),
    );
    let shadow = path_str(&write_json_file(
        &dir,
        "snapshot-shadow.json",
        &serde_json::to_value(&shadow_only).unwrap_or_default(),
    ));
    assert_exit(
        &run(&["drift", &golden, &shadow, "--fail-on-drift"], &dir),
        1,
        "shadow-only --fail-on-drift",
    );
    let out = run(
        &[
            "drift",
            &golden,
            &shadow,
            "--fail-on-drift",
            "--no-unmanaged",
        ],
        &dir,
    );
    assert_exit(&out, 0, "shadow-only --fail-on-drift --no-unmanaged");
    assert!(text(&out.stdout).starts_with("No drift detected"));

    // Missing / malformed inputs are operating errors (exit 1); bad usage is exit 2.
    let out = run(
        &["drift", &golden, "missing.json", "--format", "json"],
        &dir,
    );
    assert_exit(&out, 1, "drift missing snapshot");
    assert_eq!(import_json(&out)["error"]["kind"], "io");
    let bad = write_json_file(&dir, "bad.json", &serde_json::json!({ "aws": "nope" }));
    let out = run(&["drift", &golden, &path_str(&bad)], &dir);
    assert_exit(&out, 1, "drift malformed snapshot");
    assert!(
        text(&out.stderr).contains("not a valid LiveOrgSnapshot"),
        "{}",
        text(&out.stderr)
    );
    let wrong = write_json_file(
        &dir,
        "wrong.json",
        &serde_json::json!({ "schemaVersion": "live-snapshot.v0" }),
    );
    let out = run(&["drift", &golden, &path_str(&wrong)], &dir);
    assert_exit(&out, 1, "drift wrong snapshot version");
    assert!(
        text(&out.stderr).contains("live-snapshot.v1"),
        "{}",
        text(&out.stderr)
    );
    let out = run(&["drift", &path_str(&clean), &path_str(&clean)], &dir);
    assert_exit(&out, 1, "drift snapshot passed as bundle");
    assert!(
        text(&out.stderr).contains("PolicyBundle"),
        "{}",
        text(&out.stderr)
    );
    assert_exit(
        &run(&["drift", &golden], &dir),
        2,
        "drift missing snapshot arg",
    );
    assert_exit(
        &run(&["drift", &golden, &tampered, "--format", "yaml"], &dir),
        2,
        "drift bad --format",
    );
}

#[test]
fn drift_fail_on_severity_threshold_and_captured_clouds() {
    use poly_core::drift::{LiveOrgSnapshot, ObservedAwsPolicy};
    use poly_ir::{AwsPolicyType, Cloud};

    let dir = fresh_dir("drift-fail-on");
    let golden = repo_root().join(GOLDEN_02_BUNDLE);
    let bundle: PolicyBundle = read_json(&golden);
    let golden = path_str(&golden);
    let base = LiveOrgSnapshot::from_bundle(&bundle);
    let write = |name: &str, snap: &LiveOrgSnapshot| {
        path_str(&write_json_file(
            &dir,
            name,
            &serde_json::to_value(snap).unwrap_or_default(),
        ))
    };

    // Info only: a shadow SCP.
    let mut info_snap = base.clone();
    info_snap.aws.policies.push(ObservedAwsPolicy {
        name: "ShadowClickOps".to_owned(),
        policy_type: AwsPolicyType::ServiceControlPolicy,
        document_json: "{}".to_owned(),
        attached_target_ids: vec![],
    });
    let info = write("snapshot-info.json", &info_snap);

    // Warning (+ info): an extra attachment on a managed SCP plus the shadow SCP.
    let mut warning = info_snap;
    warning
        .aws
        .policies
        .first_mut()
        .unwrap_or_else(|| panic!("golden 02 has AWS SCPs"))
        .attached_target_ids
        .push("123456789012".to_owned());
    let warning = write("snapshot-warning.json", &warning);

    // Critical: a managed SCP is missing.
    let mut critical = base.clone();
    critical.aws.policies.remove(0);
    let critical = write("snapshot-critical.json", &critical);

    let clean = write("snapshot-clean.json", &base);

    let cases: &[(&str, &str, i32)] = &[
        (&clean, "critical", 0),
        (&clean, "warning", 0),
        (&clean, "info", 0),
        (&info, "critical", 0),
        (&info, "warning", 0),
        (&info, "info", 1),
        (&warning, "critical", 0),
        (&warning, "warning", 1),
        (&warning, "info", 1),
        (&critical, "critical", 1),
        (&critical, "warning", 1),
        (&critical, "info", 1),
    ];
    for (snap, threshold, code) in cases {
        let out = run(&["drift", &golden, snap, "--fail-on", threshold], &dir);
        assert_exit(&out, *code, &format!("{snap} --fail-on {threshold}"));
    }

    // Sanity: the warning snapshot really has a warning and no critical finding.
    let out = run(&["drift", &golden, &warning, "--format=json"], &dir);
    assert_exit(&out, 0, "warning snapshot json");
    let report = import_json(&out);
    assert_eq!(report["hasCriticalDrift"], false, "{report:#}");
    assert!(
        report["findings"]
            .as_array()
            .is_some_and(|f| f.iter().any(|f| f["severity"] == "warning")),
        "{report:#}"
    );

    // --no-unmanaged applies before the threshold: shadow-only never fails --fail-on info.
    assert_exit(
        &run(
            &["drift", &golden, &info, "--fail-on=info", "--no-unmanaged"],
            &dir,
        ),
        0,
        "info --fail-on info --no-unmanaged",
    );

    // --fail-on-drift and --fail-on are mutually exclusive usage errors.
    assert_exit(
        &run(
            &[
                "drift",
                &golden,
                &clean,
                "--fail-on-drift",
                "--fail-on",
                "critical",
            ],
            &dir,
        ),
        2,
        "--fail-on-drift with --fail-on",
    );
    assert_exit(
        &run(&["drift", &golden, &clean, "--fail-on", "fatal"], &dir),
        2,
        "bad --fail-on value",
    );

    // Declared coverage: an AWS-only capture skips Azure/GCP instead of flagging them missing.
    let mut aws_only = base.clone();
    aws_only.azure = LiveOrgSnapshot::default().azure;
    aws_only.gcp = LiveOrgSnapshot::default().gcp;
    let undeclared = write("snapshot-aws-undeclared.json", &aws_only);
    assert_exit(
        &run(&["drift", &golden, &undeclared, "--fail-on-drift"], &dir),
        1,
        "aws-only without capturedClouds",
    );
    aws_only.captured_clouds = Some(vec![Cloud::Aws]);
    let declared = write("snapshot-aws-declared.json", &aws_only);
    let out = run(
        &[
            "drift",
            &golden,
            &declared,
            "--fail-on-drift",
            "--format",
            "json",
        ],
        &dir,
    );
    assert_exit(&out, 0, "aws-only with capturedClouds");
    let report = import_json(&out);
    assert_eq!(report["hasDrift"], false, "{report:#}");
    assert_eq!(
        report["skippedClouds"],
        serde_json::json!(["azure", "gcp"]),
        "{report:#}"
    );
    let out = run(&["drift", &golden, &declared], &dir);
    assert_exit(&out, 0, "aws-only with capturedClouds text");
    assert!(
        text(&out.stdout).contains("(skipped uncaptured clouds: azure, gcp)"),
        "{}",
        text(&out.stdout)
    );
}

// ---------------------------------------------------------------------------
// poly test / poly report / poly explain
// ---------------------------------------------------------------------------

const GOLDEN_01_SPEC: &str = "tests/golden/01-restrict-regions/spec.json";
const V07_SPEC: &str = "tests/v07-controls/spec-soc2-and-v07.json";
const FAIL_CLOSED_SPEC: &str = "tests/golden/03-require-tags-on-create/spec-fail-closed.json";

/// A `definePolicyTests` module for Golden 01; `apac_expectation` is the assertion builder
/// applied to the ap-southeast-1 call (`assertDenied` passes, `assertAllowed` fails).
fn regions_policy_tests(apac_expectation: &str) -> String {
    format!(
        r#"import {{ assertAllowed, assertDenied, awsCall, definePolicyTests }} from "@poly/dsl";

const deployer = "arn:aws:iam::111122223333:role/AppDeployer";
const prod = ["r-ab12", "ou-ab12-prod0001"];
const nowUtc = "{NOW}";

export default definePolicyTests({{
  control: "restrict_regions",
  vectors: [
    {apac_expectation}({{
      id: "ts-apac-run-instances",
      description: "RunInstances in ap-southeast-1 from prod",
      cloud: "aws",
      targetPath: prod,
      nowUtc,
      input: awsCall({{
        principalArn: deployer,
        action: "ec2:RunInstances",
        context: {{ "aws:RequestedRegion": "ap-southeast-1" }},
      }}),
    }}),
    assertAllowed({{
      id: "ts-allow-us-east-1",
      description: "RunInstances in approved us-east-1",
      cloud: "aws",
      targetPath: prod,
      nowUtc,
      input: awsCall({{
        principalArn: deployer,
        action: "ec2:RunInstances",
        context: {{ "aws:RequestedRegion": "us-east-1" }},
      }}),
    }}),
    assertAllowed({{
      id: "ts-allow-break-glass",
      description: "Break-glass role may act in any region",
      cloud: "aws",
      targetPath: prod,
      nowUtc,
      input: awsCall({{
        principalArn: "arn:aws:iam::111122223333:role/OrgBreakGlassAdmin",
        action: "ec2:RunInstances",
        context: {{ "aws:RequestedRegion": "ap-southeast-1" }},
      }}),
    }}),
  ],
}});
"#
    )
}

fn stdout_json(out: &Output, context: &str) -> serde_json::Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{context}: stdout is not JSON: {e}\n{}", text(&out.stdout)))
}

#[test]
fn test_runs_typescript_policy_tests_against_spec_and_bundle() {
    let project = fresh_dir("policy-tests");
    link_dsl_package(&project);
    let spec = path_str(&repo_root().join(GOLDEN_01_SPEC));
    let bundle = path_str(&repo_root().join(GOLDEN_01_BUNDLE));
    let tests_ts = project.join("regions.test.ts");
    fs::write(&tests_ts, regions_policy_tests("assertDenied"))
        .unwrap_or_else(|e| panic!("write regions.test.ts: {e}"));

    // A PolicySpec compiled on the fly against the injected clock.
    let out = run(&["test", &spec, "regions.test.ts", "--now", NOW], &project);
    assert_exit(&out, 0, "poly test <spec> regions.test.ts");
    let txt = text(&out.stdout);
    assert!(
        txt.starts_with("PASS restrict_regions (regions.test.ts): 3/3 vectors passed"),
        "{txt}"
    );
    assert!(
        txt.contains("ok   ts-apac-run-instances [aws] expected deny, got deny"),
        "{txt}"
    );
    assert!(
        txt.contains("ok   ts-allow-break-glass [aws] expected allow, got allow"),
        "{txt}"
    );
    assert!(
        txt.contains(&format!(
            "ok: 3/3 vectors passed across 1 suite(s) against {spec} (PolicySpec compiled at {NOW})"
        )),
        "{txt}"
    );

    // The same tests against the precompiled Golden 01 bundle, as JSON.
    let out = run(
        &["test", &bundle, "regions.test.ts", "--format", "json"],
        &project,
    );
    assert_exit(&out, 0, "poly test <bundle> regions.test.ts --format json");
    let report = stdout_json(&out, "poly test json");
    assert_eq!(report["ok"], true, "{report:#}");
    assert_eq!(report["policy"]["kind"], "policy-bundle.v1", "{report:#}");
    assert_eq!(report["policy"]["nowUtc"], serde_json::Value::Null);
    assert_eq!(
        (report["total"].as_u64(), report["failed"].as_u64()),
        (Some(3), Some(0))
    );
    assert_eq!(report["suites"][0]["report"]["control"], "restrict_regions");

    // A directory mixing a .ts suite and a conformance.v1 JSON suite, in sorted order.
    let suites = project.join("suites");
    fs::create_dir_all(&suites).unwrap_or_else(|e| panic!("create suites: {e}"));
    fs::copy(&tests_ts, suites.join("a-regions.test.ts"))
        .unwrap_or_else(|e| panic!("copy .ts suite: {e}"));
    fs::copy(
        repo_root().join("conformance/restrict_regions.json"),
        suites.join("b-restrict-regions.json"),
    )
    .unwrap_or_else(|e| panic!("copy JSON suite: {e}"));
    let out = run(
        &[
            "test", &spec, "suites", "--now", NOW, "--format", "markdown",
        ],
        &project,
    );
    assert_exit(&out, 0, "poly test <spec> <dir> --format markdown");
    let md = text(&out.stdout);
    assert!(
        md.starts_with("## Poly policy tests\n\n**PASS** 14/14 vectors passed across 2 suite(s)"),
        "{md}"
    );
    let ts_row = md.find("| `suites/a-regions.test.ts` | `restrict_regions` | 3 | 0 | PASS |");
    let json_row =
        md.find("| `suites/b-restrict-regions.json` | `restrict_regions` | 11 | 0 | PASS |");
    assert!(
        matches!((ts_row, json_row), (Some(a), Some(b)) if a < b),
        "suites are listed in sorted order:\n{md}"
    );
    assert!(
        md.contains("| `ts-apac-run-instances` | aws | deny | deny | PASS |"),
        "{md}"
    );

    // Flip the ap-southeast-1 assertion: the policy denies it, so the test must fail.
    fs::write(&tests_ts, regions_policy_tests("assertAllowed"))
        .unwrap_or_else(|e| panic!("rewrite regions.test.ts: {e}"));
    for policy in [&spec, &bundle] {
        let out = run(&["test", policy, "regions.test.ts", "--now", NOW], &project);
        assert_exit(&out, 1, "poly test with a failing assertion");
        let txt = text(&out.stdout);
        assert!(
            txt.starts_with("FAIL restrict_regions (regions.test.ts): 2/3 vectors passed"),
            "{txt}"
        );
        assert!(
            txt.contains("FAIL ts-apac-run-instances [aws] expected allow, got deny"),
            "{txt}"
        );
        assert!(
            txt.contains("matched: aws:"),
            "failure shows the denying artifact:\n{txt}"
        );
        assert!(txt.contains("FAILED: 2/3 vectors passed"), "{txt}");
    }
    let out = run(
        &["test", &bundle, "regions.test.ts", "--format", "json"],
        &project,
    );
    assert_exit(&out, 1, "poly test failing --format json");
    let report = stdout_json(&out, "poly test failing json");
    assert_eq!(report["ok"], false);
    assert_eq!(report["failed"].as_u64(), Some(1));

    // A PolicySpec that fails to compile fails the run before any vector is simulated.
    let fail_closed = path_str(&repo_root().join(FAIL_CLOSED_SPEC));
    let out = run(
        &["test", &fail_closed, "regions.test.ts", "--now", NOW],
        &project,
    );
    assert_exit(&out, 1, "poly test <spec that fails to compile>");
    assert!(text(&out.stdout).is_empty(), "{}", text(&out.stdout));
    let err = text(&out.stderr);
    assert!(err.contains("error[E_UNSUPPORTED_CONTROL]"), "{err}");
    assert!(err.contains("compile failed:"), "{err}");
    let out = run(
        &[
            "test",
            &fail_closed,
            "regions.test.ts",
            "--now",
            NOW,
            "--format",
            "json",
        ],
        &project,
    );
    assert_exit(
        &out,
        1,
        "poly test <spec that fails to compile> --format json",
    );
    let report = stdout_json(&out, "poly test compile failure json");
    assert_eq!(
        (report["ok"].as_bool(), report["stage"].as_str()),
        (Some(false), Some("compile"))
    );

    // Malformed test modules and missing paths are operating errors; bad flags are usage errors.
    fs::write(
        project.join("bad.test.ts"),
        "export default { schemaVersion: \"nope\" };\n",
    )
    .unwrap_or_else(|e| panic!("write bad.test.ts: {e}"));
    let out = run(&["test", &bundle, "bad.test.ts"], &project);
    assert_exit(&out, 1, "poly test bad.test.ts");
    assert!(
        text(&out.stderr).contains("not a valid ConformanceSuite"),
        "{}",
        text(&out.stderr)
    );
    let empty = project.join("empty");
    fs::create_dir_all(&empty).unwrap_or_else(|e| panic!("create empty: {e}"));
    let out = run(&["test", &bundle, "empty"], &project);
    assert_exit(&out, 1, "poly test <empty dir>");
    let out = run(&["test", &bundle, "missing.test.ts"], &project);
    assert_exit(&out, 1, "poly test <missing tests>");
    let out = run(
        &["test", &bundle, "regions.test.ts", "--format", "csv"],
        &project,
    );
    assert_exit(&out, 2, "poly test --format csv");
    let out = run(&["test", &bundle], &project);
    assert_exit(&out, 2, "poly test <policy> only");
}

#[test]
fn report_emits_markdown_csv_oscal_and_sarif() {
    use poly_core::drift::LiveOrgSnapshot;

    let root = repo_root();
    let dir = fresh_dir("report");
    let golden = path_str(&root.join(GOLDEN_01_SPEC));
    let suite = path_str(&root.join("conformance/restrict_regions.json"));

    // Markdown (default) with conformance proof counts attached from --suite.
    let out = run(&["report", &golden, "--now", NOW, "--suite", &suite], &dir);
    assert_exit(&out, 0, "report markdown");
    let md = text(&out.stdout);
    assert!(md.starts_with("# Compliance Evidence Report\n"), "{md}");
    assert!(md.contains("## Traceability Matrix"), "{md}");
    assert!(
        md.contains("| Framework ID | Policy | Cloud | Scope | Status / Fidelity | Deployed Artifacts | Waivers | Conformance Proof |"),
        "{md}"
    );
    assert!(md.contains("### FINOS-CCC-GEO-01"), "{md}");
    assert!(md.contains("| Conformance passed | 11 |"), "{md}");
    assert!(
        md.contains("PASS restrict\\_regions: 11/11 passed, 0 failed"),
        "{md}"
    );
    assert!(md.contains("wv-sandbox-regions (active"), "{md}");

    // CSV (RFC 4180) on the multi-framework v0.7 spec.
    let v07 = path_str(&root.join(V07_SPEC));
    let out = run(&["report", &v07, "--now", NOW, "--format", "csv"], &dir);
    assert_exit(&out, 0, "report csv");
    let csv = text(&out.stdout);
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(poly_core::report::EVIDENCE_CSV_HEADER),
        "{csv}"
    );
    let rows: Vec<&str> = lines.collect();
    assert!(
        rows.iter()
            .any(|r| r.starts_with("SOC2-CC6.1,v07-protect-kms-keys,")),
        "{csv}"
    );
    assert!(rows.iter().any(|r| r.starts_with("CIS-v3,")), "{csv}");

    // OSCAL 1.1.2 assessment-results, written with --out.
    let oscal_path = dir.join("evidence/oscal.json");
    let out = run(
        &[
            "report",
            &v07,
            "--now",
            NOW,
            "--format",
            "oscal",
            "--out",
            &path_str(&oscal_path),
        ],
        &dir,
    );
    assert_exit(&out, 0, "report oscal --out");
    assert!(text(&out.stdout).is_empty(), "--out keeps stdout clean");
    assert!(
        text(&out.stderr).contains("poly report: wrote"),
        "{}",
        text(&out.stderr)
    );
    let oscal: serde_json::Value = read_json(&oscal_path);
    let results = &oscal["assessment-results"];
    assert_eq!(results["metadata"]["oscal-version"], "1.1.2", "{oscal:#}");
    assert!(
        results["uuid"].as_str().is_some_and(|u| u.len() == 36),
        "{oscal:#}"
    );
    assert!(
        results["results"].as_array().is_some_and(|r| !r.is_empty()),
        "{oscal:#}"
    );
    // Deterministic: identical inputs produce byte-identical OSCAL.
    let again = run(&["report", &v07, "--now", NOW, "--format", "oscal"], &dir);
    assert_exit(&again, 0, "report oscal stdout");
    let on_disk = fs::read_to_string(&oscal_path).unwrap_or_else(|e| panic!("read oscal: {e}"));
    assert_eq!(text(&again.stdout), on_disk);

    // JSON evidence model.
    let out = run(&["report", &v07, "--now", NOW, "--format", "json"], &dir);
    assert_exit(&out, 0, "report json");
    let evidence = stdout_json(&out, "report json");
    assert_eq!(evidence["schemaVersion"], "evidence-report.v1");
    let frameworks: Vec<&str> = evidence["frameworks"]
        .as_array()
        .map(|f| f.iter().filter_map(|x| x["frameworkId"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(
        frameworks,
        ["CIS-v3", "SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC8.1"]
    );

    // SARIF 2.1.0 with --suite, --check, and --drift against a tampered live snapshot.
    let bundle: PolicyBundle = read_json(&root.join(GOLDEN_01_BUNDLE));
    let mut snapshot = LiveOrgSnapshot::from_bundle(&bundle);
    let dropped = snapshot
        .aws
        .policies
        .pop()
        .unwrap_or_else(|| panic!("golden 01 has AWS SCPs"))
        .name;
    let snapshot_path = path_str(&write_json_file(
        &dir,
        "snapshot.json",
        &serde_json::to_value(&snapshot).unwrap_or_default(),
    ));
    let out = run(
        &[
            "report",
            &golden,
            "--now",
            NOW,
            "--format",
            "sarif",
            "--suite",
            &suite,
            "--check",
            "--warn-expiring-days",
            "365",
            "--drift",
            &snapshot_path,
        ],
        &dir,
    );
    assert_exit(&out, 0, "report sarif --check --drift");
    let sarif = stdout_json(&out, "report sarif");
    assert_eq!(sarif["version"], "2.1.0", "{sarif:#}");
    assert!(
        sarif["$schema"]
            .as_str()
            .is_some_and(|s| s.contains("sarif-2.1.0")),
        "{sarif:#}"
    );
    let run0 = &sarif["runs"][0];
    assert_eq!(run0["tool"]["driver"]["name"], "poly", "{sarif:#}");
    let rule_ids: Vec<&str> = run0["results"]
        .as_array()
        .map(|r| r.iter().filter_map(|x| x["ruleId"].as_str()).collect())
        .unwrap_or_default();
    assert!(rule_ids.contains(&"DRIFT_MISSING_IN_CLOUD"), "{rule_ids:?}");
    assert!(
        text(&out.stdout).contains(&dropped),
        "drift result names the missing SCP {dropped}"
    );
    assert!(
        rule_ids.contains(&"W_WAIVER_EXPIRING_SOON"),
        "--check surfaces the expiring waiver: {rule_ids:?}"
    );

    // A spec that fails to compile: SARIF still emits the compile errors and exits 0 ...
    let fail_closed = path_str(&root.join(FAIL_CLOSED_SPEC));
    let out = run(
        &["report", &fail_closed, "--now", NOW, "--format", "sarif"],
        &dir,
    );
    assert_exit(&out, 0, "report sarif on a failing spec");
    let sarif = stdout_json(&out, "report sarif failing spec");
    let errors: Vec<&serde_json::Value> = sarif["runs"][0]["results"]
        .as_array()
        .map(|r| r.iter().filter(|x| x["level"] == "error").collect())
        .unwrap_or_default();
    assert_eq!(errors.len(), 1, "{sarif:#}");
    assert_eq!(errors[0]["ruleId"], "E_UNSUPPORTED_CONTROL", "{sarif:#}");
    assert!(
        errors[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .is_some_and(|uri| uri.ends_with("03-require-tags-on-create.ts")),
        "{sarif:#}"
    );
    // ... while evidence formats still render but exit 1.
    let out = run(
        &["report", &fail_closed, "--now", NOW, "--suite", &suite],
        &dir,
    );
    assert_exit(&out, 1, "report markdown on a failing spec");
    assert!(text(&out.stdout).starts_with("# Compliance Evidence Report"));
    let err = text(&out.stderr);
    assert!(err.contains("not simulating"), "{err}");
    assert!(err.contains("compile failed:"), "{err}");

    // Usage errors.
    let out = run(&["report", &golden, "--check"], &dir);
    assert_exit(&out, 2, "--check without --format sarif");
    assert!(
        text(&out.stderr).contains("requires --format sarif"),
        "{}",
        text(&out.stderr)
    );
    let out = run(&["report", &golden, "--format", "pdf"], &dir);
    assert_exit(&out, 2, "--format pdf");
    let out = run(
        &[
            "report",
            &golden,
            "--format",
            "sarif",
            "--drift",
            "missing.json",
        ],
        &dir,
    );
    assert_exit(&out, 1, "--drift <missing file>");
}

#[test]
fn explain_traces_allow_and_deny_decisions() {
    let root = repo_root();
    let dir = fresh_dir("explain");
    let bundle = path_str(&root.join(GOLDEN_02_BUNDLE));
    let suite = path_str(&root.join("conformance/block_public_storage.json"));

    // AWS deny: the denying SCP statement is the last step, after every non-matching one.
    let out = run(
        &[
            "explain",
            &bundle,
            &suite,
            "--vector",
            "aws-deny-public-read-acl",
        ],
        &dir,
    );
    assert_exit(&out, 0, "explain aws deny text");
    let txt = text(&out.stdout);
    assert!(
        txt.starts_with("Vector: aws-deny-public-read-acl\n"),
        "{txt}"
    );
    assert!(
        txt.contains("Target path: r-ab12 > ou-ab12-prod0001"),
        "{txt}"
    );
    assert!(
        txt.contains("Decision: deny (expected deny) => PASS"),
        "{txt}"
    );
    assert!(txt.contains("Steps:\n  1. [not_matched] aws_scp "), "{txt}");
    assert!(
        txt.contains("[deny] aws_scp aws_scp_r_ab12_slot_1:DenyS3PublicCannedAcl"),
        "{txt}"
    );
    assert!(txt.contains("Matched artifacts:\n  - aws:"), "{txt}");

    // AWS allow: no step denies.
    let out = run(
        &[
            "explain",
            &bundle,
            &suite,
            "--vector=aws-allow-private-s3-acl",
        ],
        &dir,
    );
    assert_exit(&out, 0, "explain aws allow text");
    let txt = text(&out.stdout);
    assert!(
        txt.contains("Decision: allow (expected allow) => PASS"),
        "{txt}"
    );
    assert!(!txt.contains("[deny]"), "{txt}");
    assert!(!txt.contains("Matched artifacts:"), "{txt}");

    // Azure deny in Markdown.
    let out = run(
        &[
            "explain",
            &bundle,
            &suite,
            "--vector",
            "azure-deny-public-storage-account",
            "--format",
            "markdown",
        ],
        &dir,
    );
    assert_exit(&out, 0, "explain azure markdown");
    let md = text(&out.stdout);
    assert!(
        md.starts_with("### `azure-deny-public-storage-account`"),
        "{md}"
    );
    assert!(
        md.contains("**PASS** DENIED by az_assign_mg_root_block_public_storage"),
        "{md}"
    );
    assert!(
        md.contains("| # | Outcome | Kind | Artifact | Detail |"),
        "{md}"
    );
    assert!(
        md.contains("| Target path | `mg-root` &gt; `mg-prod` |"),
        "{md}"
    );

    // GCP deny and allow as JSON.
    for (id, decision) in [
        ("gcp-deny-public-bucket-in-prod", "deny"),
        ("gcp-allow-enforced-pap-bucket", "allow"),
    ] {
        let out = run(
            &[
                "explain", &bundle, &suite, "--vector", id, "--format", "json",
            ],
            &dir,
        );
        assert_exit(&out, 0, id);
        let exp = stdout_json(&out, id);
        assert_eq!(exp["vectorId"], id, "{exp:#}");
        assert_eq!(exp["cloud"], "gcp", "{exp:#}");
        assert_eq!(
            (exp["decision"].as_str(), exp["passed"].as_bool()),
            (Some(decision), Some(true)),
            "{exp:#}"
        );
        let steps = exp["steps"].as_array().cloned().unwrap_or_default();
        assert!(!steps.is_empty(), "{exp:#}");
        assert!(
            steps.iter().all(|s| s["artifactKind"]
                .as_str()
                .is_some_and(|k| k.starts_with("gcp_"))),
            "{exp:#}"
        );
        let denies = steps.iter().filter(|s| s["outcome"] == "deny").count();
        assert_eq!(denies > 0, decision == "deny", "{exp:#}");
    }

    // A single ConformanceVector file needs no --vector; a wrong expectation prints FAIL, exit 0.
    let suite_json: serde_json::Value =
        read_json(&root.join("conformance/block_public_storage.json"));
    let mut vector = suite_json["vectors"]
        .as_array()
        .and_then(|v| v.iter().find(|x| x["id"] == "aws-deny-public-read-acl"))
        .cloned()
        .unwrap_or_else(|| panic!("vector aws-deny-public-read-acl exists"));
    vector["expected"] = serde_json::json!("allow");
    let vector_path = path_str(&write_json_file(&dir, "vector.json", &vector));
    let out = run(&["explain", &bundle, &vector_path], &dir);
    assert_exit(&out, 0, "explain single vector with wrong expectation");
    assert!(
        text(&out.stdout).contains("Decision: deny (expected allow) => FAIL"),
        "{}",
        text(&out.stdout)
    );

    // A 1-vector suite also needs no --vector.
    let one = serde_json::json!({
        "schemaVersion": "conformance.v1",
        "control": "block_public_storage",
        "vectors": [suite_json["vectors"][0].clone()],
    });
    let one_path = path_str(&write_json_file(&dir, "one.json", &one));
    let out = run(&["explain", &bundle, &one_path], &dir);
    assert_exit(&out, 0, "explain 1-vector suite");
    assert!(text(&out.stdout).starts_with("Vector: aws-allow-private-s3-acl\n"));

    // Multi-vector suite without --vector is a usage error naming the ids; unknown ids exit 1.
    let out = run(&["explain", &bundle, &suite], &dir);
    assert_exit(&out, 2, "explain multi-vector suite without --vector");
    assert!(
        text(&out.stderr).contains("choose one with --vector <id>"),
        "{}",
        text(&out.stderr)
    );
    assert!(text(&out.stderr).contains("gcp-deny-public-bucket-in-prod"));
    let out = run(
        &[
            "explain", &bundle, &suite, "--vector", "nope", "--format", "json",
        ],
        &dir,
    );
    assert_exit(&out, 1, "explain unknown --vector");
    let envelope = stdout_json(&out, "explain unknown vector json");
    assert_eq!(envelope["error"]["kind"], "not_found", "{envelope:#}");
    let out = run(&["explain", "missing.json", &suite], &dir);
    assert_exit(&out, 1, "explain missing bundle");
    let out = run(&["explain", &suite, &suite, "--vector", "x"], &dir);
    assert_exit(&out, 1, "explain with a suite as the bundle");
}

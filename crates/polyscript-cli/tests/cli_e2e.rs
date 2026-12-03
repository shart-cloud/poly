//! End-to-end tests driving the compiled `polyscript-cli` binary:
//! `.ts` DSL -> Bun -> `PolicySpec` -> core -> `PolicyBundle` / `coverage.json` / Terraform,
//! fail-closed diagnostics, simulation of the Golden 5 conformance suites, and coverage tables.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use polyscript_ir::{CoverageReport, Diagnostic, DiagnosticCode, PolicyBundle};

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
    Command::new(env!("CARGO_BIN_EXE_polyscript"))
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn polyscript-cli {args:?}: {e}"))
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

/// Expose the workspace `@polyscript/dsl` package to a temp policy project.
fn link_dsl_package(project: &Path) {
    let scope = project.join("node_modules/@polyscript");
    fs::create_dir_all(&scope).unwrap_or_else(|e| panic!("create {}: {e}", scope.display()));
    let target = repo_root().join("packages/dsl");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, scope.join("dsl"))
        .unwrap_or_else(|e| panic!("symlink @polyscript/dsl: {e}"));
    #[cfg(not(unix))]
    panic!("cli_e2e requires a unix symlink for {}", target.display());
}

const POLICIES_TS: &str = r#"import { controls, defineOrg, definePolicySet, policy } from "@polyscript/dsl";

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
    assert_eq!(bundle.schema_version, polyscript_ir::POLICY_BUNDLE_VERSION);
    assert_eq!(
        bundle.coverage.entries.len(),
        9,
        "3 policies x 3 clouds x 1 scope"
    );

    let coverage: CoverageReport = read_json(&dist.join("coverage.json"));
    assert_eq!(coverage, bundle.coverage);
    assert_eq!(coverage.generated_at_utc, NOW);

    let lock: polyscript_ir::Lockfile = read_json(&dist.join("policy.lock.json"));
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
    assert_eq!(total, 64, "Golden 5 conformance vectors");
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
    assert!(text(&help.stdout).contains("Usage: polyscript-cli"));
    let version = run(&["--version"], &root);
    assert_exit(&version, 0, "--version");
    assert!(text(&version.stdout).contains(env!("CARGO_PKG_VERSION")));

    assert_exit(&run(&["frobnicate"], &root), 2, "unknown command");
    assert_exit(&run(&["compile"], &root), 2, "missing input");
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

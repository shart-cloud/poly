//! Executable architecture guardrails enforcing ADR 0001..0006 and
//! `docs/contributing/assertions.md`.
//!
//! Runs automatically inside `cargo test --workspace` and `make verify`.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| panic!("expected crate under <repo>/crates/<crate>"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

#[test]
fn adr_0001_sans_io_core_and_sim_forbid_io_deps_and_calls() {
    let root = repo_root();
    let forbidden_deps = [
        "reqwest",
        "tokio",
        "hyper",
        "ureq",
        "polyscript-schemas",
        "polyscript-emit-tf",
        "polyscript-cli",
        "polyscript-wasm",
    ];
    let forbidden_tokens = [
        "std::fs",
        "std::net",
        "std::env",
        "std::process",
        "SystemTime",
    ];

    for crate_name in ["polyscript-core", "polyscript-sim"] {
        let cargo_toml = read_text(&root.join("crates").join(crate_name).join("Cargo.toml"));
        for dep in forbidden_deps {
            assert!(
                !cargo_toml.contains(dep),
                "ADR 0001 violation: {crate_name}/Cargo.toml must not depend on `{dep}`"
            );
        }

        let mut files = Vec::new();
        collect_rs_files(&root.join("crates").join(crate_name).join("src"), &mut files);
        assert!(
            !files.is_empty(),
            "{crate_name}/src must contain at least one Rust source file"
        );
        for file in files {
            let content = read_text(&file);
            for tok in forbidden_tokens {
                assert!(
                    !content.contains(tok),
                    "ADR 0001 violation: {} contains forbidden Sans-IO token `{tok}`",
                    file.display()
                );
            }
        }
    }
}

#[test]
fn adr_0002_emitters_depend_only_on_policy_bundle_ir() {
    let root = repo_root();
    let emit_tf_toml = read_text(&root.join("crates/polyscript-emit-tf/Cargo.toml"));
    for forbidden in ["polyscript-core", "polyscript-schemas", "polyscript-sim"] {
        assert!(
            !emit_tf_toml.contains(forbidden),
            "ADR 0002 violation: polyscript-emit-tf must not depend on `{forbidden}`; consume PolicyBundle via polyscript-ir only"
        );
    }
}

#[test]
fn assertions_policy_forbids_debug_assert_in_crate_sources() {
    let root = repo_root();
    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .unwrap_or_else(|e| panic!("failed to list {}: {e}", crates_dir.display()));

    for entry in entries.flatten() {
        let src_dir = entry.path().join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        for file in files {
            let content = read_text(&file);
            for forbidden in ["debug_assert!(", "debug_assert_eq!(", "debug_assert_ne!("] {
                assert!(
                    !content.contains(forbidden),
                    "assertions.md violation: {} uses `{forbidden}`; use always-on `assert!` for programmer invariants",
                    file.display()
                );
            }
        }
    }
}

#[test]
fn software_factory_docs_and_ticket_headers_are_valid() {
    let root = repo_root();
    let required_files = [
        "AGENTS.md",
        "CONTEXT.md",
        "SPEC.md",
        "Makefile",
        "schemas/sources.toml",
        "docs/contributing/assertions.md",
        "docs/contributing/adding-a-control.md",
        "docs/agents/issue-tracker.md",
        "scratch/v0.1-foundation/PRD.md",
    ];
    for rel in required_files {
        assert!(
            root.join(rel).is_file(),
            "missing required software factory file: {rel}"
        );
    }

    let issues_dir = root.join("scratch/v0.1-foundation/issues");
    let entries = fs::read_dir(&issues_dir)
        .unwrap_or_else(|e| panic!("failed to list {}: {e}", issues_dir.display()));
    let mut ticket_count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        ticket_count += 1;
        let text = read_text(&path);
        for header in ["Status:", "Wave:", "Depends on:", "Owns:", "## Acceptance Criteria", "## Verify", "## Comments"] {
            assert!(
                text.contains(header),
                "ticket {} is missing required section/header `{header}`",
                path.display()
            );
        }
    }
    assert!(
        ticket_count >= 14,
        "expected full v0.1 roadmap (>= 14 tickets), found {ticket_count}"
    );
}

#[test]
fn every_control_intent_has_valid_conformance_suite() {
    let root = repo_root();
    let conf_dir = root.join("conformance");
    for slug in polyscript_ir::ControlIntent::ALL_SLUGS {
        let path = conf_dir.join(format!("{slug}.json"));
        assert!(
            path.is_file(),
            "adding-a-control.md violation: missing conformance suite {}",
            path.display()
        );
        let raw = read_text(&path);
        let suite: polyscript_ir::ConformanceSuite = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("{} failed strict ConformanceSuite parse: {e}", path.display()));
        assert_eq!(suite.control, *slug, "conformance control slug mismatch in {}", path.display());
        assert!(
            suite.vectors.iter().any(|v| v.expected == polyscript_ir::ExpectedDecision::Allow),
            "conformance suite {} must include at least one Allow vector",
            path.display()
        );
        assert!(
            suite.vectors.iter().any(|v| v.expected == polyscript_ir::ExpectedDecision::Deny),
            "conformance suite {} must include at least one Deny vector",
            path.display()
        );
    }
}

#[test]
fn golden_fixtures_deserialize_strictly_and_pass_live_schema_gate() {
    let root = repo_root();
    let pack = polyscript_schemas::load_schema_snapshot(
        &root.join("schemas/snapshots/schema-pack.v1.json"),
    )
    .unwrap_or_else(|e| panic!("failed to load live schema snapshot: {e}"));

    let golden_dir = root.join("tests/golden");
    let dirs = fs::read_dir(&golden_dir)
        .unwrap_or_else(|e| panic!("failed to list {}: {e}", golden_dir.display()));

    let mut spec_count = 0usize;
    let mut bundle_count = 0usize;
    for dir_entry in dirs.flatten() {
        let dir_path = dir_entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let files = fs::read_dir(&dir_path)
            .unwrap_or_else(|e| panic!("failed to list {}: {e}", dir_path.display()));
        for file_entry in files.flatten() {
            let file_path = file_entry.path();
            let Some(name) = file_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with("spec") && name.ends_with(".json") {
                spec_count += 1;
                let raw = read_text(&file_path);
                let _spec: polyscript_ir::PolicySpec = serde_json::from_str(&raw)
                    .unwrap_or_else(|e| panic!("{} failed strict PolicySpec parse: {e}", file_path.display()));
            } else if name == "expected-bundle.json" {
                bundle_count += 1;
                let raw = read_text(&file_path);
                let bundle: polyscript_ir::PolicyBundle = serde_json::from_str(&raw)
                    .unwrap_or_else(|e| panic!("{} failed strict PolicyBundle parse: {e}", file_path.display()));
                let drift_diags = polyscript_core::validate_bundle_against_schemas(&bundle, &pack);
                assert!(
                    drift_diags.is_empty(),
                    "golden oracle {} failed live SchemaPack conformance gate: {drift_diags:#?}",
                    file_path.display()
                );
            }
        }
    }
    assert!(spec_count >= 5, "expected >= 5 golden specs, found {spec_count}");
    assert!(bundle_count >= 5, "expected >= 5 golden expected bundles, found {bundle_count}");
}

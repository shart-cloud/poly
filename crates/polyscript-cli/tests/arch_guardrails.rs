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

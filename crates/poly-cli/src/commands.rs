//! Imperative shell for each subcommand: file IO, Bun DSL evaluation, live schema
//! fetching, and the system clock all live here (ADR 0001), never in `poly-core`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as Process;

use poly_core::CompileOptions;
use poly_core::check::{CheckOptions, CheckReport};
use poly_core::diff::BehaviorFlip;
use poly_core::drift::{DriftOptions, DriftSeverity, LIVE_SNAPSHOT_VERSION, LiveOrgSnapshot};
use poly_core::import::{AwsImportInput, FindingSeverity, ImportOptions, ImportReport};
use poly_core::import_azure::{AzureImportInput, AzureImportOptions, AzureImportReport};
use poly_core::import_gcp::{GcpImportInput, GcpImportOptions, GcpImportReport};
use poly_ir::{
    AzureTargetKind, COVERAGE_REPORT_VERSION, ConformanceSuite, CoverageReport, GcpTargetKind,
    Lockfile, POLICY_BUNDLE_VERSION, PolicyBundle, PolicySpec, SchemaPack,
};
use poly_schemas::{
    SchemaSourcesConfig, fetch_live_schema_pack, load_schema_snapshot, parse_schema_snapshot,
    write_schema_snapshot,
};
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::cli::{
    CheckArgs, Cloud, CompileArgs, CoverageArgs, DiffArgs, DriftArgs, DriftThreshold, ImportArgs,
    OutputFormat, SchemasFetchArgs, SimulateArgs, TargetKind,
};
use crate::format;

const DSL_EVAL_REL: &str = "packages/dsl/src/eval.ts";
const SCHEMA_SNAPSHOT_REL: &str = "schemas/snapshots/schema-pack.v1.json";
const SOURCES_REL: &str = "schemas/sources.toml";
const BUNDLE_FILE: &str = "policy-bundle.v1.json";
const COVERAGE_FILE: &str = "coverage.json";
const LOCK_FILE: &str = "policy.lock.json";

/// Default `SchemaPack` compiled into the binary; used when no snapshot is found on disk so a
/// standalone `poly` (e.g. from a release tarball) works outside a repo checkout.
const EMBEDDED_SCHEMA_PACK: &str = include_str!("../../../schemas/snapshots/schema-pack.v1.json");
/// Default live schema sources compiled into the binary (fallback for `SOURCES_REL`).
const EMBEDDED_SOURCES: &str = include_str!("../../../schemas/sources.toml");

/// Self-contained `bun -e` evaluator used when `packages/dsl/src/eval.ts` is not on disk.
/// Mirrors `evaluatePolicyFile` + `serializePolicySet`: import the module, resolve its default
/// export (or zero-arg factory), require `policy-spec.v1`, and print canonical JSON.
const INLINE_EVAL_SCRIPT: &str = r#"
import path from "node:path";
import { pathToFileURL } from "node:url";
const target = process.argv.slice(1).at(-1);
const canon = (v) => {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(canon);
  const out = {};
  for (const k of Object.keys(v).sort()) if (v[k] !== undefined) out[k] = canon(v[k]);
  return out;
};
const isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
try {
  if (!target) throw new Error("missing policy module path");
  const mod = await import(pathToFileURL(path.resolve(process.cwd(), target)).href);
  if (mod.default === undefined) throw new Error("policy module must have a default export");
  const spec = typeof mod.default === "function" ? await mod.default() : await mod.default;
  if (!isObj(spec) || spec.schemaVersion !== "policy-spec.v1" || !isObj(spec.org) || !Array.isArray(spec.policies)) {
    throw new Error('default export is not a valid PolicySpec (expected schemaVersion "policy-spec.v1", org, and policies[])');
  }
  process.stdout.write(JSON.stringify(canon(spec), null, 2) + "\n");
} catch (error) {
  process.stderr.write(`Error evaluating policy file "${target}": ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
"#;

/// Operating error raised by the shell (IO, parse, subprocess, network).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Stable machine-readable category (`io`, `parse`, `dsl_eval`, `schemas`, `emit`, ...).
    pub kind: &'static str,
    pub message: String,
}

impl CliError {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Whether the command's verdict was clean (exit 0) or found failures (exit 1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
}

// ---------------------------------------------------------------------------
// Shared IO helpers
// ---------------------------------------------------------------------------

fn read_text(path: &Path) -> Result<String, CliError> {
    fs::read_to_string(path)
        .map_err(|e| CliError::new("io", format!("failed to read {}: {e}", path.display())))
}

fn read_json<T: DeserializeOwned>(path: &Path, what: &str) -> Result<T, CliError> {
    let raw = read_text(path)?;
    serde_json::from_str(&raw).map_err(|e| {
        CliError::new(
            "parse",
            format!("{} is not a valid {what}: {e}", path.display()),
        )
    })
}

fn write_text(path: &Path, contents: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            CliError::new("io", format!("failed to create {}: {e}", parent.display()))
        })?;
    }
    fs::write(path, contents)
        .map_err(|e| CliError::new("io", format!("failed to write {}: {e}", path.display())))
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), CliError> {
    let text = format::to_pretty_json(value).map_err(|m| CliError::new("encode", m))?;
    write_text(path, &text)
}

/// Print a JSON value on stdout.
fn print_json(value: &serde_json::Value) -> Result<(), CliError> {
    let text = format::to_pretty_json(value).map_err(|m| CliError::new("encode", m))?;
    print!("{text}");
    Ok(())
}

/// Search roots for repo-relative resources: cwd ancestors, then executable ancestors.
///
/// The build-time workspace is deliberately not a root: a binary that is neither run from nor
/// installed inside a checkout falls back to the resources embedded at compile time.
fn search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.extend(cwd.ancestors().map(Path::to_path_buf));
    }
    if let Ok(exe) = std::env::current_exe() {
        roots.extend(exe.ancestors().skip(1).map(Path::to_path_buf));
    }
    roots
}

fn find_repo_file(rel: &str) -> Option<PathBuf> {
    search_roots()
        .into_iter()
        .map(|root| root.join(rel))
        .find(|candidate| candidate.is_file())
}

/// An explicit path, else the repo-relative file on disk, else `None` (use the embedded copy).
fn resolve_on_disk(explicit: Option<&Path>, rel: &str) -> Option<PathBuf> {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| find_repo_file(rel))
}

// ---------------------------------------------------------------------------
// compile
// ---------------------------------------------------------------------------

/// Normalize `--now` (or the system clock) to `YYYY-MM-DDTHH:MM:SSZ`.
fn resolve_now(raw: Option<&str>) -> Result<String, CliError> {
    const UTC_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";
    match raw {
        None => Ok(chrono::Utc::now().format(UTC_FORMAT).to_string()),
        Some(text) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|ts| {
                ts.with_timezone(&chrono::Utc)
                    .format(UTC_FORMAT)
                    .to_string()
            })
            .map_err(|e| CliError::new("usage", format!("--now `{text}` is not RFC 3339: {e}"))),
    }
}

/// `POLY_DSL_EVAL`, else the repo's `eval.ts` on disk, else `None` (use `INLINE_EVAL_SCRIPT`).
fn locate_dsl_eval() -> Result<Option<PathBuf>, CliError> {
    if let Some(path) = std::env::var_os("POLY_DSL_EVAL") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(Some(path));
        }
        return Err(CliError::new(
            "dsl_eval",
            format!("POLY_DSL_EVAL={} does not exist", path.display()),
        ));
    }
    Ok(find_repo_file(DSL_EVAL_REL))
}

fn evaluate_ts(input: &Path) -> Result<PolicySpec, CliError> {
    let bun = std::env::var_os("POLY_BUN").unwrap_or_else(|| OsString::from("bun"));
    let mut process = Process::new(&bun);
    let evaluator = match locate_dsl_eval()? {
        Some(eval_ts) => {
            process.arg(&eval_ts);
            eval_ts.display().to_string()
        }
        None => {
            process.args(["-e", INLINE_EVAL_SCRIPT, "--"]);
            "-e <embedded evaluator>".to_owned()
        }
    };
    let output = process.arg(input).output().map_err(|e| {
        CliError::new(
            "dsl_eval",
            format!("failed to run `{} {evaluator}`: {e}", bun.to_string_lossy()),
        )
    })?;
    if !output.status.success() {
        return Err(CliError::new(
            "dsl_eval",
            format!(
                "evaluating {} via Bun failed ({}): {}",
                input.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| {
        CliError::new(
            "parse",
            format!(
                "DSL output for {} is not a valid PolicySpec: {e}",
                input.display()
            ),
        )
    })
}

fn load_spec(input: &Path) -> Result<PolicySpec, CliError> {
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ext.as_str() {
        "json" => read_json(input, "PolicySpec"),
        "ts" | "mts" | "cts" | "tsx" | "js" | "mjs" => evaluate_ts(input),
        _ => Err(CliError::new(
            "usage",
            format!(
                "unsupported input {}: expected a .ts policy module or a .json PolicySpec",
                input.display()
            ),
        )),
    }
}

fn load_sources(explicit: Option<&Path>) -> Result<SchemaSourcesConfig, CliError> {
    match resolve_on_disk(explicit, SOURCES_REL) {
        Some(path) => SchemaSourcesConfig::load(&path),
        None => SchemaSourcesConfig::parse_toml(EMBEDDED_SOURCES),
    }
    .map_err(|e| CliError::new("schemas", e.to_string()))
}

/// The embedded default `SchemaPack`, checked like an on-disk snapshot.
fn embedded_schema_pack() -> Result<SchemaPack, CliError> {
    parse_schema_snapshot(EMBEDDED_SCHEMA_PACK, "<embedded schema-pack.v1.json>")
        .map_err(|e| CliError::new("schemas", e.to_string()))
}

/// `--schemas <path>` (fail closed if unreadable), else the repo snapshot on disk (so
/// `make schemas-live` takes effect immediately), else the SchemaPack embedded at build time.
fn load_cached_schema_pack(explicit: Option<&Path>) -> Result<SchemaPack, CliError> {
    match resolve_on_disk(explicit, SCHEMA_SNAPSHOT_REL) {
        Some(path) => {
            load_schema_snapshot(&path).map_err(|e| CliError::new("schemas", e.to_string()))
        }
        None => embedded_schema_pack(),
    }
}

fn load_schema_pack(args: &CompileArgs) -> Result<SchemaPack, CliError> {
    if args.live_schemas {
        let cfg = load_sources(args.sources.as_deref())?;
        return fetch_live_schema_pack(&cfg).map_err(|e| CliError::new("schemas", e.to_string()));
    }
    load_cached_schema_pack(args.schemas.as_deref())
}

fn load_lockfile(path: &Path) -> Result<Lockfile, CliError> {
    if path.is_file() {
        read_json(path, "Lockfile")
    } else {
        Ok(Lockfile::default())
    }
}

pub fn compile(args: &CompileArgs) -> Result<Outcome, CliError> {
    let now_utc = resolve_now(args.now.as_deref())?;
    let spec = load_spec(&args.input)?;
    let pack = load_schema_pack(args)?;
    let lock_path = args
        .lock
        .clone()
        .unwrap_or_else(|| args.out.join(LOCK_FILE));
    let lockfile = load_lockfile(&lock_path)?;
    let opts = CompileOptions {
        repack: args.repack,
        max_scps_per_target: None,
        balance_aws_scps: args.balance,
    };

    let output = poly_core::compile(&spec, &pack, &lockfile, &now_utc, &opts);

    // coverage.json is written on every compile, including failed ones, for auditability.
    let mut written = Vec::new();
    let coverage_path = args.out.join(COVERAGE_FILE);
    write_json(&coverage_path, &output.coverage)?;
    written.push(coverage_path);

    let (errors, warnings) = format::severity_counts(&output.diagnostics);
    let bundle = match (&output.bundle, errors) {
        (Some(bundle), 0) => Some(bundle),
        (None, 0) => {
            return Err(CliError::new(
                "internal",
                "compiler returned no PolicyBundle and no error diagnostics",
            ));
        }
        _ => None,
    };

    if let Some(bundle) = bundle {
        if args.emit.bundle() {
            let bundle_path = args.out.join(BUNDLE_FILE);
            write_json(&bundle_path, bundle)?;
            written.push(bundle_path);
        }
        write_json(&lock_path, &output.lockfile)?;
        written.push(lock_path);
        if args.emit.tf() {
            let tf_dir = args.out.join("tf");
            let tf_paths = poly_emit_tf::write_terraform_dir(bundle, &tf_dir)
                .map_err(|e| CliError::new("emit", format!("Terraform emission failed: {e}")))?;
            written.extend(tf_paths);
        }
    }

    let ok = bundle.is_some();
    match args.format {
        OutputFormat::Json => print_json(&json!({
            "ok": ok,
            "input": args.input.display().to_string(),
            "nowUtc": now_utc,
            "schemaPackDigest": pack.digest_sha256,
            "errors": errors,
            "warnings": warnings,
            "diagnostics": output.diagnostics,
            "coverage": output.coverage,
            "written": written.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        }))?,
        OutputFormat::Text | OutputFormat::Markdown => {
            for diag in &output.diagnostics {
                eprint!("{}", format::diagnostic_text(diag));
            }
            if ok {
                println!(
                    "compiled {} ({} policies, {warnings} warning(s)) at {now_utc} against SchemaPack {}",
                    args.input.display(),
                    spec.policies.len(),
                    pack.digest_sha256
                );
                for path in &written {
                    println!("  wrote {}", path.display());
                }
            } else {
                eprintln!(
                    "compile failed: {errors} error(s), {warnings} warning(s); coverage written to {}",
                    args.out.join(COVERAGE_FILE).display()
                );
            }
        }
    }
    Ok(if ok {
        Outcome::Success
    } else {
        Outcome::Failure
    })
}

// ---------------------------------------------------------------------------
// simulate
// ---------------------------------------------------------------------------

/// Every `*.json` file directly inside `dir`, sorted by path; errors when there are none.
fn json_files_in(dir: &Path, what: &str) -> Result<Vec<PathBuf>, CliError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| CliError::new("io", format!("failed to list {}: {e}", dir.display())))?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(CliError::new(
            "io",
            format!("no *.json {what} found in {}", dir.display()),
        ));
    }
    Ok(files)
}

fn suite_files(path: &Path) -> Result<Vec<PathBuf>, CliError> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    json_files_in(path, "conformance suites")
}

pub fn simulate(args: &SimulateArgs) -> Result<Outcome, CliError> {
    let bundle: PolicyBundle = read_json(&args.bundle, "PolicyBundle")?;
    let mut reports = Vec::new();
    for file in suite_files(&args.suites)? {
        let suite: ConformanceSuite = read_json(&file, "ConformanceSuite")?;
        reports.push((file, poly_sim::evaluate_suite(&bundle, &suite)));
    }

    let total: usize = reports.iter().map(|(_, r)| r.total).sum();
    let passed: usize = reports.iter().map(|(_, r)| r.passed).sum();
    let ok = reports.iter().all(|(_, r)| r.all_passed());
    assert!(passed <= total, "passed vectors never exceed total vectors");

    match args.format {
        OutputFormat::Json => print_json(&json!({
            "ok": ok,
            "total": total,
            "passed": passed,
            "failed": total - passed,
            "suites": reports
                .iter()
                .map(|(file, report)| json!({ "source": file.display().to_string(), "report": report }))
                .collect::<Vec<_>>(),
        }))?,
        OutputFormat::Text | OutputFormat::Markdown => {
            for (file, report) in &reports {
                print!(
                    "{}",
                    format::suite_text(&file.display().to_string(), report)
                );
            }
            println!(
                "{}: {passed}/{total} vectors passed across {} suite(s)",
                if ok { "ok" } else { "FAILED" },
                reports.len()
            );
        }
    }
    Ok(if ok {
        Outcome::Success
    } else {
        Outcome::Failure
    })
}

// ---------------------------------------------------------------------------
// schemas fetch
// ---------------------------------------------------------------------------

pub fn schemas_fetch(args: &SchemasFetchArgs) -> Result<Outcome, CliError> {
    let cfg = load_sources(args.sources.as_deref())?;
    let pack = fetch_live_schema_pack(&cfg).map_err(|e| CliError::new("schemas", e.to_string()))?;
    write_schema_snapshot(&pack, &args.out).map_err(|e| CliError::new("schemas", e.to_string()))?;
    println!(
        "fetched live SchemaPack ({}) digest {}\n  wrote {}\n  wrote {}\n  aws services: {} (rcp: {}), azure builtins: {} (aliases: {}), gcp managed: {} (custom resources: {})",
        pack.schema_version,
        pack.digest_sha256,
        args.out.join("schema-pack.v1.json").display(),
        args.out.join("schemas.lock.json").display(),
        pack.aws.services.len(),
        pack.aws.rcp_supported_services.len(),
        pack.azure.builtins.len(),
        pack.azure.aliases.len(),
        pack.gcp.managed_constraints.len(),
        pack.gcp.custom_resources.len(),
    );
    Ok(Outcome::Success)
}

// ---------------------------------------------------------------------------
// coverage
// ---------------------------------------------------------------------------

fn load_coverage(path: &Path) -> Result<CoverageReport, CliError> {
    let value: serde_json::Value = read_json(path, "JSON document")?;
    let version = value
        .get("schemaVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let invalid = |what: &str, e: serde_json::Error| {
        CliError::new(
            "parse",
            format!("{} is not a valid {what}: {e}", path.display()),
        )
    };
    if version == POLICY_BUNDLE_VERSION {
        let bundle: PolicyBundle =
            serde_json::from_value(value).map_err(|e| invalid("PolicyBundle", e))?;
        Ok(bundle.coverage)
    } else if version == COVERAGE_REPORT_VERSION {
        serde_json::from_value(value).map_err(|e| invalid("CoverageReport", e))
    } else {
        Err(CliError::new(
            "parse",
            format!(
                "{} has schemaVersion `{version}`; expected `{POLICY_BUNDLE_VERSION}` or `{COVERAGE_REPORT_VERSION}`",
                path.display()
            ),
        ))
    }
}

pub fn coverage(args: &CoverageArgs) -> Result<Outcome, CliError> {
    let report = load_coverage(&args.input)?;
    match args.format {
        OutputFormat::Json => {
            let text = format::to_pretty_json(&report).map_err(|m| CliError::new("encode", m))?;
            print!("{text}");
        }
        OutputFormat::Markdown => print!("{}", format::coverage_markdown(&report)),
        OutputFormat::Text => print!("{}", format::coverage_text(&report)),
    }
    Ok(Outcome::Success)
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

fn print_rendered<T: serde::Serialize>(
    format: OutputFormat,
    value: &T,
    text: impl FnOnce(&T) -> String,
    markdown: impl FnOnce(&T) -> String,
) -> Result<(), CliError> {
    let rendered = match format {
        OutputFormat::Json => {
            format::to_pretty_json(value).map_err(|m| CliError::new("encode", m))?
        }
        OutputFormat::Markdown => markdown(value),
        OutputFormat::Text => text(value),
    };
    print!("{rendered}");
    Ok(())
}

/// Simulate every vector in every suite against both bundles; keep only changed decisions.
fn behavior_flips(
    old: &PolicyBundle,
    new: &PolicyBundle,
    suites: &Path,
) -> Result<Vec<BehaviorFlip>, CliError> {
    let mut flips = Vec::new();
    for file in suite_files(suites)? {
        let suite: ConformanceSuite = read_json(&file, "ConformanceSuite")?;
        for vector in &suite.vectors {
            let old_res = poly_sim::evaluate_vector(old, vector);
            let new_res = poly_sim::evaluate_vector(new, vector);
            if old_res.decision != new_res.decision {
                flips.push(BehaviorFlip::new(
                    suite.control.clone(),
                    vector.id.clone(),
                    vector.cloud,
                    vector.expected,
                    old_res.decision,
                    new_res.decision,
                ));
            }
        }
    }
    Ok(flips)
}

pub fn diff(args: &DiffArgs) -> Result<Outcome, CliError> {
    let old: PolicyBundle = read_json(&args.old, "PolicyBundle")?;
    let new: PolicyBundle = read_json(&args.new, "PolicyBundle")?;
    let mut diff = poly_core::diff::diff_bundles(&old, &new);
    if let Some(suites) = &args.suite {
        diff = diff.with_behavior_flips(behavior_flips(&old, &new, suites)?);
    }
    print_rendered(
        args.format,
        &diff,
        poly_core::diff::format_diff_text,
        poly_core::diff::format_diff_markdown,
    )?;
    Ok(if args.fail_on_regression && diff.regression_count() > 0 {
        Outcome::Failure
    } else {
        Outcome::Success
    })
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

/// Fold compile-time errors the health check did not already report into `report`.
///
/// Deduplicated on `(code, policy, cloud, scope)` so e.g. `E_WAIVER_EXPIRED` appears once.
fn merge_compile_errors(report: &mut CheckReport, compile_diags: &[poly_ir::Diagnostic]) {
    let key = |d: &poly_ir::Diagnostic| (d.code, d.policy_id.clone(), d.cloud, d.scope.clone());
    let missing: Vec<poly_ir::Diagnostic> = compile_diags
        .iter()
        .filter(|d| d.is_error())
        .filter(|d| !report.diagnostics.iter().any(|seen| key(seen) == key(d)))
        .cloned()
        .collect();
    report.diagnostics.extend(missing);
    report.has_errors = report.diagnostics.iter().any(poly_ir::Diagnostic::is_error);
}

pub fn check(args: &CheckArgs) -> Result<Outcome, CliError> {
    let now_utc = resolve_now(args.now.as_deref())?;
    let spec = load_spec(&args.input)?;
    let pack = load_cached_schema_pack(args.schemas.as_deref())?;
    let lockfile = match &args.lock {
        Some(path) => read_json(path, "Lockfile")?,
        None => Lockfile::default(),
    };
    let compiled = poly_core::compile(
        &spec,
        &pack,
        &lockfile,
        &now_utc,
        &CompileOptions {
            repack: args.repack,
            max_scps_per_target: None,
            balance_aws_scps: args.balance,
        },
    );
    let mut report = poly_core::check::check_spec_and_bundle(
        &spec,
        compiled.bundle.as_ref(),
        &pack,
        &now_utc,
        &CheckOptions {
            warn_expiring_days: args.warn_expiring_days,
            warn_budget_pct: args.warn_budget_pct,
        },
    );
    merge_compile_errors(&mut report, &compiled.diagnostics);
    print_rendered(
        args.format,
        &report,
        poly_core::check::format_check_text,
        poly_core::check::format_check_markdown,
    )?;
    Ok(
        if report.has_errors || (args.strict && report.has_warnings) {
            Outcome::Failure
        } else {
            Outcome::Success
        },
    )
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

/// One exported policy document read from disk (`name` is the file name).
struct RawImportInput {
    name: String,
    document_json: String,
}

/// Expand each positional into exported policy documents (directories: sorted `*.json`).
fn load_raw_import_inputs(args: &ImportArgs) -> Result<Vec<RawImportInput>, CliError> {
    let what = match args.cloud {
        Cloud::Aws => "AWS policy documents",
        Cloud::Azure => "Azure Policy documents",
        Cloud::Gcp => "GCP Org Policy documents",
    };
    let mut inputs = Vec::new();
    for path in &args.inputs {
        let files = if path.is_dir() {
            json_files_in(path, what)?
        } else {
            vec![path.clone()]
        };
        for file in files {
            let name = file.file_name().map_or_else(
                || file.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            inputs.push(RawImportInput {
                name,
                document_json: read_text(&file)?,
            });
        }
    }
    assert!(!inputs.is_empty(), "the parser requires at least one input");
    Ok(inputs)
}

fn import_options(args: &ImportArgs) -> ImportOptions {
    let mut opts = ImportOptions::default();
    if let Some(scope) = &args.scope {
        opts.target_scope.clone_from(scope);
    }
    if let Some(target_id) = &args.target_id {
        opts.target_id.clone_from(target_id);
    }
    opts.aws_org_id.clone_from(&args.org_id);
    if !args.break_glass.is_empty() {
        opts.break_glass_arns.clone_from(&args.break_glass);
    }
    opts
}

fn azure_import_options(args: &ImportArgs) -> AzureImportOptions {
    let mut opts = AzureImportOptions::default();
    if let Some(scope) = &args.scope {
        opts.target_scope.clone_from(scope);
    }
    if let Some(target_id) = &args.target_id {
        opts.target_id.clone_from(target_id);
    }
    if let Some(kind) = args.target_kind {
        opts.target_kind = match kind {
            TargetKind::Subscription => AzureTargetKind::Subscription,
            _ => AzureTargetKind::ManagementGroup,
        };
    }
    if !args.break_glass.is_empty() {
        opts.break_glass_principal_ids.clone_from(&args.break_glass);
    }
    opts
}

fn gcp_import_options(args: &ImportArgs) -> GcpImportOptions {
    let mut opts = GcpImportOptions::default();
    if let Some(scope) = &args.scope {
        opts.target_scope.clone_from(scope);
    }
    if let Some(target_id) = &args.target_id {
        opts.target_id.clone_from(target_id);
    }
    if let Some(kind) = args.target_kind {
        opts.target_kind = match kind {
            TargetKind::Folder => GcpTargetKind::Folder,
            TargetKind::Project => GcpTargetKind::Project,
            _ => GcpTargetKind::Organization,
        };
    }
    if !args.break_glass.is_empty() {
        opts.break_glass_principals.clone_from(&args.break_glass);
    }
    opts
}

/// `--out` is skipped only when nothing could be imported at all (e.g. every document is
/// broken JSON). Audit errors on the legacy input (lockout risk, budget overflow) still write
/// the migrated file: it configures `org.breakGlass`, which is the remediation.
const fn should_write_generated(report: &ImportReport) -> bool {
    !report.policies.is_empty() || !report.has_errors
}

/// Write `generated_ts` to `--out` unless nothing could be imported (see
/// [`should_write_generated`]).
fn write_generated(out: Option<&Path>, generated_ts: &str, write: bool) -> Result<(), CliError> {
    let Some(out) = out else {
        return Ok(());
    };
    if write {
        write_text(out, generated_ts)?;
        eprintln!("poly import: wrote {}", out.display());
    } else {
        eprintln!(
            "poly import: not writing {}: no policies could be imported",
            out.display()
        );
    }
    Ok(())
}

/// Exit 1 on audit errors, or on warnings with `--strict` (shared by every cloud).
fn audit_outcome<'a>(
    severities: impl IntoIterator<Item = &'a FindingSeverity>,
    strict: bool,
) -> Outcome {
    let mut failed = false;
    for severity in severities {
        failed |= *severity == FindingSeverity::Error
            || (strict && *severity == FindingSeverity::Warning);
    }
    if failed {
        Outcome::Failure
    } else {
        Outcome::Success
    }
}

/// Print a cloud importer report, ensuring a trailing newline on stdout.
fn print_report(rendered: String) {
    if rendered.ends_with('\n') {
        print!("{rendered}");
    } else {
        println!("{rendered}");
    }
}

fn load_import_schemas(args: &ImportArgs) -> Result<Option<SchemaPack>, CliError> {
    if args.no_schemas {
        Ok(None)
    } else {
        load_cached_schema_pack(args.schemas.as_deref()).map(Some)
    }
}

pub fn import(args: &ImportArgs) -> Result<Outcome, CliError> {
    match args.cloud {
        Cloud::Aws => import_aws(args),
        Cloud::Azure => import_azure(args),
        Cloud::Gcp => import_gcp(args),
    }
}

fn import_aws(args: &ImportArgs) -> Result<Outcome, CliError> {
    let inputs: Vec<AwsImportInput> = load_raw_import_inputs(args)?
        .into_iter()
        .map(|raw| AwsImportInput {
            name: raw.name,
            document_json: raw.document_json,
            is_rcp: args.rcp,
        })
        .collect();
    let schemas = load_import_schemas(args)?;
    let report =
        poly_core::import::import_aws_policies(&inputs, schemas.as_ref(), &import_options(args));

    write_generated(
        args.out.as_deref(),
        &report.generated_ts,
        should_write_generated(&report),
    )?;
    print_rendered(
        args.format,
        &report,
        poly_core::import::format_import_text,
        poly_core::import::format_import_markdown,
    )?;
    Ok(
        if report.has_errors || (args.strict && report.has_warnings) {
            Outcome::Failure
        } else {
            Outcome::Success
        },
    )
}

fn import_azure(args: &ImportArgs) -> Result<Outcome, CliError> {
    use poly_core::import_azure::{
        format_azure_import_json, format_azure_import_markdown, format_azure_import_text,
        import_azure_policies,
    };
    let inputs: Vec<AzureImportInput> = load_raw_import_inputs(args)?
        .into_iter()
        .map(|raw| AzureImportInput {
            name: raw.name,
            document_json: raw.document_json,
        })
        .collect();
    let schemas = load_import_schemas(args)?;
    let report: AzureImportReport =
        import_azure_policies(&inputs, schemas.as_ref(), &azure_import_options(args));

    write_generated(
        args.out.as_deref(),
        &report.generated_ts,
        !report.policies.is_empty() || !report.summary.has_errors,
    )?;
    print_report(match args.format {
        OutputFormat::Json => format_azure_import_json(&report),
        OutputFormat::Markdown => format_azure_import_markdown(&report),
        OutputFormat::Text => format_azure_import_text(&report),
    });
    Ok(audit_outcome(
        report.findings.iter().map(|f| &f.severity),
        args.strict,
    ))
}

fn import_gcp(args: &ImportArgs) -> Result<Outcome, CliError> {
    use poly_core::import_gcp::{
        format_gcp_import_json, format_gcp_import_markdown, format_gcp_import_text,
        import_gcp_policies,
    };
    let inputs: Vec<GcpImportInput> = load_raw_import_inputs(args)?
        .into_iter()
        .map(|raw| GcpImportInput {
            name: raw.name,
            document_json: raw.document_json,
        })
        .collect();
    let schemas = load_import_schemas(args)?;
    let report: GcpImportReport =
        import_gcp_policies(&inputs, schemas.as_ref(), &gcp_import_options(args));

    write_generated(
        args.out.as_deref(),
        &report.generated_ts,
        !report.policies.is_empty() || !report.summary.has_errors,
    )?;
    print_report(match args.format {
        OutputFormat::Json => format_gcp_import_json(&report),
        OutputFormat::Markdown => format_gcp_import_markdown(&report),
        OutputFormat::Text => format_gcp_import_text(&report),
    });
    Ok(audit_outcome(
        report.findings.iter().map(|f| &f.severity),
        args.strict,
    ))
}

// ---------------------------------------------------------------------------
// drift
// ---------------------------------------------------------------------------

fn load_bundle(path: &Path) -> Result<PolicyBundle, CliError> {
    let bundle: PolicyBundle = read_json(path, "PolicyBundle")?;
    if bundle.schema_version != POLICY_BUNDLE_VERSION {
        return Err(CliError::new(
            "parse",
            format!(
                "{} has schemaVersion `{}`; expected `{POLICY_BUNDLE_VERSION}`",
                path.display(),
                bundle.schema_version
            ),
        ));
    }
    Ok(bundle)
}

fn load_snapshot(path: &Path) -> Result<LiveOrgSnapshot, CliError> {
    let snapshot: LiveOrgSnapshot = read_json(path, "LiveOrgSnapshot")?;
    if snapshot.schema_version != LIVE_SNAPSHOT_VERSION {
        return Err(CliError::new(
            "parse",
            format!(
                "{} has schemaVersion `{}`; expected `{LIVE_SNAPSHOT_VERSION}`",
                path.display(),
                snapshot.schema_version
            ),
        ));
    }
    Ok(snapshot)
}

pub fn drift(args: &DriftArgs) -> Result<Outcome, CliError> {
    let bundle = load_bundle(&args.bundle)?;
    let snapshot = load_snapshot(&args.snapshot)?;
    let report = poly_core::drift::detect_drift(
        &bundle,
        &snapshot,
        &DriftOptions {
            include_unmanaged: !args.no_unmanaged,
        },
    );
    print_rendered(
        args.format,
        &report,
        poly_core::drift::format_drift_text,
        poly_core::drift::format_drift_markdown,
    )?;
    // Both gates see only reported findings: with `--no-unmanaged`, shadow policies alone
    // never fail the gate.
    let failed = match args.fail_on {
        Some(threshold) => report.has_finding_at_or_above(drift_severity(threshold)),
        None => args.fail_on_drift && report.has_drift,
    };
    Ok(if failed {
        Outcome::Failure
    } else {
        Outcome::Success
    })
}

fn drift_severity(threshold: DriftThreshold) -> DriftSeverity {
    match threshold {
        DriftThreshold::Critical => DriftSeverity::Critical,
        DriftThreshold::Warning => DriftSeverity::Warning,
        DriftThreshold::Info => DriftSeverity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_is_normalized_to_utc_z() {
        assert_eq!(
            resolve_now(Some("2026-12-02T01:00:00+01:00")),
            Ok("2026-12-02T00:00:00Z".to_owned())
        );
        assert!(resolve_now(Some("yesterday")).is_err());
        let Ok(now) = resolve_now(None) else {
            panic!("system clock must format");
        };
        assert!(now.ends_with('Z') && now.len() == 20);
    }

    #[test]
    fn embedded_defaults_parse_and_match_the_repo_snapshot() {
        let Ok(embedded) = embedded_schema_pack() else {
            panic!("embedded SchemaPack must parse");
        };
        let Ok(on_disk) = load_cached_schema_pack(None) else {
            panic!("repo SchemaPack snapshot must load");
        };
        assert_eq!(embedded.digest_sha256, on_disk.digest_sha256);
        assert!(SchemaSourcesConfig::parse_toml(EMBEDDED_SOURCES).is_ok());
    }

    #[test]
    fn explicit_schemas_path_fails_closed_when_missing() {
        let Err(err) = load_cached_schema_pack(Some(Path::new("/nonexistent/schema-pack.json")))
        else {
            panic!("a missing --schemas file must not fall back to the embedded pack");
        };
        assert_eq!(err.kind, "schemas");
    }

    #[test]
    fn unsupported_input_extension_is_an_operating_error() {
        let Err(err) = load_spec(Path::new("policies.yaml")) else {
            panic!("yaml input must be rejected");
        };
        assert_eq!(err.kind, "usage");
    }
}

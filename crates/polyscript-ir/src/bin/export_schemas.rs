//! Exports canonical JSON Schemas for all versioned Polyscript IR contracts.
//!
//! Invoked via `scripts/codegen.sh` (`make codegen`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use polyscript_ir::{
    CompileOutput, ConformanceSuite, CoverageReport, Lockfile, PolicyBundle, PolicySpec, SchemaPack,
};
use schemars::schema_for;

fn write_schema<T: schemars::JsonSchema>(
    out_dir: &Path,
    filename: &str,
) -> Result<(), String> {
    let schema = schema_for!(T);
    let mut json = serde_json::to_string_pretty(&schema)
        .map_err(|e| format!("failed to serialize schema `{filename}`: {e}"))?;
    json.push('\n');
    let path = out_dir.join(filename);
    fs::write(&path, json)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

fn run() -> Result<(), String> {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("schemas/generated"));

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    write_schema::<PolicySpec>(&out_dir, "policy-spec.v1.schema.json")?;
    write_schema::<PolicyBundle>(&out_dir, "policy-bundle.v1.schema.json")?;
    write_schema::<CompileOutput>(&out_dir, "compile-output.v1.schema.json")?;
    write_schema::<SchemaPack>(&out_dir, "schema-pack.v1.schema.json")?;
    write_schema::<CoverageReport>(&out_dir, "coverage.v1.schema.json")?;
    write_schema::<Lockfile>(&out_dir, "lockfile.v1.schema.json")?;
    write_schema::<ConformanceSuite>(&out_dir, "conformance.v1.schema.json")?;

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

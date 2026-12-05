//! Poly CLI shell.
//!
//! Owns process IO: evaluating TS DSL via Bun, live schema fetching/caching,
//! reading/writing `policy.lock.json`, and invoking `poly-core` / emitters.
//!
//! Exit codes: `0` success, `1` compile errors / failed vectors / diff regressions
//! (`--fail-on-regression`) / check or import audit errors (or warnings with `--strict`) /
//! detected drift (`poly drift --fail-on-drift`) / failed policy tests (`poly test`) /
//! non-SARIF reports of specs that fail to compile (`poly report`) / operating errors,
//! `2` usage errors.

mod cli;
mod commands;
mod format;

use std::process::ExitCode;

use cli::{Command, OutputFormat, ReportFormat};
use commands::{CliError, Outcome};

fn version_line() -> String {
    format!(
        "{} {} (policy-spec={}, policy-bundle={}, schema-pack={})",
        cli::BIN,
        env!("CARGO_PKG_VERSION"),
        poly_ir::POLICY_SPEC_VERSION,
        poly_core::POLICY_BUNDLE_VERSION,
        poly_schemas::SCHEMA_PACK_VERSION,
    )
}

fn json_requested(cmd: &Command) -> bool {
    let format = match cmd {
        Command::Compile(a) => a.format,
        Command::Simulate(a) => a.format,
        Command::Coverage(a) => a.format,
        Command::Diff(a) => a.format,
        Command::Check(a) => a.format,
        Command::Import(a) => a.format,
        Command::Drift(a) => a.format,
        Command::Test(a) => a.format,
        Command::Explain(a) => a.format,
        Command::Report(a) => {
            if a.format == ReportFormat::Json {
                OutputFormat::Json
            } else {
                OutputFormat::Text
            }
        }
        Command::Help(_) | Command::Version | Command::SchemasFetch(_) => OutputFormat::Text,
    };
    format == OutputFormat::Json
}

fn report_error(err: &CliError, json: bool) {
    if json {
        let envelope = serde_json::json!({
            "ok": false,
            "error": { "kind": err.kind, "message": err.message },
        });
        match format::to_pretty_json(&envelope) {
            Ok(text) => print!("{text}"),
            Err(_) => println!("{{\"ok\":false}}"),
        }
    }
    eprintln!("error[{}]: {}", err.kind, err.message);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match cli::parse(&args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let result = match &cmd {
        Command::Help(text) => {
            print!("{text}");
            Ok(Outcome::Success)
        }
        Command::Version => {
            println!("{}", version_line());
            Ok(Outcome::Success)
        }
        Command::Compile(a) => commands::compile(a),
        Command::Simulate(a) => commands::simulate(a),
        Command::SchemasFetch(a) => commands::schemas_fetch(a),
        Command::Coverage(a) => commands::coverage(a),
        Command::Diff(a) => commands::diff(a),
        Command::Check(a) => commands::check(a),
        Command::Import(a) => commands::import(a),
        Command::Drift(a) => commands::drift(a),
        Command::Test(a) => commands::test(a),
        Command::Report(a) => commands::report(a),
        Command::Explain(a) => commands::explain(a),
    };

    match result {
        Ok(Outcome::Success) => ExitCode::SUCCESS,
        Ok(Outcome::Failure) => ExitCode::FAILURE,
        Err(err) => {
            report_error(&err, json_requested(&cmd));
            if err.kind == "usage" {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

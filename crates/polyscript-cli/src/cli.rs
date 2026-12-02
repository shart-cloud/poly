//! Dependency-free argument parser for the `polyscript-cli` binary.
//!
//! Supports `--flag value`, `--flag=value`, boolean switches, and positionals.
//! Every malformed invocation becomes a `UsageError` (exit code 2), never a panic.

use std::fmt;
use std::path::PathBuf;

pub const BIN: &str = "polyscript-cli";

pub const USAGE: &str = "\
Polyscript — multi-cloud preventive policy compiler

Usage: polyscript-cli <command> [options]

Commands:
  compile <input.ts|spec.json>   Compile a PolicySpec into a PolicyBundle, coverage.json,
                                 lockfile, and Terraform roots
  simulate <bundle.json> <suite.json|dir>
                                 Run ConformanceSuite vectors against a compiled bundle
  schemas fetch                  Fetch live upstream schemas into a SchemaPack snapshot
  coverage <bundle-or-coverage.json>
                                 Print the coverage/fidelity table

Global options:
  -h, --help       Print help (also `<command> --help`)
  -V, --version    Print version information
";

pub const COMPILE_USAGE: &str = "\
Usage: polyscript-cli compile <input.ts|spec.json> [options]

Options:
  --out <dir>              Output directory (default: dist)
  --lock <file>            Existing lockfile to honour and update (default: <out>/policy.lock.json)
  --schemas <file>         Cached SchemaPack (default: schemas/snapshots/schema-pack.v1.json)
  --sources <file>         Upstream sources for --live-schemas (default: schemas/sources.toml)
  --live-schemas           Fetch live upstream schemas instead of the cached snapshot
  --repack                 Ignore sticky AWS SCP slot pins and rebalance from scratch
  --emit <bundle|tf|all>   Artifacts to write (default: all)
  --now <rfc3339>          Injected compiler clock (default: current UTC time)
  --format <text|json>     Diagnostic output format (default: text)

Environment:
  POLYSCRIPT_DSL_EVAL      Path to @polyscript/dsl `eval.ts` (for .ts inputs)
  POLYSCRIPT_BUN           Bun executable (default: bun)
";

pub const SIMULATE_USAGE: &str = "\
Usage: polyscript-cli simulate <bundle.json> <suite.json|dir> [--format text|json]

Loads one ConformanceSuite file, or every *.json file in a directory, and exits
non-zero if any vector fails.
";

pub const SCHEMAS_USAGE: &str = "\
Usage: polyscript-cli schemas fetch [--sources <sources.toml>] [--out <dir>]

Writes <out>/schema-pack.v1.json and <out>/schemas.lock.json
(defaults: schemas/sources.toml, schemas/snapshots).
";

pub const COVERAGE_USAGE: &str = "\
Usage: polyscript-cli coverage <policy-bundle.v1.json|coverage.json> [--format text|markdown|json]
";

/// Malformed command-line invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageError {
    pub message: String,
    pub usage: &'static str,
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}\n\n{}", self.message, self.usage)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Markdown,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EmitKind {
    Bundle,
    Tf,
    All,
}

impl EmitKind {
    pub const fn bundle(self) -> bool {
        matches!(self, Self::Bundle | Self::All)
    }

    pub const fn tf(self) -> bool {
        matches!(self, Self::Tf | Self::All)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileArgs {
    pub input: PathBuf,
    pub out: PathBuf,
    pub lock: Option<PathBuf>,
    pub schemas: Option<PathBuf>,
    pub sources: Option<PathBuf>,
    pub live_schemas: bool,
    pub repack: bool,
    pub emit: EmitKind,
    pub now: Option<String>,
    pub format: OutputFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimulateArgs {
    pub bundle: PathBuf,
    pub suites: PathBuf,
    pub format: OutputFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemasFetchArgs {
    pub sources: Option<PathBuf>,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageArgs {
    pub input: PathBuf,
    pub format: OutputFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help(&'static str),
    Version,
    Compile(CompileArgs),
    Simulate(SimulateArgs),
    SchemasFetch(SchemasFetchArgs),
    Coverage(CoverageArgs),
}

/// Parse `argv` (excluding the program name).
pub fn parse(args: &[String]) -> Result<Command, UsageError> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Help(USAGE));
    };
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help(USAGE)),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "compile" => parse_compile(rest),
        "simulate" => parse_simulate(rest),
        "schemas" => parse_schemas(rest),
        "coverage" => parse_coverage(rest),
        other => Err(usage(format!("unknown command `{other}`"), USAGE)),
    }
}

fn usage(message: impl Into<String>, usage: &'static str) -> UsageError {
    UsageError {
        message: message.into(),
        usage,
    }
}

/// Flags + positionals split from one subcommand's argument list.
#[derive(Debug, Default)]
struct Parsed {
    positionals: Vec<String>,
    values: Vec<(String, String)>,
    switches: Vec<String>,
    help: bool,
}

impl Parsed {
    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn switch(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }
}

fn split_args(
    args: &[String],
    value_flags: &[&str],
    switch_flags: &[&str],
    help_text: &'static str,
) -> Result<Parsed, UsageError> {
    let mut parsed = Parsed::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "-h" || arg == "--help" {
            parsed.help = true;
            continue;
        }
        if arg == "--" {
            parsed.positionals.extend(iter.by_ref().cloned());
            break;
        }
        if !arg.starts_with("--") {
            parsed.positionals.push(arg.clone());
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v.to_owned())),
            None => (arg.as_str(), None),
        };
        if value_flags.contains(&name) {
            let value = match inline {
                Some(v) => v,
                None => iter
                    .next()
                    .cloned()
                    .ok_or_else(|| usage(format!("option `{name}` requires a value"), help_text))?,
            };
            parsed.values.push((name.to_owned(), value));
        } else if switch_flags.contains(&name) {
            if inline.is_some() {
                return Err(usage(
                    format!("option `{name}` does not take a value"),
                    help_text,
                ));
            }
            parsed.switches.push(name.to_owned());
        } else {
            return Err(usage(format!("unknown option `{name}`"), help_text));
        }
    }
    Ok(parsed)
}

fn expect_positionals(
    parsed: &Parsed,
    names: &[&str],
    help_text: &'static str,
) -> Result<Vec<PathBuf>, UsageError> {
    if parsed.positionals.len() < names.len() {
        let missing = names[parsed.positionals.len()];
        return Err(usage(
            format!("missing required argument <{missing}>"),
            help_text,
        ));
    }
    if parsed.positionals.len() > names.len() {
        let extra = &parsed.positionals[names.len()];
        return Err(usage(format!("unexpected argument `{extra}`"), help_text));
    }
    Ok(parsed.positionals.iter().map(PathBuf::from).collect())
}

fn parse_format(
    raw: Option<&str>,
    allowed: &[OutputFormat],
    help_text: &'static str,
) -> Result<OutputFormat, UsageError> {
    let format = match raw.unwrap_or("text") {
        "text" => OutputFormat::Text,
        "json" => OutputFormat::Json,
        "markdown" | "md" => OutputFormat::Markdown,
        other => return Err(usage(format!("unknown --format `{other}`"), help_text)),
    };
    if !allowed.contains(&format) {
        return Err(usage(
            format!(
                "--format `{}` is not supported by this command",
                raw.unwrap_or("text")
            ),
            help_text,
        ));
    }
    Ok(format)
}

fn parse_compile(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &[
            "--out",
            "--lock",
            "--schemas",
            "--sources",
            "--emit",
            "--now",
            "--format",
        ],
        &["--live-schemas", "--repack"],
        COMPILE_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(COMPILE_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["input"], COMPILE_USAGE)?;
    let emit = match parsed.value("--emit").unwrap_or("all") {
        "bundle" => EmitKind::Bundle,
        "tf" => EmitKind::Tf,
        "all" => EmitKind::All,
        other => return Err(usage(format!("unknown --emit `{other}`"), COMPILE_USAGE)),
    };
    let format = parse_format(
        parsed.value("--format"),
        &[OutputFormat::Text, OutputFormat::Json],
        COMPILE_USAGE,
    )?;
    Ok(Command::Compile(CompileArgs {
        input: positionals.remove(0),
        out: PathBuf::from(parsed.value("--out").unwrap_or("dist")),
        lock: parsed.value("--lock").map(PathBuf::from),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        sources: parsed.value("--sources").map(PathBuf::from),
        live_schemas: parsed.switch("--live-schemas"),
        repack: parsed.switch("--repack"),
        emit,
        now: parsed.value("--now").map(str::to_owned),
        format,
    }))
}

fn parse_simulate(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(args, &["--format"], &[], SIMULATE_USAGE)?;
    if parsed.help {
        return Ok(Command::Help(SIMULATE_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["bundle.json", "suites"], SIMULATE_USAGE)?;
    let format = parse_format(
        parsed.value("--format"),
        &[OutputFormat::Text, OutputFormat::Json],
        SIMULATE_USAGE,
    )?;
    let suites = positionals.remove(1);
    let bundle = positionals.remove(0);
    Ok(Command::Simulate(SimulateArgs {
        bundle,
        suites,
        format,
    }))
}

fn parse_schemas(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(args, &["--sources", "--out"], &[], SCHEMAS_USAGE)?;
    if parsed.help {
        return Ok(Command::Help(SCHEMAS_USAGE));
    }
    match parsed.positionals.as_slice() {
        [action] if action == "fetch" => Ok(Command::SchemasFetch(SchemasFetchArgs {
            sources: parsed.value("--sources").map(PathBuf::from),
            out: PathBuf::from(parsed.value("--out").unwrap_or("schemas/snapshots")),
        })),
        [] => Err(usage(
            "missing schemas action (expected `fetch`)",
            SCHEMAS_USAGE,
        )),
        [action, ..] => Err(usage(
            format!("unknown schemas action `{action}` (expected `fetch`)"),
            SCHEMAS_USAGE,
        )),
    }
}

fn parse_coverage(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(args, &["--format"], &[], COVERAGE_USAGE)?;
    if parsed.help {
        return Ok(Command::Help(COVERAGE_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["input"], COVERAGE_USAGE)?;
    let format = parse_format(
        parsed.value("--format"),
        &[
            OutputFormat::Text,
            OutputFormat::Markdown,
            OutputFormat::Json,
        ],
        COVERAGE_USAGE,
    )?;
    Ok(Command::Coverage(CoverageArgs {
        input: positionals.remove(0),
        format,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_compile_with_all_options() {
        let cmd = parse(&argv(&[
            "compile",
            "p.ts",
            "--out=build",
            "--lock",
            "l.json",
            "--live-schemas",
            "--repack",
            "--emit",
            "bundle",
            "--now",
            "2026-12-02T00:00:00Z",
            "--format",
            "json",
        ]));
        let Ok(Command::Compile(c)) = cmd else {
            panic!("expected compile command, got {cmd:?}");
        };
        assert_eq!(c.input, PathBuf::from("p.ts"));
        assert_eq!(c.out, PathBuf::from("build"));
        assert_eq!(c.lock, Some(PathBuf::from("l.json")));
        assert!(c.live_schemas && c.repack);
        assert_eq!(c.emit, EmitKind::Bundle);
        assert_eq!(c.format, OutputFormat::Json);
    }

    #[test]
    fn rejects_unknown_options_missing_values_and_extra_positionals() {
        assert!(parse(&argv(&["compile", "p.ts", "--bogus"])).is_err());
        assert!(parse(&argv(&["compile", "p.ts", "--out"])).is_err());
        assert!(parse(&argv(&["compile", "a", "b"])).is_err());
        assert!(parse(&argv(&["compile"])).is_err());
        assert!(parse(&argv(&["compile", "p.ts", "--repack=yes"])).is_err());
        assert!(parse(&argv(&["simulate", "b.json"])).is_err());
        assert!(parse(&argv(&["coverage", "c.json", "--format", "yaml"])).is_err());
        assert!(parse(&argv(&["compile", "p.ts", "--format", "markdown"])).is_err());
        assert!(parse(&argv(&["schemas", "pull"])).is_err());
        assert!(parse(&argv(&["frobnicate"])).is_err());
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse(&[]), Ok(Command::Help(USAGE)));
        assert_eq!(parse(&argv(&["--version"])), Ok(Command::Version));
        assert_eq!(
            parse(&argv(&["simulate", "--help"])),
            Ok(Command::Help(SIMULATE_USAGE))
        );
    }
}

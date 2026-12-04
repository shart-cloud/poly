//! Dependency-free argument parser for the `poly` binary.
//!
//! Supports `--flag value`, `--flag=value`, boolean switches, and positionals.
//! Every malformed invocation becomes a `UsageError` (exit code 2), never a panic.

use std::fmt;
use std::path::PathBuf;

pub const BIN: &str = "poly";

pub const USAGE: &str = "\
Poly — multi-cloud preventive policy compiler

Usage: poly <command> [options]

Commands:
  compile <input.ts|spec.json>   Compile a PolicySpec into a PolicyBundle, coverage.json,
                                 lockfile, and Terraform roots
  simulate <bundle.json> <suite.json|dir>
                                 Run ConformanceSuite vectors against a compiled bundle
  schemas fetch                  Fetch live upstream schemas into a SchemaPack snapshot
  coverage <bundle-or-coverage.json>
                                 Print the coverage/fidelity table
  diff <old-bundle.json> <new-bundle.json>
                                 Semantic diff of two PolicyBundles (+ simulated behavior flips)
  check <input.ts|spec.json>     Day-2 health check: waiver expiry forecast & SCP byte budgets
  import <file-or-dir>...        Audit legacy AWS SCP/RCP JSON and scaffold @poly/dsl TypeScript

Global options:
  -h, --help       Print help (also `<command> --help`)
  -V, --version    Print version information
";

pub const COMPILE_USAGE: &str = "\
Usage: poly compile <input.ts|spec.json> [options]

Options:
  --out <dir>              Output directory (default: dist)
  --lock <file>            Existing lockfile to honour and update (default: <out>/policy.lock.json)
  --schemas <file>         Cached SchemaPack (default: schemas/snapshots/schema-pack.v1.json)
  --sources <file>         Upstream sources for --live-schemas (default: schemas/sources.toml)
  --live-schemas           Fetch live upstream schemas instead of the cached snapshot
  --repack                 Ignore sticky AWS SCP slot pins and rebalance from scratch
  --balance                Spread AWS SCP/RCP statements evenly across slots (<= 80% each when possible)
  --emit <bundle|tf|all>   Artifacts to write (default: all)
  --now <rfc3339>          Injected compiler clock (default: current UTC time)
  --format <text|json>     Diagnostic output format (default: text)

Environment:
  POLY_DSL_EVAL      Path to @poly/dsl `eval.ts` (for .ts inputs)
  POLY_BUN           Bun executable (default: bun)
";

pub const SIMULATE_USAGE: &str = "\
Usage: poly simulate <bundle.json> <suite.json|dir> [--format text|json]

Loads one ConformanceSuite file, or every *.json file in a directory, and exits
non-zero if any vector fails.
";

pub const SCHEMAS_USAGE: &str = "\
Usage: poly schemas fetch [--sources <sources.toml>] [--out <dir>]

Writes <out>/schema-pack.v1.json and <out>/schemas.lock.json
(defaults: schemas/sources.toml, schemas/snapshots).
";

pub const COVERAGE_USAGE: &str = "\
Usage: poly coverage <policy-bundle.v1.json|coverage.json> [--format text|markdown|json]
";

pub const DIFF_USAGE: &str = "\
Usage: poly diff <old-bundle.json> <new-bundle.json> [options]

Options:
  --suite <file|dir>       ConformanceSuite file (or directory of *.json suites) to simulate
                           against both bundles and report behavior flips
  --format <text|markdown|json>
                           Output format (default: text)
  --fail-on-regression     Exit 1 if any simulated behavior flip is a regression
                           (requires --suite; without one nothing is simulated)
";

pub const CHECK_USAGE: &str = "\
Usage: poly check <input.ts|spec.json> [options]

Options:
  --now <rfc3339>              Injected clock (default: current UTC time)
  --schemas <file>             Cached SchemaPack (default: schemas/snapshots/schema-pack.v1.json)
  --lock <file>                Existing lockfile to honour when compiling
  --repack                     Ignore sticky AWS SCP slot pins and rebalance from scratch
  --balance                    Spread AWS SCP/RCP statements evenly across slots (<= 80% each when possible)
  --warn-expiring-days <n>     Warn on waivers expiring within <n> days (default: 30)
  --warn-budget-pct <0-100>    Warn on AWS SCPs/RCPs at or above this byte utilization (default: 85)
  --strict                     Exit 1 on warnings as well as errors
  --format <text|markdown|json>
                               Output format (default: text)
";

pub const IMPORT_USAGE: &str = "\
Usage: poly import <file-or-dir>... [options]

Inspect legacy AWS SCP/RCP JSON documents for byte budgets, missing break-glass
exclusions, and live AWS SAR drift, lifting recognized guardrails into @poly/dsl.
Directories contribute every *.json file they contain, sorted by filename.

Options:
  --out <file.ts>                Write generated @poly/dsl TypeScript to <file.ts>
  --rcp                          Treat input documents as AWS Resource Control Policies (RCPs)
  --scope <name>                 Target logical scope in generated OrgGraph (default: root)
  --target-id <id>               AWS root, OU, or account ID for the scope (default: r-0000)
  --org-id <o-...>               AWS Organizations ID for generated OrgGraph
  --break-glass <arn>            Break-glass principal ARN pattern (repeatable; replaces default)
  --schemas <file>               SchemaPack snapshot for AWS SAR audit (default: schemas/snapshots/schema-pack.v1.json)
  --no-schemas                   Skip AWS SAR schema audit
  --format <text|markdown|json>  Audit report format on stdout (default: text)
  --strict                       Exit 1 if any audit warnings are found (errors always exit 1)

Exit status is 1 when the audit finds errors (e.g. a legacy wildcard Deny with no
break-glass exclusion), but --out is still written whenever at least one policy was
imported: the generated file configures org.breakGlass, so compiling it fixes the risk.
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
    pub balance: bool,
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
pub struct DiffArgs {
    pub old: PathBuf,
    pub new: PathBuf,
    pub suite: Option<PathBuf>,
    pub format: OutputFormat,
    pub fail_on_regression: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckArgs {
    pub input: PathBuf,
    pub now: Option<String>,
    pub schemas: Option<PathBuf>,
    pub lock: Option<PathBuf>,
    pub repack: bool,
    pub balance: bool,
    pub warn_expiring_days: u32,
    pub warn_budget_pct: u8,
    pub strict: bool,
    pub format: OutputFormat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportArgs {
    pub inputs: Vec<PathBuf>,
    pub out: Option<PathBuf>,
    pub rcp: bool,
    pub scope: Option<String>,
    pub target_id: Option<String>,
    pub org_id: Option<String>,
    pub break_glass: Vec<String>,
    pub schemas: Option<PathBuf>,
    pub no_schemas: bool,
    pub format: OutputFormat,
    pub strict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help(&'static str),
    Version,
    Compile(CompileArgs),
    Simulate(SimulateArgs),
    SchemasFetch(SchemasFetchArgs),
    Coverage(CoverageArgs),
    Diff(DiffArgs),
    Check(CheckArgs),
    Import(ImportArgs),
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
        "diff" => parse_diff(rest),
        "check" => parse_check(rest),
        "import" => parse_import(rest),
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

    fn all_values(&self, name: &str) -> Vec<String> {
        self.values
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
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
        &["--live-schemas", "--repack", "--balance"],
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
        balance: parsed.switch("--balance"),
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

const ALL_FORMATS: [OutputFormat; 3] = [
    OutputFormat::Text,
    OutputFormat::Markdown,
    OutputFormat::Json,
];

fn parse_diff(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &["--suite", "--format"],
        &["--fail-on-regression"],
        DIFF_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(DIFF_USAGE));
    }
    let mut positionals =
        expect_positionals(&parsed, &["old-bundle.json", "new-bundle.json"], DIFF_USAGE)?;
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, DIFF_USAGE)?;
    let suite = parsed.value("--suite").map(PathBuf::from);
    let fail_on_regression = parsed.switch("--fail-on-regression");
    if fail_on_regression && suite.is_none() {
        // Without a suite there are no behavior flips, so the gate could never
        // fire; refuse instead of silently passing CI.
        return Err(usage(
            "--fail-on-regression requires --suite <file|dir>",
            DIFF_USAGE,
        ));
    }
    let new = positionals.remove(1);
    let old = positionals.remove(0);
    Ok(Command::Diff(DiffArgs {
        old,
        new,
        suite,
        format,
        fail_on_regression,
    }))
}

fn parse_number<T: std::str::FromStr>(
    raw: Option<&str>,
    flag: &str,
    default: T,
    help_text: &'static str,
) -> Result<T, UsageError> {
    match raw {
        None => Ok(default),
        Some(text) => text.parse().map_err(|_| {
            usage(
                format!("{flag} `{text}` is not a valid non-negative integer"),
                help_text,
            )
        }),
    }
}

fn parse_check(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &[
            "--now",
            "--schemas",
            "--lock",
            "--warn-expiring-days",
            "--warn-budget-pct",
            "--format",
        ],
        &["--repack", "--balance", "--strict"],
        CHECK_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(CHECK_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["input"], CHECK_USAGE)?;
    let warn_expiring_days = parse_number(
        parsed.value("--warn-expiring-days"),
        "--warn-expiring-days",
        30u32,
        CHECK_USAGE,
    )?;
    let raw_budget_pct = parse_number(
        parsed.value("--warn-budget-pct"),
        "--warn-budget-pct",
        85u64,
        CHECK_USAGE,
    )?;
    let warn_budget_pct = u8::try_from(raw_budget_pct)
        .ok()
        .filter(|pct| *pct <= 100)
        .ok_or_else(|| {
            usage(
                format!("--warn-budget-pct `{raw_budget_pct}` must be between 0 and 100"),
                CHECK_USAGE,
            )
        })?;
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, CHECK_USAGE)?;
    Ok(Command::Check(CheckArgs {
        input: positionals.remove(0),
        now: parsed.value("--now").map(str::to_owned),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        lock: parsed.value("--lock").map(PathBuf::from),
        repack: parsed.switch("--repack"),
        balance: parsed.switch("--balance"),
        warn_expiring_days,
        warn_budget_pct,
        strict: parsed.switch("--strict"),
        format,
    }))
}

fn parse_import(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &[
            "--out",
            "--scope",
            "--target-id",
            "--org-id",
            "--break-glass",
            "--schemas",
            "--format",
        ],
        &["--rcp", "--no-schemas", "--strict"],
        IMPORT_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(IMPORT_USAGE));
    }
    if parsed.positionals.is_empty() {
        return Err(usage(
            "missing required argument <file-or-dir>",
            IMPORT_USAGE,
        ));
    }
    for flag in ["--scope", "--target-id", "--org-id", "--break-glass"] {
        if parsed.all_values(flag).iter().any(|v| v.trim().is_empty()) {
            return Err(usage(
                format!("option `{flag}` must not be empty"),
                IMPORT_USAGE,
            ));
        }
    }
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, IMPORT_USAGE)?;
    Ok(Command::Import(ImportArgs {
        inputs: parsed.positionals.iter().map(PathBuf::from).collect(),
        out: parsed.value("--out").map(PathBuf::from),
        rcp: parsed.switch("--rcp"),
        scope: parsed.value("--scope").map(str::to_owned),
        target_id: parsed.value("--target-id").map(str::to_owned),
        org_id: parsed.value("--org-id").map(str::to_owned),
        break_glass: parsed.all_values("--break-glass"),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        no_schemas: parsed.switch("--no-schemas"),
        format,
        strict: parsed.switch("--strict"),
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
            "--balance",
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
        assert!(c.live_schemas && c.repack && c.balance);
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
    fn parses_diff_defaults_and_all_options() {
        let cmd = parse(&argv(&["diff", "old.json", "new.json"]));
        let Ok(Command::Diff(d)) = cmd else {
            panic!("expected diff command, got {cmd:?}");
        };
        assert_eq!(d.old, PathBuf::from("old.json"));
        assert_eq!(d.new, PathBuf::from("new.json"));
        assert_eq!(d.suite, None);
        assert_eq!(d.format, OutputFormat::Text);
        assert!(!d.fail_on_regression);

        let cmd = parse(&argv(&[
            "diff",
            "a.json",
            "b.json",
            "--suite=conformance",
            "--format",
            "markdown",
            "--fail-on-regression",
        ]));
        let Ok(Command::Diff(d)) = cmd else {
            panic!("expected diff command, got {cmd:?}");
        };
        assert_eq!(d.suite, Some(PathBuf::from("conformance")));
        assert_eq!(d.format, OutputFormat::Markdown);
        assert!(d.fail_on_regression);
    }

    #[test]
    fn diff_fail_on_regression_requires_suite() {
        let err = parse(&argv(&["diff", "a.json", "b.json", "--fail-on-regression"]));
        let Err(err) = err else {
            panic!("expected usage error, got {err:?}");
        };
        assert_eq!(
            err.message,
            "--fail-on-regression requires --suite <file|dir>"
        );
        assert_eq!(err.usage, DIFF_USAGE);
        assert!(DIFF_USAGE.contains("requires --suite"));
    }

    #[test]
    fn parses_check_defaults_and_all_options() {
        let cmd = parse(&argv(&["check", "spec.json"]));
        let Ok(Command::Check(c)) = cmd else {
            panic!("expected check command, got {cmd:?}");
        };
        assert_eq!(c.input, PathBuf::from("spec.json"));
        assert_eq!((c.now, c.schemas, c.lock), (None, None, None));
        assert_eq!((c.warn_expiring_days, c.warn_budget_pct), (30, 85));
        assert!(!c.repack && !c.balance && !c.strict);
        assert_eq!(c.format, OutputFormat::Text);

        let cmd = parse(&argv(&[
            "check",
            "p.ts",
            "--now",
            "2027-05-20T00:00:00Z",
            "--schemas",
            "pack.json",
            "--lock=l.json",
            "--repack",
            "--balance",
            "--warn-expiring-days",
            "7",
            "--warn-budget-pct=100",
            "--strict",
            "--format",
            "json",
        ]));
        let Ok(Command::Check(c)) = cmd else {
            panic!("expected check command, got {cmd:?}");
        };
        assert_eq!(c.now.as_deref(), Some("2027-05-20T00:00:00Z"));
        assert_eq!(c.schemas, Some(PathBuf::from("pack.json")));
        assert_eq!(c.lock, Some(PathBuf::from("l.json")));
        assert_eq!((c.warn_expiring_days, c.warn_budget_pct), (7, 100));
        assert!(c.repack && c.balance && c.strict);
        assert_eq!(c.format, OutputFormat::Json);
    }

    #[test]
    fn rejects_bad_diff_and_check_invocations() {
        assert!(parse(&argv(&["diff"])).is_err());
        assert!(parse(&argv(&["diff", "old.json"])).is_err());
        assert!(parse(&argv(&["diff", "a", "b", "c"])).is_err());
        assert!(parse(&argv(&["diff", "a", "b", "--suite"])).is_err());
        assert!(parse(&argv(&["diff", "a", "b", "--format", "yaml"])).is_err());
        assert!(parse(&argv(&["diff", "a", "b", "--fail-on-regression=1"])).is_err());
        assert!(parse(&argv(&["check"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--warn-budget-pct", "101"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--warn-budget-pct", "300"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--warn-budget-pct", "-1"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--warn-budget-pct", "abc"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--warn-expiring-days", "-3"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--strict=yes"])).is_err());
        assert!(parse(&argv(&["check", "s.json", "--bogus"])).is_err());
        let Err(err) = parse(&argv(&["check", "s.json", "--warn-budget-pct", "101"])) else {
            panic!("101% must be rejected");
        };
        assert_eq!(err.usage, CHECK_USAGE);
        assert!(err.message.contains("between 0 and 100"), "{}", err.message);
    }

    #[test]
    fn parses_import_defaults() {
        let cmd = parse(&argv(&["import", "legacy.json"]));
        let Ok(Command::Import(i)) = cmd else {
            panic!("expected import command, got {cmd:?}");
        };
        assert_eq!(i.inputs, vec![PathBuf::from("legacy.json")]);
        assert_eq!(i.out, None);
        assert!(!i.rcp && !i.no_schemas && !i.strict);
        assert_eq!((i.scope, i.target_id, i.org_id), (None, None, None));
        assert!(i.break_glass.is_empty());
        assert_eq!(i.schemas, None);
        assert_eq!(i.format, OutputFormat::Text);
    }

    #[test]
    fn parses_import_with_all_options() {
        let cmd = parse(&argv(&[
            "import",
            "legacy-scps/",
            "extra.json",
            "more/",
            "--out",
            "migrated.ts",
            "--rcp",
            "--scope=prod",
            "--target-id",
            "ou-ab12-prod0001",
            "--org-id",
            "o-org1234567",
            "--break-glass",
            "arn:aws:iam::*:role/BreakGlassA",
            "--break-glass=arn:aws:iam::*:role/BreakGlassB",
            "--schemas",
            "pack.json",
            "--no-schemas",
            "--strict",
            "--format",
            "markdown",
        ]));
        let Ok(Command::Import(i)) = cmd else {
            panic!("expected import command, got {cmd:?}");
        };
        assert_eq!(
            i.inputs,
            vec![
                PathBuf::from("legacy-scps/"),
                PathBuf::from("extra.json"),
                PathBuf::from("more/")
            ]
        );
        assert_eq!(i.out, Some(PathBuf::from("migrated.ts")));
        assert!(i.rcp && i.no_schemas && i.strict);
        assert_eq!(i.scope.as_deref(), Some("prod"));
        assert_eq!(i.target_id.as_deref(), Some("ou-ab12-prod0001"));
        assert_eq!(i.org_id.as_deref(), Some("o-org1234567"));
        assert_eq!(
            i.break_glass,
            vec![
                "arn:aws:iam::*:role/BreakGlassA".to_owned(),
                "arn:aws:iam::*:role/BreakGlassB".to_owned()
            ]
        );
        assert_eq!(i.schemas, Some(PathBuf::from("pack.json")));
        assert_eq!(i.format, OutputFormat::Markdown);

        let cmd = parse(&argv(&["import", "a.json", "--format=json"]));
        let Ok(Command::Import(i)) = cmd else {
            panic!("expected import command, got {cmd:?}");
        };
        assert_eq!(i.format, OutputFormat::Json);
    }

    #[test]
    fn rejects_bad_import_invocations() {
        let bad: &[&[&str]] = &[
            &["import"],
            &["import", "--rcp"],
            &["import", "a.json", "--bogus"],
            &["import", "a.json", "--out"],
            &["import", "a.json", "--format", "yaml"],
            &["import", "a.json", "--strict=yes"],
            &["import", "a.json", "--no-schemas=1"],
            &["import", "a.json", "--break-glass", ""],
            &["import", "a.json", "--scope="],
        ];
        for args in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, IMPORT_USAGE, "{args:?}");
        }
        let Err(err) = parse(&argv(&["import"])) else {
            panic!("missing inputs must be rejected");
        };
        assert!(err.message.contains("<file-or-dir>"), "{}", err.message);
    }

    #[test]
    fn help_and_version() {
        assert_eq!(parse(&[]), Ok(Command::Help(USAGE)));
        assert_eq!(parse(&argv(&["--version"])), Ok(Command::Version));
        assert_eq!(
            parse(&argv(&["simulate", "--help"])),
            Ok(Command::Help(SIMULATE_USAGE))
        );
        assert_eq!(
            parse(&argv(&["diff", "--help"])),
            Ok(Command::Help(DIFF_USAGE))
        );
        assert_eq!(
            parse(&argv(&["check", "-h"])),
            Ok(Command::Help(CHECK_USAGE))
        );
        assert_eq!(
            parse(&argv(&["import", "--help"])),
            Ok(Command::Help(IMPORT_USAGE))
        );
        assert!(USAGE.contains("import <file-or-dir>..."));
        assert!(USAGE.contains("Usage: poly <command>"));
        assert_eq!(BIN, "poly");
    }
}

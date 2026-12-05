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
  import <file-or-dir>... [--cloud aws|azure|gcp]
                                 Audit exported AWS SCP/RCP, Azure Policy, or GCP Org Policy JSON
                                 and scaffold @poly/dsl TypeScript
  drift <bundle.json> <snapshot.json>
                                 Detect drift between a compiled PolicyBundle and a live cloud
                                 snapshot (live-snapshot.v1)
  test <policy.ts|spec.json|bundle.json> <tests.ts|suite.json|dir>
                                 Run policy unit tests (definePolicyTests / conformance.v1)
  report <spec.ts|spec.json>     Compliance evidence report (Markdown, CSV, OSCAL, SARIF, JSON)
  explain <bundle.json> <vector.json|suite.json>
                                 Step-by-step trace of how a bundle decides one test vector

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

Audit exported cloud policy JSON and lift recognized guardrails into @poly/dsl:
  --cloud aws    legacy AWS SCP/RCP documents (byte budgets, missing break-glass
                 exclusions, live AWS SAR drift)
  --cloud azure  Azure Policy assignments/definitions (`az policy assignment list`,
                 ARM JSON): built-in GUIDs, field aliases, DoNotEnforce/audit effects
  --cloud gcp    GCP Org Policy v2 policies and custom constraints
                 (`gcloud org-policies list --format=json`): dryRunSpec, CEL errors
Directories contribute every *.json file they contain, sorted by filename.

Options:
  --cloud <aws|azure|gcp>        Source cloud of the exported documents (default: aws)
  --out <file.ts>                Write generated @poly/dsl TypeScript to <file.ts>
  --scope <name>                 Target logical scope in generated OrgGraph (default: root)
  --target-id <id>               Target bound to the scope (alias: --target):
                                   aws:   root, OU, or account ID (default: r-0000)
                                   azure: management group id or /subscriptions/<id>
                                          (default: mg-root)
                                   gcp:   organizations/<id>, folders/<id>, or projects/<id>
                                          (default: organizations/000000000000)
  --target-kind <kind>           azure: management-group|subscription;
                                 gcp: organization|folder|project (inferred from
                                 --target-id prefixes when omitted)
  --break-glass <principal>      Break-glass principal (repeatable; replaces default):
                                 AWS principal ARN pattern, Entra object id, or GCP member
  --rcp                          aws only: treat inputs as Resource Control Policies (RCPs)
  --org-id <o-...>               aws only: AWS Organizations ID for generated OrgGraph
  --schemas <file>               SchemaPack snapshot for the schema audit (default: schemas/snapshots/schema-pack.v1.json)
  --no-schemas                   Skip the SchemaPack audit
  --format <text|markdown|json>  Audit report format on stdout (default: text)
  --strict                       Exit 1 if any audit warnings are found (errors always exit 1)

Exit status is 1 when the audit finds errors (e.g. a legacy wildcard Deny with no
break-glass exclusion, or malformed JSON), but --out is still written whenever at least
one policy was imported: compiling the generated file applies org.breakGlass.
";

pub const DRIFT_USAGE: &str = "\
Usage: poly drift <bundle.json> <snapshot.json> [options]

Compare a compiled PolicyBundle (desired state) against a live-snapshot.v1 JSON export
of AWS Organizations, Azure Policy, and GCP Org Policy state (observed state), reporting
missing, content-drifted, attachment-drifted, exemption-drifted, and unmanaged policies.

Options:
  --format <text|markdown|json>  Output format (default: text)
  --fail-on-drift                Exit 1 if any drift is reported (default: report only, exit 0)
  --fail-on <critical|warning|info>
                                 Exit 1 only if a finding at or above this severity is
                                 reported (critical > warning > info); --fail-on info is
                                 equivalent to --fail-on-drift. Not combinable with
                                 --fail-on-drift.
  --no-unmanaged                 Omit unmanaged (shadow / click-ops) cloud policies
  --include-unmanaged            Report unmanaged cloud policies (default)
";

pub const TEST_USAGE: &str = "\
Usage: poly test <policy.ts|spec.json|bundle.json> <tests.ts|suite.json|dir> [options]

Run policy unit tests against a policy. The policy is a compiled PolicyBundle JSON
(schemaVersion `policy-bundle.v1`) or a PolicySpec (.ts module or .json) that is compiled
in memory first. Tests are a `definePolicyTests(...)` module (.ts, e.g. policies.test.ts),
a conformance.v1 suite JSON file, or a directory whose *.json and *.ts suite files are all
run in sorted filename order.

Options:
  --now <rfc3339>          Compiler clock for PolicySpec inputs (default: current UTC time)
  --schemas <file>         Cached SchemaPack (default: schemas/snapshots/schema-pack.v1.json)
  --lock <file>            Existing lockfile to honour when compiling a PolicySpec
  --balance                Spread AWS SCP/RCP statements evenly across slots when compiling
  --format <text|markdown|json>
                           Output format (default: text)

Exit status: 0 when every vector passes; 1 when any vector fails, a suite is malformed,
no vectors were found, or the PolicySpec fails to compile; 2 on usage errors.

Environment:
  POLY_DSL_EVAL      Path to @poly/dsl `eval.ts` (for .ts inputs)
  POLY_BUN           Bun executable (default: bun)
";

pub const REPORT_USAGE: &str = "\
Usage: poly report <spec.ts|spec.json> [options]

Compile a PolicySpec in memory and render auditor-facing compliance evidence: every
metadata.frameworks control mapped to its policies, per-cloud coverage, emitted artifact
IDs, waivers, and (with --suite) conformance vector proof counts.

Options:
  --format <markdown|csv|oscal|sarif|json>
                               Report format (default: markdown). `oscal` is an OSCAL 1.1.2
                               assessment-results document; `sarif` is a SARIF 2.1.0 log of
                               compile diagnostics (plus --check / --drift findings)
  --out <file>                 Write the report to <file> instead of stdout
  --suite <file|dir|tests.ts>  Simulate these conformance suites against the compiled bundle
                               and attach their proof counts to the evidence
  --check                      sarif only: include `poly check` waiver / byte-budget findings
  --drift <snapshot.json>      sarif only: include drift findings against a live-snapshot.v1
  --now <rfc3339>              Compiler clock (default: current UTC time)
  --schemas <file>             Cached SchemaPack (default: schemas/snapshots/schema-pack.v1.json)
  --lock <file>                Existing lockfile to honour when compiling
  --balance                    Spread AWS SCP/RCP statements evenly across slots
  --warn-expiring-days <n>     --check: warn on waivers expiring within <n> days (default: 30)
  --warn-budget-pct <0-100>    --check: warn on AWS SCPs/RCPs at or above this byte
                               utilization (default: 85)

Exit status: 0 when the report was generated. When the spec fails to compile, markdown /
csv / oscal / json still render the (failed) evidence but exit 1; `--format sarif` exits 0
because the compile errors are reported as SARIF `error` results (gate on them in code
scanning). Failed conformance vectors are recorded in the proof counts and do not change
the exit status; use `poly test` to gate on them. 2 on usage errors.
";

pub const EXPLAIN_USAGE: &str = "\
Usage: poly explain <bundle.json> <vector.json|suite.json|tests.ts> [options]

Print a step-by-step trace of how a compiled PolicyBundle decides one conformance vector:
every SCP/RCP, Azure assignment / exemption, and GCP org policy / custom constraint on the
vector's target path, in evaluation order, and whether the decision matches `expected`.

Options:
  --vector <id>            Vector to explain (required when the suite has more than one)
  --format <text|markdown|json>
                           Output format (default: text)

Exit status: 0 when an explanation was printed (PASS or FAIL is shown in the output);
1 on missing or malformed files or an unknown --vector id; 2 on usage errors.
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

/// Source cloud of `poly import` inputs.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Cloud {
    #[default]
    Aws,
    Azure,
    Gcp,
}

impl Cloud {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Azure => "azure",
            Self::Gcp => "gcp",
        }
    }
}

/// Hierarchy level of the `poly import --target-id` binding (Azure / GCP only).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TargetKind {
    ManagementGroup,
    Subscription,
    Organization,
    Folder,
    Project,
}

impl TargetKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ManagementGroup => "management-group",
            Self::Subscription => "subscription",
            Self::Organization => "organization",
            Self::Folder => "folder",
            Self::Project => "project",
        }
    }

    const fn cloud(self) -> Cloud {
        match self {
            Self::ManagementGroup | Self::Subscription => Cloud::Azure,
            Self::Organization | Self::Folder | Self::Project => Cloud::Gcp,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportArgs {
    pub cloud: Cloud,
    pub inputs: Vec<PathBuf>,
    pub out: Option<PathBuf>,
    pub rcp: bool,
    pub scope: Option<String>,
    /// AWS: raw `--target-id`. Azure / GCP: normalized id (prefix handling applied) whose
    /// level is `target_kind`.
    pub target_id: Option<String>,
    /// Resolved level of `target_id` (always `None` for AWS or when no target was given).
    pub target_kind: Option<TargetKind>,
    pub org_id: Option<String>,
    pub break_glass: Vec<String>,
    pub schemas: Option<PathBuf>,
    pub no_schemas: bool,
    pub format: OutputFormat,
    pub strict: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftArgs {
    pub bundle: PathBuf,
    pub snapshot: PathBuf,
    pub format: OutputFormat,
    pub fail_on_drift: bool,
    /// `--fail-on <severity>`: minimum finding severity that fails the gate.
    pub fail_on: Option<DriftThreshold>,
    pub no_unmanaged: bool,
}

/// `poly drift --fail-on` severity threshold.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DriftThreshold {
    Critical,
    Warning,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestArgs {
    pub policy: PathBuf,
    pub tests: PathBuf,
    pub now: Option<String>,
    pub schemas: Option<PathBuf>,
    pub lock: Option<PathBuf>,
    pub balance: bool,
    pub format: OutputFormat,
}

/// `poly report --format` value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Markdown,
    Csv,
    Oscal,
    Sarif,
    Json,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportArgs {
    pub input: PathBuf,
    pub format: ReportFormat,
    pub out: Option<PathBuf>,
    pub suite: Option<PathBuf>,
    pub check: bool,
    pub drift: Option<PathBuf>,
    pub now: Option<String>,
    pub schemas: Option<PathBuf>,
    pub lock: Option<PathBuf>,
    pub balance: bool,
    pub warn_expiring_days: u32,
    pub warn_budget_pct: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainArgs {
    pub bundle: PathBuf,
    pub vectors: PathBuf,
    pub vector: Option<String>,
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
    Diff(DiffArgs),
    Check(CheckArgs),
    Import(ImportArgs),
    Drift(DriftArgs),
    Test(TestArgs),
    Report(ReportArgs),
    Explain(ExplainArgs),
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
        "drift" => parse_drift(rest),
        "test" => parse_test(rest),
        "report" => parse_report(rest),
        "explain" => parse_explain(rest),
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

/// `--warn-budget-pct`: an integer percentage in `0..=100` (default 85).
fn parse_budget_pct(raw: Option<&str>, help_text: &'static str) -> Result<u8, UsageError> {
    let raw_budget_pct = parse_number(raw, "--warn-budget-pct", 85u64, help_text)?;
    u8::try_from(raw_budget_pct)
        .ok()
        .filter(|pct| *pct <= 100)
        .ok_or_else(|| {
            usage(
                format!("--warn-budget-pct `{raw_budget_pct}` must be between 0 and 100"),
                help_text,
            )
        })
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
    let warn_budget_pct = parse_budget_pct(parsed.value("--warn-budget-pct"), CHECK_USAGE)?;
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

fn parse_cloud(raw: Option<&str>) -> Result<Cloud, UsageError> {
    match raw.unwrap_or("aws") {
        "aws" => Ok(Cloud::Aws),
        "azure" => Ok(Cloud::Azure),
        "gcp" => Ok(Cloud::Gcp),
        other => Err(usage(
            format!("unknown --cloud `{other}` (expected aws, azure, or gcp)"),
            IMPORT_USAGE,
        )),
    }
}

fn parse_target_kind(raw: Option<&str>, cloud: Cloud) -> Result<Option<TargetKind>, UsageError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let kind = match raw.to_ascii_lowercase().replace('_', "-").as_str() {
        "management-group" | "managementgroup" | "mg" => TargetKind::ManagementGroup,
        "subscription" | "sub" => TargetKind::Subscription,
        "organization" | "org" => TargetKind::Organization,
        "folder" => TargetKind::Folder,
        "project" => TargetKind::Project,
        _ => {
            return Err(usage(
                format!("unknown --target-kind `{raw}`"),
                IMPORT_USAGE,
            ));
        }
    };
    match cloud {
        Cloud::Aws => Err(usage(
            "--target-kind is only supported with --cloud azure or --cloud gcp",
            IMPORT_USAGE,
        )),
        _ if kind.cloud() != cloud => Err(usage(
            format!(
                "--target-kind `{}` is not valid for --cloud {} (expected {})",
                kind.as_str(),
                cloud.as_str(),
                if cloud == Cloud::Azure {
                    "management-group or subscription"
                } else {
                    "organization, folder, or project"
                }
            ),
            IMPORT_USAGE,
        )),
        _ => Ok(Some(kind)),
    }
}

/// `prefix` matched ASCII-case-insensitively; returns the remainder.
fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

fn conflicting_target(raw: &str, inferred: TargetKind, explicit: TargetKind) -> UsageError {
    usage(
        format!(
            "--target-id `{raw}` is a {} but --target-kind is `{}`",
            inferred.as_str(),
            explicit.as_str()
        ),
        IMPORT_USAGE,
    )
}

/// Normalize an Azure `--target-id`: `/subscriptions/<id>` is a subscription and
/// `/providers/Microsoft.Management/managementGroups/<id>` a management group (prefixes
/// stripped); bare ids take `--target-kind` (default: management group).
fn resolve_azure_target(
    raw: &str,
    explicit: Option<TargetKind>,
) -> Result<(TargetKind, String), UsageError> {
    const SUBSCRIPTION: &str = "/subscriptions/";
    const MANAGEMENT_GROUP: &str = "/providers/Microsoft.Management/managementGroups/";
    let trimmed = raw.trim().trim_end_matches('/');
    let (inferred, id) = if let Some(rest) = strip_prefix_ci(trimmed, SUBSCRIPTION) {
        (Some(TargetKind::Subscription), rest)
    } else if let Some(rest) = strip_prefix_ci(trimmed, MANAGEMENT_GROUP) {
        (Some(TargetKind::ManagementGroup), rest)
    } else {
        (None, trimmed)
    };
    if id.is_empty() || id.contains('/') {
        return Err(usage(
            format!(
                "--target-id `{raw}` is not a management group id, subscription id, \
                 or /subscriptions/<id> / {MANAGEMENT_GROUP}<id> scope"
            ),
            IMPORT_USAGE,
        ));
    }
    let kind = match (inferred, explicit) {
        (Some(inferred), Some(explicit)) if inferred != explicit => {
            return Err(conflicting_target(raw, inferred, explicit));
        }
        (Some(kind), _) | (None, Some(kind)) => kind,
        (None, None) => TargetKind::ManagementGroup,
    };
    Ok((kind, id.to_owned()))
}

/// Normalize a GCP `--target-id`: the `organizations/`, `folders/`, or `projects/` prefix
/// determines the level; bare ids take `--target-kind` (default: organization) and gain the
/// matching prefix.
fn resolve_gcp_target(
    raw: &str,
    explicit: Option<TargetKind>,
) -> Result<(TargetKind, String), UsageError> {
    const PREFIXES: [(&str, TargetKind); 3] = [
        ("organizations/", TargetKind::Organization),
        ("folders/", TargetKind::Folder),
        ("projects/", TargetKind::Project),
    ];
    let trimmed = raw.trim().trim_end_matches('/');
    let (inferred, id) = PREFIXES
        .iter()
        .find_map(|(prefix, kind)| trimmed.strip_prefix(prefix).map(|rest| (Some(*kind), rest)))
        .unwrap_or((None, trimmed));
    if id.is_empty() || id.contains('/') {
        return Err(usage(
            format!(
                "--target-id `{raw}` is not an organizations/<id>, folders/<id>, or projects/<id> \
                 resource name"
            ),
            IMPORT_USAGE,
        ));
    }
    let kind = match (inferred, explicit) {
        (Some(inferred), Some(explicit)) if inferred != explicit => {
            return Err(conflicting_target(raw, inferred, explicit));
        }
        (Some(kind), _) | (None, Some(kind)) => kind,
        (None, None) => TargetKind::Organization,
    };
    let prefix = PREFIXES
        .iter()
        .find(|(_, k)| *k == kind)
        .map_or("organizations/", |(p, _)| *p);
    Ok((kind, format!("{prefix}{id}")))
}

fn parse_import(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &[
            "--cloud",
            "--out",
            "--scope",
            "--target-id",
            "--target",
            "--target-kind",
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
    for flag in [
        "--scope",
        "--target-id",
        "--target",
        "--target-kind",
        "--org-id",
        "--break-glass",
    ] {
        if parsed.all_values(flag).iter().any(|v| v.trim().is_empty()) {
            return Err(usage(
                format!("option `{flag}` must not be empty"),
                IMPORT_USAGE,
            ));
        }
    }
    let cloud = parse_cloud(parsed.value("--cloud"))?;
    if cloud != Cloud::Aws {
        let aws_only = [
            ("--rcp", parsed.switch("--rcp")),
            ("--org-id", parsed.value("--org-id").is_some()),
        ];
        if let Some((flag, _)) = aws_only.iter().find(|(_, used)| *used) {
            return Err(usage(
                format!(
                    "option `{flag}` is only supported with --cloud aws (got --cloud {})",
                    cloud.as_str()
                ),
                IMPORT_USAGE,
            ));
        }
    }
    let raw_target = match (parsed.value("--target-id"), parsed.value("--target")) {
        (Some(_), Some(_)) => {
            return Err(usage(
                "use only one of --target-id and --target",
                IMPORT_USAGE,
            ));
        }
        (id, alias) => id.or(alias),
    };
    let explicit_kind = parse_target_kind(parsed.value("--target-kind"), cloud)?;
    let (target_kind, target_id) = match (cloud, raw_target) {
        (_, None) => (explicit_kind, None),
        (Cloud::Aws, Some(raw)) => (None, Some(raw.to_owned())),
        (Cloud::Azure, Some(raw)) => {
            let (kind, id) = resolve_azure_target(raw, explicit_kind)?;
            (Some(kind), Some(id))
        }
        (Cloud::Gcp, Some(raw)) => {
            let (kind, id) = resolve_gcp_target(raw, explicit_kind)?;
            (Some(kind), Some(id))
        }
    };
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, IMPORT_USAGE)?;
    Ok(Command::Import(ImportArgs {
        cloud,
        inputs: parsed.positionals.iter().map(PathBuf::from).collect(),
        out: parsed.value("--out").map(PathBuf::from),
        rcp: parsed.switch("--rcp"),
        scope: parsed.value("--scope").map(str::to_owned),
        target_id,
        target_kind,
        org_id: parsed.value("--org-id").map(str::to_owned),
        break_glass: parsed.all_values("--break-glass"),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        no_schemas: parsed.switch("--no-schemas"),
        format,
        strict: parsed.switch("--strict"),
    }))
}

fn parse_drift(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &["--format", "--fail-on"],
        &["--fail-on-drift", "--no-unmanaged", "--include-unmanaged"],
        DRIFT_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(DRIFT_USAGE));
    }
    let mut positionals =
        expect_positionals(&parsed, &["bundle.json", "snapshot.json"], DRIFT_USAGE)?;
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, DRIFT_USAGE)?;
    let no_unmanaged = parsed.switch("--no-unmanaged");
    if no_unmanaged && parsed.switch("--include-unmanaged") {
        return Err(usage(
            "--no-unmanaged and --include-unmanaged are mutually exclusive",
            DRIFT_USAGE,
        ));
    }
    let fail_on_drift = parsed.switch("--fail-on-drift");
    let fail_on = match parsed.value("--fail-on") {
        None => None,
        Some("critical") => Some(DriftThreshold::Critical),
        Some("warning") => Some(DriftThreshold::Warning),
        Some("info") => Some(DriftThreshold::Info),
        Some(other) => {
            return Err(usage(
                format!("--fail-on must be critical, warning, or info (got `{other}`)"),
                DRIFT_USAGE,
            ));
        }
    };
    if fail_on_drift && fail_on.is_some() {
        return Err(usage(
            "--fail-on-drift and --fail-on are mutually exclusive",
            DRIFT_USAGE,
        ));
    }
    let snapshot = positionals.remove(1);
    let bundle = positionals.remove(0);
    Ok(Command::Drift(DriftArgs {
        bundle,
        snapshot,
        format,
        fail_on_drift,
        fail_on,
        no_unmanaged,
    }))
}

fn parse_test(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &["--now", "--schemas", "--lock", "--format"],
        &["--balance"],
        TEST_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(TEST_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["policy", "tests"], TEST_USAGE)?;
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, TEST_USAGE)?;
    let tests = positionals.remove(1);
    let policy = positionals.remove(0);
    Ok(Command::Test(TestArgs {
        policy,
        tests,
        now: parsed.value("--now").map(str::to_owned),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        lock: parsed.value("--lock").map(PathBuf::from),
        balance: parsed.switch("--balance"),
        format,
    }))
}

fn parse_report_format(raw: Option<&str>) -> Result<ReportFormat, UsageError> {
    match raw.unwrap_or("markdown") {
        "markdown" | "md" => Ok(ReportFormat::Markdown),
        "csv" => Ok(ReportFormat::Csv),
        "oscal" => Ok(ReportFormat::Oscal),
        "sarif" => Ok(ReportFormat::Sarif),
        "json" => Ok(ReportFormat::Json),
        other => Err(usage(
            format!("unknown --format `{other}` (expected markdown, csv, oscal, sarif, or json)"),
            REPORT_USAGE,
        )),
    }
}

fn parse_report(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(
        args,
        &[
            "--format",
            "--out",
            "--suite",
            "--drift",
            "--now",
            "--schemas",
            "--lock",
            "--warn-expiring-days",
            "--warn-budget-pct",
        ],
        &["--check", "--balance"],
        REPORT_USAGE,
    )?;
    if parsed.help {
        return Ok(Command::Help(REPORT_USAGE));
    }
    let mut positionals = expect_positionals(&parsed, &["spec"], REPORT_USAGE)?;
    let format = parse_report_format(parsed.value("--format"))?;
    let check = parsed.switch("--check");
    let drift = parsed.value("--drift").map(PathBuf::from);
    if format != ReportFormat::Sarif {
        // Check and drift findings only have a home in the SARIF log; refuse instead of
        // silently dropping them from an evidence report.
        if let Some(flag) = [("--check", check), ("--drift", drift.is_some())]
            .iter()
            .find_map(|(flag, used)| used.then_some(*flag))
        {
            return Err(usage(
                format!("option `{flag}` requires --format sarif"),
                REPORT_USAGE,
            ));
        }
    }
    for flag in ["--out", "--suite", "--drift"] {
        if parsed.all_values(flag).iter().any(|v| v.trim().is_empty()) {
            return Err(usage(
                format!("option `{flag}` must not be empty"),
                REPORT_USAGE,
            ));
        }
    }
    let warn_expiring_days = parse_number(
        parsed.value("--warn-expiring-days"),
        "--warn-expiring-days",
        30u32,
        REPORT_USAGE,
    )?;
    let warn_budget_pct = parse_budget_pct(parsed.value("--warn-budget-pct"), REPORT_USAGE)?;
    Ok(Command::Report(ReportArgs {
        input: positionals.remove(0),
        format,
        out: parsed.value("--out").map(PathBuf::from),
        suite: parsed.value("--suite").map(PathBuf::from),
        check,
        drift,
        now: parsed.value("--now").map(str::to_owned),
        schemas: parsed.value("--schemas").map(PathBuf::from),
        lock: parsed.value("--lock").map(PathBuf::from),
        balance: parsed.switch("--balance"),
        warn_expiring_days,
        warn_budget_pct,
    }))
}

fn parse_explain(args: &[String]) -> Result<Command, UsageError> {
    let parsed = split_args(args, &["--vector", "--format"], &[], EXPLAIN_USAGE)?;
    if parsed.help {
        return Ok(Command::Help(EXPLAIN_USAGE));
    }
    let mut positionals =
        expect_positionals(&parsed, &["bundle.json", "vector-or-suite"], EXPLAIN_USAGE)?;
    let format = parse_format(parsed.value("--format"), &ALL_FORMATS, EXPLAIN_USAGE)?;
    let vector = parsed.value("--vector").map(str::to_owned);
    if vector.as_deref().is_some_and(|v| v.trim().is_empty()) {
        return Err(usage("option `--vector` must not be empty", EXPLAIN_USAGE));
    }
    let vectors = positionals.remove(1);
    let bundle = positionals.remove(0);
    Ok(Command::Explain(ExplainArgs {
        bundle,
        vectors,
        vector,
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
        assert_eq!(i.cloud, Cloud::Aws, "--cloud defaults to aws");
        assert_eq!(i.target_kind, None);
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

    fn import_args(items: &[&str]) -> ImportArgs {
        let cmd = parse(&argv(items));
        let Ok(Command::Import(i)) = cmd else {
            panic!("expected import command for {items:?}, got {cmd:?}");
        };
        i
    }

    #[test]
    fn parses_import_cloud_selection() {
        assert_eq!(
            import_args(&["import", "a.json", "--cloud", "aws"]).cloud,
            Cloud::Aws
        );
        let az = import_args(&["import", "az/", "--cloud=azure", "--format", "markdown"]);
        assert_eq!(az.cloud, Cloud::Azure);
        assert_eq!(az.format, OutputFormat::Markdown);
        assert_eq!((az.target_id, az.target_kind), (None, None));
        let gcp = import_args(&[
            "import",
            "gcp/",
            "--cloud",
            "gcp",
            "--break-glass",
            "group:breakglass@example.com",
            "--scope",
            "org",
            "--strict",
        ]);
        assert_eq!(gcp.cloud, Cloud::Gcp);
        assert_eq!(gcp.break_glass, vec!["group:breakglass@example.com"]);
        assert_eq!(gcp.scope.as_deref(), Some("org"));
        assert!(gcp.strict);
        // --target is an alias of --target-id, for every cloud.
        let aws = import_args(&["import", "a.json", "--target", "ou-ab12-prod0001"]);
        assert_eq!(aws.target_id.as_deref(), Some("ou-ab12-prod0001"));
        assert_eq!(aws.target_kind, None);
    }

    #[test]
    fn resolves_azure_import_targets() {
        let cases: &[(&[&str], TargetKind, &str)] = &[
            (
                &["--target", "mg-prod"],
                TargetKind::ManagementGroup,
                "mg-prod",
            ),
            (
                &[
                    "--target",
                    "/providers/Microsoft.Management/managementGroups/mg-corp/",
                ],
                TargetKind::ManagementGroup,
                "mg-corp",
            ),
            (
                &["--target-id", "/subscriptions/0000-1111"],
                TargetKind::Subscription,
                "0000-1111",
            ),
            (
                &[
                    "--target",
                    "/SUBSCRIPTIONS/0000-1111",
                    "--target-kind",
                    "subscription",
                ],
                TargetKind::Subscription,
                "0000-1111",
            ),
            (
                &["--target", "0000-1111", "--target-kind=subscription"],
                TargetKind::Subscription,
                "0000-1111",
            ),
            (
                &["--target", "mg-x", "--target-kind", "management_group"],
                TargetKind::ManagementGroup,
                "mg-x",
            ),
        ];
        for (flags, kind, id) in cases {
            let mut items = vec!["import", "az.json", "--cloud", "azure"];
            items.extend_from_slice(flags);
            let i = import_args(&items);
            assert_eq!(i.target_kind, Some(*kind), "{flags:?}");
            assert_eq!(i.target_id.as_deref(), Some(*id), "{flags:?}");
        }
    }

    #[test]
    fn resolves_gcp_import_targets() {
        let cases: &[(&[&str], TargetKind, &str)] = &[
            (
                &["--target", "organizations/123456789012"],
                TargetKind::Organization,
                "organizations/123456789012",
            ),
            (
                &["--target", "folders/42"],
                TargetKind::Folder,
                "folders/42",
            ),
            (
                &["--target-id", "projects/my-proj"],
                TargetKind::Project,
                "projects/my-proj",
            ),
            (
                &["--target", "123"],
                TargetKind::Organization,
                "organizations/123",
            ),
            (
                &["--target", "42", "--target-kind", "folder"],
                TargetKind::Folder,
                "folders/42",
            ),
        ];
        for (flags, kind, id) in cases {
            let mut items = vec!["import", "gcp.json", "--cloud", "gcp"];
            items.extend_from_slice(flags);
            let i = import_args(&items);
            assert_eq!(i.target_kind, Some(*kind), "{flags:?}");
            assert_eq!(i.target_id.as_deref(), Some(*id), "{flags:?}");
        }
    }

    #[test]
    fn rejects_bad_multicloud_import_invocations() {
        let bad: &[(&[&str], &str)] = &[
            (&["import", "a.json", "--cloud", "oci"], "unknown --cloud"),
            (&["import", "a.json", "--cloud", "azure", "--rcp"], "--rcp"),
            (&["import", "a.json", "--cloud", "gcp", "--rcp"], "--rcp"),
            (
                &["import", "a.json", "--cloud", "azure", "--org-id", "o-1"],
                "--org-id",
            ),
            (
                &["import", "a.json", "--cloud=gcp", "--org-id=o-1"],
                "--org-id",
            ),
            (
                &["import", "a.json", "--target-kind", "subscription"],
                "--target-kind",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "azure",
                    "--target-kind",
                    "folder",
                ],
                "not valid for --cloud azure",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "gcp",
                    "--target-kind",
                    "subscription",
                ],
                "not valid for --cloud gcp",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "gcp",
                    "--target-kind",
                    "galaxy",
                ],
                "unknown --target-kind",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "azure",
                    "--target",
                    "/subscriptions/s-1",
                    "--target-kind",
                    "management-group",
                ],
                "is a subscription",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "gcp",
                    "--target",
                    "folders/1",
                    "--target-kind",
                    "project",
                ],
                "is a folder",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "gcp",
                    "--target",
                    "billingAccounts/1",
                ],
                "resource name",
            ),
            (
                &[
                    "import",
                    "a.json",
                    "--cloud",
                    "azure",
                    "--target",
                    "/subscriptions/",
                ],
                "not a management group id",
            ),
            (
                &["import", "a.json", "--target", "r-1", "--target-id", "r-2"],
                "only one of",
            ),
            (&["import", "a.json", "--target="], "must not be empty"),
        ];
        for (args, needle) in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, IMPORT_USAGE, "{args:?}");
            assert!(err.message.contains(needle), "{args:?}: {}", err.message);
        }
    }

    #[test]
    fn parses_drift_defaults_and_all_options() {
        let cmd = parse(&argv(&["drift", "bundle.json", "snapshot.json"]));
        let Ok(Command::Drift(d)) = cmd else {
            panic!("expected drift command, got {cmd:?}");
        };
        assert_eq!(d.bundle, PathBuf::from("bundle.json"));
        assert_eq!(d.snapshot, PathBuf::from("snapshot.json"));
        assert_eq!(d.format, OutputFormat::Text);
        assert!(!d.fail_on_drift && !d.no_unmanaged);
        assert_eq!(d.fail_on, None);

        let cmd = parse(&argv(&[
            "drift",
            "b.json",
            "s.json",
            "--format=markdown",
            "--fail-on-drift",
            "--no-unmanaged",
        ]));
        let Ok(Command::Drift(d)) = cmd else {
            panic!("expected drift command, got {cmd:?}");
        };
        assert_eq!(d.format, OutputFormat::Markdown);
        assert!(d.fail_on_drift && d.no_unmanaged);

        let cmd = parse(&argv(&[
            "drift",
            "b.json",
            "s.json",
            "--include-unmanaged",
            "--format",
            "json",
        ]));
        let Ok(Command::Drift(d)) = cmd else {
            panic!("expected drift command, got {cmd:?}");
        };
        assert_eq!(d.format, OutputFormat::Json);
        assert!(!d.no_unmanaged);
    }

    #[test]
    fn parses_drift_fail_on_thresholds() {
        for (raw, want) in [
            ("critical", DriftThreshold::Critical),
            ("warning", DriftThreshold::Warning),
            ("info", DriftThreshold::Info),
        ] {
            for args in [
                argv(&["drift", "b.json", "s.json", "--fail-on", raw]),
                argv(&["drift", "b.json", "s.json", &format!("--fail-on={raw}")]),
            ] {
                let cmd = parse(&args);
                let Ok(Command::Drift(d)) = cmd else {
                    panic!("expected drift command for {args:?}, got {cmd:?}");
                };
                assert_eq!(d.fail_on, Some(want), "{args:?}");
                assert!(!d.fail_on_drift, "{args:?}");
            }
        }

        let Err(err) = parse(&argv(&[
            "drift",
            "b.json",
            "s.json",
            "--fail-on-drift",
            "--fail-on=warning",
        ])) else {
            panic!("--fail-on-drift with --fail-on must be rejected");
        };
        assert!(
            err.message.contains("mutually exclusive"),
            "{}",
            err.message
        );
        let Err(err) = parse(&argv(&["drift", "b.json", "s.json", "--fail-on=high"])) else {
            panic!("unknown severity must be rejected");
        };
        assert!(
            err.message.contains("critical, warning, or info"),
            "{}",
            err.message
        );
    }

    #[test]
    fn rejects_bad_drift_invocations() {
        let bad: &[&[&str]] = &[
            &["drift"],
            &["drift", "b.json"],
            &["drift", "b.json", "s.json", "extra.json"],
            &["drift", "b.json", "s.json", "--format", "yaml"],
            &["drift", "b.json", "s.json", "--fail-on-drift=yes"],
            &["drift", "b.json", "s.json", "--bogus"],
            &[
                "drift",
                "b.json",
                "s.json",
                "--no-unmanaged",
                "--include-unmanaged",
            ],
            &["drift", "b.json", "s.json", "--fail-on"],
            &["drift", "b.json", "s.json", "--fail-on", "error"],
            &["drift", "b.json", "s.json", "--fail-on=CRITICAL"],
            &["drift", "b.json", "s.json", "--fail-on="],
            &[
                "drift",
                "b.json",
                "s.json",
                "--fail-on-drift",
                "--fail-on",
                "info",
            ],
            &[
                "drift",
                "b.json",
                "s.json",
                "--fail-on=critical",
                "--fail-on-drift",
            ],
        ];
        for args in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, DRIFT_USAGE, "{args:?}");
        }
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
        assert_eq!(
            parse(&argv(&["drift", "--help"])),
            Ok(Command::Help(DRIFT_USAGE))
        );
        assert!(USAGE.contains("import <file-or-dir>..."));
        assert!(USAGE.contains("--cloud aws|azure|gcp"));
        assert!(USAGE.contains("drift <bundle.json> <snapshot.json>"));
        assert!(IMPORT_USAGE.contains("--cloud <aws|azure|gcp>"));
        assert!(DRIFT_USAGE.contains("--fail-on-drift"));
        assert!(DRIFT_USAGE.contains("--fail-on <critical|warning|info>"));
        assert!(USAGE.contains("Usage: poly <command>"));
        assert_eq!(BIN, "poly");
    }

    #[test]
    fn parses_test_defaults_and_all_options() {
        let cmd = parse(&argv(&["test", "policy.ts", "policy.test.ts"]));
        let Ok(Command::Test(t)) = cmd else {
            panic!("expected test command, got {cmd:?}");
        };
        assert_eq!(t.policy, PathBuf::from("policy.ts"));
        assert_eq!(t.tests, PathBuf::from("policy.test.ts"));
        assert_eq!((t.now, t.schemas, t.lock), (None, None, None));
        assert!(!t.balance);
        assert_eq!(t.format, OutputFormat::Text);

        let cmd = parse(&argv(&[
            "test",
            "bundle.json",
            "conformance",
            "--now=2026-12-02T00:00:00Z",
            "--schemas",
            "pack.json",
            "--lock",
            "l.json",
            "--balance",
            "--format",
            "markdown",
        ]));
        let Ok(Command::Test(t)) = cmd else {
            panic!("expected test command, got {cmd:?}");
        };
        assert_eq!(t.policy, PathBuf::from("bundle.json"));
        assert_eq!(t.tests, PathBuf::from("conformance"));
        assert_eq!(t.now.as_deref(), Some("2026-12-02T00:00:00Z"));
        assert_eq!(t.schemas, Some(PathBuf::from("pack.json")));
        assert_eq!(t.lock, Some(PathBuf::from("l.json")));
        assert!(t.balance);
        assert_eq!(t.format, OutputFormat::Markdown);
        let Ok(Command::Test(t)) = parse(&argv(&["test", "p", "t", "--format", "json"])) else {
            panic!("--format json must parse");
        };
        assert_eq!(t.format, OutputFormat::Json);
    }

    #[test]
    fn rejects_bad_test_invocations() {
        let bad: &[&[&str]] = &[
            &["test"],
            &["test", "policy.ts"],
            &["test", "a", "b", "c"],
            &["test", "a", "b", "--format", "csv"],
            &["test", "a", "b", "--format"],
            &["test", "a", "b", "--balance=yes"],
            &["test", "a", "b", "--strict"],
            &["test", "a", "b", "--vector", "x"],
        ];
        for args in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, TEST_USAGE, "{args:?}");
        }
    }

    #[test]
    fn parses_report_defaults_and_all_options() {
        let cmd = parse(&argv(&["report", "spec.json"]));
        let Ok(Command::Report(r)) = cmd else {
            panic!("expected report command, got {cmd:?}");
        };
        assert_eq!(r.input, PathBuf::from("spec.json"));
        assert_eq!(r.format, ReportFormat::Markdown);
        assert_eq!((r.out, r.suite, r.drift), (None, None, None));
        assert_eq!((r.now, r.schemas, r.lock), (None, None, None));
        assert!(!r.check && !r.balance);
        assert_eq!((r.warn_expiring_days, r.warn_budget_pct), (30, 85));

        let cmd = parse(&argv(&[
            "report",
            "policy.ts",
            "--format",
            "sarif",
            "--out=report.sarif",
            "--suite",
            "conformance",
            "--check",
            "--drift",
            "snapshot.json",
            "--now",
            "2026-12-02T00:00:00Z",
            "--schemas",
            "pack.json",
            "--lock",
            "l.json",
            "--balance",
            "--warn-expiring-days",
            "7",
            "--warn-budget-pct=90",
        ]));
        let Ok(Command::Report(r)) = cmd else {
            panic!("expected report command, got {cmd:?}");
        };
        assert_eq!(r.format, ReportFormat::Sarif);
        assert_eq!(r.out, Some(PathBuf::from("report.sarif")));
        assert_eq!(r.suite, Some(PathBuf::from("conformance")));
        assert_eq!(r.drift, Some(PathBuf::from("snapshot.json")));
        assert_eq!(r.now.as_deref(), Some("2026-12-02T00:00:00Z"));
        assert_eq!(r.schemas, Some(PathBuf::from("pack.json")));
        assert_eq!(r.lock, Some(PathBuf::from("l.json")));
        assert!(r.check && r.balance);
        assert_eq!((r.warn_expiring_days, r.warn_budget_pct), (7, 90));

        for (raw, expected) in [
            ("markdown", ReportFormat::Markdown),
            ("md", ReportFormat::Markdown),
            ("csv", ReportFormat::Csv),
            ("oscal", ReportFormat::Oscal),
            ("sarif", ReportFormat::Sarif),
            ("json", ReportFormat::Json),
        ] {
            let Ok(Command::Report(r)) = parse(&argv(&["report", "s.json", "--format", raw]))
            else {
                panic!("--format {raw} must parse");
            };
            assert_eq!(r.format, expected, "{raw}");
        }
    }

    #[test]
    fn rejects_bad_report_invocations() {
        let bad: &[&[&str]] = &[
            &["report"],
            &["report", "a.json", "b.json"],
            &["report", "s.json", "--format", "text"],
            &["report", "s.json", "--format", "yaml"],
            &["report", "s.json", "--check"],
            &["report", "s.json", "--format", "csv", "--check"],
            &[
                "report",
                "s.json",
                "--format",
                "oscal",
                "--drift",
                "snap.json",
            ],
            &["report", "s.json", "--format", "sarif", "--check=yes"],
            &["report", "s.json", "--suite"],
            &["report", "s.json", "--out", ""],
            &["report", "s.json", "--warn-budget-pct", "101"],
            &["report", "s.json", "--warn-expiring-days", "-1"],
            &["report", "s.json", "--strict"],
        ];
        for args in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, REPORT_USAGE, "{args:?}");
        }
        let Err(err) = parse(&argv(&["report", "s.json", "--check"])) else {
            panic!("--check without sarif must be rejected");
        };
        assert_eq!(err.message, "option `--check` requires --format sarif");
    }

    #[test]
    fn parses_explain_defaults_and_all_options() {
        let cmd = parse(&argv(&["explain", "bundle.json", "vector.json"]));
        let Ok(Command::Explain(e)) = cmd else {
            panic!("expected explain command, got {cmd:?}");
        };
        assert_eq!(e.bundle, PathBuf::from("bundle.json"));
        assert_eq!(e.vectors, PathBuf::from("vector.json"));
        assert_eq!(e.vector, None);
        assert_eq!(e.format, OutputFormat::Text);

        let cmd = parse(&argv(&[
            "explain",
            "bundle.json",
            "suite.json",
            "--vector=aws-deny-public-read-acl",
            "--format",
            "json",
        ]));
        let Ok(Command::Explain(e)) = cmd else {
            panic!("expected explain command, got {cmd:?}");
        };
        assert_eq!(e.vector.as_deref(), Some("aws-deny-public-read-acl"));
        assert_eq!(e.format, OutputFormat::Json);
    }

    #[test]
    fn rejects_bad_explain_invocations() {
        let bad: &[&[&str]] = &[
            &["explain"],
            &["explain", "bundle.json"],
            &["explain", "a", "b", "c"],
            &["explain", "a", "b", "--vector"],
            &["explain", "a", "b", "--vector", " "],
            &["explain", "a", "b", "--format", "csv"],
            &["explain", "a", "b", "--strict"],
        ];
        for args in bad {
            let Err(err) = parse(&argv(args)) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(err.usage, EXPLAIN_USAGE, "{args:?}");
        }
    }

    #[test]
    fn test_report_and_explain_help() {
        assert_eq!(
            parse(&argv(&["test", "--help"])),
            Ok(Command::Help(TEST_USAGE))
        );
        assert_eq!(
            parse(&argv(&["report", "-h"])),
            Ok(Command::Help(REPORT_USAGE))
        );
        assert_eq!(
            parse(&argv(&["explain", "b.json", "--help"])),
            Ok(Command::Help(EXPLAIN_USAGE))
        );
        assert!(USAGE.contains("test <policy.ts|spec.json|bundle.json>"));
        assert!(USAGE.contains("report <spec.ts|spec.json>"));
        assert!(USAGE.contains("explain <bundle.json>"));
        assert!(TEST_USAGE.contains("--format <text|markdown|json>"));
        assert!(REPORT_USAGE.contains("--format <markdown|csv|oscal|sarif|json>"));
        assert!(REPORT_USAGE.contains("`--format sarif` exits 0"));
        assert!(EXPLAIN_USAGE.contains("--vector <id>"));
    }
}

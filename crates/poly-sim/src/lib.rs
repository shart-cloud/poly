//! Offline behavioral policy simulators for AWS (IAM/SCP/RCP), Azure (ARM Policy),
//! and GCP (Managed Org Policy + Custom Org Policy CEL).
//!
//! The simulators execute `ConformanceVector`s directly against the cloud-native
//! artifacts inside a compiled `PolicyBundle`. They are pure functions of
//! `(bundle, vector)`: no IO, no wall clock (the clock is `vector.now_utc`), and they
//! compile for `wasm32-unknown-unknown`.
//!
//! Fail-closed honesty (ADR 0004): whenever an evaluator meets a construct it cannot
//! simulate faithfully (unknown IAM operator, unmodelled Azure built-in GUID, unknown
//! GCP managed constraint, CEL error), it records an `unsimulated` entry and the vector
//! is reported as failed rather than silently guessed.
//!
//! Owned by ticket `06-local-simulators`.

pub mod aws;
pub mod azure;
pub mod cel;
pub mod explain;
pub mod gcp;
mod glob;
pub mod time;

use serde::Serialize;

use poly_ir::{
    CONFORMANCE_SUITE_VERSION, Cloud, ConformanceSuite, ConformanceVector, ExpectedDecision,
    PolicyBundle, SimInput,
};

pub use explain::{
    EvaluationExplanation, ExplanationStep, explain_vector, format_explanation_markdown,
    format_explanation_text,
};
pub use poly_ir::POLICY_BUNDLE_VERSION;

/// Outcome of simulating one `ConformanceVector` against a `PolicyBundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SimResult {
    pub vector_id: String,
    pub cloud: Cloud,
    pub expected: ExpectedDecision,
    /// Decision produced by the simulated cloud-native policy engine.
    pub decision: ExpectedDecision,
    /// `decision == expected` and nothing was left unsimulated.
    pub passed: bool,
    /// Artifacts that produced a deny (SCP statement, Azure assignment/member, GCP constraint).
    pub matched_artifacts: Vec<String>,
    /// Constructs the simulator could not evaluate faithfully (fail-closed).
    pub unsimulated: Vec<String>,
    /// Step-by-step evaluation trace explaining the decision.
    pub trace: Vec<String>,
}

impl SimResult {
    /// Human-readable multi-line failure explanation (empty string when passed).
    pub fn failure_report(&self) -> String {
        if self.passed {
            return String::new();
        }
        let mut out = format!(
            "vector `{}` ({}): expected {:?}, simulated {:?}\n",
            self.vector_id,
            self.cloud.as_str(),
            self.expected,
            self.decision
        );
        for item in &self.unsimulated {
            out.push_str(&format!("  unsimulated: {item}\n"));
        }
        for artifact in &self.matched_artifacts {
            out.push_str(&format!("  matched: {artifact}\n"));
        }
        for line in &self.trace {
            out.push_str(&format!("  | {line}\n"));
        }
        out
    }
}

/// Aggregate outcome of simulating a whole `ConformanceSuite`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteReport {
    pub control: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    /// Suite-level problems (e.g. unexpected `schemaVersion`).
    pub errors: Vec<String>,
    pub results: Vec<SimResult>,
}

impl SuiteReport {
    /// True when every vector passed and the suite itself is well-formed.
    pub fn all_passed(&self) -> bool {
        self.failed == 0 && self.errors.is_empty()
    }

    /// Iterator over failed vector results.
    pub fn failures(&self) -> impl Iterator<Item = &SimResult> {
        self.results.iter().filter(|r| !r.passed)
    }

    /// Concatenated failure explanations for every failed vector.
    pub fn failure_report(&self) -> String {
        let mut out = String::new();
        for error in &self.errors {
            out.push_str(&format!("suite `{}`: {error}\n", self.control));
        }
        for failure in self.failures() {
            out.push_str(&failure.failure_report());
        }
        out
    }
}

/// Mutable accumulator shared by the per-cloud evaluators.
#[derive(Debug, Default)]
pub(crate) struct Evaluation {
    pub(crate) denied: bool,
    pub(crate) matched_artifacts: Vec<String>,
    pub(crate) unsimulated: Vec<String>,
    pub(crate) trace: Vec<String>,
}

impl Evaluation {
    pub(crate) fn trace(&mut self, line: impl Into<String>) {
        self.trace.push(line.into());
    }

    pub(crate) fn deny(&mut self, artifact: impl Into<String>) {
        self.denied = true;
        self.matched_artifacts.push(artifact.into());
    }

    pub(crate) fn unsimulated(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        self.trace.push(format!("UNSIMULATED: {reason}"));
        self.unsimulated.push(reason);
    }
}

/// Simulate one conformance vector against the cloud-native policies in `bundle`.
pub fn evaluate_vector(bundle: &PolicyBundle, vector: &ConformanceVector) -> SimResult {
    let mut eval = Evaluation::default();
    run_vector(bundle, vector, &mut eval);

    let decision = if eval.denied {
        ExpectedDecision::Deny
    } else {
        ExpectedDecision::Allow
    };
    assert!(
        eval.denied == !eval.matched_artifacts.is_empty(),
        "a deny decision always names at least one matched artifact"
    );
    eval.trace.push(format!("decision: {decision:?}"));
    SimResult {
        vector_id: vector.id.clone(),
        cloud: vector.cloud,
        expected: vector.expected,
        decision,
        passed: decision == vector.expected && eval.unsimulated.is_empty(),
        matched_artifacts: eval.matched_artifacts,
        unsimulated: eval.unsimulated,
        trace: eval.trace,
    }
}

/// Simulate every vector in `suite` against `bundle`.
pub fn evaluate_suite(bundle: &PolicyBundle, suite: &ConformanceSuite) -> SuiteReport {
    let mut errors = Vec::new();
    if suite.schema_version != CONFORMANCE_SUITE_VERSION {
        errors.push(format!(
            "unsupported conformance schemaVersion `{}` (expected `{CONFORMANCE_SUITE_VERSION}`)",
            suite.schema_version
        ));
    }
    let results: Vec<SimResult> = suite
        .vectors
        .iter()
        .map(|vector| evaluate_vector(bundle, vector))
        .collect();
    let passed = results.iter().filter(|r| r.passed).count();
    let report = SuiteReport {
        control: suite.control.clone(),
        total: results.len(),
        passed,
        failed: results.len() - passed,
        errors,
        results,
    };
    assert!(
        report.passed + report.failed == report.total,
        "every vector is counted exactly once"
    );
    report
}

fn run_vector(bundle: &PolicyBundle, vector: &ConformanceVector, eval: &mut Evaluation) {
    if bundle.schema_version != POLICY_BUNDLE_VERSION {
        eval.unsimulated(format!(
            "unsupported bundle schemaVersion `{}` (expected `{POLICY_BUNDLE_VERSION}`)",
            bundle.schema_version
        ));
        return;
    }
    if vector.target_path.is_empty() {
        eval.unsimulated("vector targetPath is empty; cannot resolve attached policies");
        return;
    }
    let now = match time::parse_rfc3339(&vector.now_utc) {
        Ok(now) => now,
        Err(e) => {
            eval.unsimulated(format!("vector nowUtc: {e}"));
            return;
        }
    };
    eval.trace(format!(
        "vector `{}` cloud={} path=[{}] now={now}",
        vector.id,
        vector.cloud.as_str(),
        vector.target_path.join(" > ")
    ));

    match (&vector.input, vector.cloud) {
        (SimInput::AwsApiCall { .. }, Cloud::Aws) => {
            aws::evaluate(&bundle.aws, vector, now, eval);
        }
        (SimInput::AzureArmResource { .. }, Cloud::Azure) => {
            azure::evaluate(&bundle.azure, vector, now, eval);
        }
        (SimInput::GcpResourceOp { .. }, Cloud::Gcp) => {
            gcp::evaluate(&bundle.gcp, vector, now, eval);
        }
        (_, cloud) => eval.unsimulated(format!(
            "input kind does not match vector cloud `{}`",
            cloud.as_str()
        )),
    }
}

//! Pass 2: Deterministic clock-driven `Waiver` evaluation.

use std::collections::BTreeMap;

use polyscript_ir::{Diagnostic, DiagnosticCode, DiagnosticSeverity, PolicySpec, Waiver};

use crate::time::UtcTimestamp;

/// Result of evaluating all waivers against the injected compiler clock.
#[derive(Clone, Debug, Default)]
pub struct EvaluatedWaivers {
    /// `policy_id -> active waivers` (strictly `expires_at > now_utc`).
    pub active_by_policy: BTreeMap<String, Vec<Waiver>>,
    /// Expired waiver diagnostics (`E_WAIVER_EXPIRED`).
    pub diagnostics: Vec<Diagnostic>,
}

/// Evaluate every policy's waivers deterministically against `now`.
///
/// A waiver is active iff `expires_at > now`. Any waiver with `expires_at <= now`
/// emits `DiagnosticCode::E_WAIVER_EXPIRED` and is NOT included in `active_by_policy`.
pub fn evaluate_waivers(spec: &PolicySpec, now: UtcTimestamp) -> EvaluatedWaivers {
    let mut out = EvaluatedWaivers::default();

    for pol in &spec.policies {
        let mut active = Vec::new();
        for waiver in &pol.waivers {
            let Ok(expires) = UtcTimestamp::parse_rfc3339_utc(&waiver.expires_at) else {
                // Pass 1 already emitted E_INVALID_SPEC for malformed timestamps.
                continue;
            };
            if expires <= now {
                out.diagnostics.push(Diagnostic {
                    code: DiagnosticCode::E_WAIVER_EXPIRED,
                    severity: DiagnosticSeverity::Error,
                    policy_id: Some(pol.id.clone()),
                    cloud: None,
                    scope: waiver.scope.clone(),
                    source_span: pol.source_span.clone(),
                    message: format!(
                        "waiver `{}` on policy `{}` expired at `{}` (owner: {}, reason: {})",
                        waiver.id, pol.id, waiver.expires_at, waiver.owner, waiver.reason
                    ),
                    remediation: Some(
                        "Remove the expired waiver or renew `expiresAt` after security review."
                            .to_owned(),
                    ),
                });
            } else {
                active.push(waiver.clone());
            }
        }
        if !active.is_empty() {
            out.active_by_policy.insert(pol.id.clone(), active);
        }
    }

    out
}

//! AWS Organizations SCP / RCP evaluator.
//!
//! Semantics modelled:
//! - Every level of `vector.target_path` (Root → OU → Account) is assumed to also carry the
//!   AWS-managed `FullAWSAccess` / `RCPFullAWSAccess` policy (Poly reserves that slot),
//!   so the implicit-deny intersection is satisfied and the decision reduces to: any explicit
//!   `Deny` statement matching the request anywhere along the path denies it.
//! - `Action`/`NotAction` (case-insensitive wildcards), `Resource`/`NotResource`,
//!   `Principal`/`NotPrincipal` (RCP), and IAM `Condition` blocks (AND across operators and
//!   keys, OR across values, `IfExists`, `ForAnyValue:` / `ForAllValues:` set qualifiers).
//! - `aws:PrincipalArn` and `aws:CurrentTime` are populated from the vector when absent.

use std::collections::BTreeMap;

use serde_json::Value;

use poly_ir::{AwsBundle, AwsPolicyDoc, AwsPolicyType, ConformanceVector, SimInput};

use crate::Evaluation;
use crate::glob::{Wildcards, wildcard_match};
use crate::time::{Instant, parse_aws_date};

/// Normalized request being authorized.
#[derive(Debug)]
pub(crate) struct AwsRequest<'a> {
    pub(crate) principal_arn: &'a str,
    pub(crate) action: &'a str,
    pub(crate) resource: &'a str,
    /// Request context keyed by lower-cased condition key (IAM keys are case-insensitive).
    pub(crate) context: BTreeMap<String, Value>,
}

pub(crate) fn evaluate(
    bundle: &AwsBundle,
    vector: &ConformanceVector,
    now: Instant,
    eval: &mut Evaluation,
) {
    let SimInput::AwsApiCall {
        principal_arn,
        action,
        resource,
        context,
        is_rcp_check,
    } = &vector.input
    else {
        eval.unsimulated("AWS evaluator received a non-AWS input");
        return;
    };
    let request = build_request(principal_arn, action, resource, context, now, eval);
    let (policy_type, docs, label) = if *is_rcp_check {
        (AwsPolicyType::ResourceControlPolicy, &bundle.rcps, "RCP")
    } else {
        (AwsPolicyType::ServiceControlPolicy, &bundle.scps, "SCP")
    };
    eval.trace(format!(
        "AWS {label} check: principal={principal_arn} action={action} resource={resource} \
         (AWS-managed FullAWSAccess assumed at every level)"
    ));

    for target in &vector.target_path {
        let attached: Vec<_> = bundle
            .attachments
            .iter()
            .filter(|a| a.target_id == *target && a.policy_type == policy_type)
            .collect();
        if attached.is_empty() {
            eval.trace(format!("level {target}: no Poly {label} attached"));
            continue;
        }
        for attachment in attached {
            let doc = docs
                .iter()
                .find(|d| d.logical_id == attachment.policy_logical_id);
            match doc {
                Some(doc) if doc.policy_type == policy_type => {
                    evaluate_document(doc, target, label, &request, eval);
                }
                Some(doc) => eval.unsimulated(format!(
                    "attachment `{}` binds {label} slot to `{}` whose policyType is {:?}",
                    attachment.logical_id, doc.logical_id, doc.policy_type
                )),
                None => eval.unsimulated(format!(
                    "attachment `{}` references missing {label} `{}`",
                    attachment.logical_id, attachment.policy_logical_id
                )),
            }
        }
    }
}

fn build_request<'a>(
    principal_arn: &'a str,
    action: &'a str,
    resource: &'a str,
    raw_context: &BTreeMap<String, Value>,
    now: Instant,
    eval: &mut Evaluation,
) -> AwsRequest<'a> {
    let mut context: BTreeMap<String, Value> = raw_context
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    if !context.contains_key("aws:principalarn") {
        context.insert(
            "aws:principalarn".to_owned(),
            Value::String(principal_arn.to_owned()),
        );
        eval.trace(format!(
            "context: aws:PrincipalArn := {principal_arn} (from input)"
        ));
    }
    if !context.contains_key("aws:currenttime") {
        context.insert("aws:currenttime".to_owned(), Value::String(now.to_string()));
        eval.trace(format!("context: aws:CurrentTime := {now} (from nowUtc)"));
    }
    AwsRequest {
        principal_arn,
        action,
        resource,
        context,
    }
}

fn evaluate_document(
    doc: &AwsPolicyDoc,
    target: &str,
    label: &str,
    request: &AwsRequest<'_>,
    eval: &mut Evaluation,
) {
    let parsed: Value = match serde_json::from_str(&doc.document_json) {
        Ok(v) => v,
        Err(e) => {
            eval.unsimulated(format!(
                "{label} `{}` documentJson is not JSON: {e}",
                doc.logical_id
            ));
            return;
        }
    };
    let statements: Vec<&Value> = match parsed.get("Statement") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => {
            eval.unsimulated(format!("{label} `{}` has no Statement", doc.logical_id));
            return;
        }
    };
    for (index, statement) in statements.into_iter().enumerate() {
        let sid = statement
            .get("Sid")
            .and_then(Value::as_str)
            .map_or_else(|| format!("#{index}"), str::to_owned);
        let where_ = format!("{label} {} @ {target} / {sid}", doc.logical_id);
        match evaluate_statement(statement, request) {
            Ok(outcome) if outcome.effect_deny && outcome.matched => {
                eval.trace(format!("{where_}: Deny MATCHED — {}", outcome.reason));
                eval.deny(format!("aws:{}#{sid}@{target}", doc.logical_id));
            }
            Ok(outcome) if outcome.matched => eval.trace(format!(
                "{where_}: Allow statement matched (no effect beyond FullAWSAccess) — {}",
                outcome.reason
            )),
            Ok(outcome) => eval.trace(format!("{where_}: not matched — {}", outcome.reason)),
            Err(e) => eval.unsimulated(format!("{where_}: {e}")),
        }
    }
}

/// Result of evaluating one IAM statement against a request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StatementOutcome {
    pub(crate) effect_deny: bool,
    pub(crate) matched: bool,
    pub(crate) reason: String,
}

/// Evaluate a single IAM policy statement. `Err` means the statement cannot be simulated.
pub(crate) fn evaluate_statement(
    statement: &Value,
    request: &AwsRequest<'_>,
) -> Result<StatementOutcome, String> {
    let effect_deny = match statement.get("Effect").and_then(Value::as_str) {
        Some("Deny") => true,
        Some("Allow") => false,
        other => return Err(format!("invalid Effect {other:?}")),
    };
    let miss = |reason: String| {
        Ok(StatementOutcome {
            effect_deny,
            matched: false,
            reason,
        })
    };

    let action_hit = match_element(statement, "Action", "NotAction", request.action, true)?;
    let Some(action_desc) = action_hit.matched_description() else {
        return miss(format!(
            "action {} {}",
            request.action,
            action_hit.describe()
        ));
    };
    let resource_hit = match_element(
        statement,
        "Resource",
        "NotResource",
        request.resource,
        false,
    )?;
    let Some(resource_desc) = resource_hit.matched_description() else {
        return miss(format!(
            "resource {} {}",
            request.resource,
            resource_hit.describe()
        ));
    };
    if !principal_matches(statement, request.principal_arn)? {
        return miss(format!(
            "principal {} not in Principal",
            request.principal_arn
        ));
    }
    let (conditions_hold, condition_desc) = match statement.get("Condition") {
        None => (true, "no Condition".to_owned()),
        Some(block) => evaluate_condition_block(block, &request.context)?,
    };
    let reason = format!("action {action_desc}; resource {resource_desc}; {condition_desc}");
    if conditions_hold {
        Ok(StatementOutcome {
            effect_deny,
            matched: true,
            reason,
        })
    } else {
        miss(reason)
    }
}

/// How an `Action`/`NotAction`-style element related to the request value.
#[derive(Debug)]
enum ElementHit {
    Absent,
    Positive(Option<String>),
    Negative(Option<String>),
}

impl ElementHit {
    fn matched_description(&self) -> Option<String> {
        match self {
            Self::Absent => Some("(element absent: all)".to_owned()),
            Self::Positive(Some(p)) => Some(format!("matched `{p}`")),
            Self::Negative(None) => Some("not excluded by Not* list".to_owned()),
            Self::Positive(None) | Self::Negative(Some(_)) => None,
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Negative(Some(p)) => format!("excluded by Not* pattern `{p}`"),
            Self::Positive(None) => "not in statement list".to_owned(),
            _ => "matched".to_owned(),
        }
    }
}

fn match_element(
    statement: &Value,
    positive: &str,
    negative: &str,
    value: &str,
    ignore_case: bool,
) -> Result<ElementHit, String> {
    let find = |patterns: &Value| -> Result<Option<String>, String> {
        Ok(string_list(patterns)?
            .into_iter()
            .find(|p| wildcard_match(p, value, Wildcards::StarAndQuestion, ignore_case)))
    };
    match (statement.get(positive), statement.get(negative)) {
        (Some(_), Some(_)) => Err(format!("statement has both {positive} and {negative}")),
        (Some(p), None) => Ok(ElementHit::Positive(find(p)?)),
        (None, Some(n)) => Ok(ElementHit::Negative(find(n)?)),
        (None, None) if positive == "Action" => {
            Err("statement has neither Action nor NotAction".into())
        }
        (None, None) => Ok(ElementHit::Absent),
    }
}

fn principal_matches(statement: &Value, principal_arn: &str) -> Result<bool, String> {
    let matches = |spec: &Value| -> Result<bool, String> {
        match spec {
            Value::String(s) if s == "*" => Ok(true),
            Value::Object(map) => match map.get("AWS") {
                Some(aws) => Ok(string_list(aws)?
                    .iter()
                    .any(|p| p == "*" || p == principal_arn)),
                None => Ok(false),
            },
            other => Err(format!("unsupported Principal element {other}")),
        }
    };
    match (statement.get("Principal"), statement.get("NotPrincipal")) {
        (Some(p), None) => matches(p),
        (None, Some(n)) => Ok(!matches(n)?),
        (None, None) => Ok(true),
        (Some(_), Some(_)) => Err("statement has both Principal and NotPrincipal".into()),
    }
}

/// Evaluate an IAM `Condition` block: every operator and every key must hold (AND).
pub(crate) fn evaluate_condition_block(
    block: &Value,
    context: &BTreeMap<String, Value>,
) -> Result<(bool, String), String> {
    let Value::Object(operators) = block else {
        return Err("Condition must be an object".into());
    };
    let mut parts = Vec::new();
    let mut all_hold = true;
    for (operator, keys) in operators {
        let Value::Object(keys) = keys else {
            return Err(format!(
                "Condition operator `{operator}` must map keys to values"
            ));
        };
        for (key, expected) in keys {
            let actual = context.get(&key.to_ascii_lowercase());
            let holds = evaluate_operator(operator, expected, actual)?;
            parts.push(format!(
                "{operator}({key}={} vs {expected}) => {holds}",
                actual.map_or_else(|| "<absent>".to_owned(), Value::to_string)
            ));
            all_hold &= holds;
        }
    }
    Ok((all_hold, format!("conditions [{}]", parts.join("; "))))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SetQualifier {
    None,
    ForAnyValue,
    ForAllValues,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BaseOp {
    StringEquals,
    StringEqualsIgnoreCase,
    StringLike,
    ArnLike,
    Bool,
    DateEquals,
    DateLessThan,
    DateLessThanEquals,
    DateGreaterThan,
    DateGreaterThanEquals,
    NumericEquals,
    NumericLessThan,
    NumericLessThanEquals,
    NumericGreaterThan,
    NumericGreaterThanEquals,
}

/// Parsed IAM condition operator: set qualifier, positive base op, negation, `IfExists`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Operator {
    qualifier: SetQualifier,
    base: Option<BaseOp>,
    negated: bool,
    if_exists: bool,
}

fn parse_operator(raw: &str) -> Result<Operator, String> {
    let (qualifier, rest) = if let Some(rest) = raw.strip_prefix("ForAnyValue:") {
        (SetQualifier::ForAnyValue, rest)
    } else if let Some(rest) = raw.strip_prefix("ForAllValues:") {
        (SetQualifier::ForAllValues, rest)
    } else {
        (SetQualifier::None, raw)
    };
    let (name, if_exists) = match rest.strip_suffix("IfExists") {
        Some(name) => (name, true),
        None => (rest, false),
    };
    let (base, negated) = match name {
        "Null" => (None, false),
        "StringEquals" => (Some(BaseOp::StringEquals), false),
        "StringNotEquals" => (Some(BaseOp::StringEquals), true),
        "StringEqualsIgnoreCase" => (Some(BaseOp::StringEqualsIgnoreCase), false),
        "StringNotEqualsIgnoreCase" => (Some(BaseOp::StringEqualsIgnoreCase), true),
        "StringLike" => (Some(BaseOp::StringLike), false),
        "StringNotLike" => (Some(BaseOp::StringLike), true),
        // IAM documents ArnEquals and ArnLike as behaviourally identical.
        "ArnEquals" | "ArnLike" => (Some(BaseOp::ArnLike), false),
        "ArnNotEquals" | "ArnNotLike" => (Some(BaseOp::ArnLike), true),
        "Bool" => (Some(BaseOp::Bool), false),
        "DateEquals" => (Some(BaseOp::DateEquals), false),
        "DateNotEquals" => (Some(BaseOp::DateEquals), true),
        "DateLessThan" => (Some(BaseOp::DateLessThan), false),
        "DateLessThanEquals" => (Some(BaseOp::DateLessThanEquals), false),
        "DateGreaterThan" => (Some(BaseOp::DateGreaterThan), false),
        "DateGreaterThanEquals" => (Some(BaseOp::DateGreaterThanEquals), false),
        "NumericEquals" => (Some(BaseOp::NumericEquals), false),
        "NumericNotEquals" => (Some(BaseOp::NumericEquals), true),
        "NumericLessThan" => (Some(BaseOp::NumericLessThan), false),
        "NumericLessThanEquals" => (Some(BaseOp::NumericLessThanEquals), false),
        "NumericGreaterThan" => (Some(BaseOp::NumericGreaterThan), false),
        "NumericGreaterThanEquals" => (Some(BaseOp::NumericGreaterThanEquals), false),
        other => return Err(format!("unsupported IAM condition operator `{other}`")),
    };
    if base.is_none() && (if_exists || qualifier != SetQualifier::None) {
        return Err(format!("operator `{raw}` cannot qualify Null"));
    }
    Ok(Operator {
        qualifier,
        base,
        negated,
        if_exists,
    })
}

/// Evaluate one `operator: { key: expected }` entry against the request context value.
pub(crate) fn evaluate_operator(
    raw_operator: &str,
    expected: &Value,
    actual: Option<&Value>,
) -> Result<bool, String> {
    let op = parse_operator(raw_operator)?;
    let expected = string_list(expected)?;
    let actual: Option<Vec<String>> = match actual {
        None | Some(Value::Null) => None,
        Some(v) => Some(string_list(v)?),
    };
    let Some(base) = op.base else {
        // `Null`: "true" asserts the key is absent, "false" that it is present.
        let absent = actual.is_none();
        return Ok(expected
            .iter()
            .any(|e| e.eq_ignore_ascii_case(if absent { "true" } else { "false" })));
    };

    let per_value = |value: &String| -> Result<bool, String> {
        let mut any = false;
        for e in &expected {
            any |= base_match(base, value, e)?;
        }
        Ok(any != op.negated)
    };
    match (op.qualifier, actual) {
        (_, None) if op.if_exists => Ok(true),
        // A missing key never matches a positive operator; negated operators hold.
        (SetQualifier::None, None) => Ok(op.negated),
        (SetQualifier::ForAnyValue, None) => Ok(false),
        (SetQualifier::ForAllValues, None) => Ok(true),
        (SetQualifier::None, Some(values)) => {
            let mut any = false;
            for v in &values {
                for e in &expected {
                    any |= base_match(base, v, e)?;
                }
            }
            Ok(any != op.negated)
        }
        (SetQualifier::ForAnyValue, Some(values)) => {
            let mut result = false;
            for v in &values {
                result |= per_value(v)?;
            }
            Ok(result)
        }
        (SetQualifier::ForAllValues, Some(values)) => {
            let mut result = true;
            for v in &values {
                result &= per_value(v)?;
            }
            Ok(result)
        }
    }
}

fn base_match(op: BaseOp, actual: &str, expected: &str) -> Result<bool, String> {
    Ok(match op {
        BaseOp::StringEquals => actual == expected,
        BaseOp::StringEqualsIgnoreCase => actual.eq_ignore_ascii_case(expected),
        BaseOp::StringLike => wildcard_match(expected, actual, Wildcards::StarAndQuestion, false),
        BaseOp::ArnLike => arn_like(expected, actual),
        BaseOp::Bool => actual.eq_ignore_ascii_case(expected),
        BaseOp::DateEquals
        | BaseOp::DateLessThan
        | BaseOp::DateLessThanEquals
        | BaseOp::DateGreaterThan
        | BaseOp::DateGreaterThanEquals => {
            let a = parse_aws_date(actual)?;
            let e = parse_aws_date(expected)?;
            match op {
                BaseOp::DateEquals => a == e,
                BaseOp::DateLessThan => a < e,
                BaseOp::DateLessThanEquals => a <= e,
                BaseOp::DateGreaterThan => a > e,
                _ => a >= e,
            }
        }
        BaseOp::NumericEquals
        | BaseOp::NumericLessThan
        | BaseOp::NumericLessThanEquals
        | BaseOp::NumericGreaterThan
        | BaseOp::NumericGreaterThanEquals => {
            let parse = |s: &str| {
                s.trim()
                    .parse::<f64>()
                    .map_err(|e| format!("invalid numeric condition value `{s}`: {e}"))
            };
            let (a, e) = (parse(actual)?, parse(expected)?);
            match op {
                BaseOp::NumericEquals => a == e,
                BaseOp::NumericLessThan => a < e,
                BaseOp::NumericLessThanEquals => a <= e,
                BaseOp::NumericGreaterThan => a > e,
                _ => a >= e,
            }
        }
    })
}

/// ARN matching: compare the six `:`-delimited ARN segments with per-segment wildcards.
fn arn_like(pattern: &str, arn: &str) -> bool {
    let pattern_parts: Vec<&str> = pattern.splitn(6, ':').collect();
    let arn_parts: Vec<&str> = arn.splitn(6, ':').collect();
    if pattern_parts.len() != 6 || arn_parts.len() != 6 {
        return wildcard_match(pattern, arn, Wildcards::StarAndQuestion, false);
    }
    pattern_parts
        .iter()
        .zip(&arn_parts)
        .all(|(p, a)| wildcard_match(p, a, Wildcards::StarAndQuestion, false))
}

/// Flatten an IAM scalar-or-array value into strings (`true` → `"true"`, `5` → `"5"`).
fn string_list(value: &Value) -> Result<Vec<String>, String> {
    let scalar = |v: &Value| -> Result<String, String> {
        match v {
            Value::String(s) => Ok(s.clone()),
            Value::Bool(b) => Ok(b.to_string()),
            Value::Number(n) => Ok(n.to_string()),
            other => Err(format!("unsupported IAM value {other}")),
        }
    };
    match value {
        Value::Array(items) => items.iter().map(scalar).collect(),
        other => Ok(vec![scalar(other)?]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn eval_op(op: &str, expected: Value, actual: Option<Value>) -> bool {
        match evaluate_operator(op, &expected, actual.as_ref()) {
            Ok(b) => b,
            Err(e) => panic!("{op}: {e}"),
        }
    }

    #[test]
    fn missing_keys_follow_iam_semantics() {
        assert!(!eval_op("StringEquals", json!("a"), None));
        assert!(eval_op("StringNotEquals", json!("a"), None));
        assert!(eval_op("StringNotLike", json!("a*"), None));
        assert!(eval_op("BoolIfExists", json!("false"), None));
        assert!(eval_op("StringNotEqualsIfExists", json!("o-1"), None));
        assert!(eval_op("Null", json!("true"), None));
        assert!(!eval_op("Null", json!("true"), Some(json!("x"))));
        assert!(eval_op("Null", json!("false"), Some(json!("x"))));
        assert!(!eval_op("Null", json!("false"), None));
        assert!(eval_op("Null", json!(false), Some(json!(3))));
        assert!(eval_op("Null", json!(true), None));
        assert!(!eval_op("ForAnyValue:StringEquals", json!("a"), None));
        assert!(eval_op("ForAllValues:StringEquals", json!("a"), None));
    }

    #[test]
    fn values_are_ored_and_negation_inverts() {
        assert!(eval_op("StringEquals", json!(["a", "b"]), Some(json!("b"))));
        assert!(!eval_op(
            "StringNotEquals",
            json!(["a", "b"]),
            Some(json!("b"))
        ));
        assert!(eval_op(
            "StringNotEquals",
            json!(["a", "b"]),
            Some(json!("c"))
        ));
        assert!(!eval_op("StringEquals", json!("A"), Some(json!("a"))));
        assert!(eval_op(
            "StringEqualsIgnoreCase",
            json!("A"),
            Some(json!("a"))
        ));
    }

    #[test]
    fn set_qualifiers() {
        let tags = Some(json!(["env", "owner"]));
        assert!(eval_op(
            "ForAllValues:StringEquals",
            json!(["env", "owner", "cc"]),
            tags.clone()
        ));
        assert!(!eval_op(
            "ForAllValues:StringEquals",
            json!(["env"]),
            tags.clone()
        ));
        assert!(eval_op(
            "ForAnyValue:StringEquals",
            json!(["owner"]),
            tags.clone()
        ));
        assert!(eval_op("ForAnyValue:StringNotEquals", json!(["env"]), tags));
    }

    #[test]
    fn bool_date_numeric_and_arn_operators() {
        assert!(eval_op("Bool", json!("false"), Some(json!(false))));
        assert!(!eval_op("BoolIfExists", json!("false"), Some(json!(true))));
        assert!(eval_op(
            "DateGreaterThan",
            json!("2027-06-01T00:00:00Z"),
            Some(json!("2027-06-02T00:00:00Z"))
        ));
        assert!(!eval_op(
            "DateGreaterThan",
            json!("2027-06-01T00:00:00Z"),
            Some(json!("2026-12-02T00:00:00Z"))
        ));
        assert!(eval_op(
            "DateLessThanEquals",
            json!("2027-06-01T00:00:00Z"),
            Some(json!("2027-06-01T00:00:00Z"))
        ));
        assert!(eval_op("NumericLessThan", json!("10"), Some(json!(3))));
        let pattern = json!("arn:aws:iam::*:role/OrgBreakGlass*");
        assert!(eval_op(
            "ArnLike",
            pattern.clone(),
            Some(json!("arn:aws:iam::1:role/OrgBreakGlassAdmin"))
        ));
        assert!(eval_op(
            "ArnNotLike",
            pattern,
            Some(json!("arn:aws:iam::1:role/AppDeployer"))
        ));
    }

    #[test]
    fn numeric_operators_compare_hop_limits() {
        // `ec2:MetadataHttpPutResponseHopLimit` arrives as a JSON number or a string.
        assert!(eval_op("NumericGreaterThan", json!("2"), Some(json!(3))));
        assert!(eval_op("NumericGreaterThan", json!("2"), Some(json!("3"))));
        assert!(!eval_op("NumericGreaterThan", json!("2"), Some(json!(2))));
        assert!(!eval_op("NumericGreaterThan", json!("2"), Some(json!(1))));
        assert!(!eval_op("NumericGreaterThan", json!("2"), None));
        assert!(eval_op(
            "NumericGreaterThanEquals",
            json!("2"),
            Some(json!(2))
        ));
        assert!(eval_op("NumericLessThanEquals", json!("2"), Some(json!(2))));
        assert!(eval_op("NumericEquals", json!("1"), Some(json!(1))));
        assert!(eval_op("NumericNotEquals", json!("1"), Some(json!(2))));
        assert!(!eval_op("NumericNotEquals", json!("1"), Some(json!("1"))));
        assert!(evaluate_operator("NumericGreaterThan", &json!("2"), Some(&json!("x"))).is_err());
    }

    #[test]
    fn unknown_operators_are_unsimulated() {
        assert!(evaluate_operator("IpAddress", &json!("10.0.0.0/8"), None).is_err());
        assert!(evaluate_operator("NullIfExists", &json!("true"), None).is_err());
    }

    #[test]
    fn statement_matching_with_not_action() {
        let statement = json!({
            "Effect": "Deny",
            "NotAction": ["iam:*", "sts:*"],
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}
        });
        let mut context = BTreeMap::new();
        context.insert("aws:requestedregion".to_owned(), json!("eu-west-3"));
        let mut request = AwsRequest {
            principal_arn: "arn:aws:iam::1:role/R",
            action: "EC2:RunInstances",
            resource: "*",
            context,
        };
        let outcome = evaluate_statement(&statement, &request);
        assert!(matches!(
            outcome,
            Ok(StatementOutcome {
                matched: true,
                effect_deny: true,
                ..
            })
        ));
        request.action = "IAM:CreateRole";
        let outcome = evaluate_statement(&statement, &request);
        assert!(matches!(
            outcome,
            Ok(StatementOutcome { matched: false, .. })
        ));
    }
}

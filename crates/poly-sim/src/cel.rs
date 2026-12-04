//! Minimal pure-Rust CEL (Common Expression Language) evaluator over the shared
//! `poly_ir::cel` AST (the same parser the Pass 6 schema gate validates with).
//!
//! Covers the subset used by GCP Custom Org Policy constraints and Org Policy rule
//! conditions: literals, lists, `!`, unary `-`, `&&`, `||` (with CEL error absorption),
//! `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `+ - * / %`, `?:`, field selection `a.b`,
//! index `a['k']` / `a[0]`, `has(a.b)`, `size()`, `.startsWith()`, `.endsWith()`,
//! `.contains()`, `timestamp()`, `string()`, `int()`, `double()`, `request.time`, map literals,
//! and the `exists` / `all` / `exists_one` / `filter` / `map` comprehension macros.
//!
//! `has(x.y.z)` returns `false` (rather than an error) when an intermediate field is absent,
//! matching how GCP evaluates presence tests on sparse resource payloads.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use crate::time::{Instant, parse_rfc3339};

/// Runtime CEL value.
#[derive(Clone, Debug, PartialEq)]
pub enum CelValue {
    Null,
    Bool(bool),
    Int(i64),
    Double(f64),
    String(String),
    List(Vec<CelValue>),
    Map(BTreeMap<String, CelValue>),
    Timestamp(Instant),
}

impl CelValue {
    /// Convert a JSON document (e.g. a simulated GCP resource) into a CEL value.
    pub fn from_json(value: &Json) -> Self {
        match value {
            Json::Null => Self::Null,
            Json::Bool(b) => Self::Bool(*b),
            Json::Number(n) => match n.as_i64() {
                Some(i) => Self::Int(i),
                None => Self::Double(n.as_f64().unwrap_or(f64::NAN)),
            },
            Json::String(s) => Self::String(s.clone()),
            Json::Array(items) => Self::List(items.iter().map(Self::from_json).collect()),
            Json::Object(map) => Self::Map(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json(v)))
                    .collect(),
            ),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Double(_) => "double",
            Self::String(_) => "string",
            Self::List(_) => "list",
            Self::Map(_) => "map",
            Self::Timestamp(_) => "timestamp",
        }
    }
}

/// Variable bindings available to an expression (`resource`, `request`, ...).
#[derive(Clone, Debug, Default)]
pub struct Activation {
    vars: BTreeMap<String, CelValue>,
}

impl Activation {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(mut self, name: &str, value: CelValue) -> Self {
        self.vars.insert(name.to_owned(), value);
        self
    }

    /// Standard GCP bindings: `resource` (optional) and `request.time`.
    pub fn gcp(resource: Option<&Json>, now: Instant) -> Self {
        let mut request = BTreeMap::new();
        request.insert("time".to_owned(), CelValue::Timestamp(now));
        let activation = Self::new().bind("request", CelValue::Map(request));
        match resource {
            Some(resource) => activation.bind("resource", CelValue::from_json(resource)),
            None => activation,
        }
    }
}

/// Parse and evaluate `source`, requiring a boolean result.
pub fn eval_bool(source: &str, activation: &Activation) -> Result<bool, String> {
    let expr = parse(source)?;
    match eval(&expr, activation)? {
        CelValue::Bool(b) => Ok(b),
        other => Err(format!(
            "CEL expression `{source}` produced {} instead of bool",
            other.type_name()
        )),
    }
}

// ---------------------------------------------------------------------------
// Parser (shared with the Pass 6 schema gate via `poly_ir::cel`)
// ---------------------------------------------------------------------------

pub use poly_ir::cel::{BinaryOp, Expr, Literal, MAX_DEPTH};

/// Parse a CEL expression into the shared `poly_ir::cel` AST.
pub fn parse(source: &str) -> Result<Expr, String> {
    poly_ir::cel::parse_cel(source).map_err(|e| format!("invalid CEL `{source}`: {e}"))
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

/// Evaluate a parsed CEL expression. `Err` models a CEL runtime error.
pub fn eval(expr: &Expr, activation: &Activation) -> Result<CelValue, String> {
    match expr {
        Expr::Literal(lit) => Ok(literal(lit)),
        Expr::Ident(name) => activation
            .vars
            .get(name)
            .cloned()
            .ok_or_else(|| format!("undeclared reference `{name}`")),
        Expr::Select(target, field) => select(eval(target, activation)?, field),
        Expr::Index(target, index) => {
            index_value(eval(target, activation)?, eval(index, activation)?)
        }
        Expr::Call {
            target,
            function,
            args,
        } => call(target.as_deref(), function, args, activation),
        Expr::Not(inner) => match eval(inner, activation)? {
            CelValue::Bool(b) => Ok(CelValue::Bool(!b)),
            other => Err(format!("`!` expects bool, got {}", other.type_name())),
        },
        Expr::Negate(inner) => match eval(inner, activation)? {
            CelValue::Int(i) => i
                .checked_neg()
                .map(CelValue::Int)
                .ok_or("int overflow".into()),
            CelValue::Double(d) => Ok(CelValue::Double(-d)),
            other => Err(format!(
                "unary `-` expects a number, got {}",
                other.type_name()
            )),
        },
        Expr::And(l, r) => logical(l, r, false, activation),
        Expr::Or(l, r) => logical(l, r, true, activation),
        Expr::Binary(op, l, r) => binary(*op, eval(l, activation)?, eval(r, activation)?),
        Expr::Conditional(c, t, f) => match eval(c, activation)? {
            CelValue::Bool(true) => eval(t, activation),
            CelValue::Bool(false) => eval(f, activation),
            other => Err(format!("`?:` expects bool, got {}", other.type_name())),
        },
        Expr::List(items) => items
            .iter()
            .map(|i| eval(i, activation))
            .collect::<Result<Vec<_>, _>>()
            .map(CelValue::List),
        Expr::Map(entries) => {
            let mut map = BTreeMap::new();
            for (key, value) in entries {
                let CelValue::String(key) = eval(key, activation)? else {
                    return Err("map literal keys must be strings".to_owned());
                };
                map.insert(key, eval(value, activation)?);
            }
            Ok(CelValue::Map(map))
        }
    }
}

fn literal(lit: &Literal) -> CelValue {
    match lit {
        Literal::Null => CelValue::Null,
        Literal::Bool(b) => CelValue::Bool(*b),
        Literal::Int(i) => CelValue::Int(*i),
        Literal::Double(d) => CelValue::Double(*d),
        Literal::String(s) => CelValue::String(s.clone()),
    }
}

/// CEL `&&` / `||` are commutative with respect to errors: `false && err == false`,
/// `true || err == true`.
fn logical(l: &Expr, r: &Expr, is_or: bool, activation: &Activation) -> Result<CelValue, String> {
    let as_bool = |side: Result<CelValue, String>| -> Result<bool, String> {
        match side? {
            CelValue::Bool(b) => Ok(b),
            other => Err(format!(
                "logical operator expects bool, got {}",
                other.type_name()
            )),
        }
    };
    let left = as_bool(eval(l, activation));
    if left == Ok(is_or) {
        return Ok(CelValue::Bool(is_or));
    }
    let right = as_bool(eval(r, activation));
    if right == Ok(is_or) {
        return Ok(CelValue::Bool(is_or));
    }
    left?;
    right?;
    Ok(CelValue::Bool(!is_or))
}

fn select(target: CelValue, field: &str) -> Result<CelValue, String> {
    match target {
        CelValue::Map(map) => map
            .get(field)
            .cloned()
            .ok_or_else(|| format!("no such key: `{field}`")),
        other => Err(format!(
            "cannot select `{field}` from {}",
            other.type_name()
        )),
    }
}

fn index_value(target: CelValue, index: CelValue) -> Result<CelValue, String> {
    match (target, index) {
        (CelValue::Map(map), CelValue::String(key)) => map
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("no such key: `{key}`")),
        (CelValue::List(items), CelValue::Int(i)) => usize::try_from(i)
            .ok()
            .and_then(|i| items.get(i).cloned())
            .ok_or_else(|| format!("index {i} out of range")),
        (t, i) => Err(format!(
            "cannot index {} with {}",
            t.type_name(),
            i.type_name()
        )),
    }
}

fn call(
    target: Option<&Expr>,
    function: &str,
    args: &[Expr],
    activation: &Activation,
) -> Result<CelValue, String> {
    if target.is_none() && function == "has" {
        let [Expr::Select(operand, field)] = args else {
            return Err("has() expects a single field selection argument".into());
        };
        // Lenient presence test: an absent intermediate field means "not present".
        return Ok(CelValue::Bool(matches!(
            eval(operand, activation),
            Ok(CelValue::Map(map)) if map.contains_key(field)
        )));
    }
    if let (Some(target), [Expr::Ident(var), body @ ..]) = (target, args)
        && matches!(function, "exists" | "all" | "exists_one" | "filter" | "map")
    {
        return comprehension(target, function, var, body, activation);
    }
    let mut values = Vec::with_capacity(args.len() + 1);
    if let Some(target) = target {
        values.push(eval(target, activation)?);
    }
    for arg in args {
        values.push(eval(arg, activation)?);
    }
    builtin(function, values)
}

/// CEL comprehension macros over lists (elements) and maps (keys). `exists` / `all` absorb
/// per-element errors when another element already decides the result, as in CEL.
fn comprehension(
    target: &Expr,
    function: &str,
    var: &str,
    body: &[Expr],
    activation: &Activation,
) -> Result<CelValue, String> {
    let items = match eval(target, activation)? {
        CelValue::List(items) => items,
        CelValue::Map(map) => map.into_keys().map(CelValue::String).collect(),
        other => {
            return Err(format!(
                "`{function}()` expects a list or map, got {}",
                other.type_name()
            ));
        }
    };
    let test = |item: &CelValue, expr: &Expr| -> Result<bool, String> {
        let scope = activation.clone().bind(var, item.clone());
        match eval(expr, &scope)? {
            CelValue::Bool(b) => Ok(b),
            other => Err(format!(
                "`{function}()` predicate produced {} instead of bool",
                other.type_name()
            )),
        }
    };
    match (function, body) {
        ("exists" | "all", [predicate]) => {
            let decisive = function == "exists";
            let mut first_error = None;
            for item in &items {
                match test(item, predicate) {
                    Ok(b) if b == decisive => return Ok(CelValue::Bool(decisive)),
                    Ok(_) => {}
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
            match first_error {
                Some(e) => Err(e),
                None => Ok(CelValue::Bool(!decisive)),
            }
        }
        ("exists_one", [predicate]) => {
            let mut hits = 0usize;
            for item in &items {
                hits += usize::from(test(item, predicate)?);
            }
            Ok(CelValue::Bool(hits == 1))
        }
        ("filter", [predicate]) => {
            let mut kept = Vec::new();
            for item in items {
                if test(&item, predicate)? {
                    kept.push(item);
                }
            }
            Ok(CelValue::List(kept))
        }
        ("map", [transform]) | ("map", [_, transform]) => {
            let filter = body.first().filter(|_| body.len() == 2);
            let mut out = Vec::new();
            for item in items {
                if let Some(filter) = filter
                    && !test(&item, filter)?
                {
                    continue;
                }
                let scope = activation.clone().bind(var, item);
                out.push(eval(transform, &scope)?);
            }
            Ok(CelValue::List(out))
        }
        _ => Err(format!("`{function}()` has the wrong number of arguments")),
    }
}

fn builtin(function: &str, values: Vec<CelValue>) -> Result<CelValue, String> {
    use CelValue as V;
    match (function, values.as_slice()) {
        ("size", [V::String(s)]) => Ok(V::Int(len_i64(s.chars().count()))),
        ("size", [V::List(l)]) => Ok(V::Int(len_i64(l.len()))),
        ("size", [V::Map(m)]) => Ok(V::Int(len_i64(m.len()))),
        ("startsWith", [V::String(s), V::String(p)]) => Ok(V::Bool(s.starts_with(p.as_str()))),
        ("endsWith", [V::String(s), V::String(p)]) => Ok(V::Bool(s.ends_with(p.as_str()))),
        ("contains", [V::String(s), V::String(p)]) => Ok(V::Bool(s.contains(p.as_str()))),
        ("timestamp", [V::String(s)]) => parse_rfc3339(s).map(V::Timestamp),
        ("timestamp", [V::Timestamp(t)]) => Ok(V::Timestamp(*t)),
        ("string", [v]) => Ok(V::String(match v {
            V::String(s) => s.clone(),
            V::Int(i) => i.to_string(),
            V::Double(d) => d.to_string(),
            V::Bool(b) => b.to_string(),
            V::Timestamp(t) => t.to_string(),
            other => return Err(format!("string() does not accept {}", other.type_name())),
        })),
        ("int", [V::Int(i)]) => Ok(V::Int(*i)),
        ("int", [V::String(s)]) => s.parse().map(V::Int).map_err(|e| format!("int(): {e}")),
        ("double", [V::Int(i)]) => Ok(V::Double(*i as f64)),
        ("double", [V::Double(d)]) => Ok(V::Double(*d)),
        ("double", [V::String(s)]) => s
            .parse()
            .map(V::Double)
            .map_err(|e| format!("double(): {e}")),
        (name, args) => Err(format!(
            "no CEL overload `{name}({})`",
            args.iter()
                .map(CelValue::type_name)
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn len_i64(len: usize) -> i64 {
    i64::try_from(len).unwrap_or(i64::MAX)
}

fn binary(op: BinaryOp, l: CelValue, r: CelValue) -> Result<CelValue, String> {
    use CelValue as V;
    match op {
        BinaryOp::Eq => Ok(V::Bool(equal(&l, &r))),
        BinaryOp::Ne => Ok(V::Bool(!equal(&l, &r))),
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            let ordering = order(&l, &r)?;
            Ok(V::Bool(match op {
                BinaryOp::Lt => ordering.is_lt(),
                BinaryOp::Le => ordering.is_le(),
                BinaryOp::Gt => ordering.is_gt(),
                _ => ordering.is_ge(),
            }))
        }
        BinaryOp::In => match r {
            V::List(items) => Ok(V::Bool(items.iter().any(|i| equal(&l, i)))),
            V::Map(map) => match l {
                V::String(key) => Ok(V::Bool(map.contains_key(&key))),
                other => Err(format!(
                    "`in` map expects string key, got {}",
                    other.type_name()
                )),
            },
            other => Err(format!(
                "`in` expects list or map, got {}",
                other.type_name()
            )),
        },
        _ => arithmetic(op.as_str(), l, r),
    }
}

fn arithmetic(op: &str, l: CelValue, r: CelValue) -> Result<CelValue, String> {
    use CelValue as V;
    let overflow = || format!("int overflow or division by zero in `{op}`");
    match (op, l, r) {
        ("+", V::String(a), V::String(b)) => Ok(V::String(a + &b)),
        ("+", V::List(mut a), V::List(b)) => {
            a.extend(b);
            Ok(V::List(a))
        }
        ("+", V::Int(a), V::Int(b)) => a.checked_add(b).map(V::Int).ok_or_else(overflow),
        ("-", V::Int(a), V::Int(b)) => a.checked_sub(b).map(V::Int).ok_or_else(overflow),
        ("*", V::Int(a), V::Int(b)) => a.checked_mul(b).map(V::Int).ok_or_else(overflow),
        ("/", V::Int(a), V::Int(b)) => a.checked_div(b).map(V::Int).ok_or_else(overflow),
        ("%", V::Int(a), V::Int(b)) => a.checked_rem(b).map(V::Int).ok_or_else(overflow),
        ("+", V::Double(a), V::Double(b)) => Ok(V::Double(a + b)),
        ("-", V::Double(a), V::Double(b)) => Ok(V::Double(a - b)),
        ("*", V::Double(a), V::Double(b)) => Ok(V::Double(a * b)),
        ("/", V::Double(a), V::Double(b)) => Ok(V::Double(a / b)),
        (op, l, r) => Err(format!(
            "no CEL overload for {} {op} {}",
            l.type_name(),
            r.type_name()
        )),
    }
}

fn equal(l: &CelValue, r: &CelValue) -> bool {
    use CelValue as V;
    match (l, r) {
        (V::Int(a), V::Double(b)) | (V::Double(b), V::Int(a)) => (*a as f64) == *b,
        (V::List(a), V::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equal(x, y)),
        (V::Map(a), V::Map(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w)))
        }
        // Heterogeneous equality is simply `false` in CEL.
        _ => l == r,
    }
}

fn order(l: &CelValue, r: &CelValue) -> Result<std::cmp::Ordering, String> {
    use CelValue as V;
    let numeric = |a: f64, b: f64| a.partial_cmp(&b).ok_or("cannot order NaN".to_owned());
    match (l, r) {
        (V::Int(a), V::Int(b)) => Ok(a.cmp(b)),
        (V::Int(a), V::Double(b)) => numeric(*a as f64, *b),
        (V::Double(a), V::Int(b)) => numeric(*a, *b as f64),
        (V::Double(a), V::Double(b)) => numeric(*a, *b),
        (V::String(a), V::String(b)) => Ok(a.cmp(b)),
        (V::Bool(a), V::Bool(b)) => Ok(a.cmp(b)),
        (V::Timestamp(a), V::Timestamp(b)) => Ok(a.cmp(b)),
        _ => Err(format!(
            "cannot order {} and {}",
            l.type_name(),
            r.type_name()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(source: &str, resource: Json) -> Result<bool, String> {
        let now = parse_rfc3339("2026-12-02T00:00:00Z")?;
        eval_bool(source, &Activation::gcp(Some(&resource), now))
    }

    #[test]
    fn golden_cmek_expression() {
        let src = "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == ''";
        assert_eq!(
            run(
                src,
                json!({"encryption": {"defaultKmsKeyName": "projects/p/k"}})
            ),
            Ok(false)
        );
        assert_eq!(
            run(src, json!({"encryption": {"defaultKmsKeyName": ""}})),
            Ok(true)
        );
        assert_eq!(run(src, json!({"encryption": {}})), Ok(true));
        assert_eq!(run(src, json!({})), Ok(true));
    }

    #[test]
    fn golden_log_sink_expression() {
        let src = "resource.disabled == true || resource.name.startsWith('org-audit-')";
        assert_eq!(
            run(src, json!({"name": "team", "disabled": false})),
            Ok(false)
        );
        assert_eq!(
            run(src, json!({"name": "org-audit-x", "disabled": false})),
            Ok(true)
        );
        assert_eq!(
            run(src, json!({"name": "team", "disabled": true})),
            Ok(true)
        );
        // `true || <error>` absorbs the error (missing `name`).
        assert_eq!(run(src, json!({"disabled": true})), Ok(true));
        assert!(run(src, json!({"disabled": false})).is_err());
    }

    #[test]
    fn request_time_and_timestamps() {
        let src = "request.time < timestamp('2027-06-01T00:00:00Z')";
        assert_eq!(run(src, json!({})), Ok(true));
        let later = parse_rfc3339("2027-06-02T00:00:00Z").map(|now| Activation::gcp(None, now));
        assert_eq!(later.and_then(|a| eval_bool(src, &a)), Ok(false));
    }

    #[test]
    fn operators_methods_and_indexing() {
        let r = json!({"labels": {"env": "prod", "team": "pay"}, "tags": ["a", "b"], "n": 3});
        for (src, want) in [
            ("resource.labels['env'] == 'prod'", true),
            ("'team' in resource.labels", true),
            ("'c' in resource.tags", false),
            (
                "resource.tags.size() == 2 && size(resource.labels) == 2",
                true,
            ),
            (
                "resource.labels.env.endsWith('od') && resource.labels.team.contains('a')",
                true,
            ),
            (
                "resource.n + 1 >= 4 && resource.n * 2 != 7 && -resource.n < 0",
                true,
            ),
            ("resource.n > 2.5", true),
            ("resource.tags[1] == 'b'", true),
            ("resource.n == 3 ? 'x' + 'y' == 'xy' : false", true),
            ("!(resource.n <= 3)", false),
            ("[1, 2, 3] == [1, 2, 3]", true),
            (
                "has(resource.labels.env) && !has(resource.labels.missing)",
                true,
            ),
        ] {
            assert_eq!(run(src, r.clone()), Ok(want), "{src}");
        }
    }

    #[test]
    fn comprehensions_and_map_literals() {
        let r = json!({"nics": [{"ip": ""}, {"ip": "10.0.0.1"}], "labels": {"env": "prod"}});
        for (src, want) in [
            ("resource.nics.exists(n, n.ip == '')", true),
            ("resource.nics.all(n, n.ip == '')", false),
            ("resource.nics.exists_one(n, n.ip.startsWith('10.'))", true),
            ("resource.nics.filter(n, n.ip != '').size() == 1", true),
            ("resource.nics.map(n, n.ip) == ['', '10.0.0.1']", true),
            (
                "resource.nics.map(n, n.ip != '', n.ip) == ['10.0.0.1']",
                true,
            ),
            ("resource.labels.all(k, k == 'env')", true),
            ("{'a': 1}['a'] == 1", true),
            // `exists` absorbs an element error once another element is `true`.
            (
                "resource.nics.exists(n, n.missing == 1 || n.ip == '')",
                true,
            ),
        ] {
            assert_eq!(run(src, r.clone()), Ok(want), "{src}");
        }
        assert!(run("resource.nics.all(n, n.missing == 1)", r.clone()).is_err());
        assert!(run("resource.nics.exists(n)", r).is_err());
    }

    #[test]
    fn errors_are_reported() {
        for src in [
            "resource.missing == 1",
            "resource.n / 0 == 1",
            "unknown == 1",
            "resource.n",
            "'a' < 1",
            "resource.n.size()",
        ] {
            assert!(run(src, json!({"n": 1})).is_err(), "{src} must error");
        }
        for src in ["(", "a.", "1 +", "'unterminated", "a $ b", "f(1,"] {
            assert!(parse(src).is_err(), "{src} must not parse");
        }
        let deep = format!("{}true{}", "(".repeat(200), ")".repeat(200));
        assert!(parse(&deep).is_err(), "deep nesting is bounded");
    }
}

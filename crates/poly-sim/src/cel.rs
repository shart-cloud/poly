//! Minimal pure-Rust CEL (Common Expression Language) parser and evaluator.
//!
//! Covers the subset used by GCP Custom Org Policy constraints and Org Policy rule
//! conditions: literals, lists, `!`, unary `-`, `&&`, `||` (with CEL error absorption),
//! `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `+ - * / %`, `?:`, field selection `a.b`,
//! index `a['k']` / `a[0]`, `has(a.b)`, `size()`, `.startsWith()`, `.endsWith()`,
//! `.contains()`, `timestamp()`, `string()`, `int()`, `double()`, and `request.time`.
//!
//! `has(x.y.z)` returns `false` (rather than an error) when an intermediate field is absent,
//! matching how GCP evaluates presence tests on sparse resource payloads.

use std::collections::BTreeMap;

use serde_json::Value as Json;

use crate::time::{Instant, parse_rfc3339};

/// Maximum expression nesting accepted by the parser (bounds recursion depth).
pub const MAX_DEPTH: usize = 64;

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
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Ident(String),
    Int(i64),
    Double(f64),
    Str(String),
    Punct(&'static str),
}

const PUNCTUATION: [&str; 22] = [
    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "(", ")", "[", "]", ".", ",", "?", ":", "+",
    "-", "*", "/", "%",
];

fn lex(source: &str) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            tokens.push(Token::Ident(chars[start..i].iter().collect()));
        } else if c.is_ascii_digit() {
            i = lex_number(&chars, i, &mut tokens)?;
        } else if c == '\'' || c == '"' {
            i = lex_string(&chars, i, &mut tokens)?;
        } else {
            let rest: String = chars[i..chars.len().min(i + 2)].iter().collect();
            let punct = PUNCTUATION
                .iter()
                .find(|p| rest.starts_with(**p))
                .ok_or_else(|| format!("unexpected character `{c}` in CEL `{source}`"))?;
            tokens.push(Token::Punct(punct));
            i += punct.len();
        }
    }
    Ok(tokens)
}

fn lex_number(chars: &[char], mut i: usize, tokens: &mut Vec<Token>) -> Result<usize, String> {
    let start = i;
    while i < chars.len() && chars[i].is_ascii_digit() {
        i += 1;
    }
    let is_double = i + 1 < chars.len() && chars[i] == '.' && chars[i + 1].is_ascii_digit();
    if is_double {
        i += 1;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
    }
    let text: String = chars[start..i].iter().collect();
    let token = if is_double {
        Token::Double(
            text.parse()
                .map_err(|e| format!("bad double `{text}`: {e}"))?,
        )
    } else {
        Token::Int(text.parse().map_err(|e| format!("bad int `{text}`: {e}"))?)
    };
    tokens.push(token);
    Ok(i)
}

fn lex_string(chars: &[char], start: usize, tokens: &mut Vec<Token>) -> Result<usize, String> {
    let quote = chars[start];
    let mut i = start + 1;
    let mut out = String::new();
    while i < chars.len() {
        match chars[i] {
            c if c == quote => {
                tokens.push(Token::Str(out));
                return Ok(i + 1);
            }
            '\\' => {
                let escaped = chars
                    .get(i + 1)
                    .ok_or("unterminated escape in CEL string")?;
                out.push(match escaped {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => *other,
                });
                i += 2;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Err("unterminated CEL string literal".into())
}

// ---------------------------------------------------------------------------
// Parser (recursive descent, CEL precedence)
// ---------------------------------------------------------------------------

/// Parsed CEL expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Literal(CelValue),
    Ident(String),
    Select(Box<Expr>, String),
    Index(Box<Expr>, Box<Expr>),
    Call {
        target: Option<Box<Expr>>,
        function: String,
        args: Vec<Expr>,
    },
    Not(Box<Expr>),
    Negate(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Conditional(Box<Expr>, Box<Expr>, Box<Expr>),
    List(Vec<Expr>),
}

/// Parse a CEL expression into an AST.
pub fn parse(source: &str) -> Result<Expr, String> {
    let tokens = lex(source)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let expr = parser.expr()?;
    if parser.pos != parser.tokens.len() {
        return Err(format!(
            "unexpected trailing token {:?} in CEL `{source}`",
            parser.tokens[parser.pos]
        ));
    }
    Ok(expr)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek_punct(&self, punct: &str) -> bool {
        matches!(self.tokens.get(self.pos), Some(Token::Punct(p)) if *p == punct)
    }

    fn eat(&mut self, punct: &str) -> bool {
        let hit = self.peek_punct(punct);
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn expect_punct(&mut self, punct: &str) -> Result<(), String> {
        if self.eat(punct) {
            Ok(())
        } else {
            Err(format!(
                "expected `{punct}`, found {:?}",
                self.tokens.get(self.pos)
            ))
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(format!("CEL expression nesting exceeds {MAX_DEPTH}"));
        }
        Ok(())
    }

    fn expr(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let condition = self.or()?;
        let result = if self.eat("?") {
            let then = self.or()?;
            self.expect_punct(":")?;
            let otherwise = self.expr()?;
            Expr::Conditional(Box::new(condition), Box::new(then), Box::new(otherwise))
        } else {
            condition
        };
        self.depth -= 1;
        Ok(result)
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.eat("||") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.relation()?;
        while self.eat("&&") {
            left = Expr::And(Box::new(left), Box::new(self.relation()?));
        }
        Ok(left)
    }

    fn relation(&mut self) -> Result<Expr, String> {
        let mut left = self.addition()?;
        loop {
            let op = match self.tokens.get(self.pos) {
                Some(Token::Punct(p)) if ["==", "!=", "<", "<=", ">", ">="].contains(p) => *p,
                Some(Token::Ident(id)) if id == "in" => "in",
                _ => return Ok(left),
            };
            self.pos += 1;
            left = Expr::Binary(op, Box::new(left), Box::new(self.addition()?));
        }
    }

    fn addition(&mut self) -> Result<Expr, String> {
        let mut left = self.multiplication()?;
        loop {
            let op = if self.eat("+") {
                "+"
            } else if self.eat("-") {
                "-"
            } else {
                return Ok(left);
            };
            left = Expr::Binary(op, Box::new(left), Box::new(self.multiplication()?));
        }
    }

    fn multiplication(&mut self) -> Result<Expr, String> {
        let mut left = self.unary()?;
        loop {
            let op = if self.eat("*") {
                "*"
            } else if self.eat("/") {
                "/"
            } else if self.eat("%") {
                "%"
            } else {
                return Ok(left);
            };
            left = Expr::Binary(op, Box::new(left), Box::new(self.unary()?));
        }
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if self.eat("!") {
            self.enter()?;
            let inner = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if self.eat("-") {
            self.enter()?;
            let inner = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Negate(Box::new(inner)));
        }
        self.member()
    }

    fn member(&mut self) -> Result<Expr, String> {
        let mut expr = self.primary()?;
        loop {
            if self.eat(".") {
                let Some(Token::Ident(name)) = self.tokens.get(self.pos).cloned() else {
                    return Err("expected identifier after `.`".into());
                };
                self.pos += 1;
                if self.eat("(") {
                    let args = self.args(")")?;
                    expr = Expr::Call {
                        target: Some(Box::new(expr)),
                        function: name,
                        args,
                    };
                } else {
                    expr = Expr::Select(Box::new(expr), name);
                }
            } else if self.eat("[") {
                let index = self.expr()?;
                self.expect_punct("]")?;
                expr = Expr::Index(Box::new(expr), Box::new(index));
            } else {
                return Ok(expr);
            }
        }
    }

    fn args(&mut self, close: &str) -> Result<Vec<Expr>, String> {
        let mut args = Vec::new();
        if self.eat(close) {
            return Ok(args);
        }
        loop {
            args.push(self.expr()?);
            if self.eat(close) {
                return Ok(args);
            }
            self.expect_punct(",")?;
        }
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let token = self
            .tokens
            .get(self.pos)
            .cloned()
            .ok_or("unexpected end of CEL expression")?;
        self.pos += 1;
        match token {
            Token::Int(i) => Ok(Expr::Literal(CelValue::Int(i))),
            Token::Double(d) => Ok(Expr::Literal(CelValue::Double(d))),
            Token::Str(s) => Ok(Expr::Literal(CelValue::String(s))),
            Token::Ident(id) => match id.as_str() {
                "true" => Ok(Expr::Literal(CelValue::Bool(true))),
                "false" => Ok(Expr::Literal(CelValue::Bool(false))),
                "null" => Ok(Expr::Literal(CelValue::Null)),
                _ if self.eat("(") => Ok(Expr::Call {
                    target: None,
                    function: id,
                    args: self.args(")")?,
                }),
                _ => Ok(Expr::Ident(id)),
            },
            Token::Punct("(") => {
                let inner = self.expr()?;
                self.expect_punct(")")?;
                Ok(inner)
            }
            Token::Punct("[") => Ok(Expr::List(self.args("]")?)),
            Token::Punct(p) => Err(format!("unexpected `{p}` in CEL expression")),
        }
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

/// Evaluate a parsed CEL expression. `Err` models a CEL runtime error.
pub fn eval(expr: &Expr, activation: &Activation) -> Result<CelValue, String> {
    match expr {
        Expr::Literal(v) => Ok(v.clone()),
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
        Expr::Binary(op, l, r) => binary(op, eval(l, activation)?, eval(r, activation)?),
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
    let mut values = Vec::with_capacity(args.len() + 1);
    if let Some(target) = target {
        values.push(eval(target, activation)?);
    }
    for arg in args {
        values.push(eval(arg, activation)?);
    }
    builtin(function, values)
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

fn binary(op: &str, l: CelValue, r: CelValue) -> Result<CelValue, String> {
    use CelValue as V;
    match op {
        "==" => Ok(V::Bool(equal(&l, &r))),
        "!=" => Ok(V::Bool(!equal(&l, &r))),
        "<" | "<=" | ">" | ">=" => {
            let ordering = order(&l, &r)?;
            Ok(V::Bool(match op {
                "<" => ordering.is_lt(),
                "<=" => ordering.is_le(),
                ">" => ordering.is_gt(),
                _ => ordering.is_ge(),
            }))
        }
        "in" => match r {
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
        _ => arithmetic(op, l, r),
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

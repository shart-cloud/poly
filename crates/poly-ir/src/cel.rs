//! Pure Sans-IO CEL lexer, AST parser, and static validator shared by `poly-core` and `poly-sim`.
//!
//! The grammar covers the CEL subset used by GCP Custom Org Policy constraints and Org Policy
//! rule conditions: `null`/bool/int/double/string literals (with CEL escape sequences and raw
//! `r'...'` strings), list and map literals, `!`, unary `-`, `&&`, `||`, `==`, `!=`, `<`, `<=`,
//! `>`, `>=`, `in`, `+ - * / %`, `?:`, field selection `a.b`, indexing `a[k]`, global calls
//! `f(x)`, and member calls `x.f(y)` (including the `exists`/`all`/`exists_one`/`filter`/`map`
//! comprehension macros).
//!
//! [`check_expr`] statically validates a parsed expression: bound root identifiers and macro
//! loop variables, known functions/methods with their arities, and literal-level type
//! mismatches. [`resource_field_paths`] extracts every `resource.<a.b.c>` field selection so
//! callers can check them against a `SchemaPack` resource schema.

use std::collections::BTreeSet;
use std::fmt;

/// Maximum AST nesting accepted by the parser (bounds recursion in every AST walker).
pub const MAX_DEPTH: usize = 128;

/// Root variables bound in a GCP Custom Org Policy constraint `condition`.
pub const GCP_CUSTOM_CONSTRAINT_ROOTS: &[&str] = &["resource"];

/// Root variables bound in a GCP Org Policy rule `condition` (tags + `request.time`).
pub const GCP_ORG_POLICY_CONDITION_ROOTS: &[&str] = &["resource", "request"];

/// Literal value in a CEL expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    Null,
    Bool(bool),
    Int(i64),
    Double(f64),
    String(String),
}

/// Binary (non-short-circuit) CEL operator.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

impl BinaryOp {
    /// CEL source spelling of the operator.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::In => "in",
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
        }
    }

    fn is_ordering(self) -> bool {
        matches!(self, Self::Lt | Self::Le | Self::Gt | Self::Ge)
    }
}

/// Parsed CEL expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Literal(Literal),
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
    Binary(BinaryOp, Box<Expr>, Box<Expr>),
    Conditional(Box<Expr>, Box<Expr>, Box<Expr>),
    List(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
}

/// Category of a CEL error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CelErrorKind {
    /// Lexical or grammatical error (the expression has no AST).
    Syntax,
    /// Reference to an identifier that is neither a root variable nor a bound loop variable.
    UnknownIdentifier,
    /// Call to an unknown global function or member method.
    UnknownFunction,
    /// Known function/method called with the wrong number or shape of arguments.
    Arity,
    /// Statically detectable type mismatch.
    Type,
}

/// A CEL syntax or static validation error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CelError {
    pub kind: CelErrorKind,
    pub message: String,
    /// Zero-based character offset in the source (syntax errors only).
    pub position: Option<usize>,
}

impl CelError {
    fn syntax(position: usize, message: impl Into<String>) -> Self {
        Self {
            kind: CelErrorKind::Syntax,
            message: message.into(),
            position: Some(position),
        }
    }

    fn semantic(kind: CelErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            position: None,
        }
    }
}

impl fmt::Display for CelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.position {
            Some(pos) => write!(f, "syntax error at offset {pos}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for CelError {}

/// Parse a CEL expression into an AST.
pub fn parse_cel(source: &str) -> Result<Expr, CelError> {
    let chars: Vec<char> = source.chars().collect();
    let tokens = Lexer {
        chars: &chars,
        pos: 0,
    }
    .run()?;
    if tokens.is_empty() {
        return Err(CelError::syntax(0, "CEL expression is empty"));
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
        end: chars.len(),
    };
    let expr = parser.expr()?;
    if let Some(tok) = parser.tokens.get(parser.pos) {
        return Err(CelError::syntax(
            tok.pos,
            format!("unexpected trailing {}", tok.token.describe()),
        ));
    }
    Ok(expr)
}

/// Parse `source` and statically validate it with `roots` as the bound root variables.
///
/// Returns the AST on success so callers can run further schema checks on it.
pub fn validate_cel_expression(source: &str, roots: &[&str]) -> Result<Expr, Vec<CelError>> {
    let expr = parse_cel(source).map_err(|e| vec![e])?;
    let errors = check_expr(&expr, roots);
    if errors.is_empty() {
        Ok(expr)
    } else {
        Err(errors)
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

impl Token {
    fn describe(&self) -> String {
        match self {
            Self::Ident(id) => format!("identifier `{id}`"),
            Self::Int(i) => format!("int literal `{i}`"),
            Self::Double(d) => format!("double literal `{d}`"),
            Self::Str(s) => format!("string literal {s:?}"),
            Self::Punct(p) => format!("`{p}`"),
        }
    }
}

#[derive(Clone, Debug)]
struct Tok {
    token: Token,
    pos: usize,
}

/// Longest-match-first punctuation table.
const PUNCTUATION: [&str; 24] = [
    "&&", "||", "==", "!=", "<=", ">=", "<", ">", "!", "(", ")", "[", "]", "{", "}", ".", ",", "?",
    ":", "+", "-", "*", "/", "%",
];

struct Lexer<'a> {
    chars: &'a [char],
    pos: usize,
}

impl Lexer<'_> {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn run(mut self) -> Result<Vec<Tok>, CelError> {
        let mut tokens = Vec::new();
        while let Some(c) = self.peek(0) {
            let start = self.pos;
            if c.is_whitespace() {
                self.pos += 1;
                continue;
            }
            let token = if matches!(c, 'r' | 'R') && matches!(self.peek(1), Some('\'' | '"')) {
                self.pos += 1;
                self.string(true)?
            } else if c.is_ascii_alphabetic() || c == '_' {
                while self
                    .peek(0)
                    .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                {
                    self.pos += 1;
                }
                Token::Ident(self.chars[start..self.pos].iter().collect())
            } else if c.is_ascii_digit() {
                self.number()?
            } else if c == '\'' || c == '"' {
                self.string(false)?
            } else {
                let rest: String = self.chars[start..self.chars.len().min(start + 2)]
                    .iter()
                    .collect();
                let punct = PUNCTUATION
                    .iter()
                    .find(|p| rest.starts_with(**p))
                    .ok_or_else(|| {
                        CelError::syntax(start, format!("unexpected character `{c}`"))
                    })?;
                self.pos += punct.len();
                Token::Punct(punct)
            };
            tokens.push(Tok { token, pos: start });
        }
        Ok(tokens)
    }

    fn digits(&mut self, radix: u32) {
        while self.peek(0).is_some_and(|ch| ch.is_digit(radix)) {
            self.pos += 1;
        }
    }

    fn number(&mut self) -> Result<Token, CelError> {
        let start = self.pos;
        if self.peek(0) == Some('0') && matches!(self.peek(1), Some('x' | 'X')) {
            self.pos += 2;
            let digits_start = self.pos;
            self.digits(16);
            let text: String = self.chars[digits_start..self.pos].iter().collect();
            return i64::from_str_radix(&text, 16)
                .map(Token::Int)
                .map_err(|e| CelError::syntax(start, format!("invalid hex int literal: {e}")));
        }
        self.digits(10);
        let mut is_double = false;
        if self.peek(0) == Some('.') && self.peek(1).is_some_and(|ch| ch.is_ascii_digit()) {
            is_double = true;
            self.pos += 1;
            self.digits(10);
        }
        if matches!(self.peek(0), Some('e' | 'E')) {
            let sign = usize::from(matches!(self.peek(1), Some('+' | '-')));
            if self.peek(1 + sign).is_some_and(|ch| ch.is_ascii_digit()) {
                is_double = true;
                self.pos += 1 + sign;
                self.digits(10);
            }
        }
        let text: String = self.chars[start..self.pos].iter().collect();
        if is_double {
            text.parse().map(Token::Double).map_err(|e| {
                CelError::syntax(start, format!("invalid double literal `{text}`: {e}"))
            })
        } else {
            text.parse()
                .map(Token::Int)
                .map_err(|e| CelError::syntax(start, format!("invalid int literal `{text}`: {e}")))
        }
    }

    fn string(&mut self, raw: bool) -> Result<Token, CelError> {
        let start = self.pos;
        let Some(quote) = self.peek(0) else {
            return Err(CelError::syntax(start, "unterminated string literal"));
        };
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek(0) else {
                return Err(CelError::syntax(start, "unterminated string literal"));
            };
            if c == quote {
                self.pos += 1;
                return Ok(Token::Str(out));
            }
            if c == '\n' || c == '\r' {
                return Err(CelError::syntax(self.pos, "newline in string literal"));
            }
            if c == '\\' && !raw {
                out.push(self.escape()?);
            } else {
                out.push(c);
                self.pos += 1;
            }
        }
    }

    /// Decode one escape sequence starting at the backslash.
    fn escape(&mut self) -> Result<char, CelError> {
        let start = self.pos;
        let Some(c) = self.peek(1) else {
            return Err(CelError::syntax(start, "unterminated escape sequence"));
        };
        self.pos += 2;
        let simple = match c {
            '\\' | '\'' | '"' | '`' | '?' => Some(c),
            'a' => Some('\u{07}'),
            'b' => Some('\u{08}'),
            'f' => Some('\u{0c}'),
            'n' => Some('\n'),
            'r' => Some('\r'),
            't' => Some('\t'),
            'v' => Some('\u{0b}'),
            _ => None,
        };
        if let Some(ch) = simple {
            return Ok(ch);
        }
        let (radix, len) = match c {
            'x' | 'X' => (16, 2),
            'u' => (16, 4),
            'U' => (16, 8),
            '0'..='3' => {
                self.pos -= 1;
                (8, 3)
            }
            other => {
                return Err(CelError::syntax(
                    start,
                    format!("invalid escape sequence `\\{other}`"),
                ));
            }
        };
        let digits: String = (0..len).filter_map(|i| self.peek(i)).collect();
        if digits.chars().count() != len || !digits.chars().all(|d| d.is_digit(radix)) {
            return Err(CelError::syntax(
                start,
                format!("malformed `\\{c}` escape sequence"),
            ));
        }
        self.pos += len;
        u32::from_str_radix(&digits, radix)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| CelError::syntax(start, "escape sequence is not a valid code point"))
    }
}

// ---------------------------------------------------------------------------
// Parser (recursive descent, CEL precedence)
// ---------------------------------------------------------------------------

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
    depth: usize,
    end: usize,
}

impl Parser {
    fn here(&self) -> usize {
        self.tokens.get(self.pos).map_or(self.end, |t| t.pos)
    }

    fn found(&self) -> String {
        self.tokens
            .get(self.pos)
            .map_or_else(|| "end of expression".to_owned(), |t| t.token.describe())
    }

    fn peek_punct(&self, punct: &str) -> bool {
        matches!(self.tokens.get(self.pos), Some(Tok { token: Token::Punct(p), .. }) if *p == punct)
    }

    fn eat(&mut self, punct: &str) -> bool {
        let hit = self.peek_punct(punct);
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn expect_punct(&mut self, punct: &str) -> Result<(), CelError> {
        if self.eat(punct) {
            Ok(())
        } else {
            Err(CelError::syntax(
                self.here(),
                format!("expected `{punct}`, found {}", self.found()),
            ))
        }
    }

    /// Enter one AST nesting level; every node-wrapping step counts so walkers stay bounded.
    fn enter(&mut self) -> Result<(), CelError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(CelError::syntax(
                self.here(),
                format!("CEL expression nesting exceeds {MAX_DEPTH}"),
            ));
        }
        Ok(())
    }

    fn leave(&mut self, levels: usize) {
        self.depth = self.depth.saturating_sub(levels);
    }

    fn expr(&mut self) -> Result<Expr, CelError> {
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
        self.leave(1);
        Ok(result)
    }

    fn or(&mut self) -> Result<Expr, CelError> {
        let mut left = self.and()?;
        let mut levels = 0;
        while self.eat("||") {
            self.enter()?;
            levels += 1;
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        self.leave(levels);
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, CelError> {
        let mut left = self.relation()?;
        let mut levels = 0;
        while self.eat("&&") {
            self.enter()?;
            levels += 1;
            left = Expr::And(Box::new(left), Box::new(self.relation()?));
        }
        self.leave(levels);
        Ok(left)
    }

    fn relation(&mut self) -> Result<Expr, CelError> {
        let mut left = self.addition()?;
        let mut levels = 0;
        loop {
            let op = match self.tokens.get(self.pos).map(|t| &t.token) {
                Some(Token::Punct("==")) => BinaryOp::Eq,
                Some(Token::Punct("!=")) => BinaryOp::Ne,
                Some(Token::Punct("<")) => BinaryOp::Lt,
                Some(Token::Punct("<=")) => BinaryOp::Le,
                Some(Token::Punct(">")) => BinaryOp::Gt,
                Some(Token::Punct(">=")) => BinaryOp::Ge,
                Some(Token::Ident(id)) if id == "in" => BinaryOp::In,
                _ => break,
            };
            self.pos += 1;
            self.enter()?;
            levels += 1;
            left = Expr::Binary(op, Box::new(left), Box::new(self.addition()?));
        }
        self.leave(levels);
        Ok(left)
    }

    fn addition(&mut self) -> Result<Expr, CelError> {
        let mut left = self.multiplication()?;
        let mut levels = 0;
        loop {
            let op = if self.eat("+") {
                BinaryOp::Add
            } else if self.eat("-") {
                BinaryOp::Sub
            } else {
                break;
            };
            self.enter()?;
            levels += 1;
            left = Expr::Binary(op, Box::new(left), Box::new(self.multiplication()?));
        }
        self.leave(levels);
        Ok(left)
    }

    fn multiplication(&mut self) -> Result<Expr, CelError> {
        let mut left = self.unary()?;
        let mut levels = 0;
        loop {
            let op = if self.eat("*") {
                BinaryOp::Mul
            } else if self.eat("/") {
                BinaryOp::Div
            } else if self.eat("%") {
                BinaryOp::Rem
            } else {
                break;
            };
            self.enter()?;
            levels += 1;
            left = Expr::Binary(op, Box::new(left), Box::new(self.unary()?));
        }
        self.leave(levels);
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, CelError> {
        let wrap: fn(Box<Expr>) -> Expr = if self.eat("!") {
            Expr::Not
        } else if self.eat("-") {
            Expr::Negate
        } else {
            return self.member();
        };
        self.enter()?;
        let inner = self.unary()?;
        self.leave(1);
        Ok(wrap(Box::new(inner)))
    }

    fn member(&mut self) -> Result<Expr, CelError> {
        let mut expr = self.primary()?;
        let mut levels = 0;
        loop {
            if self.eat(".") {
                let Some(Tok {
                    token: Token::Ident(name),
                    ..
                }) = self.tokens.get(self.pos).cloned()
                else {
                    return Err(CelError::syntax(
                        self.here(),
                        format!("expected identifier after `.`, found {}", self.found()),
                    ));
                };
                self.pos += 1;
                self.enter()?;
                levels += 1;
                expr = if self.eat("(") {
                    Expr::Call {
                        target: Some(Box::new(expr)),
                        function: name,
                        args: self.call_args()?,
                    }
                } else {
                    Expr::Select(Box::new(expr), name)
                };
            } else if self.eat("[") {
                self.enter()?;
                levels += 1;
                let index = self.expr()?;
                self.expect_punct("]")?;
                expr = Expr::Index(Box::new(expr), Box::new(index));
            } else {
                break;
            }
        }
        self.leave(levels);
        Ok(expr)
    }

    /// Call arguments after `(`; CEL forbids a trailing comma here.
    fn call_args(&mut self) -> Result<Vec<Expr>, CelError> {
        let mut args = Vec::new();
        if self.eat(")") {
            return Ok(args);
        }
        loop {
            args.push(self.expr()?);
            if self.eat(")") {
                return Ok(args);
            }
            self.expect_punct(",")?;
        }
    }

    /// List elements after `[`; CEL permits one trailing comma in list/map literals.
    fn list_elements(&mut self) -> Result<Vec<Expr>, CelError> {
        let mut items = Vec::new();
        while !self.eat("]") {
            items.push(self.expr()?);
            if !self.peek_punct("]") {
                self.expect_punct(",")?;
            }
        }
        Ok(items)
    }

    fn map_entries(&mut self) -> Result<Vec<(Expr, Expr)>, CelError> {
        let mut entries = Vec::new();
        while !self.eat("}") {
            let key = self.expr()?;
            self.expect_punct(":")?;
            entries.push((key, self.expr()?));
            if !self.peek_punct("}") {
                self.expect_punct(",")?;
            }
        }
        Ok(entries)
    }

    fn primary(&mut self) -> Result<Expr, CelError> {
        let Some(tok) = self.tokens.get(self.pos).cloned() else {
            return Err(CelError::syntax(
                self.end,
                "unexpected end of CEL expression",
            ));
        };
        self.pos += 1;
        match tok.token {
            Token::Int(i) => Ok(Expr::Literal(Literal::Int(i))),
            Token::Double(d) => Ok(Expr::Literal(Literal::Double(d))),
            Token::Str(s) => Ok(Expr::Literal(Literal::String(s))),
            Token::Ident(id) => match id.as_str() {
                "true" => Ok(Expr::Literal(Literal::Bool(true))),
                "false" => Ok(Expr::Literal(Literal::Bool(false))),
                "null" => Ok(Expr::Literal(Literal::Null)),
                "in" => Err(CelError::syntax(tok.pos, "unexpected keyword `in`")),
                _ if self.eat("(") => Ok(Expr::Call {
                    target: None,
                    function: id,
                    args: self.call_args()?,
                }),
                _ => Ok(Expr::Ident(id)),
            },
            Token::Punct("(") => {
                let inner = self.expr()?;
                self.expect_punct(")")?;
                Ok(inner)
            }
            Token::Punct("[") => Ok(Expr::List(self.list_elements()?)),
            Token::Punct("{") => Ok(Expr::Map(self.map_entries()?)),
            Token::Punct(p) => Err(CelError::syntax(tok.pos, format!("unexpected `{p}`"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Static validator
// ---------------------------------------------------------------------------

/// Statically known CEL type (`Dyn` when unknown, e.g. any `resource` field).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ty {
    Dyn,
    Null,
    Bool,
    Int,
    Double,
    String,
    List,
    Map,
    Timestamp,
    Duration,
}

impl Ty {
    fn name(self) -> &'static str {
        match self {
            Self::Dyn => "dyn",
            Self::Null => "null",
            Self::Bool => "bool",
            Self::Int => "int",
            Self::Double => "double",
            Self::String => "string",
            Self::List => "list",
            Self::Map => "map",
            Self::Timestamp => "timestamp",
            Self::Duration => "duration",
        }
    }

    fn is_numeric(self) -> bool {
        matches!(self, Self::Int | Self::Double)
    }

    /// `self` may be used where `want` is expected (`Dyn` matches anything).
    fn fits(self, want: &[Ty]) -> bool {
        self == Self::Dyn || want.contains(&self)
    }
}

/// Statically validate a parsed expression. `roots` are the bound root variables.
///
/// Returns every error found (empty when valid).
pub fn check_expr(expr: &Expr, roots: &[&str]) -> Vec<CelError> {
    let mut checker = Checker {
        roots,
        bound: Vec::new(),
        errors: Vec::new(),
    };
    let ty = checker.infer(expr);
    if !ty.fits(&[Ty::Bool]) {
        checker.type_error(format!(
            "condition must evaluate to bool, but the expression is {}",
            ty.name()
        ));
    }
    checker.errors
}

struct Checker<'a> {
    roots: &'a [&'a str],
    bound: Vec<String>,
    errors: Vec<CelError>,
}

/// Global functions accepted by the validator with their exact arity.
const GLOBAL_FUNCTIONS: [(&str, usize); 12] = [
    ("has", 1),
    ("size", 1),
    ("string", 1),
    ("int", 1),
    ("uint", 1),
    ("double", 1),
    ("bool", 1),
    ("timestamp", 1),
    ("duration", 1),
    ("dyn", 1),
    ("type", 1),
    ("matches", 2),
];

/// Timestamp accessor methods (0 args, or 1 time-zone string arg).
const TIMESTAMP_METHODS: [&str; 10] = [
    "getFullYear",
    "getMonth",
    "getDate",
    "getDayOfMonth",
    "getDayOfWeek",
    "getDayOfYear",
    "getHours",
    "getMinutes",
    "getSeconds",
    "getMilliseconds",
];

impl Checker<'_> {
    fn push(&mut self, kind: CelErrorKind, message: String) {
        self.errors.push(CelError::semantic(kind, message));
    }

    fn type_error(&mut self, message: String) {
        self.push(CelErrorKind::Type, message);
    }

    fn expect(&mut self, ty: Ty, want: &[Ty], context: &str) {
        if !ty.fits(want) {
            let names: Vec<&str> = want.iter().map(|t| t.name()).collect();
            self.type_error(format!(
                "{context} expects {}, got {}",
                names.join(" or "),
                ty.name()
            ));
        }
    }

    fn infer(&mut self, expr: &Expr) -> Ty {
        match expr {
            Expr::Literal(lit) => match lit {
                Literal::Null => Ty::Null,
                Literal::Bool(_) => Ty::Bool,
                Literal::Int(_) => Ty::Int,
                Literal::Double(_) => Ty::Double,
                Literal::String(_) => Ty::String,
            },
            Expr::Ident(name) => {
                if !self.bound.iter().any(|b| b == name) && !self.roots.contains(&name.as_str()) {
                    let roots = self.roots.join("`, `");
                    self.push(
                        CelErrorKind::UnknownIdentifier,
                        format!("undeclared reference `{name}` (bound roots: `{roots}`)"),
                    );
                }
                Ty::Dyn
            }
            Expr::Select(target, field) => self.select(target, field),
            Expr::Index(target, index) => {
                let target_ty = self.infer(target);
                let index_ty = self.infer(index);
                match target_ty {
                    Ty::List => self.expect(index_ty, &[Ty::Int], "list index"),
                    Ty::Map | Ty::Dyn => {}
                    other => self.type_error(format!("cannot index into {}", other.name())),
                }
                Ty::Dyn
            }
            Expr::Call {
                target,
                function,
                args,
            } => match target {
                Some(target) => self.method(target, function, args),
                None => self.global(function, args),
            },
            Expr::Not(inner) => {
                let ty = self.infer(inner);
                self.expect(ty, &[Ty::Bool], "`!`");
                Ty::Bool
            }
            Expr::Negate(inner) => {
                let ty = self.infer(inner);
                self.expect(ty, &[Ty::Int, Ty::Double], "unary `-`");
                if ty.is_numeric() { ty } else { Ty::Dyn }
            }
            Expr::And(l, r) | Expr::Or(l, r) => {
                let op = if matches!(expr, Expr::And(..)) {
                    "`&&`"
                } else {
                    "`||`"
                };
                for side in [l, r] {
                    let ty = self.infer(side);
                    self.expect(ty, &[Ty::Bool], op);
                }
                Ty::Bool
            }
            Expr::Binary(op, l, r) => {
                let (lt, rt) = (self.infer(l), self.infer(r));
                self.binary(*op, lt, rt)
            }
            Expr::Conditional(c, t, f) => {
                let ct = self.infer(c);
                self.expect(ct, &[Ty::Bool], "`?:` condition");
                let (tt, ft) = (self.infer(t), self.infer(f));
                if tt == ft { tt } else { Ty::Dyn }
            }
            Expr::List(items) => {
                for item in items {
                    self.infer(item);
                }
                Ty::List
            }
            Expr::Map(entries) => {
                for (key, value) in entries {
                    let kt = self.infer(key);
                    self.expect(kt, &[Ty::String, Ty::Int, Ty::Bool], "map key");
                    self.infer(value);
                }
                Ty::Map
            }
        }
    }

    fn select(&mut self, target: &Expr, field: &str) -> Ty {
        if let Expr::Ident(root) = target
            && root == "request"
            && field == "time"
            && !self.bound.iter().any(|b| b == "request")
            && self.roots.contains(&"request")
        {
            return Ty::Timestamp;
        }
        let ty = self.infer(target);
        if !ty.fits(&[Ty::Map]) {
            self.type_error(format!("cannot select field `{field}` from {}", ty.name()));
        }
        Ty::Dyn
    }

    fn binary(&mut self, op: BinaryOp, lt: Ty, rt: Ty) -> Ty {
        let sym = op.as_str();
        let opaque = |t: Ty| matches!(t, Ty::Null | Ty::List | Ty::Map);
        match op {
            BinaryOp::Eq | BinaryOp::Ne => Ty::Bool,
            _ if op.is_ordering() => {
                let compatible = lt == Ty::Dyn
                    || rt == Ty::Dyn
                    || (lt.is_numeric() && rt.is_numeric())
                    || lt == rt;
                let numeric_vs_bool =
                    (lt == Ty::Bool && rt.is_numeric()) || (rt == Ty::Bool && lt.is_numeric());
                if opaque(lt) || opaque(rt) || !compatible || numeric_vs_bool {
                    self.type_error(format!(
                        "no `{sym}` overload for {} and {}",
                        lt.name(),
                        rt.name()
                    ));
                }
                Ty::Bool
            }
            BinaryOp::In => {
                self.expect(rt, &[Ty::List, Ty::Map], "right operand of `in`");
                Ty::Bool
            }
            _ => self.arithmetic(op, lt, rt),
        }
    }

    fn arithmetic(&mut self, op: BinaryOp, lt: Ty, rt: Ty) -> Ty {
        let allowed: &[Ty] = match op {
            BinaryOp::Add => &[
                Ty::Int,
                Ty::Double,
                Ty::String,
                Ty::List,
                Ty::Timestamp,
                Ty::Duration,
            ],
            BinaryOp::Sub => &[Ty::Int, Ty::Double, Ty::Timestamp, Ty::Duration],
            _ => &[Ty::Int, Ty::Double],
        };
        let sym = op.as_str();
        let ok_sides = lt.fits(allowed) && rt.fits(allowed);
        let mixed = lt != Ty::Dyn
            && rt != Ty::Dyn
            && lt != rt
            && !matches!(
                (lt, rt),
                (Ty::Timestamp, Ty::Duration) | (Ty::Duration, Ty::Timestamp)
            );
        if !ok_sides || mixed {
            self.type_error(format!(
                "no `{sym}` overload for {} and {}",
                lt.name(),
                rt.name()
            ));
            return Ty::Dyn;
        }
        if lt == rt { lt } else { Ty::Dyn }
    }

    fn arity(&mut self, name: &str, args: &[Expr], expected: &str) {
        self.push(
            CelErrorKind::Arity,
            format!(
                "`{name}` expects {expected} argument(s), got {}",
                args.len()
            ),
        );
    }

    fn global(&mut self, function: &str, args: &[Expr]) -> Ty {
        let Some(&(_, arity)) = GLOBAL_FUNCTIONS.iter().find(|(f, _)| *f == function) else {
            for arg in args {
                self.infer(arg);
            }
            self.push(
                CelErrorKind::UnknownFunction,
                format!("unknown CEL function `{function}()`"),
            );
            return Ty::Dyn;
        };
        if args.len() != arity {
            self.arity(function, args, &arity.to_string());
            for arg in args {
                self.infer(arg);
            }
            return Ty::Dyn;
        }
        if function == "has" {
            if let [Expr::Select(target, _)] = args {
                self.infer(target);
            } else {
                self.push(
                    CelErrorKind::Arity,
                    "`has()` expects a single field selection argument like `has(resource.a.b)`"
                        .to_owned(),
                );
            }
            return Ty::Bool;
        }
        let types: Vec<Ty> = args.iter().map(|a| self.infer(a)).collect();
        let first = types.first().copied().unwrap_or(Ty::Dyn);
        match function {
            "size" => {
                self.expect(first, &[Ty::String, Ty::List, Ty::Map], "`size()`");
                Ty::Int
            }
            "string" => Ty::String,
            "int" | "uint" => Ty::Int,
            "double" => Ty::Double,
            "bool" => Ty::Bool,
            "timestamp" => {
                self.expect(
                    first,
                    &[Ty::String, Ty::Int, Ty::Timestamp],
                    "`timestamp()`",
                );
                if let [Expr::Literal(Literal::String(s))] = args
                    && !is_rfc3339(s)
                {
                    self.type_error(format!("`timestamp('{s}')` is not an RFC 3339 timestamp"));
                }
                Ty::Timestamp
            }
            "duration" => {
                self.expect(first, &[Ty::String, Ty::Duration], "`duration()`");
                Ty::Duration
            }
            "matches" => {
                for ty in types {
                    self.expect(ty, &[Ty::String], "`matches()`");
                }
                Ty::Bool
            }
            _ => Ty::Dyn,
        }
    }

    fn method(&mut self, target: &Expr, method: &str, args: &[Expr]) -> Ty {
        match method {
            "exists" | "all" | "exists_one" | "filter" | "map" => {
                self.comprehension(target, method, args)
            }
            "matchTag" | "matchTagId" | "hasTagKey" | "hasTagKeyId" => {
                self.tag_method(target, method, args)
            }
            "startsWith" | "endsWith" | "contains" | "matches" => {
                let receiver = self.infer(target);
                self.expect(receiver, &[Ty::String], &format!("`.{method}()` receiver"));
                if let [arg] = args {
                    let ty = self.infer(arg);
                    self.expect(ty, &[Ty::String], &format!("`.{method}()` argument"));
                } else {
                    self.arity(method, args, "1");
                    self.infer_all(args);
                }
                Ty::Bool
            }
            "size" => {
                let receiver = self.infer(target);
                self.expect(
                    receiver,
                    &[Ty::String, Ty::List, Ty::Map],
                    "`.size()` receiver",
                );
                if !args.is_empty() {
                    self.arity(method, args, "0");
                    self.infer_all(args);
                }
                Ty::Int
            }
            m if TIMESTAMP_METHODS.contains(&m) => {
                let receiver = self.infer(target);
                self.expect(receiver, &[Ty::Timestamp], &format!("`.{m}()` receiver"));
                if args.len() > 1 {
                    self.arity(m, args, "0 or 1");
                }
                for ty in self.infer_all(args) {
                    self.expect(ty, &[Ty::String], &format!("`.{m}()` time zone"));
                }
                Ty::Int
            }
            other => {
                self.infer(target);
                self.infer_all(args);
                self.push(
                    CelErrorKind::UnknownFunction,
                    format!("unknown CEL method `.{other}()`"),
                );
                Ty::Dyn
            }
        }
    }

    fn infer_all(&mut self, args: &[Expr]) -> Vec<Ty> {
        args.iter().map(|a| self.infer(a)).collect()
    }

    fn tag_method(&mut self, target: &Expr, method: &str, args: &[Expr]) -> Ty {
        let on_resource = matches!(target, Expr::Ident(root) if root == "resource");
        self.infer(target);
        if !on_resource {
            self.type_error(format!("`.{method}()` may only be called on `resource`"));
        }
        let expected = if method.starts_with("match") { 2 } else { 1 };
        if args.len() != expected {
            self.arity(method, args, &expected.to_string());
        }
        for ty in self.infer_all(args) {
            self.expect(ty, &[Ty::String], &format!("`.{method}()` argument"));
        }
        Ty::Bool
    }

    fn comprehension(&mut self, target: &Expr, macro_name: &str, args: &[Expr]) -> Ty {
        let receiver = self.infer(target);
        self.expect(
            receiver,
            &[Ty::List, Ty::Map],
            &format!("`.{macro_name}()` receiver"),
        );
        let arity_ok = match macro_name {
            "map" => args.len() == 2 || args.len() == 3,
            _ => args.len() == 2,
        };
        let var = match args.first() {
            Some(Expr::Ident(var)) if arity_ok => var.clone(),
            _ => {
                let expected = if macro_name == "map" { "2 or 3" } else { "2" };
                self.push(
                    CelErrorKind::Arity,
                    format!(
                        "`.{macro_name}()` expects {expected} arguments with a loop variable identifier first"
                    ),
                );
                return if matches!(macro_name, "filter" | "map") {
                    Ty::List
                } else {
                    Ty::Bool
                };
            }
        };
        if self.roots.contains(&var.as_str()) {
            self.push(
                CelErrorKind::UnknownIdentifier,
                format!("loop variable `{var}` shadows root variable `{var}`"),
            );
        }
        self.bound.push(var);
        let body: Vec<Ty> = args.iter().skip(1).map(|a| self.infer(a)).collect();
        self.bound.pop();
        // `map(x, transform)` has no predicate; every other form leads with one.
        let predicate_count = usize::from(!(macro_name == "map" && body.len() == 1));
        for ty in body.iter().take(predicate_count).copied() {
            self.expect(ty, &[Ty::Bool], &format!("`.{macro_name}()` predicate"));
        }
        if matches!(macro_name, "filter" | "map") {
            Ty::List
        } else {
            Ty::Bool
        }
    }
}

/// Shape check for RFC 3339 timestamps: `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`.
fn is_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        b.get(range)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(digits(0..4)
        && at(4, b'-')
        && digits(5..7)
        && at(7, b'-')
        && digits(8..10)
        && matches!(b.get(10), Some(b'T' | b't'))
        && digits(11..13)
        && at(13, b':')
        && digits(14..16)
        && at(16, b':')
        && digits(17..19))
    {
        return false;
    }
    let mut i = 19;
    if at(i, b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i) {
        Some(b'Z' | b'z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            digits(i + 1..i + 3) && at(i + 3, b':') && digits(i + 4..i + 6) && i + 6 == b.len()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Schema helpers
// ---------------------------------------------------------------------------

/// Every maximal `resource.<a.b.c>` field-selection path in the expression (including inside
/// `has(...)`). Index operations and method calls end a path: `resource.labels['env']` and
/// `resource.name.startsWith('x')` yield `resource.labels` and `resource.name`.
pub fn resource_field_paths(expr: &Expr) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect_paths(expr, &mut out);
    out
}

fn select_path(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Ident(root) if root == "resource" => Some(root.clone()),
        Expr::Select(target, field) => select_path(target).map(|p| format!("{p}.{field}")),
        _ => None,
    }
}

fn collect_paths(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::Select(target, _) => match select_path(expr) {
            Some(path) => {
                out.insert(path);
            }
            None => collect_paths(target, out),
        },
        Expr::Literal(_) | Expr::Ident(_) => {}
        Expr::Index(a, b) | Expr::And(a, b) | Expr::Or(a, b) | Expr::Binary(_, a, b) => {
            collect_paths(a, out);
            collect_paths(b, out);
        }
        Expr::Not(inner) | Expr::Negate(inner) => collect_paths(inner, out),
        Expr::Call { target, args, .. } => {
            if let Some(target) = target {
                collect_paths(target, out);
            }
            for arg in args {
                collect_paths(arg, out);
            }
        }
        Expr::Conditional(c, t, f) => {
            collect_paths(c, out);
            collect_paths(t, out);
            collect_paths(f, out);
        }
        Expr::List(items) => {
            for item in items {
                collect_paths(item, out);
            }
        }
        Expr::Map(entries) => {
            for (k, v) in entries {
                collect_paths(k, out);
                collect_paths(v, out);
            }
        }
    }
}

/// Whether `path` is supported by a schema's dotted field list: an exact entry, a descendant of
/// an entry (e.g. `resource.labels.env` under map field `resource.labels`), or an ancestor of an
/// entry (e.g. `has(resource.encryption)` above `resource.encryption.defaultKmsKeyName`).
pub fn field_path_allowed(fields: &BTreeSet<String>, path: &str) -> bool {
    let nested = |outer: &str, inner: &str| {
        inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('.'))
    };
    fields.contains(path)
        || fields
            .iter()
            .any(|known| nested(known, path) || nested(path, known))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(src: &str) -> Result<Expr, Vec<CelError>> {
        validate_cel_expression(src, GCP_CUSTOM_CONSTRAINT_ROOTS)
    }

    fn first_kind(src: &str, roots: &[&str]) -> Option<CelErrorKind> {
        validate_cel_expression(src, roots)
            .err()
            .and_then(|errs| errs.first().map(|e| e.kind))
    }

    #[test]
    fn accepts_poly_emitted_and_common_gcp_expressions() {
        for src in [
            "!has(resource.encryption.defaultKmsKeyName) || resource.encryption.defaultKmsKeyName == ''",
            "!has(resource.diskEncryptionConfiguration.kmsKeyName) || resource.diskEncryptionConfiguration.kmsKeyName == ''",
            "resource.disabled == true || resource.name.startsWith('org-audit-') || resource.name.contains('/sinks/org-audit-')",
            "!has(resource.settings.ipConfiguration.requireSsl) || resource.settings.ipConfiguration.requireSsl == false",
            "resource.settings.ipConfiguration.ipv4Enabled == true",
            "resource.iamConfiguration.uniformBucketLevelAccess.enabled == false",
            "resource.location in ['us-east1', 'us-west1',]",
            "resource.labels['env'] == 'prod' && 'team' in resource.labels",
            "resource.name.matches('^prod-[a-z]+$') && resource.name.endsWith(\"-x\")",
            "resource.networkInterfaces.exists(n, n.accessConfigs.size() > 0)",
            "resource.nodePools.all(p, p.config.machineType != 'e2-micro')",
            "resource.items.filter(i, i.enabled).size() == 0",
            "resource.items.map(i, i.name).exists_one(n, n == 'a')",
            "size(resource.name) <= 63 && resource.count + 1 > 2.5",
            "resource.n == 3 ? true : false",
            "{'a': 1}['a'] == 1",
            "r'\\d+' == '\\\\d+'",
        ] {
            assert!(custom(src).is_ok(), "{src}: {:?}", custom(src));
        }
        for src in [
            "resource.matchTag('123456/env', 'prod')",
            "resource.matchTagId('tagKeys/1', 'tagValues/2') || resource.hasTagKey('123/env')",
            "request.time < timestamp('2027-06-01T00:00:00Z')",
            "request.time.getFullYear() >= 2027",
        ] {
            assert!(
                validate_cel_expression(src, GCP_ORG_POLICY_CONDITION_ROOTS).is_ok(),
                "{src}"
            );
        }
    }

    #[test]
    fn rejects_syntax_errors() {
        for src in [
            "",
            "   ",
            "resource.a == == true",
            "resource.a ==",
            "'unterminated",
            "resource.a == 'bad \\q escape'",
            "resource.a == '\\x4'",
            "f(1,)",
            "[1,,2]",
            "(resource.a",
            "resource.a)",
            "resource.a]",
            "resource.matchTag(",
            "resource.",
            "a $ b",
            "resource.a = 1",
            "in [1]",
            "'line\nbreak'",
        ] {
            assert_eq!(
                first_kind(src, GCP_CUSTOM_CONSTRAINT_ROOTS),
                Some(CelErrorKind::Syntax),
                "{src:?}"
            );
        }
        let deep = format!("{}true{}", "(".repeat(200), ")".repeat(200));
        assert!(parse_cel(&deep).is_err());
        let long_chain = vec!["true"; 500].join(" || ");
        assert!(
            parse_cel(&long_chain).is_err(),
            "left-deep chains are bounded"
        );
    }

    #[test]
    fn rejects_static_errors() {
        let roots = GCP_CUSTOM_CONSTRAINT_ROOTS;
        for (src, kind) in [
            (
                "unknownVar.enabled == true",
                CelErrorKind::UnknownIdentifier,
            ),
            (
                "request.time < timestamp('2027-01-01T00:00:00Z')",
                CelErrorKind::UnknownIdentifier,
            ),
            (
                "resource.list.exists(x, y == 1)",
                CelErrorKind::UnknownIdentifier,
            ),
            (
                "resource.list.exists(resource, true)",
                CelErrorKind::UnknownIdentifier,
            ),
            (
                "resource.name.hallucinatedMethod('x')",
                CelErrorKind::UnknownFunction,
            ),
            ("bogus(resource.name)", CelErrorKind::UnknownFunction),
            ("has()", CelErrorKind::Arity),
            ("has(resource.a, resource.b)", CelErrorKind::Arity),
            ("has(resource)", CelErrorKind::Arity),
            ("resource.list.exists(1, true)", CelErrorKind::Arity),
            ("resource.list.exists(x)", CelErrorKind::Arity),
            ("resource.name.startsWith()", CelErrorKind::Arity),
            ("resource.name.startsWith(123)", CelErrorKind::Type),
            ("resource.name.endsWith(true)", CelErrorKind::Type),
            ("'abc'.contains(1)", CelErrorKind::Type),
            ("resource.a && 1", CelErrorKind::Type),
            ("'x' || resource.a", CelErrorKind::Type),
            ("(resource.n > 1) >= 0", CelErrorKind::Type),
            ("true < 2", CelErrorKind::Type),
            ("1 < 'a'", CelErrorKind::Type),
            ("!'x'", CelErrorKind::Type),
            ("resource.a in 'abc'", CelErrorKind::Type),
            ("'a' + 1 == 'a1'", CelErrorKind::Type),
            ("'just a string'", CelErrorKind::Type),
            ("resource.list.exists(x, 'str')", CelErrorKind::Type),
            ("resource.name.matchTag('a', 'b')", CelErrorKind::Type),
        ] {
            assert_eq!(first_kind(src, roots), Some(kind), "{src}");
        }
        assert_eq!(
            first_kind(
                "timestamp('tomorrow') < request.time",
                GCP_ORG_POLICY_CONDITION_ROOTS
            ),
            Some(CelErrorKind::Type)
        );
    }

    #[test]
    fn collects_resource_field_paths() {
        let expr = parse_cel(
            "!has(resource.encryption.defaultKmsKeyName) || resource.labels['env'] == 'x' \
             || resource.name.startsWith('a') || resource.items[0].name == 'b' \
             || resource.nics.exists(n, n.ip == '') || resource.matchTag('a', 'b')",
        );
        let paths = expr.map(|e| resource_field_paths(&e));
        let want: BTreeSet<String> = [
            "resource.encryption.defaultKmsKeyName",
            "resource.items",
            "resource.labels",
            "resource.name",
            "resource.nics",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(paths, Ok(want));
    }

    #[test]
    fn field_paths_match_schema_entries() {
        let fields: BTreeSet<String> = [
            "resource.labels",
            "resource.iamConfiguration.uniformBucketLevelAccess.enabled",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(field_path_allowed(&fields, "resource.labels"));
        assert!(field_path_allowed(&fields, "resource.labels.env"));
        assert!(field_path_allowed(&fields, "resource.iamConfiguration"));
        assert!(field_path_allowed(
            &fields,
            "resource.iamConfiguration.uniformBucketLevelAccess"
        ));
        assert!(!field_path_allowed(
            &fields,
            "resource.iamConfiguration.nonExistentField"
        ));
        assert!(!field_path_allowed(&fields, "resource.labelsX"));
    }

    #[test]
    fn decodes_escapes_and_literals() {
        let expr = parse_cel(r#"'\x41é\101\n\'' + "\"" == r'\n' + 0x10 + 1.5e2"#);
        let Ok(Expr::Binary(BinaryOp::Eq, lhs, _)) = expr else {
            panic!("unexpected parse {expr:?}");
        };
        let Expr::Binary(BinaryOp::Add, first, _) = *lhs else {
            panic!("unexpected lhs");
        };
        assert_eq!(*first, Expr::Literal(Literal::String("AéA\n'".to_owned())));
    }
}

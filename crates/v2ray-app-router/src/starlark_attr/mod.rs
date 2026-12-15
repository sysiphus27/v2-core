use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;
use v2ray_common::{V2Error, V2Result};

/// Pure-Rust compiled Starlark expression matcher for `RoutingRule.attributes`.
///
/// Pre-compiles the Starlark expression at configuration load time into an immutable,
/// `Send + Sync + 'static` AST (`Expr`), and evaluates it against `attrs: &HashMap<String, String>`
/// without any external C or nightly dependencies.
#[derive(Debug, Clone)]
pub struct StarlarkAttrMatcher {
    root: Arc<Expr>,
}

impl StarlarkAttrMatcher {
    pub fn compile(source: &str) -> V2Result<Self> {
        let trimmed = source.trim();
        if trimmed.is_empty() {
            return Err(V2Error::config("empty Starlark attribute expression"));
        }
        let tokens = tokenize(trimmed)?;
        let mut parser = Parser::new(&tokens);
        let expr = parser.parse_expr()?;
        if !parser.is_eof() {
            return Err(V2Error::config(format!(
                "unexpected trailing token `{:?}` in Starlark attribute expression",
                parser.peek()
            )));
        }
        Ok(Self {
            root: Arc::new(expr),
        })
    }

    pub fn eval(&self, attrs: &HashMap<String, String>) -> bool {
        eval_expr(&self.root, attrs)
            .map(|v| v.is_truthy())
            .unwrap_or(false)
    }
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Colon,
    Dot,
    Plus,
    Minus,
    Star,
    FloorDiv,
    Percent,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,
    In,
    If,
    Else,
    TrueLit,
    FalseLit,
    NoneLit,
}

fn tokenize(src: &str) -> V2Result<Vec<Token>> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < n {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Raw string literal `r'...'` or `r"..."`
        if (c == 'r' || c == 'R') && i + 1 < n && (chars[i + 1] == '\'' || chars[i + 1] == '"') {
            let quote = chars[i + 1];
            i += 2;
            let mut s = String::new();
            let mut closed = false;
            while i < n {
                if chars[i] == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                s.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(V2Error::config("unterminated raw string literal in Starlark rule"));
            }
            out.push(Token::Str(s));
            continue;
        }

        // Standard string literal `'...'` or `"..."`
        if c == '\'' || c == '"' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < n {
                let ch = chars[i];
                if ch == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    i += 1;
                    if i >= n {
                        return Err(V2Error::config("unterminated escape sequence in Starlark string"));
                    }
                    let esc = chars[i];
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '\\' => s.push('\\'),
                        '\'' => s.push('\''),
                        '"' => s.push('"'),
                        '0' => s.push('\0'),
                        'x' => {
                            if i + 2 >= n {
                                return Err(V2Error::config("truncated \\x escape in Starlark string"));
                            }
                            let hex: String = chars[i + 1..=i + 2].iter().collect();
                            let byte = u8::from_str_radix(&hex, 16).map_err(|_| {
                                V2Error::config(format!("invalid \\x{hex} escape in Starlark string"))
                            })?;
                            s.push(byte as char);
                            i += 2;
                        }
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                    i += 1;
                } else {
                    s.push(ch);
                    i += 1;
                }
            }
            if !closed {
                return Err(V2Error::config("unterminated string literal in Starlark rule"));
            }
            out.push(Token::Str(s));
            continue;
        }

        // Integer literals (`123`, `0x1f`, `0b101`, `0o77`)
        if c.is_ascii_digit() {
            let start = i;
            if c == '0' && i + 1 < n {
                match chars[i + 1] {
                    'x' | 'X' => {
                        i += 2;
                        let hex_start = i;
                        while i < n && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
                            i += 1;
                        }
                        let digits: String = chars[hex_start..i]
                            .iter()
                            .filter(|&&ch| ch != '_')
                            .collect();
                        let v = i64::from_str_radix(&digits, 16)
                            .map_err(|_| V2Error::config("invalid hex int literal in Starlark"))?;
                        out.push(Token::Int(v));
                        continue;
                    }
                    'b' | 'B' => {
                        i += 2;
                        let bin_start = i;
                        while i < n && (chars[i] == '0' || chars[i] == '1' || chars[i] == '_') {
                            i += 1;
                        }
                        let digits: String = chars[bin_start..i]
                            .iter()
                            .filter(|&&ch| ch != '_')
                            .collect();
                        let v = i64::from_str_radix(&digits, 2)
                            .map_err(|_| V2Error::config("invalid binary int literal in Starlark"))?;
                        out.push(Token::Int(v));
                        continue;
                    }
                    'o' | 'O' => {
                        i += 2;
                        let oct_start = i;
                        while i < n && (('0'..='7').contains(&chars[i]) || chars[i] == '_') {
                            i += 1;
                        }
                        let digits: String = chars[oct_start..i]
                            .iter()
                            .filter(|&&ch| ch != '_')
                            .collect();
                        let v = i64::from_str_radix(&digits, 8)
                            .map_err(|_| V2Error::config("invalid octal int literal in Starlark"))?;
                        out.push(Token::Int(v));
                        continue;
                    }
                    _ => {}
                }
            }
            while i < n && (chars[i].is_ascii_digit() || chars[i] == '_') {
                i += 1;
            }
            let digits: String = chars[start..i].iter().filter(|&&ch| ch != '_').collect();
            let v = digits
                .parse::<i64>()
                .map_err(|_| V2Error::config(format!("invalid integer literal `{digits}`")))?;
            out.push(Token::Int(v));
            continue;
        }

        // Identifiers & keywords
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < n && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let tok = match word.as_str() {
                "and" => Token::And,
                "or" => Token::Or,
                "not" => Token::Not,
                "in" => Token::In,
                "if" => Token::If,
                "else" => Token::Else,
                "True" => Token::TrueLit,
                "False" => Token::FalseLit,
                "None" => Token::NoneLit,
                _ => Token::Ident(word),
            };
            out.push(tok);
            continue;
        }

        // Two-character operators
        if i + 1 < n {
            let pair = (c, chars[i + 1]);
            let maybe_two = match pair {
                ('=', '=') => Some(Token::Eq),
                ('!', '=') => Some(Token::Ne),
                ('<', '=') => Some(Token::Le),
                ('>', '=') => Some(Token::Ge),
                ('/', '/') => Some(Token::FloorDiv),
                _ => None,
            };
            if let Some(tok) = maybe_two {
                out.push(tok);
                i += 2;
                continue;
            }
        }

        // Single-character punctuation & operators
        let single = match c {
            '(' => Token::LParen,
            ')' => Token::RParen,
            '[' => Token::LBracket,
            ']' => Token::RBracket,
            '{' => Token::LBrace,
            '}' => Token::RBrace,
            ',' => Token::Comma,
            ':' => Token::Colon,
            '.' => Token::Dot,
            '+' => Token::Plus,
            '-' => Token::Minus,
            '*' => Token::Star,
            '%' => Token::Percent,
            '<' => Token::Lt,
            '>' => Token::Gt,
            other => {
                return Err(V2Error::config(format!(
                    "unsupported character `{other}` in Starlark expression"
                )));
            }
        };
        out.push(single);
        i += 1;
    }

    Ok(out)
}

// ============================================================================
// AST & Recursive-Descent Parser
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArithOp {
    Add,
    Sub,
    Mul,
    FloorDiv,
    Mod,
}

#[derive(Debug, Clone)]
enum Expr {
    NoneLit,
    BoolLit(bool),
    IntLit(i64),
    StrLit(String),
    ListLit(Vec<Expr>),
    DictLit(Vec<(Expr, Expr)>),
    Var(String),
    UnaryNot(Box<Expr>),
    UnaryNeg(Box<Expr>),
    UnaryPos(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    IfElse {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    CompareChain {
        first: Box<Expr>,
        rest: Vec<(CmpOp, Expr)>,
    },
    Arith(ArithOp, Box<Expr>, Box<Expr>),
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        target: Box<Expr>,
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
    },
    CallFunc {
        name: String,
        args: Vec<Expr>,
    },
    CallMethod {
        target: Box<Expr>,
        method: String,
        args: Vec<Expr>,
    },
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Token]) -> Self {
        Self { tokens, pos: 0 }
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    #[inline]
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    #[inline]
    fn next_tok(&mut self) -> Option<&'a Token> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn expect(&mut self, expected: &Token) -> V2Result<()> {
        match self.next_tok() {
            Some(t) if t == expected => Ok(()),
            other => Err(V2Error::config(format!(
                "expected `{expected:?}`, got `{other:?}` in Starlark rule"
            ))),
        }
    }

    fn parse_expr(&mut self) -> V2Result<Expr> {
        let then_expr = self.parse_or()?;
        if self.peek() == Some(&Token::If) {
            self.pos += 1;
            let cond = self.parse_or()?;
            self.expect(&Token::Else)?;
            let else_expr = self.parse_expr()?;
            return Ok(Expr::IfElse {
                cond: Box::new(cond),
                then_branch: Box::new(then_expr),
                else_branch: Box::new(else_expr),
            });
        }
        Ok(then_expr)
    }

    fn parse_or(&mut self) -> V2Result<Expr> {
        let mut left = self.parse_and()?;
        while self.peek() == Some(&Token::Or) {
            self.pos += 1;
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> V2Result<Expr> {
        let mut left = self.parse_not()?;
        while self.peek() == Some(&Token::And) {
            self.pos += 1;
            let right = self.parse_not()?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> V2Result<Expr> {
        if self.peek() == Some(&Token::Not) {
            // Note: `not in` only appears in binary position inside `parse_compare`;
            // in prefix position `not expr` is always unary boolean negation!
            self.pos += 1;
            let inner = self.parse_not()?;
            return Ok(Expr::UnaryNot(Box::new(inner)));
        }
        self.parse_compare()
    }

    fn parse_compare(&mut self) -> V2Result<Expr> {
        let first = self.parse_add_sub()?;
        let mut rest = Vec::new();

        loop {
            let op = match self.peek() {
                Some(Token::Eq) => {
                    self.pos += 1;
                    CmpOp::Eq
                }
                Some(Token::Ne) => {
                    self.pos += 1;
                    CmpOp::Ne
                }
                Some(Token::Lt) => {
                    self.pos += 1;
                    CmpOp::Lt
                }
                Some(Token::Le) => {
                    self.pos += 1;
                    CmpOp::Le
                }
                Some(Token::Gt) => {
                    self.pos += 1;
                    CmpOp::Gt
                }
                Some(Token::Ge) => {
                    self.pos += 1;
                    CmpOp::Ge
                }
                Some(Token::In) => {
                    self.pos += 1;
                    CmpOp::In
                }
                Some(Token::Not) if self.tokens.get(self.pos + 1) == Some(&Token::In) => {
                    self.pos += 2;
                    CmpOp::NotIn
                }
                _ => break,
            };
            let rhs = self.parse_add_sub()?;
            rest.push((op, rhs));
        }

        if rest.is_empty() {
            Ok(first)
        } else {
            Ok(Expr::CompareChain {
                first: Box::new(first),
                rest,
            })
        }
    }

    fn parse_add_sub(&mut self) -> V2Result<Expr> {
        let mut left = self.parse_mul_div()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => ArithOp::Add,
                Some(Token::Minus) => ArithOp::Sub,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_mul_div()?;
            left = Expr::Arith(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_mul_div(&mut self) -> V2Result<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => ArithOp::Mul,
                Some(Token::FloorDiv) => ArithOp::FloorDiv,
                Some(Token::Percent) => ArithOp::Mod,
                _ => break,
            };
            self.pos += 1;
            let right = self.parse_unary()?;
            left = Expr::Arith(op, Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> V2Result<Expr> {
        match self.peek() {
            Some(Token::Minus) => {
                self.pos += 1;
                let inner = self.parse_unary()?;
                Ok(Expr::UnaryNeg(Box::new(inner)))
            }
            Some(Token::Plus) => {
                self.pos += 1;
                let inner = self.parse_unary()?;
                Ok(Expr::UnaryPos(Box::new(inner)))
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> V2Result<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(Token::LBracket) => {
                    self.pos += 1;
                    if self.peek() == Some(&Token::Colon) {
                        self.pos += 1;
                        let end = if self.peek() != Some(&Token::RBracket) {
                            Some(Box::new(self.parse_expr()?))
                        } else {
                            None
                        };
                        self.expect(&Token::RBracket)?;
                        expr = Expr::Slice {
                            target: Box::new(expr),
                            start: None,
                            end,
                        };
                    } else {
                        let first_idx = self.parse_expr()?;
                        if self.peek() == Some(&Token::Colon) {
                            self.pos += 1;
                            let end = if self.peek() != Some(&Token::RBracket) {
                                Some(Box::new(self.parse_expr()?))
                            } else {
                                None
                            };
                            self.expect(&Token::RBracket)?;
                            expr = Expr::Slice {
                                target: Box::new(expr),
                                start: Some(Box::new(first_idx)),
                                end,
                            };
                        } else {
                            self.expect(&Token::RBracket)?;
                            expr = Expr::Index {
                                target: Box::new(expr),
                                index: Box::new(first_idx),
                            };
                        }
                    }
                }
                Some(Token::Dot) => {
                    self.pos += 1;
                    let method_name = match self.next_tok() {
                        Some(Token::Ident(name)) => name.clone(),
                        other => {
                            return Err(V2Error::config(format!(
                                "expected method name after `.`, got `{other:?}`"
                            )));
                        }
                    };
                    self.expect(&Token::LParen)?;
                    let args = self.parse_arg_list(&Token::RParen)?;
                    expr = Expr::CallMethod {
                        target: Box::new(expr),
                        method: method_name,
                        args,
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> V2Result<Expr> {
        match self.next_tok() {
            Some(Token::NoneLit) => Ok(Expr::NoneLit),
            Some(Token::TrueLit) => Ok(Expr::BoolLit(true)),
            Some(Token::FalseLit) => Ok(Expr::BoolLit(false)),
            Some(Token::Int(v)) => Ok(Expr::IntLit(*v)),
            Some(Token::Str(s)) => Ok(Expr::StrLit(s.clone())),
            Some(Token::Ident(name)) => {
                let ident = name.clone();
                if self.peek() == Some(&Token::LParen) {
                    self.pos += 1;
                    let args = self.parse_arg_list(&Token::RParen)?;
                    Ok(Expr::CallFunc { name: ident, args })
                } else {
                    Ok(Expr::Var(ident))
                }
            }
            Some(Token::LParen) => {
                if self.peek() == Some(&Token::RParen) {
                    self.pos += 1;
                    return Ok(Expr::ListLit(Vec::new()));
                }
                let first = self.parse_expr()?;
                if self.peek() == Some(&Token::Comma) {
                    self.pos += 1;
                    let mut items = vec![first];
                    while self.peek() != Some(&Token::RParen) {
                        if self.is_eof() {
                            return Err(V2Error::config("unterminated tuple in Starlark rule"));
                        }
                        items.push(self.parse_expr()?);
                        if self.peek() == Some(&Token::Comma) {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    self.expect(&Token::RParen)?;
                    Ok(Expr::ListLit(items))
                } else {
                    self.expect(&Token::RParen)?;
                    Ok(first)
                }
            }
            Some(Token::LBracket) => {
                let items = self.parse_arg_list(&Token::RBracket)?;
                Ok(Expr::ListLit(items))
            }
            Some(Token::LBrace) => {
                let mut pairs = Vec::new();
                while self.peek() != Some(&Token::RBrace) {
                    if self.is_eof() {
                        return Err(V2Error::config("unterminated dict literal in Starlark rule"));
                    }
                    let k = self.parse_expr()?;
                    self.expect(&Token::Colon)?;
                    let v = self.parse_expr()?;
                    pairs.push((k, v));
                    if self.peek() == Some(&Token::Comma) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.expect(&Token::RBrace)?;
                Ok(Expr::DictLit(pairs))
            }
            other => Err(V2Error::config(format!(
                "unexpected token `{other:?}` in Starlark expression"
            ))),
        }
    }

    fn parse_arg_list(&mut self, closing: &Token) -> V2Result<Vec<Expr>> {
        let mut items = Vec::new();
        while self.peek() != Some(closing) {
            if self.is_eof() {
                return Err(V2Error::config(format!(
                    "unterminated list/call expecting `{closing:?}`"
                )));
            }
            items.push(self.parse_expr()?);
            if self.peek() == Some(&Token::Comma) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(closing)?;
        Ok(items)
    }
}

// ============================================================================
// Evaluator
// ============================================================================

#[derive(Debug, Clone)]
enum StarVal<'a> {
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<StarVal<'a>>),
    AttrsRef(&'a HashMap<String, String>),
    Dict(Vec<(StarVal<'a>, StarVal<'a>)>),
}

impl<'a> StarVal<'a> {
    fn is_truthy(&self) -> bool {
        match self {
            Self::None => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Str(s) => !s.is_empty(),
            Self::List(v) => !v.is_empty(),
            Self::AttrsRef(m) => !m.is_empty(),
            Self::Dict(d) => !d.is_empty(),
        }
    }

    fn as_str(&self) -> Result<&str, ()> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn as_int(&self) -> Result<i64, ()> {
        match self {
            Self::Int(i) => Ok(*i),
            Self::Bool(b) => Ok(i64::from(*b)),
            _ => Err(()),
        }
    }

    fn equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, Self::None) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::List(a), Self::List(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.equals(y))
            }
            (Self::AttrsRef(m), Self::Dict(d)) | (Self::Dict(d), Self::AttrsRef(m)) => {
                if m.len() != d.len() {
                    return false;
                }
                d.iter().all(|(k, v)| match (k, v) {
                    (Self::Str(ks), Self::Str(vs)) => m.get(ks.as_str()) == Some(vs),
                    _ => false,
                })
            }
            (Self::Dict(a), Self::Dict(b)) => {
                if a.len() != b.len() {
                    return false;
                }
                a.iter()
                    .all(|(ka, va)| b.iter().any(|(kb, vb)| ka.equals(kb) && va.equals(vb)))
            }
            _ => false,
        }
    }

    fn compare_ord(&self, other: &Self) -> Result<Ordering, ()> {
        match (self, other) {
            (Self::Int(a), Self::Int(b)) => Ok(a.cmp(b)),
            (Self::Bool(a), Self::Bool(b)) => Ok(a.cmp(b)),
            (Self::Str(a), Self::Str(b)) => Ok(a.cmp(b)),
            (Self::List(a), Self::List(b)) => {
                for (x, y) in a.iter().zip(b.iter()) {
                    let c = x.compare_ord(y)?;
                    if c != Ordering::Equal {
                        return Ok(c);
                    }
                }
                Ok(a.len().cmp(&b.len()))
            }
            _ => Err(()),
        }
    }

    fn contains_member(&self, needle: &Self) -> Result<bool, ()> {
        match self {
            Self::Str(haystack) => {
                let sub = needle.as_str()?;
                Ok(haystack.contains(sub))
            }
            Self::List(items) => Ok(items.iter().any(|item| item.equals(needle))),
            Self::AttrsRef(map) => {
                let k = needle.as_str()?;
                Ok(map.contains_key(k))
            }
            Self::Dict(pairs) => Ok(pairs.iter().any(|(k, _)| k.equals(needle))),
            _ => Err(()),
        }
    }
}

fn eval_expr<'a>(expr: &Expr, attrs: &'a HashMap<String, String>) -> Result<StarVal<'a>, ()> {
    match expr {
        Expr::NoneLit => Ok(StarVal::None),
        Expr::BoolLit(b) => Ok(StarVal::Bool(*b)),
        Expr::IntLit(i) => Ok(StarVal::Int(*i)),
        Expr::StrLit(s) => Ok(StarVal::Str(s.clone())),
        Expr::ListLit(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_expr(item, attrs)?);
            }
            Ok(StarVal::List(out))
        }
        Expr::DictLit(pairs) => {
            let mut out = Vec::with_capacity(pairs.len());
            for (k_expr, v_expr) in pairs {
                let k = eval_expr(k_expr, attrs)?;
                let v = eval_expr(v_expr, attrs)?;
                if let Some(existing) = out.iter_mut().find(|(ek, _): &&mut (StarVal<'a>, StarVal<'a>)| ek.equals(&k)) {
                    existing.1 = v;
                } else {
                    out.push((k, v));
                }
            }
            Ok(StarVal::Dict(out))
        }
        Expr::Var(name) => {
            if name == "attrs" {
                Ok(StarVal::AttrsRef(attrs))
            } else {
                Err(())
            }
        }
        Expr::UnaryNot(inner) => Ok(StarVal::Bool(!eval_expr(inner, attrs)?.is_truthy())),
        Expr::UnaryNeg(inner) => match eval_expr(inner, attrs)? {
            StarVal::Int(i) => i.checked_neg().map(StarVal::Int).ok_or(()),
            _ => Err(()),
        },
        Expr::UnaryPos(inner) => match eval_expr(inner, attrs)? {
            StarVal::Int(i) => Ok(StarVal::Int(i)),
            _ => Err(()),
        },
        Expr::And(lhs, rhs) => {
            let lv = eval_expr(lhs, attrs)?;
            if !lv.is_truthy() {
                Ok(lv)
            } else {
                eval_expr(rhs, attrs)
            }
        }
        Expr::Or(lhs, rhs) => {
            let lv = eval_expr(lhs, attrs)?;
            if lv.is_truthy() {
                Ok(lv)
            } else {
                eval_expr(rhs, attrs)
            }
        }
        Expr::IfElse {
            cond,
            then_branch,
            else_branch,
        } => {
            if eval_expr(cond, attrs)?.is_truthy() {
                eval_expr(then_branch, attrs)
            } else {
                eval_expr(else_branch, attrs)
            }
        }
        Expr::CompareChain { first, rest } => {
            let mut prev = eval_expr(first, attrs)?;
            for (op, next_expr) in rest {
                let next = eval_expr(next_expr, attrs)?;
                let ok = match op {
                    CmpOp::Eq => prev.equals(&next),
                    CmpOp::Ne => !prev.equals(&next),
                    CmpOp::Lt => prev.compare_ord(&next)? == Ordering::Less,
                    CmpOp::Le => prev.compare_ord(&next)? != Ordering::Greater,
                    CmpOp::Gt => prev.compare_ord(&next)? == Ordering::Greater,
                    CmpOp::Ge => prev.compare_ord(&next)? != Ordering::Less,
                    CmpOp::In => next.contains_member(&prev)?,
                    CmpOp::NotIn => !next.contains_member(&prev)?,
                };
                if !ok {
                    return Ok(StarVal::Bool(false));
                }
                prev = next;
            }
            Ok(StarVal::Bool(true))
        }
        Expr::Arith(op, lhs_e, rhs_e) => {
            let lhs = eval_expr(lhs_e, attrs)?;
            let rhs = eval_expr(rhs_e, attrs)?;
            match (op, lhs, rhs) {
                (ArithOp::Add, StarVal::Int(a), StarVal::Int(b)) => {
                    a.checked_add(b).map(StarVal::Int).ok_or(())
                }
                (ArithOp::Add, StarVal::Str(mut a), StarVal::Str(b)) => {
                    a.push_str(&b);
                    Ok(StarVal::Str(a))
                }
                (ArithOp::Add, StarVal::List(mut a), StarVal::List(b)) => {
                    a.extend(b);
                    Ok(StarVal::List(a))
                }
                (ArithOp::Sub, StarVal::Int(a), StarVal::Int(b)) => {
                    a.checked_sub(b).map(StarVal::Int).ok_or(())
                }
                (ArithOp::Mul, StarVal::Int(a), StarVal::Int(b)) => {
                    a.checked_mul(b).map(StarVal::Int).ok_or(())
                }
                (ArithOp::FloorDiv, StarVal::Int(a), StarVal::Int(b)) => {
                    if b == 0 {
                        return Err(());
                    }
                    Ok(StarVal::Int(a.div_euclid(b)))
                }
                (ArithOp::Mod, StarVal::Int(a), StarVal::Int(b)) => {
                    if b == 0 {
                        return Err(());
                    }
                    Ok(StarVal::Int(a.rem_euclid(b)))
                }
                _ => Err(()),
            }
        }
        Expr::Index { target, index } => {
            let t = eval_expr(target, attrs)?;
            let idx = eval_expr(index, attrs)?;
            match t {
                StarVal::AttrsRef(map) => {
                    let k = idx.as_str()?;
                    map.get(k).cloned().map(StarVal::Str).ok_or(())
                }
                StarVal::Dict(pairs) => pairs
                    .into_iter()
                    .find(|(k, _)| k.equals(&idx))
                    .map(|(_, v)| v)
                    .ok_or(()),
                StarVal::List(items) => {
                    let raw_i = idx.as_int()?;
                    let len = items.len() as i64;
                    let resolved = if raw_i < 0 { len + raw_i } else { raw_i };
                    if resolved < 0 || resolved >= len {
                        return Err(());
                    }
                    Ok(items[resolved as usize].clone())
                }
                StarVal::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let raw_i = idx.as_int()?;
                    let len = chars.len() as i64;
                    let resolved = if raw_i < 0 { len + raw_i } else { raw_i };
                    if resolved < 0 || resolved >= len {
                        return Err(());
                    }
                    Ok(StarVal::Str(chars[resolved as usize].to_string()))
                }
                _ => Err(()),
            }
        }
        Expr::Slice { target, start, end } => {
            let t = eval_expr(target, attrs)?;
            let s_val = match start {
                Some(e) => Some(eval_expr(e, attrs)?.as_int()?),
                None => None,
            };
            let e_val = match end {
                Some(e) => Some(eval_expr(e, attrs)?.as_int()?),
                None => None,
            };
            match t {
                StarVal::Str(s) => {
                    let chars: Vec<char> = s.chars().collect();
                    let (lo, hi) = clamp_slice_bounds(chars.len(), s_val, e_val);
                    Ok(StarVal::Str(chars[lo..hi].iter().collect()))
                }
                StarVal::List(items) => {
                    let (lo, hi) = clamp_slice_bounds(items.len(), s_val, e_val);
                    Ok(StarVal::List(items[lo..hi].to_vec()))
                }
                _ => Err(()),
            }
        }
        Expr::CallFunc { name, args } => eval_builtin_func(name, args, attrs),
        Expr::CallMethod {
            target,
            method,
            args,
        } => {
            let recv = eval_expr(target, attrs)?;
            let mut evaled_args = Vec::with_capacity(args.len());
            for a in args {
                evaled_args.push(eval_expr(a, attrs)?);
            }
            eval_method(recv, method, &evaled_args)
        }
    }
}

fn clamp_slice_bounds(len: usize, start: Option<i64>, end: Option<i64>) -> (usize, usize) {
    let n = len as i64;
    let lo_i = match start {
        Some(i) if i < 0 => (n + i).clamp(0, n),
        Some(i) => i.clamp(0, n),
        None => 0,
    };
    let hi_i = match end {
        Some(i) if i < 0 => (n + i).clamp(0, n),
        Some(i) => i.clamp(0, n),
        None => n,
    };
    let lo = lo_i as usize;
    let hi = (hi_i as usize).max(lo);
    (lo, hi)
}

fn eval_builtin_func<'a>(
    name: &str,
    args: &[Expr],
    attrs: &'a HashMap<String, String>,
) -> Result<StarVal<'a>, ()> {
    match name {
        "len" => {
            if args.len() != 1 {
                return Err(());
            }
            let len = match eval_expr(&args[0], attrs)? {
                StarVal::Str(s) => s.chars().count(),
                StarVal::List(v) => v.len(),
                StarVal::AttrsRef(m) => m.len(),
                StarVal::Dict(d) => d.len(),
                _ => return Err(()),
            };
            Ok(StarVal::Int(len as i64))
        }
        "bool" => {
            if args.is_empty() {
                return Ok(StarVal::Bool(false));
            }
            if args.len() != 1 {
                return Err(());
            }
            Ok(StarVal::Bool(eval_expr(&args[0], attrs)?.is_truthy()))
        }
        "int" => {
            if args.is_empty() || args.len() > 2 {
                return Err(());
            }
            let v = eval_expr(&args[0], attrs)?;
            if args.len() == 2 {
                let base = eval_expr(&args[1], attrs)?.as_int()?;
                if !(2..=36).contains(&base) {
                    return Err(());
                }
                let s = v.as_str()?.trim();
                let parsed = i64::from_str_radix(s, base as u32).map_err(|_| ())?;
                return Ok(StarVal::Int(parsed));
            }
            match v {
                StarVal::Int(i) => Ok(StarVal::Int(i)),
                StarVal::Bool(b) => Ok(StarVal::Int(i64::from(b))),
                StarVal::Str(s) => s.trim().parse::<i64>().map(StarVal::Int).map_err(|_| ()),
                _ => Err(()),
            }
        }
        "str" => {
            if args.is_empty() {
                return Ok(StarVal::Str(String::new()));
            }
            if args.len() != 1 {
                return Err(());
            }
            let s = match eval_expr(&args[0], attrs)? {
                StarVal::None => "None".to_owned(),
                StarVal::Bool(true) => "True".to_owned(),
                StarVal::Bool(false) => "False".to_owned(),
                StarVal::Int(i) => i.to_string(),
                StarVal::Str(s) => s,
                _ => return Err(()),
            };
            Ok(StarVal::Str(s))
        }
        _ => Err(()),
    }
}

fn eval_method<'a>(
    recv: StarVal<'a>,
    method: &str,
    args: &[StarVal<'a>],
) -> Result<StarVal<'a>, ()> {
    match recv {
        StarVal::AttrsRef(map) => match method {
            "get" => {
                if args.is_empty() || args.len() > 2 {
                    return Err(());
                }
                let key = args[0].as_str()?;
                if let Some(val) = map.get(key) {
                    Ok(StarVal::Str(val.clone()))
                } else if args.len() == 2 {
                    Ok(args[1].clone())
                } else {
                    Ok(StarVal::None)
                }
            }
            "keys" => {
                if !args.is_empty() {
                    return Err(());
                }
                Ok(StarVal::List(
                    map.keys().cloned().map(StarVal::Str).collect(),
                ))
            }
            "values" => {
                if !args.is_empty() {
                    return Err(());
                }
                Ok(StarVal::List(
                    map.values().cloned().map(StarVal::Str).collect(),
                ))
            }
            _ => Err(()),
        },
        StarVal::Dict(pairs) => match method {
            "get" => {
                if args.is_empty() || args.len() > 2 {
                    return Err(());
                }
                if let Some((_, v)) = pairs.into_iter().find(|(k, _)| k.equals(&args[0])) {
                    Ok(v)
                } else if args.len() == 2 {
                    Ok(args[1].clone())
                } else {
                    Ok(StarVal::None)
                }
            }
            "keys" => {
                if !args.is_empty() {
                    return Err(());
                }
                Ok(StarVal::List(pairs.into_iter().map(|(k, _)| k).collect()))
            }
            "values" => {
                if !args.is_empty() {
                    return Err(());
                }
                Ok(StarVal::List(pairs.into_iter().map(|(_, v)| v).collect()))
            }
            _ => Err(()),
        },
        StarVal::Str(s) => eval_str_method(&s, method, args),
        _ => Err(()),
    }
}

fn eval_str_method<'a>(s: &str, method: &str, args: &[StarVal<'a>]) -> Result<StarVal<'a>, ()> {
    match method {
        "startswith" => {
            if args.len() != 1 {
                return Err(());
            }
            let matched = match &args[0] {
                StarVal::Str(p) => s.starts_with(p.as_str()),
                StarVal::List(list) => {
                    let mut hit = false;
                    for item in list {
                        if s.starts_with(item.as_str()?) {
                            hit = true;
                            break;
                        }
                    }
                    hit
                }
                _ => return Err(()),
            };
            Ok(StarVal::Bool(matched))
        }
        "endswith" => {
            if args.len() != 1 {
                return Err(());
            }
            let matched = match &args[0] {
                StarVal::Str(p) => s.ends_with(p.as_str()),
                StarVal::List(list) => {
                    let mut hit = false;
                    for item in list {
                        if s.ends_with(item.as_str()?) {
                            hit = true;
                            break;
                        }
                    }
                    hit
                }
                _ => return Err(()),
            };
            Ok(StarVal::Bool(matched))
        }
        "find" => {
            if args.is_empty() || args.len() > 3 {
                return Err(());
            }
            let sub = args[0].as_str()?;
            let chars: Vec<char> = s.chars().collect();
            let start_opt = if args.len() >= 2 {
                Some(args[1].as_int()?)
            } else {
                None
            };
            let end_opt = if args.len() == 3 {
                Some(args[2].as_int()?)
            } else {
                None
            };
            let (lo, hi) = clamp_slice_bounds(chars.len(), start_opt, end_opt);
            let window: String = chars[lo..hi].iter().collect();
            match window.find(sub) {
                Some(byte_idx) => {
                    let char_offset = window[..byte_idx].chars().count();
                    Ok(StarVal::Int((lo + char_offset) as i64))
                }
                None => Ok(StarVal::Int(-1)),
            }
        }
        "lower" => {
            if !args.is_empty() {
                return Err(());
            }
            Ok(StarVal::Str(s.to_lowercase()))
        }
        "upper" => {
            if !args.is_empty() {
                return Err(());
            }
            Ok(StarVal::Str(s.to_uppercase()))
        }
        "strip" => {
            if args.is_empty() {
                Ok(StarVal::Str(s.trim().to_owned()))
            } else if args.len() == 1 {
                let pat: Vec<char> = args[0].as_str()?.chars().collect();
                Ok(StarVal::Str(s.trim_matches(pat.as_slice()).to_owned()))
            } else {
                Err(())
            }
        }
        "lstrip" => {
            if args.is_empty() {
                Ok(StarVal::Str(s.trim_start().to_owned()))
            } else if args.len() == 1 {
                let pat: Vec<char> = args[0].as_str()?.chars().collect();
                Ok(StarVal::Str(
                    s.trim_start_matches(pat.as_slice()).to_owned(),
                ))
            } else {
                Err(())
            }
        }
        "rstrip" => {
            if args.is_empty() {
                Ok(StarVal::Str(s.trim_end().to_owned()))
            } else if args.len() == 1 {
                let pat: Vec<char> = args[0].as_str()?.chars().collect();
                Ok(StarVal::Str(s.trim_end_matches(pat.as_slice()).to_owned()))
            } else {
                Err(())
            }
        }
        "replace" => {
            if args.len() != 2 {
                return Err(());
            }
            let old = args[0].as_str()?;
            let new = args[1].as_str()?;
            Ok(StarVal::Str(s.replace(old, new)))
        }
        "split" => {
            if args.is_empty() {
                Ok(StarVal::List(
                    s.split_whitespace()
                        .map(|p| StarVal::Str(p.to_owned()))
                        .collect(),
                ))
            } else if args.len() == 1 {
                let sep = args[0].as_str()?;
                if sep.is_empty() {
                    return Err(());
                }
                Ok(StarVal::List(
                    s.split(sep).map(|p| StarVal::Str(p.to_owned())).collect(),
                ))
            } else {
                Err(())
            }
        }
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starlark_attr_matcher_evaluates_full_expression_suite() {
        let mut attrs = HashMap::new();
        attrs.insert(":method".to_owned(), "POST".to_owned());
        attrs.insert(":path".to_owned(), "/api/v2/upload.json".to_owned());
        attrs.insert("host".to_owned(), "  CDN.Example.COM  ".to_owned());
        attrs.insert("content-length".to_owned(), "4096".to_owned());
        attrs.insert("x-env".to_owned(), "prod".to_owned());

        let exprs_true = [
            "attrs[':path'].startswith('/api/v2')",
            "attrs[':path'].endswith('.json') and attrs[':method'] in ['GET', 'POST']",
            "attrs.get('host', '').strip().lower() == 'cdn.example.com'",
            "attrs.get('missing', 'fallback').upper() == 'FALLBACK'",
            "int(attrs['content-length']) >= 1024 and int(attrs['content-length']) < 8192",
            "attrs[':path'].find('/v2/') == 4 and 'x-debug' not in attrs",
            "len(attrs['x-env']) == 4 and bool({'prod': True}.get(attrs['x-env'], False))",
            "not (attrs[':method'] == 'DELETE' or 'blocked' in attrs[':path'])",
            "(True if 'x-env' in attrs else False) and 1 < 2 <= 2",
        ];

        for code in exprs_true {
            let m = StarlarkAttrMatcher::compile(code)
                .unwrap_or_else(|e| panic!("failed to compile `{code}`: {e}"));
            assert!(m.eval(&attrs), "expected true for `{code}`");
        }

        let exprs_false = [
            "attrs['nonexistent_key'] == 'val'", // KeyError caught safely -> false
            "attrs[':method'] not in ('POST', 'PUT')",
            "int(attrs['content-length']) > 10000",
        ];
        for code in exprs_false {
            let m = StarlarkAttrMatcher::compile(code).unwrap();
            assert!(!m.eval(&attrs), "expected false for `{code}`");
        }

        // Syntax error must fail at compile time!
        assert!(StarlarkAttrMatcher::compile("attrs[':path'].startswith(").is_err());
    }
}

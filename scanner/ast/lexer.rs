#![allow(dead_code)]

use crate::ast::types::{ConstantKind, ExprNode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexLang {
    Python,
    JsLike, // JS, TS, Java, Go, PHP
    Ruby,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    StringLit {
        raw: String,
        value: String,
    },
    TemplateLit {
        raw: String,
        interp_exprs: Vec<String>,
    },
    IntLit(i64, String),
    FloatLit(String),
    BoolLit(bool, String),
    NullLit(String),
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Dot,
    Colon,
    Semi,
    Eq,
    Op(String),
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct LogicalLine {
    pub line: usize,
    pub indent: usize,
    pub text: String,
}

/// Tokenizes a full source file or expression string cleanly, respecting escapes,
/// triple-quoted multi-line strings, template literals, line comments, and block comments.
pub fn tokenize(input: &str, lang: LexLang, start_line: usize) -> Vec<Token> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut line = start_line;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];

        // Whitespace / Newline tracking
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }

        // Line comments: # (Python/Ruby) or // (JS/TS/Go/Java/PHP)
        if (lang != LexLang::JsLike && b == b'#')
            || (lang != LexLang::Python && i + 1 < len && b == b'/' && bytes[i + 1] == b'/')
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comments: /* ... */
        if lang == LexLang::JsLike && i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                i = len;
            }
            continue;
        }

        // Python string prefixes (f"", r"", b"", fr"", rf"", etc.)
        if lang == LexLang::Python && is_py_string_prefix(bytes, i) {
            let prefix_start = i;
            let mut prefix_len = 1;
            if i + 2 < len && (bytes[i + 2] == b'"' || bytes[i + 2] == b'\'') {
                prefix_len = 2;
            }
            let prefix = input[prefix_start..prefix_start + prefix_len].to_lowercase();
            i += prefix_len;
            let quote = bytes[i];
            let tok_line = line;
            let (raw_body, end_pos, end_line) = scan_quoted_string(input, i, quote, true, line);
            let raw = format!(
                "{}{}",
                &input[prefix_start..prefix_start + prefix_len],
                raw_body
            );
            line = end_line;
            i = end_pos;

            if prefix.contains('f') {
                let interp_exprs = extract_brace_interpolations(&raw_body, false);
                tokens.push(Token {
                    kind: TokenKind::TemplateLit { raw, interp_exprs },
                    line: tok_line,
                    start: prefix_start,
                    end: i,
                });
            } else {
                let inner = strip_string_delims(&raw_body, quote as char);
                tokens.push(Token {
                    kind: TokenKind::StringLit { raw, value: inner },
                    line: tok_line,
                    start: prefix_start,
                    end: i,
                });
            }
            continue;
        }

        // Quoted strings: "..." or '...' or `...`
        if b == b'"' || b == b'\'' || (lang == LexLang::JsLike && b == b'`') {
            let start = i;
            let tok_line = line;
            let is_triple_capable = lang == LexLang::Python;
            let (raw, end_pos, end_line) = scan_quoted_string(input, i, b, is_triple_capable, line);
            line = end_line;
            i = end_pos;

            if b == b'`' && lang == LexLang::JsLike && raw.contains("${") {
                let interp_exprs = extract_brace_interpolations(&raw, true);
                tokens.push(Token {
                    kind: TokenKind::TemplateLit { raw, interp_exprs },
                    line: tok_line,
                    start,
                    end: i,
                });
            } else {
                let inner = strip_string_delims(&raw, b as char);
                tokens.push(Token {
                    kind: TokenKind::StringLit { raw, value: inner },
                    line: tok_line,
                    start,
                    end: i,
                });
            }
            continue;
        }

        // Numbers
        if b.is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            let raw = input[start..i].to_string();
            let clean = raw.replace('_', "");
            if is_float {
                tokens.push(Token {
                    kind: TokenKind::FloatLit(raw),
                    line,
                    start,
                    end: i,
                });
            } else if let Ok(v) = clean.parse::<i64>() {
                tokens.push(Token {
                    kind: TokenKind::IntLit(v, raw),
                    line,
                    start,
                    end: i,
                });
            } else {
                tokens.push(Token {
                    kind: TokenKind::FloatLit(raw),
                    line,
                    start,
                    end: i,
                });
            }
            continue;
        }

        // Identifiers / Keywords (including PHP `$var` / Ruby `@var`)
        if is_ident_start(b, lang) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &input[start..i];
            let kind = match ident {
                "True" | "true" => TokenKind::BoolLit(true, ident.to_string()),
                "False" | "false" => TokenKind::BoolLit(false, ident.to_string()),
                "None" | "null" | "nil" | "undefined" => TokenKind::NullLit(ident.to_string()),
                _ => TokenKind::Ident(ident.to_string()),
            };
            tokens.push(Token {
                kind,
                line,
                start,
                end: i,
            });
            continue;
        }

        // Multi-character operators
        if i + 1 < len {
            let two = &bytes[i..i + 2];
            let multi_op = match two {
                b":=" | b"=>" | b"->" | b"::" | b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||"
                | b"+=" | b"-=" | b"**" => std::str::from_utf8(two).ok(),
                _ => None,
            };
            if let Some(op) = multi_op {
                let kind = if op == "=" {
                    TokenKind::Eq
                } else {
                    TokenKind::Op(op.to_string())
                };
                tokens.push(Token {
                    kind,
                    line,
                    start: i,
                    end: i + 2,
                });
                i += 2;
                continue;
            }
        }

        // Single-character delimiters & operators
        let start = i;
        let kind = match b {
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b',' => TokenKind::Comma,
            b'.' => TokenKind::Dot,
            b':' => TokenKind::Colon,
            b';' => TokenKind::Semi,
            b'=' => TokenKind::Eq,
            _ => {
                let ch_len = input[i..].chars().next().map_or(1, |c| c.len_utf8());
                let sym = input[i..i + ch_len].to_string();
                i += ch_len;
                tokens.push(Token {
                    kind: TokenKind::Op(sym),
                    line,
                    start,
                    end: i,
                });
                continue;
            }
        };
        i += 1;
        tokens.push(Token {
            kind,
            line,
            start,
            end: i,
        });
    }

    tokens
}

fn is_py_string_prefix(bytes: &[u8], i: usize) -> bool {
    let is_prefix_char = |c: u8| matches!(c.to_ascii_lowercase(), b'f' | b'r' | b'b' | b'u');
    if i + 1 < bytes.len()
        && is_prefix_char(bytes[i])
        && (bytes[i + 1] == b'"' || bytes[i + 1] == b'\'')
    {
        return i == 0 || !is_ident_continue(bytes[i - 1]);
    }
    if i + 2 < bytes.len()
        && is_prefix_char(bytes[i])
        && is_prefix_char(bytes[i + 1])
        && (bytes[i + 2] == b'"' || bytes[i + 2] == b'\'')
    {
        return i == 0 || !is_ident_continue(bytes[i - 1]);
    }
    false
}

fn is_ident_start(b: u8, lang: LexLang) -> bool {
    b.is_ascii_alphabetic()
        || b == b'_'
        || (b == b'$' && lang == LexLang::JsLike)
        || (b == b'@' && lang == LexLang::Ruby)
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn scan_quoted_string(
    input: &str,
    start: usize,
    quote: u8,
    allow_triple: bool,
    start_line: usize,
) -> (String, usize, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut line = start_line;

    // Triple quote check
    if allow_triple && i + 2 < len && bytes[i + 1] == quote && bytes[i + 2] == quote {
        i += 3;
        while i < len {
            if bytes[i] == b'\\' && i + 1 < len {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                }
                i += 2;
                continue;
            }
            if i + 2 < len && bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
                i += 3;
                return (input[start..i].to_string(), i, line);
            }
            if bytes[i] == b'\n' {
                line += 1;
            }
            i += 1;
        }
        return (input[start..len].to_string(), len, line);
    }

    // Single-line / backtick string
    i += 1;
    while i < len {
        let ch = bytes[i];
        if ch == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'\n' {
                line += 1;
            }
            i += 2;
            continue;
        }
        if ch == b'\n' {
            if quote == b'`' {
                line += 1;
                i += 1;
                continue;
            }
            // Unterminated single/double quote stops at newline to prevent cascade corruption
            return (input[start..i].to_string(), i, line);
        }
        if ch == quote {
            i += 1;
            return (input[start..i].to_string(), i, line);
        }
        i += 1;
    }
    (input[start..len].to_string(), len, line)
}

fn strip_string_delims(raw: &str, quote: char) -> String {
    let triple = format!("{}{}{}", quote, quote, quote);
    if raw.len() >= 6 && raw.starts_with(&triple) && raw.ends_with(&triple) {
        return raw[3..raw.len() - 3].to_string();
    }
    if raw.len() >= 2 && raw.starts_with(quote) && raw.ends_with(quote) {
        return raw[1..raw.len() - 1].to_string();
    }
    raw.to_string()
}

fn extract_brace_interpolations(raw: &str, require_dollar: bool) -> Vec<String> {
    let inner = if raw.len() >= 6 && (raw.starts_with("\"\"\"") || raw.starts_with("'''")) {
        &raw[3..raw.len() - 3]
    } else if raw.len() >= 2 {
        &raw[1..raw.len() - 1]
    } else {
        ""
    };

    let mut exprs = Vec::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let start_match = if require_dollar {
            chars[i] == '$' && i + 1 < chars.len() && chars[i + 1] == '{'
        } else {
            chars[i] == '{'
        };

        if !require_dollar && chars[i] == '{' && i + 1 < chars.len() && chars[i + 1] == '{' {
            i += 2;
            continue;
        }

        if start_match {
            let expr_start = if require_dollar { i + 2 } else { i + 1 };
            let mut depth = 1;
            let mut j = expr_start;
            let mut in_sq = false;
            let mut in_dq = false;
            while j < chars.len() && depth > 0 {
                let c = chars[j];
                if c == '\\' {
                    j += 2;
                    continue;
                }
                if c == '\'' && !in_dq {
                    in_sq = !in_sq;
                } else if c == '"' && !in_sq {
                    in_dq = !in_dq;
                } else if !in_sq && !in_dq {
                    if c == '{' {
                        depth += 1;
                    } else if c == '}' {
                        depth -= 1;
                    }
                }
                j += 1;
            }
            if depth == 0 && j > expr_start {
                let sub: String = chars[expr_start..j - 1].iter().collect();
                let clean = sub.trim();
                if !clean.is_empty() {
                    exprs.push(clean.to_string());
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
    exprs
}

/// Strips comments and neutralizes multi-line string/comment regions while preserving
/// exact 1-based physical line indices, producing clean lines for statement scanning.
/// Multi-line triple-quoted Python strings and `/* ... */` comments become empty strings
/// (or safe placeholders on their first line) so structural scanners never mistake text
/// inside comments or docstrings for code definitions or braces.
pub fn preprocess_lines(content: &str, lang: LexLang) -> Vec<String> {
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut out = String::with_capacity(len);

    while i < len {
        let b = bytes[i];

        // Line comment: strip up to newline
        if (lang != LexLang::JsLike && b == b'#')
            || (lang != LexLang::Python && i + 1 < len && b == b'/' && bytes[i + 1] == b'/')
        {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment: preserve newlines so line indices match 1:1
        if lang == LexLang::JsLike && i + 1 < len && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < len {
                i += 2;
            } else {
                i = len;
            }
            continue;
        }

        // Python triple-quoted strings: preserve single-line content, neutralize multi-line bodies
        if lang == LexLang::Python
            && (b == b'"' || b == b'\'')
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let quote = b;
            i += 3;
            let mut body = String::new();
            let mut newline_count = 0usize;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        newline_count += 1;
                    } else if newline_count == 0 {
                        body.push('\\');
                        let next_ch = content[i + 1..].chars().next().unwrap_or(' ');
                        body.push(next_ch);
                        i += 1 + next_ch.len_utf8();
                        continue;
                    }
                    i += 2;
                    continue;
                }
                if i + 2 < len
                    && bytes[i] == quote
                    && bytes[i + 1] == quote
                    && bytes[i + 2] == quote
                {
                    i += 3;
                    break;
                }
                if bytes[i] == b'\n' {
                    newline_count += 1;
                } else if newline_count == 0 && bytes[i] != b'\r' {
                    let ch = content[i..].chars().next().unwrap_or(' ');
                    body.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                i += 1;
            }
            let q = (quote as char).to_string().repeat(3);
            if newline_count == 0 {
                out.push_str(&q);
                out.push_str(&body);
                out.push_str(&q);
            } else {
                out.push_str(&q);
                out.push_str(&q);
                for _ in 0..newline_count {
                    out.push('\n');
                }
            }
            continue;
        }

        // Regular single-line string literals: preserve verbatim (ignoring comments/delimiters inside)
        if b == b'"' || b == b'\'' || (lang == LexLang::JsLike && b == b'`') {
            let quote = b;
            out.push(quote as char);
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push('\\');
                    let next_ch = content[i + 1..].chars().next().unwrap_or(' ');
                    out.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                    if quote != b'`' {
                        break;
                    }
                    continue;
                }
                if bytes[i] == quote {
                    out.push(quote as char);
                    i += 1;
                    break;
                }
                let ch = content[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }

        let ch = content[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out.lines().map(|l| l.to_string()).collect()
}

/// Counts balanced `(`, `[`, `{` delimiters on a line ignoring string literals & comments.
pub fn count_code_delimiters(s: &str, lang: LexLang) -> (i32, i32, i32) {
    let tokens = tokenize(s, lang, 1);
    let mut paren = 0;
    let mut bracket = 0;
    let mut brace = 0;
    for tok in tokens {
        match tok.kind {
            TokenKind::LParen => paren += 1,
            TokenKind::RParen => paren -= 1,
            TokenKind::LBracket => bracket += 1,
            TokenKind::RBracket => bracket -= 1,
            TokenKind::LBrace => brace += 1,
            TokenKind::RBrace => brace -= 1,
            _ => {}
        }
    }
    (paren, bracket, brace)
}

/// Recursive-descent expression parser backed by `tokenize`.
pub fn parse_expr_ast(raw: &str, line: usize, lang: LexLang) -> ExprNode {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ExprNode::Unknown {
            raw: String::new(),
            line,
        };
    }

    let tokens = tokenize(trimmed, lang, line);
    if tokens.is_empty() {
        return ExprNode::Unknown {
            raw: trimmed.to_string(),
            line,
        };
    }

    let mut parser = ExprParser {
        tokens: &tokens,
        raw: trimmed,
        pos: 0,
        line,
        lang,
    };
    parser.parse_expr()
}

struct ExprParser<'a> {
    tokens: &'a [Token],
    raw: &'a str,
    pos: usize,
    line: usize,
    lang: LexLang,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_expr(&mut self) -> ExprNode {
        // Lambda expression preservation (e.g. `lambda x: x * x` or `(x) => x * x`)
        if let Some(tok) = self.peek() {
            if matches!(&tok.kind, TokenKind::Ident(n) if n == "lambda") {
                self.pos = self.tokens.len();
                return ExprNode::Unknown {
                    raw: self.raw.to_string(),
                    line: self.line,
                };
            }
        }
        self.parse_binary_or()
    }

    fn parse_binary_or(&mut self) -> ExprNode {
        let mut left = self.parse_binary_and();
        while let Some(tok) = self.peek() {
            let op = match &tok.kind {
                TokenKind::Op(o) if o == "||" => o.clone(),
                TokenKind::Ident(o) if o == "or" => o.clone(),
                _ => break,
            };
            self.advance();
            let right = self.parse_binary_and();
            left = ExprNode::BinaryOp {
                op,
                left: Box::new(left),
                right: Box::new(right),
                line: self.line,
            };
        }
        left
    }

    fn parse_binary_and(&mut self) -> ExprNode {
        let mut left = self.parse_equality();
        while let Some(tok) = self.peek() {
            let op = match &tok.kind {
                TokenKind::Op(o) if o == "&&" => o.clone(),
                TokenKind::Ident(o) if o == "and" => o.clone(),
                _ => break,
            };
            self.advance();
            let right = self.parse_equality();
            left = ExprNode::BinaryOp {
                op,
                left: Box::new(left),
                right: Box::new(right),
                line: self.line,
            };
        }
        left
    }

    fn parse_equality(&mut self) -> ExprNode {
        let mut left = self.parse_additive();
        while let Some(tok) = self.peek() {
            let op = match &tok.kind {
                TokenKind::Op(o) if matches!(o.as_str(), "==" | "!=" | "<" | ">" | "<=" | ">=") => {
                    o.clone()
                }
                TokenKind::Ident(o) if self.lang == LexLang::Python && o == "in" => o.clone(),
                _ => break,
            };
            self.advance();
            let right = self.parse_additive();
            left = ExprNode::BinaryOp {
                op,
                left: Box::new(left),
                right: Box::new(right),
                line: self.line,
            };
        }
        left
    }

    fn parse_additive(&mut self) -> ExprNode {
        let mut left = self.parse_multiplicative();
        while let Some(tok) = self.peek() {
            let op = match &tok.kind {
                TokenKind::Op(o) if o == "+" || o == "-" => o.clone(),
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative();
            left = ExprNode::BinaryOp {
                op,
                left: Box::new(left),
                right: Box::new(right),
                line: self.line,
            };
        }
        left
    }

    fn parse_multiplicative(&mut self) -> ExprNode {
        let mut left = self.parse_postfix();
        while let Some(tok) = self.peek() {
            let op = match &tok.kind {
                TokenKind::Op(o) if o == "*" || o == "/" || o == "%" => o.clone(),
                _ => break,
            };
            self.advance();
            let right = self.parse_postfix();
            left = ExprNode::BinaryOp {
                op,
                left: Box::new(left),
                right: Box::new(right),
                line: self.line,
            };
        }
        left
    }

    fn parse_postfix(&mut self) -> ExprNode {
        let mut expr = self.parse_primary();
        loop {
            match self.peek().map(|t| &t.kind) {
                Some(TokenKind::Dot) => {
                    self.advance();
                    if let Some(tok) = self.peek() {
                        if let TokenKind::Ident(attr) = &tok.kind {
                            let attr_name = attr.clone();
                            self.advance();
                            expr = ExprNode::Attribute {
                                value: Box::new(expr),
                                attr: attr_name,
                                line: self.line,
                            };
                            continue;
                        }
                    }
                    break;
                }
                Some(TokenKind::Op(op)) if op == "::" || op == "->" => {
                    self.advance();
                    if let Some(tok) = self.peek() {
                        if let TokenKind::Ident(attr) = &tok.kind {
                            let attr_name = attr.clone();
                            self.advance();
                            expr = ExprNode::Attribute {
                                value: Box::new(expr),
                                attr: attr_name,
                                line: self.line,
                            };
                            continue;
                        }
                    }
                    break;
                }
                Some(TokenKind::LParen) => {
                    self.advance();
                    let mut args = Vec::new();
                    while let Some(tok) = self.peek() {
                        if matches!(tok.kind, TokenKind::RParen) {
                            break;
                        }
                        let arg_start = tok.start;
                        let arg = self.parse_call_arg(arg_start);
                        args.push(arg);
                        if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                        self.advance();
                    }
                    expr = ExprNode::Call {
                        callee: Box::new(expr),
                        args,
                        line: self.line,
                    };
                }
                Some(TokenKind::LBracket) => {
                    self.advance();
                    let slice = if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RBracket))
                    {
                        ExprNode::Unknown {
                            raw: String::new(),
                            line: self.line,
                        }
                    } else {
                        self.parse_expr()
                    };
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                        self.advance();
                    }
                    expr = ExprNode::Subscript {
                        value: Box::new(expr),
                        slice: Box::new(slice),
                        line: self.line,
                    };
                }
                _ => break,
            }
        }
        expr
    }

    fn parse_call_arg(&mut self, _arg_start: usize) -> ExprNode {
        // Handle keyword arguments like `limit=10`: parse as `Unknown { raw: "limit=10" }` or value?
        // Existing tests inspect `args[0]` or `to_source_string()`, and semantic/taint inspect the RHS value.
        // If `ident = expr`, capture `expr` or fallback cleanly.
        if let (Some(t0), Some(t1)) = (self.tokens.get(self.pos), self.tokens.get(self.pos + 1)) {
            if matches!(t0.kind, TokenKind::Ident(_)) && matches!(t1.kind, TokenKind::Eq) {
                self.advance(); // kwarg name
                self.advance(); // =
                return self.parse_expr();
            }
        }
        self.parse_expr()
    }

    fn parse_primary(&mut self) -> ExprNode {
        let Some(tok) = self.peek() else {
            return ExprNode::Unknown {
                raw: String::new(),
                line: self.line,
            };
        };

        match &tok.kind {
            TokenKind::TemplateLit { raw, interp_exprs } => {
                let raw_s = raw.clone();
                let parts: Vec<ExprNode> = interp_exprs
                    .iter()
                    .map(|sub| parse_expr_ast(sub, self.line, self.lang))
                    .collect();
                self.advance();
                ExprNode::FormattedString {
                    parts,
                    raw: raw_s,
                    line: self.line,
                }
            }
            TokenKind::StringLit { raw, value } => {
                let node = ExprNode::Constant {
                    kind: ConstantKind::String(value.clone()),
                    raw: raw.clone(),
                    line: self.line,
                };
                self.advance();
                node
            }
            TokenKind::IntLit(v, raw) => {
                let node = ExprNode::Constant {
                    kind: ConstantKind::Integer(*v),
                    raw: raw.clone(),
                    line: self.line,
                };
                self.advance();
                node
            }
            TokenKind::FloatLit(raw) => {
                let node = ExprNode::Constant {
                    kind: ConstantKind::Float(raw.clone()),
                    raw: raw.clone(),
                    line: self.line,
                };
                self.advance();
                node
            }
            TokenKind::BoolLit(b, raw) => {
                let node = ExprNode::Constant {
                    kind: ConstantKind::Boolean(*b),
                    raw: raw.clone(),
                    line: self.line,
                };
                self.advance();
                node
            }
            TokenKind::NullLit(raw) => {
                let node = ExprNode::Constant {
                    kind: ConstantKind::Null,
                    raw: raw.clone(),
                    line: self.line,
                };
                self.advance();
                node
            }
            TokenKind::Ident(name) => {
                let n = name.clone();
                self.advance();
                ExprNode::Identifier {
                    name: n,
                    line: self.line,
                }
            }
            TokenKind::LParen => {
                self.advance();
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                    self.advance();
                    return ExprNode::Unknown {
                        raw: "()".to_string(),
                        line: self.line,
                    };
                }
                let inner = self.parse_expr();
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RParen)) {
                    self.advance();
                }
                inner
            }
            TokenKind::LBracket => {
                self.advance();
                let mut elements = Vec::new();
                while let Some(t) = self.peek() {
                    if matches!(t.kind, TokenKind::RBracket) {
                        break;
                    }
                    elements.push(self.parse_expr());
                    if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::Comma)) {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if matches!(self.peek().map(|t| &t.kind), Some(TokenKind::RBracket)) {
                    self.advance();
                }
                ExprNode::List {
                    elements,
                    line: self.line,
                }
            }
            TokenKind::Op(op)
                if op == "-" || op == "!" || op == "not" || op == "*" || op == "&" =>
            {
                let op_s = op.clone();
                self.advance();
                let rhs = self.parse_postfix();
                ExprNode::Unknown {
                    raw: format!("{}{}", op_s, rhs.to_source_string()),
                    line: self.line,
                }
            }
            TokenKind::LBrace => {
                let start = self.peek().map_or(0, |t| t.start);
                self.advance();
                let mut depth = 1usize;
                let mut end = start + 1;
                while let Some(t) = self.peek() {
                    end = t.end;
                    match t.kind {
                        TokenKind::LBrace => depth += 1,
                        TokenKind::RBrace => {
                            depth -= 1;
                            if depth == 0 {
                                self.advance();
                                break;
                            }
                        }
                        _ => {}
                    }
                    self.advance();
                }
                let raw_slice = self.raw.get(start..end).unwrap_or("{}").trim().to_string();
                ExprNode::Unknown {
                    raw: raw_slice,
                    line: self.line,
                }
            }
            _ => {
                self.advance();
                ExprNode::Unknown {
                    raw: self.raw.to_string(),
                    line: self.line,
                }
            }
        }
    }
}

/// Joins multi-line paren signatures (e.g. `func Foo(\n a int,\n) {` or `function bar(\n a,\n) {`)
/// until parenthesis nesting returns to zero. Returns `(last_sig_line_idx, joined_signature)`.
pub fn accumulate_paren_signature(
    lines: &[&str],
    start_idx: usize,
    lang: LexLang,
) -> (usize, String) {
    let mut merged = lines[start_idx].to_string();
    let (mut paren, _, _) = count_code_delimiters(&merged, lang);
    let mut curr = start_idx;
    while paren > 0 && curr + 1 < lines.len() {
        curr += 1;
        let next = lines[curr].trim();
        if next.is_empty() {
            continue;
        }
        merged.push(' ');
        merged.push_str(next);
        let (dp, _, _) = count_code_delimiters(next, lang);
        paren += dp;
    }
    (curr, merged)
}

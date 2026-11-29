#![allow(dead_code)]

use crate::ast::javascript::{parse_javascript, parse_js_expr};
use crate::ast::types::{ExprNode, FileNode};
use regex::{Captures, Regex};
use std::sync::OnceLock;

fn interface_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?ms)^\s*(?:export\s+)?interface\s+[a-zA-Z_$][a-zA-Z0-9_$]*\s*\{[^}]*\}"#)
            .unwrap()
    })
}

fn type_alias_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:export\s+)?type\s+[a-zA-Z_$][a-zA-Z0-9_$]*\s*=[^;]+;"#).unwrap()
    })
}

pub fn parse_typescript(file_path: &str, content: &str) -> FileNode {
    // Strip type definitions/interfaces while preserving newlines so line numbers stay accurate.
    let clean1 = interface_re().replace_all(content, |caps: &Captures| {
        "\n".repeat(caps[0].matches('\n').count())
    });
    let re_type = type_alias_re();
    let preprocessed: String = clean1
        .lines()
        .map(|line| if re_type.is_match(line) { "" } else { line })
        .collect::<Vec<_>>()
        .join("\n");

    let mut file_node = parse_javascript(file_path, &preprocessed);
    file_node.language = "typescript".to_string();
    file_node
}

pub fn parse_ts_expr(raw: &str, line: usize) -> ExprNode {
    // Strip "as Type" casting if present e.g. `param as string`
    let trimmed = raw.trim();
    let clean = if let Some(as_idx) = trimmed.rfind(" as ") {
        &trimmed[..as_idx]
    } else {
        trimmed
    };
    parse_js_expr(clean, line)
}

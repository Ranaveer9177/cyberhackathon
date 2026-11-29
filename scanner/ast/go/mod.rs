#![allow(dead_code)]

use crate::ast::lexer::{
    accumulate_paren_signature, count_code_delimiters, parse_expr_ast, preprocess_lines, LexLang,
};
use crate::ast::types::{
    AssignmentNode, ClassNode, ExprNode, FileNode, FunctionNode, ImportNode, ReturnNode, StmtNode,
};
use regex::Regex;
use std::sync::OnceLock;

static FUNC_RE: OnceLock<Regex> = OnceLock::new();
static TYPE_STRUCT_RE: OnceLock<Regex> = OnceLock::new();
static SINGLE_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
static RETURN_RE: OnceLock<Regex> = OnceLock::new();

fn func_re() -> &'static Regex {
    FUNC_RE.get_or_init(|| {
        Regex::new(
            r#"^func\s+(?:\((?P<recv>[^)]+)\)\s+)?(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)"#,
        )
        .unwrap()
    })
}

fn type_struct_re() -> &'static Regex {
    TYPE_STRUCT_RE.get_or_init(|| {
        Regex::new(r#"^type\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s+struct\s*\{"#).unwrap()
    })
}

fn single_import_re() -> &'static Regex {
    SINGLE_IMPORT_RE.get_or_init(|| Regex::new(r#"^import\s+['"](?P<pkg>[^'"]+)['"]"#).unwrap())
}

fn assign_re() -> &'static Regex {
    ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:var\s+)?(?P<target>[a-zA-Z0-9_.*]+(?:\s*,\s*[a-zA-Z0-9_.*]+)?)\s*(?::=|=)\s*(?P<val>.+)$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    RETURN_RE.get_or_init(|| Regex::new(r#"^\s*return(?:\s+(?P<val>.+))?$"#).unwrap())
}

pub fn parse_go(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "go".to_string(),
        ..Default::default()
    };

    let clean_lines = preprocess_lines(content, LexLang::JsLike);
    let lines: Vec<&str> = clean_lines.iter().map(|s| s.as_str()).collect();
    let num_lines = lines.len();

    let mut in_import_block = false;
    let mut idx = 0;

    while idx < num_lines {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        // Import block
        if trimmed == "import (" {
            in_import_block = true;
            idx += 1;
            continue;
        }

        if in_import_block {
            if trimmed == ")" {
                in_import_block = false;
            } else if trimmed.starts_with('"') && trimmed.ends_with('"') {
                let pkg = trimmed.trim_matches('"').to_string();
                file_node.imports.push(ImportNode {
                    module: pkg.clone(),
                    symbols: vec![pkg],
                    alias: None,
                    line: line_num,
                });
            }
            idx += 1;
            continue;
        }

        // Single line import
        if let Some(caps) = single_import_re().captures(line) {
            let pkg = caps.name("pkg").map_or("", |m| m.as_str()).to_string();
            file_node.imports.push(ImportNode {
                module: pkg.clone(),
                symbols: vec![pkg],
                alias: None,
                line: line_num,
            });
            idx += 1;
            continue;
        }

        // Struct
        if let Some(caps) = type_struct_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let (end_line, _) = parse_go_block(&lines, idx, line_num);
            file_node.classes.push(ClassNode {
                name,
                base_classes: Vec::new(),
                methods: Vec::new(),
                fields: Vec::new(),
                line: line_num,
                end_line,
            });
            idx = end_line + 1;
            continue;
        }

        // Function / Method (single or multi-line signature)
        if trimmed.starts_with("func ") {
            let (sig_end_idx, sig_text) = accumulate_paren_signature(&lines, idx, LexLang::JsLike);
            if let Some(caps) = func_re().captures(&sig_text) {
                let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
                let is_method = caps.name("recv").is_some();
                let params = parse_go_params(caps.name("params").map_or("", |m| m.as_str()));
                let (end_line, body) = parse_go_block(&lines, sig_end_idx, line_num);

                file_node.functions.push(FunctionNode {
                    name,
                    params,
                    body,
                    is_method,
                    line: line_num,
                    end_line,
                });
                idx = end_line;
                continue;
            }
        }

        // Top level statements
        if let Some(caps) = assign_re().captures(line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            file_node
                .statements
                .push(StmtNode::Assignment(AssignmentNode {
                    target: parse_go_expr(target_str, line_num),
                    value: parse_go_expr(val_str, line_num),
                    line: line_num,
                }));
        } else if let Some(caps) = return_re().captures(line) {
            let val_opt = caps
                .name("val")
                .map(|m| parse_go_expr(m.as_str(), line_num));
            file_node.statements.push(StmtNode::Return(ReturnNode {
                value: val_opt,
                line: line_num,
            }));
        } else if trimmed.contains('(') && trimmed.ends_with(')') {
            file_node
                .statements
                .push(StmtNode::Call(parse_go_expr(trimmed, line_num)));
        }

        idx += 1;
    }

    file_node
}

fn parse_go_params(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|p| {
            let trimmed = p.trim();
            let name = trimmed.split_whitespace().next().unwrap_or(trimmed);
            name.trim().to_string()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

fn parse_go_block(lines: &[&str], start_idx: usize, start_line: usize) -> (usize, Vec<StmtNode>) {
    let mut body = Vec::new();
    let mut depth = 0;
    let mut seen_open = false;
    let mut idx = start_idx;
    let mut end_line = start_line;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        let (_, _, brace_delta) = count_code_delimiters(line, LexLang::JsLike);
        if brace_delta > 0 {
            seen_open = true;
        }
        depth += brace_delta;

        if seen_open && depth <= 0 {
            end_line = line_num;
            break;
        }

        if !trimmed.is_empty() {
            if let Some(caps) = assign_re().captures(line) {
                let target_str = caps.name("target").map_or("", |m| m.as_str());
                let val_str = caps.name("val").map_or("", |m| m.as_str());
                body.push(StmtNode::Assignment(AssignmentNode {
                    target: parse_go_expr(target_str, line_num),
                    value: parse_go_expr(val_str, line_num),
                    line: line_num,
                }));
            } else if let Some(caps) = return_re().captures(line) {
                let val_opt = caps
                    .name("val")
                    .map(|m| parse_go_expr(m.as_str(), line_num));
                body.push(StmtNode::Return(ReturnNode {
                    value: val_opt,
                    line: line_num,
                }));
            } else if trimmed.contains('(') && trimmed.ends_with(')') {
                body.push(StmtNode::Call(parse_go_expr(trimmed, line_num)));
            }
        }

        end_line = line_num;
        idx += 1;
    }

    (end_line, body)
}

pub fn parse_go_expr(raw: &str, line: usize) -> ExprNode {
    parse_expr_ast(raw, line, LexLang::JsLike)
}

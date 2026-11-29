#![allow(dead_code)]

use crate::ast::lexer::{count_code_delimiters, parse_expr_ast, preprocess_lines, LexLang};
use crate::ast::types::{
    AssignmentNode, ClassNode, ExprNode, FileNode, FunctionNode, ImportNode, ReturnNode, StmtNode,
};
use regex::Regex;
use std::sync::OnceLock;

fn class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:public\s+|protected\s+|private\s+)?(?:abstract\s+|final\s+)?class\s+(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s+extends\s+(?P<base>[a-zA-Z_$][a-zA-Z0-9_$]*))?"#,
        )
        .unwrap()
    })
}

fn method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:public|protected|private|static|final|synchronized|\s)+[\w<>\[\]]+\s+(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\((?P<params>[^)]*)\)"#,
        )
        .unwrap()
    })
}

fn import_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*import\s+(?:static\s+)?(?P<pkg>[a-zA-Z0-9_.*]+);"#).unwrap()
    })
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^(?:\s*[a-zA-Z0-9_<>\[\]]+\s+)?(?P<target>[a-zA-Z_$][a-zA-Z0-9_$.]*(?:\[[^\]]+\])?)\s*=\s*(?P<val>[^=][^;]*);$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*return(?:\s+(?P<val>[^;]+))?;$"#).unwrap())
}

pub fn parse_java(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "java".to_string(),
        ..Default::default()
    };

    let lines = preprocess_lines(content, LexLang::JsLike);
    let num_lines = lines.len();

    let mut idx = 0;
    while idx < num_lines {
        let line = &lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        if let Some(caps) = import_re().captures(line) {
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

        if let Some(caps) = class_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let base = caps
                .name("base")
                .map(|b| vec![b.as_str().to_string()])
                .unwrap_or_default();
            let (end_line, methods, fields) = parse_java_class_block(&lines, idx, line_num);
            file_node.classes.push(ClassNode {
                name,
                base_classes: base,
                methods,
                fields,
                line: line_num,
                end_line,
            });
            idx = end_line + 1;
            continue;
        }

        if let Some(caps) = method_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let params = parse_java_params(caps.name("params").map_or("", |m| m.as_str()));
            let (end_line, body) = parse_java_block(&lines, idx, line_num);
            file_node.functions.push(FunctionNode {
                name,
                params,
                body,
                is_method: false,
                line: line_num,
                end_line,
            });
            idx = end_line + 1;
            continue;
        }

        if let Some(stmt) = parse_java_stmt(line, trimmed, line_num) {
            file_node.statements.push(stmt);
        }

        idx += 1;
    }

    file_node
}

fn parse_java_stmt(line: &str, trimmed: &str, line_num: usize) -> Option<StmtNode> {
    if let Some(caps) = assign_re().captures(line) {
        let target_str = caps.name("target").map_or("", |m| m.as_str());
        let val_str = caps.name("val").map_or("", |m| m.as_str());
        return Some(StmtNode::Assignment(AssignmentNode {
            target: parse_java_expr(target_str, line_num),
            value: parse_java_expr(val_str, line_num),
            line: line_num,
        }));
    }
    if let Some(caps) = return_re().captures(line) {
        let val_opt = caps
            .name("val")
            .map(|m| parse_java_expr(m.as_str(), line_num));
        return Some(StmtNode::Return(ReturnNode {
            value: val_opt,
            line: line_num,
        }));
    }
    if trimmed.contains('(') && trimmed.ends_with(");") {
        let clean = trimmed.trim_end_matches(';');
        return Some(StmtNode::Call(parse_java_expr(clean, line_num)));
    }
    None
}

fn parse_java_params(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|p| {
            let trimmed = p.trim();
            let mut parts = trimmed.split_whitespace();
            let _typ = parts.next();
            let name = parts.next().unwrap_or(trimmed);
            name.trim().to_string()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

fn parse_java_block(
    lines: &[String],
    start_idx: usize,
    start_line: usize,
) -> (usize, Vec<StmtNode>) {
    let mut body = Vec::new();
    let mut depth = 0;
    let mut seen_open = false;
    let mut idx = start_idx;
    let mut end_line = start_line;

    while idx < lines.len() {
        let line = &lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        let (_, _, brace_delta) = count_code_delimiters(line, LexLang::JsLike);
        if brace_delta > 0 || line.contains('{') {
            seen_open = true;
        }
        depth += brace_delta;

        if seen_open && depth <= 0 {
            end_line = line_num;
            break;
        }

        if !trimmed.is_empty() {
            if let Some(stmt) = parse_java_stmt(line, trimmed, line_num) {
                body.push(stmt);
            }
        }

        end_line = line_num;
        idx += 1;
    }

    (end_line, body)
}

fn parse_java_class_block(
    lines: &[String],
    start_idx: usize,
    class_line: usize,
) -> (usize, Vec<FunctionNode>, Vec<AssignmentNode>) {
    let mut methods = Vec::new();
    let mut fields = Vec::new();
    let mut depth = 0;
    let mut seen_open = false;
    let mut idx = start_idx;
    let mut end_line = class_line;

    while idx < lines.len() {
        let line = &lines[idx];
        let line_num = idx + 1;

        let (_, _, brace_delta) = count_code_delimiters(line, LexLang::JsLike);
        if brace_delta > 0 || line.contains('{') {
            seen_open = true;
        }
        depth += brace_delta;

        if seen_open && depth <= 0 {
            end_line = line_num;
            break;
        }

        if let Some(caps) = method_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let params = parse_java_params(caps.name("params").map_or("", |m| m.as_str()));
            let (m_end, body) = parse_java_block(lines, idx, line_num);
            methods.push(FunctionNode {
                name,
                params,
                body,
                is_method: true,
                line: line_num,
                end_line: m_end,
            });
            idx = m_end;
        } else if let Some(caps) = assign_re().captures(line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            fields.push(AssignmentNode {
                target: parse_java_expr(target_str, line_num),
                value: parse_java_expr(val_str, line_num),
                line: line_num,
            });
        }

        end_line = line_num;
        idx += 1;
    }

    (end_line, methods, fields)
}

pub fn parse_java_expr(raw: &str, line: usize) -> ExprNode {
    parse_expr_ast(raw.trim().trim_end_matches(';'), line, LexLang::JsLike)
}

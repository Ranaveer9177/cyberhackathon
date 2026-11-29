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
static ARROW_FUNC_RE: OnceLock<Regex> = OnceLock::new();
static CLASS_RE: OnceLock<Regex> = OnceLock::new();
static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
static REQUIRE_RE: OnceLock<Regex> = OnceLock::new();
static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
static RETURN_RE: OnceLock<Regex> = OnceLock::new();
static METHOD_RE: OnceLock<Regex> = OnceLock::new();

fn func_re() -> &'static Regex {
    FUNC_RE.get_or_init(|| {
        Regex::new(
            r#"(?:async\s+)?function\s+(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\((?P<params>[^)]*)\)"#,
        )
        .unwrap()
    })
}

fn arrow_func_re() -> &'static Regex {
    ARROW_FUNC_RE.get_or_init(|| {
        Regex::new(
            r#"(?:const|let|var)\s+(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:async\s*)?\((?P<params>[^)]*)\)\s*=>"#,
        )
        .unwrap()
    })
}

fn class_re() -> &'static Regex {
    CLASS_RE.get_or_init(|| {
        Regex::new(
            r#"class\s+(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s+extends\s+(?P<base>[a-zA-Z_$][a-zA-Z0-9_$]*))?"#,
        )
        .unwrap()
    })
}

fn import_re() -> &'static Regex {
    IMPORT_RE.get_or_init(|| {
        Regex::new(
            r#"import\s+(?:(?P<default>[a-zA-Z_$][a-zA-Z0-9_$]*)|(?:\{\s*(?P<named>[^}]+)\s*\}))\s+from\s+['"](?P<module>[^'"]+)['"]"#,
        )
        .unwrap()
    })
}

fn require_re() -> &'static Regex {
    REQUIRE_RE.get_or_init(|| {
        Regex::new(
            r#"(?:const|let|var)\s+(?:(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)|(?:\{\s*(?P<destruct>[^}]+)\s*\}))\s*=\s*require\(['"](?P<module>[^'"]+)['"]\)"#,
        )
        .unwrap()
    })
}

fn assign_re() -> &'static Regex {
    ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:(?:const|let|var)\s+)?(?P<target>[a-zA-Z_$][a-zA-Z0-9_$.]*(?:\[[^\]]+\])?)\s*=\s*(?P<val>[^;]+);?$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    RETURN_RE.get_or_init(|| Regex::new(r#"^\s*return(?:\s+(?P<val>[^;]+))?;?$"#).unwrap())
}

fn method_re() -> &'static Regex {
    METHOD_RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:async\s+)?(?P<name>[a-zA-Z_$][a-zA-Z0-9_$]*)\s*\((?P<params>[^)]*)\)\s*\{"#,
        )
        .unwrap()
    })
}

pub fn parse_javascript(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "javascript".to_string(),
        ..Default::default()
    };

    let clean_lines = preprocess_lines(content, LexLang::JsLike);
    let lines: Vec<&str> = clean_lines.iter().map(|s| s.as_str()).collect();
    let num_lines = lines.len();

    let mut idx = 0;
    while idx < num_lines {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        // ES6 imports
        if let Some(caps) = import_re().captures(line) {
            let module = caps.name("module").map_or("", |m| m.as_str()).to_string();
            let mut symbols = Vec::new();
            if let Some(def) = caps.name("default") {
                symbols.push(def.as_str().to_string());
            }
            if let Some(named) = caps.name("named") {
                for s in named.as_str().split(',') {
                    let clean = s.trim().to_string();
                    if !clean.is_empty() {
                        symbols.push(clean);
                    }
                }
            }
            file_node.imports.push(ImportNode {
                module,
                symbols,
                alias: None,
                line: line_num,
            });
            idx += 1;
            continue;
        }

        // CommonJS require
        if let Some(caps) = require_re().captures(line) {
            let module = caps.name("module").map_or("", |m| m.as_str()).to_string();
            let mut symbols = Vec::new();
            if let Some(name) = caps.name("name") {
                symbols.push(name.as_str().to_string());
            }
            if let Some(destruct) = caps.name("destruct") {
                for s in destruct.as_str().split(',') {
                    let clean = s.trim().to_string();
                    if !clean.is_empty() {
                        symbols.push(clean);
                    }
                }
            }
            file_node.imports.push(ImportNode {
                module,
                symbols,
                alias: None,
                line: line_num,
            });
            idx += 1;
            continue;
        }

        // Class
        if let Some(caps) = class_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let base = caps
                .name("base")
                .map(|b| vec![b.as_str().to_string()])
                .unwrap_or_default();
            let (end_line, methods, fields) = parse_js_class_block(&lines, idx, line_num);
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

        // Standard function (single or multi-line signature)
        let func_candidate = if trimmed.starts_with("function ")
            || trimmed.starts_with("async function ")
            || trimmed.starts_with("export function ")
            || trimmed.starts_with("export async function ")
        {
            Some(accumulate_paren_signature(&lines, idx, LexLang::JsLike))
        } else {
            None
        };
        if let Some((sig_end_idx, sig_text)) = &func_candidate {
            if let Some(caps) = func_re().captures(sig_text) {
                let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
                let params = parse_js_params(caps.name("params").map_or("", |m| m.as_str()));
                let (end_line, body) = parse_js_block(&lines, *sig_end_idx, line_num);
                file_node.functions.push(FunctionNode {
                    name,
                    params,
                    body,
                    is_method: false,
                    line: line_num,
                    end_line,
                });
                idx = end_line;
                continue;
            }
        }

        // Arrow function assignment
        if let Some(caps) = arrow_func_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let params = parse_js_params(caps.name("params").map_or("", |m| m.as_str()));
            let (end_line, body) = parse_js_block(&lines, idx, line_num);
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

        // Statements
        if let Some(caps) = assign_re().captures(line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            file_node
                .statements
                .push(StmtNode::Assignment(AssignmentNode {
                    target: parse_js_expr(target_str, line_num),
                    value: parse_js_expr(val_str, line_num),
                    line: line_num,
                }));
        } else if let Some(caps) = return_re().captures(line) {
            let val_opt = caps
                .name("val")
                .map(|m| parse_js_expr(m.as_str(), line_num));
            file_node.statements.push(StmtNode::Return(ReturnNode {
                value: val_opt,
                line: line_num,
            }));
        } else if trimmed.contains('(') && (trimmed.ends_with(')') || trimmed.ends_with(");")) {
            let clean = trimmed.trim_end_matches(';');
            file_node
                .statements
                .push(StmtNode::Call(parse_js_expr(clean, line_num)));
        }

        idx += 1;
    }

    file_node
}

fn parse_js_params(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|p| {
            let trimmed = p.trim();
            let without_type = trimmed.split(':').next().unwrap_or(trimmed);
            let name = without_type.split('=').next().unwrap_or(without_type);
            name.trim().to_string()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

fn parse_js_block(lines: &[&str], start_idx: usize, start_line: usize) -> (usize, Vec<StmtNode>) {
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
                    target: parse_js_expr(target_str, line_num),
                    value: parse_js_expr(val_str, line_num),
                    line: line_num,
                }));
            } else if let Some(caps) = return_re().captures(line) {
                let val_opt = caps
                    .name("val")
                    .map(|m| parse_js_expr(m.as_str(), line_num));
                body.push(StmtNode::Return(ReturnNode {
                    value: val_opt,
                    line: line_num,
                }));
            } else if trimmed.contains('(') && (trimmed.ends_with(')') || trimmed.ends_with(");")) {
                let clean = trimmed.trim_end_matches(';');
                body.push(StmtNode::Call(parse_js_expr(clean, line_num)));
            }
        }

        end_line = line_num;
        idx += 1;
    }

    (end_line, body)
}

fn parse_js_class_block(
    lines: &[&str],
    start_idx: usize,
    class_line: usize,
) -> (usize, Vec<FunctionNode>, Vec<AssignmentNode>) {
    let mut methods = Vec::new();
    let fields = Vec::new();
    let mut depth = 0;
    let mut seen_open = false;
    let mut idx = start_idx;
    let mut end_line = class_line;

    while idx < lines.len() {
        let line = lines[idx];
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

        if let Some(caps) = method_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let params = parse_js_params(caps.name("params").map_or("", |m| m.as_str()));
            let (m_end, body) = parse_js_block(lines, idx, line_num);
            methods.push(FunctionNode {
                name,
                params,
                body,
                is_method: true,
                line: line_num,
                end_line: m_end,
            });
            idx = m_end;
        }

        end_line = line_num;
        idx += 1;
    }

    (end_line, methods, fields)
}

pub fn parse_js_expr(raw: &str, line: usize) -> ExprNode {
    let trimmed = raw.trim().trim_end_matches(';');
    parse_expr_ast(trimmed, line, LexLang::JsLike)
}

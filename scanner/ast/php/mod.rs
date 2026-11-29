#![allow(dead_code)]

use crate::ast::lexer::{count_code_delimiters, parse_expr_ast, preprocess_lines, LexLang};
use crate::ast::types::{
    AssignmentNode, ClassNode, ExprNode, FileNode, FunctionNode, ImportNode, ReturnNode, StmtNode,
};
use regex::Regex;
use std::sync::OnceLock;

fn func_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:public|protected|private|static|\s)*function\s+(?P<name>[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)\s*\((?P<params>[^)]*)\)"#,
        )
        .unwrap()
    })
}

fn class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:final\s+|abstract\s+)?class\s+(?P<name>[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)(?:\s+extends\s+(?P<base>[a-zA-Z_\x7f-\xff0-9\\]+))?"#,
        )
        .unwrap()
    })
}

fn use_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*use\s+(?P<ns>[a-zA-Z0-9_\\]+)(?:\s+as\s+(?P<alias>[a-zA-Z0-9_]+))?;"#)
            .unwrap()
    })
}

fn require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:require|require_once|include|include_once)\s*\(?['"](?P<file>[^'"]+)['"]\)?;"#,
        )
        .unwrap()
    })
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?P<target>\$[a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*(?:->[a-zA-Z0-9_]+|\[[^\]]+\])?)\s*=\s*(?P<val>[^=][^;]*);$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*return(?:\s+(?P<val>[^;]+))?;$"#).unwrap())
}

pub fn parse_php(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "php".to_string(),
        ..Default::default()
    };

    let lines = preprocess_lines(content, LexLang::JsLike);
    let num_lines = lines.len();

    let mut current_class: Option<(ClassNode, i32)> = None;
    let mut brace_depth: i32 = 0;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("<?php")
            || trimmed.starts_with("?>")
        {
            continue;
        }

        if let Some(caps) = use_re().captures(trimmed) {
            let ns = caps.name("ns").map_or("", |s| s.as_str()).to_string();
            let alias = caps.name("alias").map(|s| s.as_str().to_string());
            file_node.imports.push(ImportNode {
                module: ns.clone(),
                symbols: vec![ns],
                alias,
                line: line_num,
            });
            continue;
        }

        if let Some(caps) = require_re().captures(trimmed) {
            let f = caps.name("file").map_or("", |s| s.as_str()).to_string();
            file_node.imports.push(ImportNode {
                module: f.clone(),
                symbols: vec![f],
                alias: None,
                line: line_num,
            });
            continue;
        }

        if let Some(caps) = class_re().captures(trimmed) {
            let name = caps.name("name").map_or("", |s| s.as_str()).to_string();
            let base = caps
                .name("base")
                .map(|b| vec![b.as_str().to_string()])
                .unwrap_or_default();
            current_class = Some((
                ClassNode {
                    name,
                    base_classes: base,
                    methods: Vec::new(),
                    fields: Vec::new(),
                    line: line_num,
                    end_line: line_num,
                },
                brace_depth,
            ));
        }

        if let Some(caps) = func_re().captures(trimmed) {
            let name = caps.name("name").map_or("", |s| s.as_str()).to_string();
            let mut params = Vec::new();
            if let Some(p) = caps.name("params") {
                for param in p.as_str().split(',') {
                    let cleaned = param.trim();
                    if !cleaned.is_empty() {
                        let param_name = cleaned
                            .split_whitespace()
                            .last()
                            .unwrap_or(cleaned)
                            .trim_start_matches('&')
                            .to_string();
                        params.push(param_name);
                    }
                }
            }

            let func = FunctionNode {
                name,
                params,
                body: Vec::new(),
                is_method: current_class.is_some(),
                line: line_num,
                end_line: line_num,
            };
            if let Some((ref mut cls, _)) = current_class {
                cls.methods.push(func.clone());
            }
            file_node.functions.push(func);
        } else if let Some(caps) = assign_re().captures(trimmed) {
            let target = caps.name("target").map_or("", |s| s.as_str()).trim();
            let val = caps.name("val").map_or("", |s| s.as_str()).trim();

            file_node
                .statements
                .push(StmtNode::Assignment(AssignmentNode {
                    target: ExprNode::Identifier {
                        name: target.to_string(),
                        line: line_num,
                    },
                    value: parse_expr_ast(val, line_num, LexLang::JsLike),
                    line: line_num,
                }));
        } else if let Some(caps) = return_re().captures(trimmed) {
            let val = caps.name("val").map(|s| s.as_str().trim());
            file_node.statements.push(StmtNode::Return(ReturnNode {
                value: val
                    .filter(|v| !v.is_empty())
                    .map(|v| parse_expr_ast(v, line_num, LexLang::JsLike)),
                line: line_num,
            }));
        } else if trimmed.contains('(') && trimmed.ends_with(");") {
            let clean = trimmed.trim_end_matches(';');
            file_node.statements.push(StmtNode::Call(parse_expr_ast(
                clean,
                line_num,
                LexLang::JsLike,
            )));
        }

        let (_, _, brace_delta) = count_code_delimiters(line, LexLang::JsLike);
        brace_depth += brace_delta;
        if brace_delta < 0 {
            if let Some((mut cls, start_depth)) = current_class.take() {
                if brace_depth <= start_depth {
                    cls.end_line = line_num;
                    file_node.classes.push(cls);
                } else {
                    current_class = Some((cls, start_depth));
                }
            }
        }
    }

    if let Some((mut cls, _)) = current_class {
        cls.end_line = num_lines;
        file_node.classes.push(cls);
    }

    file_node
}

#![allow(dead_code)]

use crate::ast::lexer::{parse_expr_ast, preprocess_lines, LexLang};
use crate::ast::types::{
    AssignmentNode, ClassNode, ExprNode, FileNode, FunctionNode, ImportNode, ReturnNode, StmtNode,
};
use regex::Regex;
use std::sync::OnceLock;

fn def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*def\s+(?P<name>[a-zA-Z_0-9.!?]+)(?:\s*\((?P<params>[^)]*)\)|\s+(?P<bare_params>[a-zA-Z0-9_, ]+))?"#,
        )
        .unwrap()
    })
}

fn class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*class\s+(?P<name>[a-zA-Z0-9_:]+)(?:\s*<\s*(?P<base>[a-zA-Z0-9_:]+))?"#)
            .unwrap()
    })
}

fn require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:require|require_relative|load)\s*\(?['"](?P<mod>[^'"]+)['"]\)?"#)
            .unwrap()
    })
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?P<target>[$@a-zA-Z_][a-zA-Z0-9_]*(?:\[[^\]]+\])?)\s*=\s*(?P<val>[^=].*)$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^\s*return(?:\s+(?P<val>.*))?$"#).unwrap())
}

pub fn parse_ruby(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "ruby".to_string(),
        ..Default::default()
    };

    let lines = preprocess_lines(content, LexLang::Ruby);
    let num_lines = lines.len();

    let mut current_class: Option<(ClassNode, usize)> = None;
    let mut block_depth = 0;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() {
            continue;
        }

        if let Some(caps) = require_re().captures(trimmed) {
            let m = caps.name("mod").map_or("", |s| s.as_str()).to_string();
            file_node.imports.push(ImportNode {
                module: m.clone(),
                symbols: vec![m],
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
            block_depth += 1;
            current_class = Some((
                ClassNode {
                    name,
                    base_classes: base,
                    methods: Vec::new(),
                    fields: Vec::new(),
                    line: line_num,
                    end_line: line_num,
                },
                block_depth,
            ));
            continue;
        }

        if let Some(caps) = def_re().captures(trimmed) {
            let name = caps.name("name").map_or("", |s| s.as_str()).to_string();
            let mut params = Vec::new();
            if let Some(p) = caps.name("params").or_else(|| caps.name("bare_params")) {
                for param in p.as_str().split(',') {
                    let cleaned = param.trim();
                    if !cleaned.is_empty() {
                        params.push(cleaned.to_string());
                    }
                }
            }
            block_depth += 1;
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
            continue;
        }

        if trimmed.starts_with("module ")
            || trimmed.starts_with("if ")
            || trimmed.starts_with("unless ")
            || trimmed.starts_with("case ")
            || trimmed.starts_with("while ")
            || trimmed.starts_with("until ")
            || trimmed.starts_with("for ")
            || trimmed.ends_with(" do")
            || trimmed == "do"
            || trimmed.starts_with("begin")
        {
            block_depth += 1;
        }

        if let Some(caps) = assign_re().captures(trimmed) {
            let target = caps.name("target").map_or("", |s| s.as_str()).trim();
            let val = caps.name("val").map_or("", |s| s.as_str()).trim();

            file_node
                .statements
                .push(StmtNode::Assignment(AssignmentNode {
                    target: ExprNode::Identifier {
                        name: target.to_string(),
                        line: line_num,
                    },
                    value: parse_expr_ast(val, line_num, LexLang::Ruby),
                    line: line_num,
                }));
        } else if let Some(caps) = return_re().captures(trimmed) {
            let val = caps.name("val").map(|s| s.as_str().trim());
            file_node.statements.push(StmtNode::Return(ReturnNode {
                value: val
                    .filter(|v| !v.is_empty())
                    .map(|v| parse_expr_ast(v, line_num, LexLang::Ruby)),
                line: line_num,
            }));
        }

        if trimmed == "end" || trimmed.starts_with("end ") {
            if let Some((mut cls, start_depth)) = current_class.take() {
                if block_depth == start_depth {
                    cls.end_line = line_num;
                    file_node.classes.push(cls);
                } else {
                    current_class = Some((cls, start_depth));
                }
            }
            block_depth = block_depth.saturating_sub(1);
        }
    }

    if let Some((mut cls, _)) = current_class {
        cls.end_line = num_lines;
        file_node.classes.push(cls);
    }

    file_node
}

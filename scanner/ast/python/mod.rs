#![allow(dead_code)]

use crate::ast::lexer::{count_code_delimiters, parse_expr_ast, preprocess_lines, LexLang};
use crate::ast::types::{
    AssignmentNode, ClassNode, ConditionNode, ExprNode, FileNode, FunctionNode, ImportNode,
    LoopNode, ReturnNode, StmtNode, TryCatchNode,
};
use regex::Regex;
use std::sync::OnceLock;

static DEF_RE: OnceLock<Regex> = OnceLock::new();
static CLASS_RE: OnceLock<Regex> = OnceLock::new();
static IMPORT_RE: OnceLock<Regex> = OnceLock::new();
static FROM_IMPORT_RE: OnceLock<Regex> = OnceLock::new();
static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
static RETURN_RE: OnceLock<Regex> = OnceLock::new();
static CALL_STMT_RE: OnceLock<Regex> = OnceLock::new();

fn def_re() -> &'static Regex {
    DEF_RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<indent>\s*)(?:async\s+)?def\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)"#,
        )
        .unwrap()
    })
}

fn class_re() -> &'static Regex {
    CLASS_RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<indent>\s*)class\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)(?:\((?P<bases>[^)]*)\))?\s*:"#,
        )
        .unwrap()
    })
}

fn import_re() -> &'static Regex {
    IMPORT_RE
        .get_or_init(|| Regex::new(r#"^(?P<indent>\s*)import\s+(?P<module>[^\n#;]+)"#).unwrap())
}

fn from_import_re() -> &'static Regex {
    FROM_IMPORT_RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<indent>\s*)from\s+(?P<module>[a-zA-Z0-9_.]+)\s+import\s+(?P<symbols>[^\n#;]+)"#,
        )
        .unwrap()
    })
}

fn assign_re() -> &'static Regex {
    ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<indent>\s*)(?P<target>[a-zA-Z0-9_.]+(?:\[[^\]]+\])?)\s*=\s*(?P<val>.+)$"#,
        )
        .unwrap()
    })
}

fn return_re() -> &'static Regex {
    RETURN_RE.get_or_init(|| Regex::new(r#"^(?P<indent>\s*)return(?:\s+(?P<val>.+))?$"#).unwrap())
}

fn call_stmt_re() -> &'static Regex {
    CALL_STMT_RE.get_or_init(|| {
        Regex::new(r#"^(?P<indent>\s*)(?P<callee>[a-zA-Z0-9_.]+)\s*\((?P<args>.*)\)\s*$"#).unwrap()
    })
}

fn accumulate_multiline(lines: &[&str], start_idx: usize) -> (usize, String) {
    let first = lines[start_idx].trim();
    if first.starts_with("class ")
        || first.starts_with("if ")
        || first.starts_with("for ")
        || first.starts_with("while ")
        || first.starts_with("with ")
        || first.starts_with("try:")
        || first.starts_with("except")
    {
        return (start_idx, lines[start_idx].to_string());
    }

    let mut merged = lines[start_idx].to_string();
    let (mut paren, mut bracket, mut brace) = count_code_delimiters(&merged, LexLang::Python);
    let mut curr = start_idx;

    while (paren > 0 || bracket > 0 || brace > 0) && curr + 1 < lines.len() {
        curr += 1;
        let next_line = lines[curr].trim();
        if next_line.is_empty() || next_line.starts_with('#') {
            continue;
        }
        merged.push(' ');
        merged.push_str(next_line);
        let (p, b, br) = count_code_delimiters(next_line, LexLang::Python);
        paren += p;
        bracket += b;
        brace += br;
    }

    (curr, merged)
}

pub fn parse_python(file_path: &str, content: &str) -> FileNode {
    let mut file_node = FileNode {
        file_path: file_path.to_string(),
        language: "python".to_string(),
        ..Default::default()
    };

    let clean_lines = preprocess_lines(content, LexLang::Python);
    let lines: Vec<&str> = clean_lines.iter().map(|s| s.as_str()).collect();
    let num_lines = lines.len();

    let mut idx = 0;
    while idx < num_lines {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() || trimmed.starts_with('@') {
            idx += 1;
            continue;
        }

        // Imports
        if let Some(caps) = from_import_re().captures(line) {
            let module = caps.name("module").map_or("", |m| m.as_str()).to_string();
            let raw_syms = caps.name("symbols").map_or("", |m| m.as_str());
            let symbols = raw_syms
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            file_node.imports.push(ImportNode {
                module,
                symbols,
                alias: None,
                line: line_num,
            });
            idx += 1;
            continue;
        }

        if let Some(caps) = import_re().captures(line) {
            let module = caps.name("module").map_or("", |m| m.as_str()).to_string();
            file_node.imports.push(ImportNode {
                module: module.clone(),
                symbols: vec![module],
                alias: None,
                line: line_num,
            });
            idx += 1;
            continue;
        }

        // Class
        if let Some(caps) = class_re().captures(line) {
            let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
            let bases_raw = caps.name("bases").map_or("", |m| m.as_str());
            let base_classes = bases_raw
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let indent_len = caps.name("indent").map_or(0, |m| m.as_str().len());
            let (next_idx, methods, fields) =
                parse_class_body(&lines, idx + 1, indent_len, line_num);

            file_node.classes.push(ClassNode {
                name,
                base_classes,
                methods,
                fields,
                line: line_num,
                end_line: next_idx,
            });
            idx = next_idx;
            continue;
        }

        // Function (supports single-line & multi-line signatures)
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            let (sig_end, sig_line) = accumulate_multiline(&lines, idx);
            if let Some(caps) = def_re().captures(&sig_line) {
                let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
                let raw_params = caps.name("params").map_or("", |m| m.as_str());
                let params = parse_params(raw_params);
                let indent_len = line.len() - line.trim_start().len();

                let (next_idx, body) = parse_body(&lines, sig_end + 1, indent_len, line_num);

                file_node.functions.push(FunctionNode {
                    name,
                    params,
                    body,
                    is_method: false,
                    line: line_num,
                    end_line: next_idx,
                });
                idx = next_idx;
                continue;
            }
        }

        // Top-level statements
        let (merged_idx, merged_line) = accumulate_multiline(&lines, idx);
        let effective_line = if merged_idx > idx {
            merged_line.as_str()
        } else {
            line
        };
        let effective_trimmed = effective_line.trim();

        if let Some(caps) = assign_re().captures(effective_line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            let target = parse_expr(target_str, line_num);
            let value = parse_expr(val_str, line_num);
            file_node
                .statements
                .push(StmtNode::Assignment(AssignmentNode {
                    target,
                    value,
                    line: line_num,
                }));
        } else if let Some(caps) = return_re().captures(effective_line) {
            let val_opt = caps.name("val").map(|m| parse_expr(m.as_str(), line_num));
            file_node.statements.push(StmtNode::Return(ReturnNode {
                value: val_opt,
                line: line_num,
            }));
        } else if call_stmt_re().is_match(effective_line)
            || (effective_trimmed.contains('(') && effective_trimmed.ends_with(')'))
        {
            let expr = parse_expr(effective_trimmed, line_num);
            file_node.statements.push(StmtNode::Call(expr));
        }

        idx = merged_idx + 1;
    }

    file_node
}

fn parse_params(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|p| {
            let trimmed = p.trim();
            let without_type = trimmed.split(':').next().unwrap_or(trimmed);
            let name = without_type.split('=').next().unwrap_or(without_type);
            name.trim().to_string()
        })
        .filter(|p| !p.is_empty() && p != "self" && p != "cls")
        .collect()
}

fn parse_body(
    lines: &[&str],
    start_idx: usize,
    parent_indent: usize,
    _func_line: usize,
) -> (usize, Vec<StmtNode>) {
    let mut body = Vec::new();
    let mut idx = start_idx;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() || trimmed == "\"\"\"\"\"\"" || trimmed == "''''''" {
            idx += 1;
            continue;
        }

        let current_indent = line.len() - line.trim_start().len();
        if current_indent <= parent_indent {
            break;
        }

        // Control flow: if / else
        if trimmed.starts_with("if ") && trimmed.ends_with(':') {
            let test_str = trimmed[3..trimmed.len() - 1].trim();
            let test = parse_expr(test_str, line_num);
            let (next_idx, then_body) = parse_body(lines, idx + 1, current_indent, line_num);
            let mut else_body = Vec::new();
            idx = next_idx;

            if idx < lines.len() {
                let next_line = lines[idx];
                let next_trimmed = next_line.trim();
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent == current_indent
                    && (next_trimmed == "else:" || next_trimmed.starts_with("else :"))
                {
                    let (else_end, parsed_else) =
                        parse_body(lines, idx + 1, current_indent, idx + 1);
                    else_body = parsed_else;
                    idx = else_end;
                }
            }

            body.push(StmtNode::Condition(ConditionNode {
                test,
                then_body,
                else_body,
                line: line_num,
            }));
            continue;
        }

        // Control flow: for / while loops
        if (trimmed.starts_with("for ") || trimmed.starts_with("while ")) && trimmed.ends_with(':')
        {
            let cond = if trimmed.starts_with("while ") {
                Some(parse_expr(trimmed[6..trimmed.len() - 1].trim(), line_num))
            } else {
                Some(parse_expr(trimmed[4..trimmed.len() - 1].trim(), line_num))
            };
            let (next_idx, loop_body) = parse_body(lines, idx + 1, current_indent, line_num);
            body.push(StmtNode::Loop(LoopNode {
                condition: cond,
                body: loop_body,
                line: line_num,
            }));
            idx = next_idx;
            continue;
        }

        // Control flow: try / except / finally
        if trimmed == "try:" || trimmed.starts_with("try :") {
            let (try_end, try_body) = parse_body(lines, idx + 1, current_indent, line_num);
            idx = try_end;
            let mut catch_body = Vec::new();
            let mut finally_body = Vec::new();

            while idx < lines.len() {
                let next_line = lines[idx];
                let next_trimmed = next_line.trim();
                let next_indent = next_line.len() - next_line.trim_start().len();
                if next_indent != current_indent {
                    break;
                }
                if next_trimmed.starts_with("except") && next_trimmed.ends_with(':') {
                    let (catch_end, parsed_catch) =
                        parse_body(lines, idx + 1, current_indent, idx + 1);
                    catch_body.extend(parsed_catch);
                    idx = catch_end;
                } else if next_trimmed == "finally:" || next_trimmed.starts_with("finally :") {
                    let (finally_end, parsed_finally) =
                        parse_body(lines, idx + 1, current_indent, idx + 1);
                    finally_body = parsed_finally;
                    idx = finally_end;
                } else {
                    break;
                }
            }

            body.push(StmtNode::TryCatch(TryCatchNode {
                try_body,
                catch_body,
                finally_body,
                line: line_num,
            }));
            continue;
        }

        // Control flow: with statement
        if trimmed.starts_with("with ") && trimmed.ends_with(':') {
            let with_header = trimmed[5..trimmed.len() - 1].trim();
            let expr_str = if let Some(as_idx) = with_header.find(" as ") {
                with_header[..as_idx].trim()
            } else {
                with_header
            };
            body.push(StmtNode::Call(parse_expr(expr_str, line_num)));
            let (with_end, with_body) = parse_body(lines, idx + 1, current_indent, line_num);
            body.extend(with_body);
            idx = with_end;
            continue;
        }

        let (merged_idx, merged_line) = accumulate_multiline(lines, idx);
        let effective_line = if merged_idx > idx {
            merged_line.as_str()
        } else {
            line
        };
        let effective_trimmed = effective_line.trim();

        if let Some(caps) = assign_re().captures(effective_line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            body.push(StmtNode::Assignment(AssignmentNode {
                target: parse_expr(target_str, line_num),
                value: parse_expr(val_str, line_num),
                line: line_num,
            }));
        } else if let Some(caps) = return_re().captures(effective_line) {
            let val_opt = caps.name("val").map(|m| parse_expr(m.as_str(), line_num));
            body.push(StmtNode::Return(ReturnNode {
                value: val_opt,
                line: line_num,
            }));
        } else if effective_trimmed.contains('(') && effective_trimmed.ends_with(')') {
            body.push(StmtNode::Call(parse_expr(effective_trimmed, line_num)));
        } else {
            body.push(StmtNode::Expression(parse_expr(
                effective_trimmed,
                line_num,
            )));
        }

        idx = merged_idx + 1;
    }

    (idx, body)
}

fn parse_class_body(
    lines: &[&str],
    start_idx: usize,
    class_indent: usize,
    _class_line: usize,
) -> (usize, Vec<FunctionNode>, Vec<AssignmentNode>) {
    let mut methods = Vec::new();
    let mut fields = Vec::new();
    let mut idx = start_idx;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        let line_num = idx + 1;

        if trimmed.is_empty() || trimmed.starts_with('@') {
            idx += 1;
            continue;
        }

        let current_indent = line.len() - line.trim_start().len();
        if current_indent <= class_indent {
            break;
        }

        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
            let (sig_end, sig_line) = accumulate_multiline(lines, idx);
            if let Some(caps) = def_re().captures(&sig_line) {
                let name = caps.name("name").map_or("", |m| m.as_str()).to_string();
                let raw_params = caps.name("params").map_or("", |m| m.as_str());
                let params = parse_params(raw_params);
                let indent_len = line.len() - line.trim_start().len();

                let (next_idx, body) = parse_body(lines, sig_end + 1, indent_len, line_num);

                methods.push(FunctionNode {
                    name,
                    params,
                    body,
                    is_method: true,
                    line: line_num,
                    end_line: next_idx,
                });
                idx = next_idx;
                continue;
            }
        } else if let Some(caps) = assign_re().captures(line) {
            let target_str = caps.name("target").map_or("", |m| m.as_str());
            let val_str = caps.name("val").map_or("", |m| m.as_str());
            fields.push(AssignmentNode {
                target: parse_expr(target_str, line_num),
                value: parse_expr(val_str, line_num),
                line: line_num,
            });
        }

        idx += 1;
    }

    (idx, methods, fields)
}

pub fn parse_expr(raw: &str, line: usize) -> ExprNode {
    parse_expr_ast(raw, line, LexLang::Python)
}

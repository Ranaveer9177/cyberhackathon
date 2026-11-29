use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

static PY_FUNC_RE: OnceLock<Regex> = OnceLock::new();
static C_FUNC_RE: OnceLock<Regex> = OnceLock::new();
static SOURCE_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
static ASSIGN_RE: OnceLock<Regex> = OnceLock::new();

#[derive(Debug, Clone)]
pub(crate) struct FunctionScope {
    pub(crate) name: String,
    pub(crate) params: Vec<String>,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct TaintInfo {
    pub(crate) source_expr: String,
    pub(crate) source_line: usize,
    pub(crate) data_flow: Vec<String>,
    pub(crate) sanitized_cmd: bool,
    pub(crate) sanitized_sql: bool,
}

pub(crate) struct TaintContext {
    pub(crate) function_scopes: Vec<FunctionScope>,
    pub(crate) tainted_table: HashMap<(String, usize), TaintInfo>,
    pub(crate) constant_var_table: HashMap<(String, usize), String>,
}

pub(crate) fn contains_var(line: &str, var: &str) -> bool {
    let mut search_from = 0;
    while let Some(pos) = line[search_from..].find(var) {
        let abs_pos = search_from + pos;
        let before_ok = abs_pos == 0
            || (!line.as_bytes()[abs_pos - 1].is_ascii_alphanumeric()
                && line.as_bytes()[abs_pos - 1] != b'_');
        let end_pos = abs_pos + var.len();
        let after_ok = end_pos == line.len()
            || (!line.as_bytes()[end_pos].is_ascii_alphanumeric()
                && line.as_bytes()[end_pos] != b'_');
        if before_ok && after_ok {
            return true;
        }
        search_from = abs_pos + 1;
    }
    false
}

struct CallSiteOccurrence {
    line_num: usize,
    scope_index: usize,
    scope_start: usize,
    args: Vec<String>,
}

pub(crate) fn build_taint_context(ext: &str, lines: &[&str]) -> TaintContext {
    // 1. Function Scope Extraction
    let mut function_scopes: Vec<FunctionScope> = Vec::new();

    let py_func_re = PY_FUNC_RE.get_or_init(|| {
        Regex::new(
            r#"^(?P<indent>\s*)def\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)\s*:"#,
        )
        .unwrap()
    });
    let c_func_re = C_FUNC_RE.get_or_init(|| {
        Regex::new(r#"(?:func(?:\s*\([^)]*\))?|function|\bdef)\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)"#).unwrap()
    });

    if ext == "py" {
        for (i, line) in lines.iter().enumerate() {
            if let Some(caps) = py_func_re.captures(line) {
                let name = caps["name"].to_string();
                let raw_params = &caps["params"];
                let params: Vec<String> = raw_params
                    .split(',')
                    .map(|p| {
                        p.split(':')
                            .next()
                            .unwrap_or(p)
                            .split('=')
                            .next()
                            .unwrap_or(p)
                            .trim()
                            .to_string()
                    })
                    .filter(|p| !p.is_empty() && p != "self" && p != "cls")
                    .collect();

                let indent_len = caps["indent"].len();
                let start_line = i + 1;
                let mut end_line = lines.len();

                for (j, next_line) in lines.iter().enumerate().skip(i + 1) {
                    let trimmed = next_line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let line_indent = next_line.len() - next_line.trim_start().len();
                    if line_indent <= indent_len {
                        end_line = j;
                        break;
                    }
                }

                function_scopes.push(FunctionScope {
                    name,
                    params,
                    start_line,
                    end_line,
                });
            }
        }
    } else {
        for (i, line) in lines.iter().enumerate() {
            if let Some(caps) = c_func_re.captures(line) {
                let name = caps["name"].to_string();
                let raw_params = &caps["params"];
                let params: Vec<String> = raw_params
                    .split(',')
                    .map(|p| {
                        let parts: Vec<&str> = p.split_whitespace().collect();
                        if parts.len() >= 2 && ext == "go" {
                            parts[0].to_string()
                        } else if let Some(first) = parts.first() {
                            first.split(':').next().unwrap_or(first).to_string()
                        } else {
                            String::new()
                        }
                    })
                    .filter(|p| !p.is_empty())
                    .collect();

                let start_line = i + 1;
                let mut brace_depth = 0;
                let mut started = false;
                let mut end_line = lines.len();

                for (j, next_line) in lines.iter().enumerate().skip(i) {
                    for ch in next_line.chars() {
                        if ch == '{' {
                            brace_depth += 1;
                            started = true;
                        } else if ch == '}' {
                            brace_depth -= 1;
                            if started && brace_depth <= 0 {
                                end_line = j + 1;
                                break;
                            }
                        }
                    }
                    if started && brace_depth <= 0 {
                        break;
                    }
                }

                function_scopes.push(FunctionScope {
                    name,
                    params,
                    start_line,
                    end_line,
                });
            }
        }
    }

    // 2. Data-Flow & Taint Tracking Analysis
    let source_assign_re = SOURCE_ASSIGN_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^|[\s;])(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*[:=]\s*(?P<expr>(?:(?:int|float|str|shlex\.quote)\s*\(\s*)?(?:request\.(?:args|form|values|json|get_json|data|files)|req\.(?:query|body|params)|r\.(?:URL\.Query|FormValue))[^;\n]*)"#,
        ).unwrap()
    });
    let assign_re = ASSIGN_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[\s;])(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*[:=]\s*(?P<rhs>[^;\n]+)"#)
            .unwrap()
    });

    let mut tainted_table: HashMap<(String, usize), TaintInfo> = HashMap::new();
    let mut constant_var_table: HashMap<(String, usize), String> = HashMap::new();

    let scope_for_line = |line_num: usize| -> usize {
        for scope in &function_scopes {
            if line_num >= scope.start_line && line_num <= scope.end_line {
                return scope.start_line;
            }
        }
        0
    };

    // First pass: identify sources of untrusted input and constant variable declarations
    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            continue;
        }

        if let Some(caps) = source_assign_re.captures(line) {
            if let Some(var_match) = caps.name("var") {
                let var_name = var_match.as_str().to_string();
                let expr = caps["expr"].trim().to_string();
                let scope_start = scope_for_line(line_num);

                let is_sql_sanitized = expr.starts_with("int(")
                    || expr.starts_with("float(")
                    || expr.starts_with("strconv.Atoi");

                let is_cmd_sanitized = expr.starts_with("shlex.quote(")
                    || expr.starts_with("escapeshellarg(")
                    || expr.starts_with("escapeshellcmd(");

                tainted_table.insert(
                    (var_name.clone(), scope_start),
                    TaintInfo {
                        source_expr: expr.clone(),
                        source_line: line_num,
                        data_flow: vec![format!(
                            "Line {}: {} = {} [SOURCE: Untrusted user input]",
                            line_num, var_name, expr
                        )],
                        sanitized_cmd: is_cmd_sanitized,
                        sanitized_sql: is_sql_sanitized,
                    },
                );
            }
        } else if let Some(caps) = assign_re.captures(line) {
            let var_name = caps["var"].to_string();
            let rhs = caps["rhs"].trim();
            let scope_start = scope_for_line(line_num);

            let is_str_literal = (rhs.starts_with('"')
                && rhs.ends_with('"')
                && !rhs.contains("%s")
                && !rhs.contains("{}"))
                || (rhs.starts_with('\'')
                    && rhs.ends_with('\'')
                    && !rhs.contains("%s")
                    && !rhs.contains("{}"))
                || (rhs.starts_with("b\"") && rhs.ends_with('"'))
                || (rhs.starts_with("b'") && rhs.ends_with('\''))
                || rhs.parse::<i64>().is_ok();
            let is_const_list = rhs.starts_with('[')
                && rhs.ends_with(']')
                && !rhs.contains("request.")
                && !rhs.contains("req.")
                && !rhs.contains("input")
                && !rhs.contains("user_")
                && !rhs.contains("host");
            let is_concat_const = rhs.contains('+')
                && rhs.split('+').all(|part| {
                    let p = part.trim();
                    (p.starts_with('"') && p.ends_with('"'))
                        || (p.starts_with('\'') && p.ends_with('\''))
                        || p.parse::<i64>().is_ok()
                        || constant_var_table.keys().any(|(c, _)| c == p)
                });

            if is_str_literal || is_const_list || is_concat_const {
                constant_var_table.insert((var_name.clone(), scope_start), rhs.to_string());
                constant_var_table.insert((var_name, 0), rhs.to_string());
            }
        }
    }

    // Pre-index call sites once per file to avoid repeated O(L * F * P) regex compilations
    let mut call_sites: Vec<CallSiteOccurrence> = Vec::new();
    let compiled_call_patterns: Vec<Option<Regex>> = function_scopes
        .iter()
        .map(|scope| {
            let call_pattern = format!(r#"{}\s*\((?P<args>[^)]*)\)"#, regex::escape(&scope.name));
            Regex::new(&call_pattern).ok()
        })
        .collect();

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || !line.contains('(')
        {
            continue;
        }

        let scope_start = scope_for_line(line_num);

        for (scope_idx, scope) in function_scopes.iter().enumerate() {
            if !line.contains(&scope.name) {
                continue;
            }

            if let Some(ref call_re) = compiled_call_patterns[scope_idx] {
                if let Some(caps) = call_re.captures(line) {
                    let raw_args = caps["args"].to_string();
                    let args: Vec<String> = raw_args
                        .split(',')
                        .map(|a| a.split('=').next_back().unwrap_or(a).trim().to_string())
                        .collect();

                    call_sites.push(CallSiteOccurrence {
                        line_num,
                        scope_index: scope_idx,
                        scope_start,
                        args,
                    });
                }
            }
        }
    }

    // Second pass: iteratively track assignments, sanitizers, and call-site propagation until stable
    for _ in 0..3 {
        let prev_size = tainted_table.len();
        if tainted_table.is_empty() {
            break;
        }

        for (line_idx, line) in lines.iter().enumerate() {
            let line_num = line_idx + 1;
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
                continue;
            }

            let scope_start = scope_for_line(line_num);

            if let Some(caps) = assign_re.captures(line) {
                let lhs = caps["var"].to_string();
                let rhs = caps["rhs"].to_string();

                let mut matched_taint: Option<TaintInfo> = None;
                for ((t_var, t_scope), info) in &tainted_table {
                    if (*t_scope == scope_start || *t_scope == 0)
                        && contains_var(&rhs, t_var)
                        && lhs != *t_var
                    {
                        matched_taint = Some(info.clone());
                        break;
                    }
                }

                if let Some(mut info) = matched_taint {
                    if rhs.contains("shlex.quote")
                        || rhs.contains("escapeshellarg")
                        || rhs.contains("escapeshellcmd")
                    {
                        info.sanitized_cmd = true;
                        info.data_flow.push(format!(
                            "Line {}: {} = {} [SANITIZER: Command escaping via shlex.quote]",
                            line_num,
                            lhs,
                            rhs.trim()
                        ));
                    } else if rhs.contains("int(")
                        || rhs.contains("float(")
                        || rhs.contains("strconv.Atoi")
                    {
                        info.sanitized_sql = true;
                        info.data_flow.push(format!(
                            "Line {}: {} = {} [SANITIZER: Type cast to integer/float]",
                            line_num,
                            lhs,
                            rhs.trim()
                        ));
                    } else {
                        info.data_flow.push(format!(
                            "Line {}: {} = {} [DATAFLOW: Variable derivation]",
                            line_num,
                            lhs,
                            rhs.trim()
                        ));
                    }

                    tainted_table.insert((lhs, scope_start), info);
                }
            }
        }

        for call_site in &call_sites {
            let scope = &function_scopes[call_site.scope_index];
            for (arg_idx, arg_cleaned) in call_site.args.iter().enumerate() {
                for ((t_var, t_scope), info) in tainted_table.clone() {
                    if (t_scope == call_site.scope_start || t_scope == 0) && arg_cleaned == &t_var {
                        if let Some(param_name) = scope.params.get(arg_idx) {
                            let mut param_info = info.clone();
                            param_info.data_flow.push(format!(
                                "Line {}: Call to '{}(...)' passes tainted argument '{}' to parameter '{}'",
                                call_site.line_num, scope.name, t_var, param_name
                            ));
                            tainted_table
                                .insert((param_name.clone(), scope.start_line), param_info);
                        }
                    }
                }
            }
        }

        if tainted_table.len() == prev_size {
            break;
        }
    }

    TaintContext {
        function_scopes,
        tainted_table,
        constant_var_table,
    }
}

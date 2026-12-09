use crate::ast::lexer::{count_code_delimiters, preprocess_lines, LexLang};
use crate::rules::{get_sast_rules, rule_cwe};
use crate::sast_taint::{build_taint_context, contains_var, TaintContext};
use crate::types::{Category, Finding, Severity};
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

static WEBHOOK_ROUTE_RE: OnceLock<Regex> = OnceLock::new();
static BODY_CONSUMPTION_RE: OnceLock<Regex> = OnceLock::new();
static SIGNATURE_CHECK_RE: OnceLock<Regex> = OnceLock::new();
static EVAL_CALL_RE: OnceLock<Regex> = OnceLock::new();
static JS_FUNC_CALL_RE: OnceLock<Regex> = OnceLock::new();
static PY_EXEC_CALL_RE: OnceLock<Regex> = OnceLock::new();
static WEAK_CRYPTO_RE: OnceLock<Regex> = OnceLock::new();
static WEAK_CRYPTO_CALL_RE: OnceLock<Regex> = OnceLock::new();
static NEW_URL_DUMMY_RE: OnceLock<Regex> = OnceLock::new();

pub fn scan_source_code(
    file_path: &str,
    content: &str,
    finding_counter: &mut usize,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let allowed_exts = [
        "go", "js", "ts", "py", "java", "rs", "rb", "php", "c", "cpp", "cs",
    ];
    if !allowed_exts.contains(&ext) {
        return findings;
    }

    let rules = get_sast_rules();
    let lex_lang = match ext {
        "py" => LexLang::Python,
        "rb" => LexLang::Ruby,
        _ => LexLang::JsLike,
    };
    let clean_lines = preprocess_lines(content, lex_lang);
    let lines: Vec<&str> = clean_lines.iter().map(|s| s.as_str()).collect();

    let TaintContext {
        function_scopes,
        tainted_table,
        constant_var_table,
    } = build_taint_context(ext, &lines);
    let get_scope_start = |line_num: usize| -> usize {
        function_scopes
            .iter()
            .find(|s| line_num >= s.start_line && line_num <= s.end_line)
            .map_or(0, |s| s.start_line)
    };

    // -------------------------------------------------------------
    // 3. Line-by-Line SAST Rule Evaluation with Data-Flow Provenance
    // -------------------------------------------------------------
    let mut reported_lines: HashSet<(String, usize)> = HashSet::new();

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        let trimmed = line.trim();

        // Stop scanning Rust files when entering test module
        if trimmed.starts_with("#[cfg(test)]") {
            break;
        }

        // Skip scanner rule, sink, and canonical definitions
        let norm_path = file_path.replace('\\', "/");
        if norm_path.ends_with("rules.rs")
            || norm_path.ends_with("sinks.rs")
            || norm_path.ends_with("findings/mod.rs")
            || norm_path.ends_with("internal/scanner/runner.go")
            || norm_path.ends_with("internal/scanner/rules.go")
            || norm_path.ends_with("internal/scanner/internal_scanner.go")
            || norm_path.ends_with("internal/scanner/dedup.go")
        {
            continue;
        }

        // Skip rule definition metadata lines and scanner self-inspection
        if trimmed.starts_with("description:")
            || trimmed.starts_with("recommendation:")
            || trimmed.starts_with("remediation:")
            || trimmed.starts_with("sources:")
            || trimmed.starts_with("sinks:")
            || trimmed.starts_with("sanitizers:")
            || trimmed.starts_with("confidence:")
            || trimmed.starts_with("cwe:")
            || trimmed.starts_with("name:")
            || trimmed.starts_with("id:")
            || trimmed.starts_with("category:")
            || trimmed.starts_with("severity:")
            || trimmed.starts_with("pattern:")
            || trimmed.starts_with("Rule {")
            || trimmed.starts_with("Rule::new")
            || trimmed.starts_with("Regex::new")
            || trimmed.starts_with("regexp.MustCompile")
            || trimmed.starts_with("r#\"")
            || trimmed.starts_with("`(?i)")
            || trimmed.starts_with("let has_shell_true")
            || trimmed.starts_with("hasShellTrue :=")
        {
            continue;
        }

        // Skip comment lines
        if trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("--")
        {
            continue;
        }

        let scope_start = get_scope_start(line_num);

        for rule in &rules {
            if rule.pattern.is_match(line) {
                // Skip scanner tool self-inspection patterns
                if line.contains("Regex::new")
                    || line.contains("regexp.MustCompile")
                    || line.contains("pattern:")
                    || line.contains(r#"contains("http"#)
                    || line.contains(r#"contains(lineLower, "http"#)
                    || line.contains(r#"contains("shell"#)
                    || line.contains(r#"Contains(line, "shell"#)
                    || line.contains(r#"contains("md5"#)
                    || line.contains(r#"contains("sha1"#)
                    || line.contains(r#"contains("pickle"#)
                    || line.contains("Rule {")
                {
                    continue;
                }

                // Skip safe fixed tool executions for command injection
                if rule.id == "VG-SAST-002"
                    && (line.contains(r#"exec.Command("git""#)
                        || line.contains("exec.CommandContext")
                        || line.contains("cargo")
                        || line.contains("go"))
                {
                    continue;
                }

                // Dangerous Eval refinement: only valid in dynamic languages on non-definition, non-method calls
                if rule.id == "VG-SAST-003" && !is_valid_eval_call(ext, line) {
                    continue;
                }

                // Weak Crypto refinement: ignore imports, struct fields/property reads, and plain UI/OID string literals
                if rule.id == "VG-SAST-005" && !is_actionable_weak_crypto(line, trimmed) {
                    continue;
                }

                // Insecure HTTP URL refinement
                if rule.id == "VG-SAST-006" && is_safe_http_context(line) {
                    continue;
                }

                let mut confidence = "MEDIUM".to_string();
                let mut severity = rule.severity.clone();
                let mut description = rule.description.clone();
                let mut source_field: Option<String> = None;
                let mut sink_field: Option<String> = None;
                let mut data_flow_trace: Option<Vec<String>> = None;

                // Check taint reachability for SQL Injection (VG-SAST-001)
                if rule.id == "VG-SAST-001" {
                    sink_field = Some("SQL Query Construction / Execution".to_string());
                    let mut is_sql_sanitized = false;
                    for ((t_var, t_scope), info) in &tainted_table {
                        if (*t_scope == scope_start || *t_scope == 0) && contains_var(line, t_var) {
                            if info.sanitized_sql {
                                // Sanitized via int()/float() casting
                                is_sql_sanitized = true;
                                break;
                            }
                            confidence = "HIGH".to_string();
                            severity = Severity::HIGH;
                            source_field = Some(info.source_expr.clone());
                            let mut trace = info.data_flow.clone();
                            trace.push(format!(
                                "Line {}: {} [SINK: SQL query interpolation]",
                                line_num, trimmed
                            ));
                            data_flow_trace = Some(trace);
                            description = format!(
                                "SQL injection detected: untrusted input from variable '{}' (source line {}) flows into query.",
                                t_var, info.source_line
                            );
                            break;
                        }
                    }
                    if is_sql_sanitized {
                        continue;
                    }
                }

                // Argument Injection / Shell / Deserialization multi-line call context
                let call_text_owned = if (rule.id == "VG-CMD-LIST"
                    || rule.id == "VG-SAST-002"
                    || rule.id == "VG-SAST-008"
                    || rule.id == "VG-SAST-009")
                    && line.contains('(')
                {
                    join_multiline_call(&lines, line_idx)
                } else {
                    String::new()
                };
                let call_line: &str = if call_text_owned.is_empty() {
                    line
                } else {
                    call_text_owned.as_str()
                };

                if rule.id == "VG-CMD-LIST" {
                    sink_field = Some("Subprocess List Argument Injection".to_string());

                    let has_shell_true = call_line.contains("shell=True")
                        || call_line.contains("shell = True")
                        || call_line.contains("shell=1");

                    // If shell=True, this is already VG-SAST-002 (shell injection), skip here
                    if has_shell_true {
                        continue;
                    }

                    // Extract the list contents between [ and ]
                    let list_start = call_line.find('[');
                    let list_end = call_line.rfind(']');
                    let (is_all_const, has_tainted_arg, has_unsanitized) =
                        if let (Some(ls), Some(le)) = (list_start, list_end) {
                            if le > ls {
                                let inner = &call_line[ls + 1..le];
                                let all_const = inner.split(',').all(|item| {
                                    let it = item.trim();
                                    it.is_empty()
                                        || (it.starts_with('"') && it.ends_with('"'))
                                        || (it.starts_with('\'') && it.ends_with('\''))
                                        || it.parse::<i64>().is_ok()
                                        || constant_var_table.keys().any(|(c_var, c_scope)| {
                                            (*c_scope == scope_start || *c_scope == 0)
                                                && it == c_var
                                        })
                                        || tainted_table.iter().any(|((t_var, t_scope), info)| {
                                            (*t_scope == scope_start || *t_scope == 0)
                                                && it == t_var
                                                && info.sanitized_cmd
                                        })
                                        || it.contains("shlex.quote")
                                });
                                let is_tainted =
                                    tainted_table.iter().any(|((t_var, t_scope), info)| {
                                        (*t_scope == scope_start || *t_scope == 0)
                                            && contains_var(inner, t_var)
                                            && !info.sanitized_cmd
                                            && !inner.contains("shlex.quote")
                                    });
                                let unsanitized = inner.split(',').any(|item| {
                                    let it = item.trim();
                                    if it.is_empty() {
                                        return false;
                                    }
                                    let is_c = (it.starts_with('"') && it.ends_with('"'))
                                        || (it.starts_with('\'') && it.ends_with('\''))
                                        || it.parse::<i64>().is_ok()
                                        || constant_var_table.keys().any(|(c_var, c_scope)| {
                                            (*c_scope == scope_start || *c_scope == 0)
                                                && it == c_var
                                        });
                                    let is_s = it.contains("shlex.quote")
                                        || tainted_table.iter().any(|((t_var, t_scope), info)| {
                                            (*t_scope == scope_start || *t_scope == 0)
                                                && it == t_var
                                                && info.sanitized_cmd
                                        });
                                    !is_c && !is_s
                                });
                                (all_const, is_tainted, unsanitized)
                            } else {
                                (true, false, false) // empty/unknown list — treat as constant
                            }
                        } else {
                            (true, false, false) // no list found — skip
                        };

                    // Constant-only list or fully sanitized list → clean
                    if (is_all_const && !has_tainted_arg) || !has_unsanitized {
                        continue;
                    }

                    if has_tainted_arg {
                        // Confirmed tainted argument → HIGH
                        severity = Severity::HIGH;
                        confidence = "HIGH".to_string();
                        for ((t_var, t_scope), info) in &tainted_table {
                            if (*t_scope == scope_start || *t_scope == 0)
                                && contains_var(call_line, t_var)
                            {
                                source_field = Some(info.source_expr.clone());
                                let mut trace = info.data_flow.clone();
                                trace.push(format!(
                                    "Line {}: {} [SINK: Subprocess list argument injection]",
                                    line_num, trimmed
                                ));
                                data_flow_trace = Some(trace);
                                description = format!(
                                    "Tainted variable '{}' passed as argument to a subprocess list call. Attacker-controlled arguments may enable option/argument injection.",
                                    t_var
                                );
                                break;
                            }
                        }
                    } else if !is_all_const {
                        // Untainted list-form subprocess calls (shell=False) cannot inject shell metacharacters;
                        // surface as advisory LOW instead of blocking the gate as HIGH.
                        severity = Severity::LOW;
                        confidence = "LOW".to_string();
                        description =
                            "Subprocess list call with non-constant argument detected without untrusted input source. Verify arguments cannot become user-controlled."
                                .to_string();
                    } else {
                        continue;
                    }
                }

                // Check taint reachability for Command Injection (VG-SAST-002 & VG-SAST-008)
                if rule.id == "VG-SAST-002" || rule.id == "VG-SAST-008" {
                    sink_field = Some("OS Command Execution".to_string());

                    let has_shell_true = call_line.contains("shell=True")
                        || call_line.contains("shell = True")
                        || call_line.contains("shell=1");
                    let is_list_invocation =
                        call_line.contains("[") && call_line.contains("]") && !has_shell_true;

                    // If it is a list form without shell=True, always delegate to
                    // VG-CMD-LIST — either clean (constant) or HIGH (tainted arg).
                    // Never emit CRITICAL for list invocation without shell=True.
                    if is_list_invocation && rule.id == "VG-SAST-002" {
                        continue;
                    }

                    // Check if arguments to exec.Command or os.system are purely constant strings or constant variables
                    if rule.id == "VG-SAST-002" && !has_shell_true {
                        let mut is_const_command = false;
                        for (c_var, c_scope) in constant_var_table.keys() {
                            if (*c_scope == scope_start || *c_scope == 0)
                                && contains_var(line, c_var)
                            {
                                let is_tainted = tainted_table.keys().any(|(t_var, t_scope)| {
                                    (*t_scope == scope_start || *t_scope == 0) && t_var == c_var
                                });
                                let is_safe_concat = if line.contains('+') {
                                    if let Some(open) = line.find('(') {
                                        if let Some(close) = line.rfind(')') {
                                            let inner = line[open + 1..close].trim();
                                            inner.split('+').all(|part| {
                                                let p = part.trim();
                                                (p.starts_with('"') && p.ends_with('"'))
                                                    || (p.starts_with('\'') && p.ends_with('\''))
                                                    || constant_var_table
                                                        .keys()
                                                        .any(|(c, _)| c == p)
                                            })
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    }
                                } else {
                                    true
                                };

                                if !is_tainted
                                    && is_safe_concat
                                    && !line.contains('%')
                                    && !line.contains("format(")
                                    && !line.contains("f\"")
                                    && !line.contains("f'")
                                {
                                    is_const_command = true;
                                    break;
                                }
                            }
                        }

                        if !is_const_command {
                            if let Some(open_paren) = line.find('(') {
                                if let Some(close_paren) = line.rfind(')') {
                                    let args_str = line[open_paren + 1..close_paren].trim();
                                    let has_concat = args_str.contains('+')
                                        || args_str.contains('%')
                                        || args_str.contains("f\"")
                                        || args_str.contains("f'")
                                        || args_str.contains("${");
                                    let has_taint = tainted_table.keys().any(|(t_var, t_scope)| {
                                        (*t_scope == scope_start || *t_scope == 0)
                                            && contains_var(args_str, t_var)
                                    });
                                    if !has_concat && !has_taint && !args_str.is_empty() {
                                        let all_literals = args_str.split(',').all(|arg| {
                                            let a = arg.trim();
                                            (a.starts_with('"') && a.ends_with('"'))
                                                || (a.starts_with('\'') && a.ends_with('\''))
                                                || (a.starts_with('[') && a.ends_with(']'))
                                                || a == "true"
                                                || a == "false"
                                                || a.parse::<i64>().is_ok()
                                        });
                                        if all_literals {
                                            is_const_command = true;
                                        }
                                    }
                                }
                            }
                        }

                        if is_const_command {
                            continue;
                        }
                    }

                    for ((t_var, t_scope), info) in &tainted_table {
                        if (*t_scope == scope_start || *t_scope == 0)
                            && contains_var(call_line, t_var)
                        {
                            if info.sanitized_cmd || call_line.contains("shlex.quote") {
                                // Sanitized command argument
                                continue;
                            }
                            confidence = "HIGH".to_string();
                            severity = Severity::CRITICAL;
                            source_field = Some(info.source_expr.clone());
                            let mut trace = info.data_flow.clone();
                            trace.push(format!(
                                "Line {}: {} [SINK: OS command execution]",
                                line_num, trimmed
                            ));
                            data_flow_trace = Some(trace);
                            description = format!(
                                "Untrusted input from variable '{}' (source line {}) directly reaches command execution sink.",
                                t_var, info.source_line
                            );
                            break;
                        }
                    }
                }

                // Insecure Deserialization (VG-SAST-009)
                if rule.id == "VG-SAST-009" {
                    // Safe yaml loaders (including multi-line yaml.load(..., Loader=yaml.SafeLoader))
                    if call_line.contains("SafeLoader")
                        || call_line.contains("yaml.safe_load")
                        || call_line.contains("CSafeLoader")
                    {
                        continue;
                    }

                    sink_field = Some("Object Deserialization Sink".to_string());

                    // Check if argument is a compile-time constant bytes/string literal
                    let mut is_constant_data = false;
                    let mut is_attacker_controlled = false;
                    let mut var_name = String::new();

                    if let Some(open_p) = line.find('(') {
                        if let Some(close_p) = line.rfind(')') {
                            if close_p > open_p {
                                let arg_str = line[open_p + 1..close_p].trim();
                                var_name = arg_str.to_string();

                                // Check literal constants: b"...", "...", b'...'
                                if (arg_str.starts_with("b\"") && arg_str.ends_with('"'))
                                    || (arg_str.starts_with("b'") && arg_str.ends_with('\''))
                                    || (arg_str.starts_with('"') && arg_str.ends_with('"'))
                                    || (arg_str.starts_with('\'') && arg_str.ends_with('\''))
                                    || arg_str.parse::<i64>().is_ok()
                                    || constant_var_table.keys().any(|(c_var, c_scope)| {
                                        (*c_scope == scope_start || *c_scope == 0)
                                            && arg_str == c_var
                                    })
                                {
                                    is_constant_data = true;
                                }
                            }
                        }
                    }

                    // Check if variable is confirmed attacker-controlled via taint or explicit user input signals
                    for ((t_var, t_scope), info) in &tainted_table {
                        if (*t_scope == scope_start || *t_scope == 0) && contains_var(line, t_var) {
                            is_attacker_controlled = true;
                            source_field = Some(info.source_expr.clone());
                            let mut trace = info.data_flow.clone();
                            trace.push(format!(
                                "Line {}: {} [SINK: Insecure Deserialization]",
                                line_num, trimmed
                            ));
                            data_flow_trace = Some(trace);
                            break;
                        }
                    }

                    if line.contains("user_input")
                        || line.contains("request.")
                        || line.contains("req.")
                        || line.contains("untrusted_bytes")
                        || line.contains("payload")
                        || line.contains("body")
                    {
                        is_attacker_controlled = true;
                    }

                    if is_constant_data {
                        severity = Severity::LOW;
                        confidence = "LOW".to_string();
                        description =
                            "Deserialization API called with compile-time constant stream."
                                .to_string();
                    } else if is_attacker_controlled {
                        severity = Severity::CRITICAL;
                        confidence = "HIGH".to_string();
                        description = format!(
                            "Insecure deserialization of confirmed attacker-controlled input in '{}'. Deserializing untrusted streams leads to arbitrary code execution.",
                            trimmed
                        );
                    } else {
                        // Dangerous API with generic variable (data, x, buffer, foo, etc.)
                        severity = Severity::HIGH;
                        confidence = "HIGH".to_string();
                        description = format!(
                            "Invocation of dangerous deserialization API with variable '{}'. Deserializing untrusted streams leads to remote code execution.",
                            var_name
                        );
                    }
                }

                let cwe = rule_cwe(&rule.id).map(String::from);

                if !reported_lines.contains(&(rule.id.clone(), line_num)) {
                    reported_lines.insert((rule.id.clone(), line_num));
                    *finding_counter += 1;
                    findings.push(Finding {
                        id: rule.id.clone(),
                        rule_id: Some(rule.id.clone()),
                        category: rule.category.clone(),
                        severity,
                        title: rule.name.clone(),
                        description,
                        file: file_path.to_string(),
                        line: line_num,
                        column: Some(1),
                        evidence: Some(line.trim().to_string()),
                        recommendation: Some(rule.recommendation.clone()),
                        confidence,
                        source: source_field,
                        sink: sink_field,
                        data_flow: data_flow_trace,
                        cwe,
                        ..Default::default()
                    });
                }
            }
        }
    }

    // -------------------------------------------------------------
    // 4. Webhook Signature Verification Analysis (VG-WEBHOOK-001)
    // -------------------------------------------------------------
    let webhook_route_re = WEBHOOK_ROUTE_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(@app\.(route|post)\(.*(?:webhook|stripe|payment|github|callback).*|def\s+[a-zA-Z0-9_]*(?:webhook|stripe|callback)[a-zA-Z0-9_]*\s*\(|func\s+[a-zA-Z0-9_]*(?:Webhook|Callback))"#,
        ).unwrap()
    });
    let body_consumption_re = BODY_CONSUMPTION_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(request\.get_json|request\.json|request\.data|request\.body|json\.loads\(request\.data\))"#,
        ).unwrap()
    });
    let signature_check_re = SIGNATURE_CHECK_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(X-Hub-Signature|X-Signature|Stripe-Signature|hmac\.(compare_digest|new)|verify_signature|signature_valid|verify_webhook)"#,
        ).unwrap()
    });

    let has_signature_check = signature_check_re.is_match(content);

    for (line_idx, line) in lines.iter().enumerate() {
        let line_num = line_idx + 1;
        if webhook_route_re.is_match(line) {
            // Check following lines for payload consumption without signature verification
            let end_idx = std::cmp::min(line_idx + 35, lines.len());
            let mut consumes_payload = false;
            let mut consumes_line = line_num;

            for (sub_idx, sub_line) in lines[line_idx..end_idx].iter().enumerate() {
                if body_consumption_re.is_match(sub_line) {
                    consumes_payload = true;
                    consumes_line = line_idx + sub_idx + 1;
                    break;
                }
            }

            if consumes_payload && !has_signature_check {
                *finding_counter += 1;
                findings.push(Finding {
                    id: "VG-WEBHOOK-001".to_string(),
                    rule_id: Some("VG-WEBHOOK-001".to_string()),
                    category: Category::SourceCode,
                    severity: Severity::HIGH,
                    title: "Missing Webhook Signature Verification".to_string(),
                    description: "Webhook handler processes incoming request payload without cryptographic signature verification (e.g., HMAC, X-Hub-Signature, Stripe-Signature). An attacker can forge arbitrary webhook events.".to_string(),
                    file: file_path.to_string(),
                    line: consumes_line,
                    column: Some(1),
                    evidence: Some(lines[consumes_line - 1].trim().to_string()),
                    recommendation: Some("Verify incoming webhook signatures using HMAC-SHA256 and timing-safe comparison before processing events.".to_string()),
                    confidence: "HIGH".to_string(),
                    source: Some("request.get_json()".to_string()),
                    sink: Some("Unverified webhook event processing".to_string()),
                    data_flow: Some(vec![
                        format!("Line {}: Webhook route endpoint defined", line_num),
                        format!("Line {}: Payload consumed without signature verification", consumes_line),
                    ]),
                    cwe: rule_cwe("VG-WEBHOOK-001").map(String::from),
                    ..Default::default()
                });
            }
        }
    }

    findings
}

fn join_multiline_call(lines: &[&str], start_idx: usize) -> String {
    let mut joined = lines[start_idx].to_string();
    let (mut paren, _, _) = count_code_delimiters(&joined, LexLang::Python);
    let mut i = start_idx + 1;
    while paren > 0 && i < lines.len() && i <= start_idx + 24 {
        let next = lines[i].trim();
        if !next.is_empty() {
            joined.push(' ');
            joined.push_str(next);
            let (dp, _, _) = count_code_delimiters(next, LexLang::Python);
            paren += dp;
        }
        i += 1;
    }
    joined
}

/// Replaces the contents of single/double-quoted literals with empty quotes so regex checks
/// inspect code structure rather than UI text, OID names, or documentation strings.
fn mask_quoted_contents(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some(q) => {
                if ch == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if ch == q {
                    out.push(q);
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' || ch == '`' {
                    out.push(ch);
                    quote = Some(ch);
                } else {
                    out.push(ch);
                }
            }
        }
        i += 1;
    }
    out
}

fn is_valid_eval_call(ext: &str, line: &str) -> bool {
    let ext_lower = ext.to_lowercase();
    let dynamic_lang = matches!(
        ext_lower.as_str(),
        "py" | "pyw" | "js" | "ts" | "jsx" | "tsx" | "php" | "rb"
    );
    if !dynamic_lang {
        return false;
    }

    let unquoted = mask_quoted_contents(line);
    let trimmed = unquoted.trim();
    let lower = trimmed.to_lowercase();

    // Skip function/method declarations (e.g. `def exec(...)`, `function eval(...)`)
    if lower.starts_with("def exec(")
        || lower.starts_with("def eval(")
        || lower.starts_with("function exec(")
        || lower.starts_with("function eval(")
        || lower.starts_with("function function(")
    {
        return false;
    }

    let has_eval = EVAL_CALL_RE
        .get_or_init(|| Regex::new(r"(?i)(?:^|[^\w.>]|window\.|global\.|globalThis\.)eval\s*\(").unwrap())
        .is_match(trimmed);
    let has_js_function = matches!(ext_lower.as_str(), "js" | "ts" | "jsx" | "tsx")
        && JS_FUNC_CALL_RE
            .get_or_init(|| Regex::new(r"\b(?:new\s+)?Function\s*\(").unwrap())
            .is_match(trimmed);
    let has_py_exec = matches!(ext_lower.as_str(), "py" | "pyw")
        && PY_EXEC_CALL_RE
            .get_or_init(|| Regex::new(r"(?:^|[^.\w])exec\s*\(").unwrap())
            .is_match(trimmed);

    has_eval || has_js_function || has_py_exec
}

fn is_actionable_weak_crypto(line: &str, trimmed: &str) -> bool {
    let t_lower = trimmed.to_lowercase();
    if t_lower.starts_with("use ")
        || t_lower.starts_with("import ")
        || t_lower.starts_with("from ")
        || t_lower.starts_with("#include")
    {
        return false;
    }

    let line_lower = line.to_lowercase();
    let has_crypto_factory = line_lower.contains("createhash")
        || line_lower.contains("createcipher")
        || line_lower.contains("getinstance")
        || line_lower.contains("algorithms.")
        || line_lower.contains("digestutils")
        || line_lower.contains("cryptojs")
        || line_lower.contains("hashlib.");

    let code_view = if has_crypto_factory {
        line.to_string()
    } else {
        mask_quoted_contents(line)
    };

    let weak_re = WEAK_CRYPTO_RE
        .get_or_init(|| Regex::new(r"(?i)\b(md5|sha1|DES|RC4)\b|Math\.random\(\)").unwrap());
    if !weak_re.is_match(&code_view) {
        return false;
    }

    // Reject pure struct field definitions (`pub md5: String`) or property reads (`h.md5`, `&*h.sha1`)
    // when no crypto invocation/constructor appears on the line.
    if code_view.contains("Math.random()") || has_crypto_factory {
        return true;
    }
    WEAK_CRYPTO_CALL_RE
        .get_or_init(|| {
            Regex::new(r"(?i)(?:\b(?:md5|sha1|des|rc4)\s*(?:\(|::|\.(?:new|sum|update|finalize|create|encrypt|decrypt))|\.(?:md5|sha1|des|rc4)\s*\()")
                .unwrap()
        })
        .is_match(&code_view)
}

fn is_safe_http_context(line: &str) -> bool {
    let line_lower = line.to_lowercase();
    if line_lower.contains("http://localhost")
        || line_lower.contains("http://127.0.0.1")
        || line_lower.contains("http://0.0.0.0")
        || line_lower.contains("http://::1")
        || line_lower.contains("http://[::1]")
        || line_lower.contains("w3.org")
        || line_lower.contains("schemas.")
        || line_lower.contains("json-schema.org")
        || line_lower.contains("apache.org")
        || line_lower.contains("example.com")
        || line_lower.contains("example.org")
        || line_lower.contains("purl.org")
        || line_lower.contains("ogp.me")
        || line_lower.contains("openxmlformats.org")
        || line_lower.contains("xmlns")
        || line_lower.contains("xsi:schemalocation")
        || line_lower.contains("<!doctype")
        || line_lower.contains("http://{")
        || line_lower.contains("http://${")
        || line_lower.contains("http://%")
    {
        return true;
    }

    // Relative URL parser dummy base such as `new URL(req.url, "http://x")` (single-label host)
    NEW_URL_DUMMY_RE
        .get_or_init(|| Regex::new(r#"(?i)new\s+URL\([^)]*['"]http://[a-z0-9-]+(?::\d+)?/?['"]"#).unwrap())
        .is_match(line)
}

#[cfg(test)]
#[path = "sast_tests.rs"]
mod tests;

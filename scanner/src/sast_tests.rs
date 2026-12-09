use super::*;

#[test]
fn test_detect_sql_injection_fstring() {
    let mut counter = 0;
    let content = r#"query = f"SELECT * FROM notes WHERE user_id = {user_id}""#;
    let findings = scan_source_code("app.py", content, &mut counter);
    assert!(!findings.is_empty());
    assert_eq!(findings[0].id, "VG-SAST-001");
    assert_eq!(findings[0].cwe.as_deref(), Some("CWE-89"));
}

#[test]
fn test_detect_command_injection_subprocess() {
    let mut counter = 0;
    let content = r#"res = subprocess.check_output(f"ping -n 1 {host}", shell=True)"#;
    let findings = scan_source_code("ping.py", content, &mut counter);
    assert!(!findings.is_empty());
    assert!(findings
        .iter()
        .any(|f| f.id == "VG-SAST-002" || f.id == "VG-SAST-008"));
}

#[test]
fn test_detect_function_taint_propagation() {
    let mut counter = 0;
    let content = r#"
def run_command(target):
    subprocess.run(target, shell=True)

def handle_request():
    host = request.args.get("host")
    run_command(host)
"#;
    let findings = scan_source_code("app.py", content, &mut counter);
    let cmd_finding = findings
        .iter()
        .find(|f| f.id == "VG-SAST-008" || f.id == "VG-SAST-002");
    assert!(cmd_finding.is_some());
    let f = cmd_finding.unwrap();
    assert_eq!(f.confidence, "HIGH");
    assert!(f.data_flow.is_some());
    let trace = f.data_flow.as_ref().unwrap();
    assert!(trace.iter().any(|s| s.contains("run_command")));
}

#[test]
fn test_sanitizer_command_injection_suppressed() {
    let mut counter = 0;
    let content = r#"
import shlex

def handle_ping():
    host = request.args.get("host")
    safe_host = shlex.quote(host)
    subprocess.run(f"ping -c 1 {safe_host}", shell=True)
"#;
    let findings = scan_source_code("ping.py", content, &mut counter);
    // shlex.quote should sanitize the command argument so CRITICAL untrusted command injection is suppressed
    let critical_cmd = findings
        .iter()
        .find(|f| f.severity == Severity::CRITICAL && f.id == "VG-SAST-008");
    assert!(critical_cmd.is_none());
}

#[test]
fn test_detect_weak_password_hashing() {
    let mut counter = 0;
    let content = "hashed = hashlib.md5(password.encode()).hexdigest()\n";
    let findings = scan_source_code("auth.py", content, &mut counter);
    assert!(!findings.is_empty());
    let auth_finding = findings.iter().find(|f| f.id == "VG-AUTH-001").unwrap();
    assert_eq!(auth_finding.cwe.as_deref(), Some("CWE-916"));
}

#[test]
fn test_detect_predictable_token() {
    let mut counter = 0;
    let content = "token = base64.b64encode(email.encode()).decode()\n";
    let findings = scan_source_code("auth.py", content, &mut counter);
    assert!(!findings.is_empty());
    assert!(findings.iter().any(|f| f.id == "VG-AUTH-002"));
    assert_eq!(findings[0].cwe.as_deref(), Some("CWE-330"));
}

#[test]
fn test_detect_missing_webhook_signature() {
    let mut counter = 0;
    let content = r#"@app.route("/webhook", methods=["POST"])
def webhook():
    data = request.get_json()
    process_event(data)
"#;
    let findings = scan_source_code("api.py", content, &mut counter);
    assert!(!findings.is_empty());
    assert!(findings.iter().any(|f| f.id == "VG-WEBHOOK-001"));
    assert_eq!(findings[0].cwe.as_deref(), Some("CWE-345"));
}

#[test]
fn test_rule_sast_003_eval_positive_and_negative() {
    let mut counter = 0;
    let pos_content = "result = eval(user_input)\n";
    let pos_findings = scan_source_code("calc.py", pos_content, &mut counter);
    assert!(pos_findings.iter().any(|f| f.id == "VG-SAST-003"));

    let neg_content = "result = json.loads(user_input)\n";
    let neg_findings = scan_source_code("calc.py", neg_content, &mut counter);
    assert!(!neg_findings.iter().any(|f| f.id == "VG-SAST-003"));
}

#[test]
fn test_rule_sast_004_tls_positive_and_negative() {
    let mut counter = 0;
    let pos_content = "requests.get(url, verify=False)\n";
    let pos_findings = scan_source_code("client.py", pos_content, &mut counter);
    assert!(pos_findings.iter().any(|f| f.id == "VG-SAST-004"));

    let neg_content = "requests.get(url, verify=True)\n";
    let neg_findings = scan_source_code("client.py", neg_content, &mut counter);
    assert!(!neg_findings.iter().any(|f| f.id == "VG-SAST-004"));
}

#[test]
fn test_rule_sast_005_weak_crypto_positive_and_negative() {
    let mut counter = 0;
    let pos_content = "cipher = DES.new(key)\n";
    let pos_findings = scan_source_code("crypto.py", pos_content, &mut counter);
    assert!(pos_findings.iter().any(|f| f.id == "VG-SAST-005"));

    let neg_content = "hasher = hashlib.sha256()\n";
    let neg_findings = scan_source_code("crypto.py", neg_content, &mut counter);
    assert!(!neg_findings.iter().any(|f| f.id == "VG-SAST-005"));
}

#[test]
fn test_rule_sast_006_insecure_http_positive_and_negative() {
    let mut counter = 0;
    let pos_content = "API_URL = \"http://api.remote-service.com/v1\"\n";
    let pos_findings = scan_source_code("api.py", pos_content, &mut counter);
    assert!(pos_findings.iter().any(|f| f.id == "VG-SAST-006"));

    let neg_content = "API_URL = \"https://api.remote-service.com/v1\"\n";
    let neg_findings = scan_source_code("api.py", neg_content, &mut counter);
    assert!(!neg_findings.iter().any(|f| f.id == "VG-SAST-006"));
}

#[test]
fn test_rule_sast_007_hardcoded_creds_positive_and_negative() {
    let mut counter = 0;
    let pos_content = "password = \"SuperSecretPass123\"\n";
    let pos_findings = scan_source_code("db.py", pos_content, &mut counter);
    assert!(pos_findings.iter().any(|f| f.id == "VG-SAST-007"));

    let neg_content = "password = os.environ.get(\"DB_PASSWORD\")\n";
    let neg_findings = scan_source_code("db.py", neg_content, &mut counter);
    assert!(!neg_findings.iter().any(|f| f.id == "VG-SAST-007"));
}

#[test]
fn test_rule_sast_009_insecure_deserialization() {
    let mut counter = 0;

    // Attacker controlled -> CRITICAL
    let f_user = scan_source_code("api.py", "pickle.loads(user_input)\n", &mut counter);
    assert_eq!(f_user.len(), 1);
    assert_eq!(f_user[0].id, "VG-SAST-009");
    assert_eq!(f_user[0].severity, Severity::CRITICAL);

    // Attacker controlled via untrusted_bytes -> CRITICAL
    let f_untrusted = scan_source_code("api.py", "pickle.loads(untrusted_bytes)\n", &mut counter);
    assert_eq!(f_untrusted.len(), 1);
    assert_eq!(f_untrusted[0].severity, Severity::CRITICAL);

    // Dangerous API with variable 'data' -> HIGH
    let f_data = scan_source_code("api.py", "pickle.loads(data)\n", &mut counter);
    assert_eq!(f_data.len(), 1);
    assert_eq!(f_data[0].id, "VG-SAST-009");
    assert_eq!(f_data[0].severity, Severity::HIGH);

    // Dangerous API with variable 'x' -> HIGH
    let f_x = scan_source_code("api.py", "pickle.loads(x)\n", &mut counter);
    assert_eq!(f_x.len(), 1);
    assert_eq!(f_x[0].severity, Severity::HIGH);

    // Constant literal b"..." -> LOW
    let f_const = scan_source_code("api.py", "pickle.loads(b\"safe_bytes\")\n", &mut counter);
    assert_eq!(f_const.len(), 1);
    assert_eq!(f_const[0].severity, Severity::LOW);

    // Constant variable -> LOW
    let f_const_var = scan_source_code(
        "api.py",
        "safe_constant = b\"safe_bytes\"\npickle.loads(safe_constant)\n",
        &mut counter,
    );
    let deser_findings: Vec<_> = f_const_var
        .into_iter()
        .filter(|f| f.id == "VG-SAST-009")
        .collect();
    assert_eq!(deser_findings.len(), 1);
    assert_eq!(deser_findings[0].severity, Severity::LOW);

    // Safe yaml loaders -> 0 findings
    let f_yaml_safe = scan_source_code("api.py", "yaml.safe_load(data)\n", &mut counter);
    assert!(!f_yaml_safe.iter().any(|f| f.id == "VG-SAST-009"));

    let f_yaml_loader = scan_source_code(
        "api.py",
        "yaml.load(data, Loader=yaml.SafeLoader)\n",
        &mut counter,
    );
    assert!(!f_yaml_loader.iter().any(|f| f.id == "VG-SAST-009"));

    // Multi-line SafeLoader and string literal comparison must not trigger VG-SAST-009
    let f_yaml_multiline_safe = scan_source_code(
        "api.py",
        "yaml.load(\n    data,\n    Loader=yaml.SafeLoader,\n)\n",
        &mut counter,
    );
    assert!(!f_yaml_multiline_safe.iter().any(|f| f.id == "VG-SAST-009"));

    let f_yaml_cmp = scan_source_code(
        "propagator.rs",
        "if callee == \"yaml.load\" {\n}\n",
        &mut counter,
    );
    assert!(!f_yaml_cmp.iter().any(|f| f.id == "VG-SAST-009"));

    // Unsafe yaml loader -> HIGH
    let f_yaml_unsafe = scan_source_code("api.py", "yaml.unsafe_load(data)\n", &mut counter);
    assert!(f_yaml_unsafe
        .iter()
        .any(|f| f.id == "VG-SAST-009" && f.severity == Severity::HIGH));
}

#[test]
fn test_docstrings_and_block_comments_do_not_trigger_sast() {
    let mut counter = 0;
    let py_code = r#"
def add_numbers(a: int, b: int) -> int:
    """
    Example: eval("1+1") or SELECT * FROM users WHERE id = {uid}
    """
    return a + b
"#;
    let py_findings = scan_source_code("safe.py", py_code, &mut counter);
    assert!(
        py_findings.is_empty(),
        "expected no findings in docstring, got {:?}",
        py_findings
    );

    let js_code = r#"
/*
function oldUnsafe(x) {
    return eval(x);
}
*/
function safe(x) { return x + 1; }
"#;
    let js_findings = scan_source_code("safe.js", js_code, &mut counter);
    assert!(
        js_findings.is_empty(),
        "expected no findings in block comment, got {:?}",
        js_findings
    );
}

#[test]
fn test_insecureskipverify_false_and_multiline_shlex_quote_not_flagged() {
    let mut counter = 0;
    let go_tls = "tlsCfg := &tls.Config{\n\tInsecureSkipVerify: false,\n}\n";
    let go_findings = scan_source_code("safe.go", go_tls, &mut counter);
    assert!(
        !go_findings.iter().any(|f| f.id == "VG-SAST-004"),
        "expected InsecureSkipVerify: false not to trigger VG-SAST-004, got {:?}",
        go_findings
    );

    let py_cmd = r#"
raw = request.args.get("host")
safe_host = shlex.quote(raw)
out = subprocess.run(
    ["ping", "-c", "1", safe_host],
    check=False,
)
"#;
    let py_findings = scan_source_code("cmd_safe.py", py_cmd, &mut counter);
    assert!(
        !py_findings
            .iter()
            .any(|f| f.id == "VG-SAST-002" || f.id == "VG-CMD-LIST"),
        "expected multiline shlex.quote subprocess list not to flag, got {:?}",
        py_findings
    );
}

#[test]
fn test_rust_exec_ui_hashes_xml_xmlns_and_local_url_dummy_not_flagged() {
    let mut counter = 0;

    let rust_exec = r#"
struct Runner;
impl Runner {
    fn exec(&mut self, cmd: &str) -> Option<()> { None }
}
fn run(r: &mut Runner) {
    let _ = r.exec("open");
}
"#;
    assert!(scan_source_code("runner.rs", rust_exec, &mut counter).is_empty());

    let ui_hashes = r#"
const ALGOS: [&str; 2] = ["MD5", "SHA-1"];
struct H { md5: String, sha1: String }
fn read(h: &H) -> [&str; 2] { [&h.md5, &h.sha1] }
const OID: &str = "1.2.840.113549.2.5";
const XML: &str = "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"/>";
"#;
    assert!(scan_source_code("hash_panel.rs", ui_hashes, &mut counter).is_empty());

    let js_url = r#"const url = new URL(req.url, "http://x");"#;
    assert!(scan_source_code("server.js", js_url, &mut counter).is_empty());
}

#[test]
fn test_untainted_python_build_subprocess_list_is_not_high_or_critical() {
    let mut counter = 0;
    let py_build = r#"
import os, subprocess
server = subprocess.Popen(["node", os.path.join(work, "server.js"), str(port)], stdout=subprocess.PIPE)
"#;
    let findings = scan_source_code("make_splash.py", py_build, &mut counter);
    assert!(
        !findings.iter().any(|f| f.severity == Severity::HIGH || f.severity == Severity::CRITICAL),
        "expected untainted list subprocess call not to be HIGH/CRITICAL, got {:?}",
        findings
    );
}

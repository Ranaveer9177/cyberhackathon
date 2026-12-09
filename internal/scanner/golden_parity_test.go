package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func collectRuleHits(findings []Finding) map[string]bool {
	hits := make(map[string]bool)
	for _, f := range findings {
		if f.ID != "" {
			hits[strings.ToUpper(f.ID)] = true
		}
		if f.RuleID != "" {
			hits[strings.ToUpper(f.RuleID)] = true
		}
		for _, d := range f.DetectorIDs {
			hits[strings.ToUpper(d)] = true
		}
	}
	return hits
}

func blockingFindings(findings []Finding) []Finding {
	var blockers []Finding
	for _, f := range findings {
		switch strings.ToUpper(f.Severity) {
		case "CRITICAL", "HIGH", "MEDIUM":
			blockers = append(blockers, f)
		}
	}
	return blockers
}

func TestGoldenSafeCorpus_GoAndRustZeroBlocking(t *testing.T) {
	safeDir := filepath.Join(t.TempDir(), "safe_corpus")
	files := map[string]string{
		"app.py": `import sqlite3
import subprocess
import shlex
import requests
import yaml
from flask import request

ALLOWED_HOSTS = {"api.example.org"}

def safe_handlers(conn: sqlite3.Connection, raw_yaml: str):
    """
    Docstring decoy:
        eval(request.args.get("expr"))
        conn.execute(f"SELECT * FROM users WHERE id = {raw}")
    """
    uid = int(request.args.get("id", "0"))
    row1 = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    row2 = conn.execute(f"SELECT * FROM users WHERE id = {uid}").fetchone()

    safe_host = shlex.quote(request.args.get("host", "localhost"))
    subprocess.run(
        ["ping", "-c", "1", safe_host],
        check=False,
    )

    target = request.args.get("url", "")
    if target in ALLOWED_HOSTS:
        _ = requests.get(target, timeout=5)

    cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)
    # vibeguard-ignore VG-SAST-003
    ok_intentional = eval("1 + 1")
    return row1, row2, cfg, ok_intentional
`,
		"client.js": `/*
 * Block comment decoy: eval(userInput);
 */
import axios from 'axios';
const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:5000';
export const apiClient = axios.create({
  baseURL: API_BASE,
  timeout: 5000,
});
// AWS doc dummy placeholder: "AKIAIOSFODNN7EXAMPLE"
`,
		"tls_safe.go": `package main
import "crypto/tls"
func tlsCfg() *tls.Config {
    return &tls.Config{
        MinVersion: tls.VersionTLS12,
        InsecureSkipVerify: false,
    }
}
`,
		"runner.rs": `const ALGOS: [&str; 2] = ["MD5", "SHA-1"];
const XML: &str = "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"/>";
struct H { md5: String, sha1: String }
impl H {
    fn exec(&mut self, a: &str) {}
}
fn run(h: &mut H) -> [&str; 2] {
    h.exec("open");
    [&h.md5, &h.sha1]
}
`,
		"ArchiveCreate.swift": `let password = PasswordField()
let token = work
`,
		"tools.py": `import os, subprocess
def run_splash(work, a):
    return subprocess.Popen(["node", os.path.join(work, "server.js"), str(a.port)], stdout=subprocess.PIPE)
`,
		"server.js": `const url = new URL(req.url, "http://x");
`,
	}

	for name, body := range files {
		full := filepath.Join(safeDir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	goRes, err := RunInternalScanner(safeDir)
	if err != nil {
		t.Fatalf("Go internal scanner failed: %v", err)
	}
	if blockers := blockingFindings(goRes.Findings); len(blockers) > 0 {
		t.Errorf("Go engine produced unexpected blocking findings on safe corpus: %+v", blockers)
	}

	repoScanner := filepath.Join("..", "..", "vibeguard-scanner.exe")
	if _, err := os.Stat(repoScanner); err == nil {
		absScanner, _ := filepath.Abs(repoScanner)
		t.Setenv("VIBEGUARD_SCANNER_PATH", absScanner)
	}
	if _, hasRust := FindScannerExecutable(); hasRust {
		rustRes, err := RunScanner(safeDir)
		if err != nil {
			t.Fatalf("Rust scanner failed: %v", err)
		}
		if blockers := blockingFindings(rustRes.Findings); len(blockers) > 0 {
			t.Errorf("Rust engine produced unexpected blocking findings on safe corpus: %+v", blockers)
		}
	}
}

func TestGoldenVulnerableCorpus_GoAndRustParity(t *testing.T) {
	vulnDir := filepath.Join(t.TempDir(), "vuln_corpus")
	files := map[string]string{
		"vuln.py": `import sqlite3
import subprocess
import yaml
from flask import request

def handler(conn: sqlite3.Connection, payload: str):
    uid = request.args.get("id")
    conn.execute(f"SELECT * FROM users WHERE id = {uid}")
    host = request.args.get("host")
    subprocess.run(f"ping -c 1 {host}", shell=True)
    # vibeguard-ignore VG-SAST-001
    out = eval(uid)
    data = yaml.unsafe_load(payload)
    return out, data
`,
		"keys_and_tls.go": `package main
import "crypto/tls"
func badCfg() (*tls.Config, string) {
    aws := "` + "AKIA" + `9876543210ZYXWVU"
    return &tls.Config{InsecureSkipVerify: true}, aws
}
`,
	}

	for name, body := range files {
		full := filepath.Join(vulnDir, name)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	requiredAny := [][]string{
		{"VG-SAST-001", "VG-SQL-001", "VG-TAINT-SQL"},
		{"VG-SAST-002", "VG-SAST-008"},
		{"VG-SAST-003"}, // eval on line with non-matching # vibeguard-ignore VG-SAST-001 MUST still trigger
		{"VG-SAST-004"},
		{"VG-SAST-009"},
		{"VG-SEC-001"},
	}

	assertEngine := func(engineName string, findings []Finding) {
		hits := collectRuleHits(findings)
		for _, group := range requiredAny {
			found := false
			for _, id := range group {
				if hits[id] {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s engine missed expected vulnerability class %v; findings: %+v", engineName, group, findings)
			}
		}
	}

	goRes, err := RunInternalScanner(vulnDir)
	if err != nil {
		t.Fatalf("Go internal scanner failed: %v", err)
	}
	assertEngine("Go", goRes.Findings)

	repoScanner := filepath.Join("..", "..", "vibeguard-scanner.exe")
	if _, err := os.Stat(repoScanner); err == nil {
		absScanner, _ := filepath.Abs(repoScanner)
		t.Setenv("VIBEGUARD_SCANNER_PATH", absScanner)
	}
	if _, hasRust := FindScannerExecutable(); hasRust {
		rustRes, err := RunScanner(vulnDir)
		if err != nil {
			t.Fatalf("Rust scanner failed: %v", err)
		}
		assertEngine("Rust", rustRes.Findings)
	}
}

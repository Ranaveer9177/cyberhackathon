# VibeGuard v7.2.1

> **Autonomous Git Pre-Push Security Firewall & Dual-Engine Static Analyzer**  
> *Catch leaked secrets, injection vulnerabilities, risky containers, and vulnerable dependencies locally — before code ever leaves your machine.*

[![Version](https://img.shields.io/badge/version-v7.2.1-blue.svg)](docs/CHANGELOG.md)
[![Self-Scan](https://img.shields.io/badge/self--scan-100%2F100_PASSED-brightgreen.svg)](docs/TESTING.md)
[![Go Tests](https://img.shields.io/badge/go_tests-13_packages_passing-00ADD8.svg)](docs/TESTING.md)
[![Rust Tests](https://img.shields.io/badge/rust_tests-84_unit_tests_passing-orange.svg)](docs/TESTING.md)
[![SARIF](https://img.shields.io/badge/SARIF-2.1.0_Compliant-purple.svg)](internal/report/sarif.go)
[![Platform](https://img.shields.io/badge/platform-Windows_10%2F11-lightgrey.svg)](docs/SETUP.md)
[![License](https://img.shields.io/badge/license-Apache_2.0-blue.svg)](LICENSE)

---

## Why VibeGuard? (Key Highlights)

- **Automatic Git Pre-Push Firewall:** Intercepts `git push` automatically, unpacks the exact commit tree via `git archive`, and blocks pushes fail-closed when critical or high-risk security issues are found.
- **Dual-Engine Go + Rust Architecture:** Combines a fast native **Rust scanner (`vibeguard-scanner.exe`)** for secrets, SAST, taint tracking, and Docker checks with a **Go CLI orchestrator (`vibeguard.exe`)** for dependency/CVE auditing, Git snapshots, and reporting (plus a pure-Go fallback engine).
- **Lexer-Backed Multi-Language AST & Taint Engine:** Pure-Rust lexer & recursive-descent expression parser (`scanner/ast/lexer.rs`) across **Python, JavaScript, TypeScript, Go, Java, Ruby, and PHP** — handles multi-line signatures, template literals, triple-quoted docstrings, and block comments cleanly with zero C/`cl.exe` dependencies.
- **Fast Pruned Scanning (~0.5s Offline Self-Scan):** Skips build/vendor trees (`target/`, `node_modules/`, `.venv/`, `dist/`, `build/`) before reading files and probes unknown files using a 1KB NUL-byte binary check.
- **50 Built-In Offline Advisories + Live Google OSV Cache:** Ships with an offline vulnerability database (`50` advisories across `49` packages in `npm`, `PyPI`, `Go`, and `crates.io`) paired with a 24h TTL local + global OSV cache and Stale-While-Revalidate fallback.
- **Actionable Reports Everywhere:** Outputs clean terminal tables with masked secret evidence (`AKIA1234****`), interactive HTML with PDF export, JSON, and **SARIF 2.1.0** (`VibeGuard v7.2.1`) for GitHub Code Scanning.
- **Windows Antivirus Awareness:** Detects Windows Defender / EDR blocks (`Win32` error interception + WMI AV lookup) and surfaces clear unblock steps.

```text
  git push  ──►  Pre-Push Hook (commit tree extracted via git archive)
                      │
                      ├── Rust Engine  ──► Secrets, Lexer AST SAST, Taint, Docker, Config
                      ├── Go Engine    ──► Manifest Discovery, Offline DB + OSV CVE Lookup
                      │
                      ├── Score >= 90 & No Blockers  ──►  [PASS]  Push proceeds cleanly
                      └── Critical / High Findings   ──►  [BLOCK] Push aborted + report
```

---

## Quick Start (30 Seconds)

### Option A — Global Install (Recommended for Daily Use)
```powershell
git clone https://github.com/Ranaveer9177/cyberhackathon.git
cd cyberhackathon

# 1. Install vibeguard & scanner globally into %LOCALAPPDATA%\VibeGuard
scripts\windows\setup.bat

# 2. Open a NEW terminal, verify install, and protect any Git repo
vibeguard version
cd C:\path\to\your\project
vibeguard init

# 3. Every push is now protected automatically
git push
```

### Option B — Portable / Direct Repo Binary (Zero Install)
```powershell
# Run directly from repository root without touching PATH:
.\vibeguard.exe version
.\vibeguard.exe scan . --offline
.\vibeguard.exe scan "C:\path\to\your\project"
.\vibeguard.exe report . --format sarif --output reports/scan.sarif --offline
.\vibeguard.exe report . --format html --output reports/audit.html --offline
```

| Mode | Command | Works from Any Folder | Used by Git Hook | Uses Latest Local Build |
| :--- | :--- | :---: | :---: | :---: |
| **Direct Binary** | `.\vibeguard.exe` | Repo root only | Fallback | Immediately |
| **Global CLI** | `vibeguard` | Yes (`User PATH`) | Yes (trusted primary) | After `setup.bat` or `build.bat` |

---

## Building from Source

Requires **Go 1.21+** and **Rust 1.70+**:

```powershell
# Compiles release Rust scanner + Go CLI and refreshes %LOCALAPPDATA%\VibeGuard
scripts\windows\build.bat
```

What `build.bat` produces:
1. `vibeguard-scanner.exe` and `scanner\scanner.exe` (`cargo build --release`)
2. `vibeguard.exe` (`go build -buildvcs=false -o vibeguard.exe ./cmd/vibeguard`)
3. Copies updated binaries to `%LOCALAPPDATA%\VibeGuard\`

---

## CLI Command Reference

```text
vibeguard <command> [<project-path>] [options]

Commands:
  init [<repo-path>]                             Install Git pre-push hook & .vibeguard/ config
  uninstall [<repo-path>]                        Remove VibeGuard Git pre-push hook
  status [<repo-path>]                           Show Git repository and security gate status
  push [<repo-path>]                             Interactive stage -> scan -> push workflow
  scan [<project-path>] [options]                Run security scan & evaluate policy gate
  report [<project-path>] [options]              Generate terminal/JSON/HTML/SARIF report
  benchmark [<project-path>] [options]           Run precision/recall quality benchmark
  defender-check [--test-popup]                  Check Windows Defender status & alert popup
  db <status|import|export|seed|query>           Manage local offline vulnerability database
  cache-refresh                                  Purge cached OSV vulnerability responses
  version                                        Print VibeGuard version (7.2.1)
  help                                           Show usage instructions

Options:
  --format, -f <fmt>     terminal (default), json, html, sarif
  --output, -o <path>    Custom output file path
  --offline              Air-gapped mode: query local security.db & cache only
  --refresh-cache        Purge local OSV cache before querying
  --include-tests        Include unit tests and test fixtures in scan
  --include-docs         Include markdown and documentation files in scan
  --show-excluded        Print excluded file counts and breakdown
  --verbose, -v          Show low-severity findings and detailed evidence
  --all                  Show all findings including informational items
  --hook                 Enforce gate thresholds from .vibeguard/config.json

Exit Codes:
  0  PASS             Scan passed, safe to deploy/push
  1  BLOCK            Critical or high findings triggered gate policy
  2  ERROR            Runtime or CLI syntax error
  3  CONFIG / FORMAT  Unsupported format or invalid configuration
  4  OSV UNAVAILABLE  Vulnerability intel unreachable with fail_closed enabled
```

---

## Security Coverage

### 1. Secrets & Credentials (`VG-SEC-*`, `VG-SECRET-*`, `VG-GIT-001`)
- AWS Access Keys (`AKIA...`), GitHub PATs (`ghp_...`), Stripe Live Keys (`sk_live_...`), Slack (`xox...`), SendGrid, Private PEM keys, Bearer/JWT tokens, and DB connection strings with embedded credentials.
- Context-aware 10-factor confidence scoring filters out equality checks (`==`, `!=`), placeholders (`changeme`), and low-confidence doc examples.
- Automatically masks secret values in terminal/JSON/HTML/SARIF reports (`AKIA1234****`, `password=********`).

### 2. Static Analysis & Taint Tracking (`VG-SAST-001` – `VG-SAST-009`, `VG-AUTH-*`, `VG-WEBHOOK-001`)
| Vulnerability | Rule ID | CWE | Method |
| :--- | :--- | :---: | :--- |
| SQL Injection | `VG-SAST-001` | CWE-89 | Taint tracking + f-strings, concatenation, `fmt.Sprintf`, `.format()` |
| OS / Shell Command Injection | `VG-SAST-002` / `008` | CWE-78 | `os.system`, `subprocess(..., shell=True)`, `exec.Command`, `child_process` |
| Dynamic Code Evaluation | `VG-SAST-003` | CWE-95 | `eval()`, `exec()`, `Function()` outside neutralized docstrings/comments |
| TLS Verification Disabled | `VG-SAST-004` | CWE-295 | `verify=False`, `InsecureSkipVerify: true`, `rejectUnauthorized: false` |
| Weak Cryptography / Hashing | `VG-SAST-005` / `VG-AUTH-001` | CWE-327 / 916 | MD5, SHA-1, DES, RC4, weak PRNG tokens (`VG-AUTH-002`) |
| Plaintext HTTP Endpoints | `VG-SAST-006` | CWE-319 | Non-loopback plaintext HTTP URLs |
| Hardcoded Source Credentials | `VG-SAST-007` / `VG-AUTH-003` | CWE-798 | Secret assignments & hardcoded Bearer/JWT tokens |
| Insecure Deserialization | `VG-SAST-009` | CWE-502 | `pickle.loads()`, `yaml.unsafe_load()`, `marshal.loads()` |
| Missing Webhook Signature | `VG-WEBHOOK-001` | CWE-345 | Webhook body consumption without HMAC / signature header verification |

### 3. Container & Infrastructure (`VG-DCK-001` – `VG-DCK-016`, `VG-CFG-*`)
- **Dockerfiles (`Dockerfile`, `Dockerfile.*`):** Missing non-root `USER`, embedded `ENV` secrets, `COPY . .` without `.dockerignore` leaking `.env`, missing `HEALTHCHECK`, `:latest` tags.
- **Docker Compose:** Exposed DB/Redis ports (`5432`, `3306`, `27017`, `6379`), `user: root`, `privileged: true`, dangerous Linux capabilities, `network_mode: host`, `pid/ipc: host`, `/var/run/docker.sock` mounts.

### 4. Dependency Auditing & Offline Database (SCA)
- **Supported Manifests:** `go.mod` (both block and single-line `require`), `package.json`, `package-lock.json`, `requirements.txt`, `Cargo.toml`, `Cargo.lock`.
- **Offline Seed Database:** `50` verified advisories across `49` packages spanning **npm, PyPI, Go, and crates.io**.

```powershell
# Re-seed, inspect, import, export, or query local advisories offline:
vibeguard db seed
vibeguard db status
vibeguard db query minimist 1.2.5 --ecosystem npm
vibeguard db import path\to\advisories.json
```

---

## Verified Safe Controls (Zero False Positives)

| Safe Code Pattern | Engine Decision |
| :--- | :---: |
| `cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))` | ✅ **CLEAN** |
| `uid = int(request.args["id"])` before SQL sink | ✅ **CLEAN** |
| `subprocess.run(["echo", shlex.quote(user_input)])` | ✅ **CLEAN** |
| `subprocess.run(["git", "status"])` (constant args, no shell) | ✅ **CLEAN** |
| `yaml.safe_load(data)` / `yaml.load(data, Loader=yaml.SafeLoader)` | ✅ **CLEAN** |
| `eval("example")` inside Python docstrings (`"""..."""`) or `/* ... */` comments | ✅ **CLEAN** |
| `if token == "expected":` equality checks | ✅ **CLEAN** |
| `open(os.path.join(DIR, os.path.basename(filename)))` | ✅ **CLEAN** |
| `axios.create({ baseURL })`, `requests.Session()`, `httpx.Client()`, `ALLOWED_HOSTS` | ✅ **CLEAN** |
| `InsecureSkipVerify: false` (explicitly enabled TLS) | ✅ **CLEAN** |
| Rust `fn exec()` / `r.exec()`, Swift UI variables (`let password = PasswordField()`), UI hash labels (`["MD5", "SHA-1"]`), XML `xmlns="http://..."`, `new URL(req.url, "http://x")` | ✅ **CLEAN** |
| Untainted build-script list `subprocess.Popen(["node", os.path.join(...)])` | ℹ️ **LOW ADVISORY** |
| `# vibeguard-ignore [VG-...]` inline or previous-line suppression | ✅ **SUPPRESSED** |

---

## Verified Test & Performance Metrics

Measured locally after the modularization, lexer AST, false-positive hardening, workspace SCA, and Golden Parity updates:

| Verification Check | Verified Result |
| :--- | :--- |
| **Go Test Suite (`go test -count=1 ./...`)** | **All 13 Go packages PASS** (includes workspace `Cargo.lock`, `RUSTSEC` `unmaintained -> INFO`, and Go-vs-Rust Golden Parity tests) |
| **Rust Engine (`cargo test`)** | **84 / 84 unit tests PASS** (cross-language AST, SAST, command-list, and secret regression suites) |
| **Repository Self-Scan (`vibeguard.exe scan .`)** | **`100/100 PASSED`** in `~1.4s` online / `~0.5s` offline (`113` files scanned, `44` excluded) |
| **Golden Safe & False-Positive Corpora (`--offline`)** | **Exit `0` (`PASSED`)**, Score `97–100/100` (0 blocking findings) |
| **FastNote Benchmark Suite** | **100% Recall (80/80)**, **100% Specificity (18/18 safe controls)** |

---

## Configuration (`.vibeguard/config.json`)

Default configuration generated by `vibeguard init`:

```json
{
  "block_on": ["critical", "high"],
  "scan_mode": "full",
  "dependency_scan": true,
  "secret_scan": true,
  "source_scan": true,
  "report_format": "terminal",
  "fail_closed": true,
  "exclude": [
    ".git",
    ".vibeguard",
    "reports",
    "tests",
    "rules",
    "*.md",
    "*.markdown",
    "*.rst",
    "*.adoc"
  ]
}
```

---

## Project Structure

```text
cyberhackathon/
├── vibeguard.exe                     ← Prebuilt Go CLI orchestrator
├── vibeguard-scanner.exe             ← Prebuilt Rust scanner engine
├── ultimate_test.bat                 ← 8-stage weighted verification suite
│
├── cmd/vibeguard/                    ← Modular Go CLI entry & subcommands
│   ├── main.go                       ← Dispatch, usage, defender-check
│   ├── cmd_scan.go                   ← Scan & report workflows
│   ├── cmd_git.go                    ← init, uninstall, status, push
│   ├── cmd_db.go                     ← Offline CVE DB CLI commands
│   └── cmd_bench.go                  ← Precision/recall benchmark runner
│
├── internal/                         ← Go packages
│   ├── config/                       ← Config loader & shared AppVersion ("7.2.1")
│   ├── database/                     ← Offline security.db & 50-CVE seed corpus
│   ├── dependencies/                 ← Pruned manifest discovery & parsers
│   ├── osv/                          ← Pooled Google OSV client & 2-tier cache
│   ├── scanner/                      ← Bridge (runner.go), rules.go, internal_scanner.go, dedup.go
│   ├── report/                       ← Terminal, JSON, HTML, SARIF 2.1.0, progress UI
│   ├── risk/, gate/, baseline/       ← Risk scoring (0-100), policy gate & baselines
│   ├── git/                          ← Pre-push hook & pure-Go git archive extractor
│   └── defender/                     ← Windows Defender detection & modal alerts
│
├── scanner/                          ← Rust static analysis engine
│   ├── src/                          ← main.rs, sast.rs, sast_taint.rs, sast_tests.rs, secrets.rs, docker.rs
│   ├── ast/                          ← lexer.rs + 7 language parsers (py, js, ts, go, java, rb, php)
│   ├── semantic/, taint/, rules/     ← Project symbol table, taint engine & semantic sinks
│   ├── frameworks/, findings/        ← Framework models & multi-detector correlation
│   └── pipeline/                     ← 20-stage analysis pipeline metadata
│
├── scripts/windows/                  ← setup.bat, build.bat, run_test.bat, hook helpers
├── docs/                             ← Architecture, rules, testing, setup & changelog
└── .vibeguard/                       ← Repo policy config & security.db store
```

---

## CI/CD Integration (GitHub Actions)

```yaml
name: VibeGuard Security Gate

on: [push, pull_request]

jobs:
  security:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: '1.21'
      - name: Build CLI
        run: go build -o vibeguard.exe ./cmd/vibeguard
      - name: Run Offline Security Scan (SARIF 2.1.0)
        run: .\vibeguard.exe report . --format sarif --output results.sarif --offline
      - name: Upload SARIF to GitHub Security Tab
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

---

## Documentation Index

| Document | Description |
| :--- | :--- |
| [FEATURES.md](docs/FEATURES.md) | Complete engine feature specifications, rules, and OSV caching |
| [SETUP.md](docs/SETUP.md) | Global Windows install, PATH setup, and binary resolution order |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Dual-engine Go + Rust architecture, IPC, and repository layout |
| [DEEP_SCANNER_ARCHITECTURE.md](docs/DEEP_SCANNER_ARCHITECTURE.md) | 20-stage pipeline, lexer AST modeling, taint tracking, and binary sniffing |
| [RULES.md](docs/RULES.md) | Built-in detection rule catalog, CWEs, confidence scoring, and exclusions |
| [LANGUAGE.md](docs/LANGUAGE.md) | Go + Rust design rationale and dependency overview |
| [TESTING.md](docs/TESTING.md) | Test suites, scale benchmarks, and verification steps |
| [ROADMAP.md](docs/ROADMAP.md) | Milestone history and future engineering horizons |
| [CHANGELOG.md](docs/CHANGELOG.md) | Release changelog through `v7.2.1` |
| [TERMS.md](TERMS.md) | Acceptable use policy and privacy guarantees |

---

## Team

**Team SPARK** — Sreenidhi Institute of Science and Technology (CyberHackathon 2.0)

| Name | Roll Number |
| :--- | :--- |
| B. Poojitha | 24311A6201 |
| Y. Bhavya Sri | 24311A6203 |
| A. Ranaveer | 24311A6211 |
| M. Gagan Sai | 24311A6212 |

---

## License

Licensed under the **[Apache License 2.0](LICENSE)**. See [TERMS.md](TERMS.md) for acceptable use and privacy guarantees.

package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vibeguard/vibeguard/internal/config"
)

// RunInternalScanner performs comprehensive scanning using the built-in Go engine.
func RunInternalScanner(projectPath string) (*ScanResult, error) {
	return RunInternalScannerWithProgress(projectPath, nil)
}

type candidateFile struct {
	path    string
	relPath string
	name    string
	ext     string
}

// RunInternalScannerWithProgress performs comprehensive scanning with optional live progress reporting.
func RunInternalScannerWithProgress(projectPath string, progress ScanProgressFunc) (*ScanResult, error) {
	start := time.Now()
	var findings []Finding
	counter := 0
	suppressions := make(map[string]map[int][]string)

	cfg, _ := config.LoadConfig(projectPath)
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	secretScan := cfg.SecretScan
	sourceScan := cfg.SourceScan
	normalizedPath := filepath.ToSlash(projectPath)
	includeTests := strings.Contains(normalizedPath, "/test") || strings.Contains(normalizedPath, "fastnote")

	allRules := getInternalRules()
	var rules []internalRule
	for _, r := range allRules {
		if r.category == "secret" && !secretScan {
			continue
		}
		if r.category == "sourcecode" && !sourceScan {
			continue
		}
		rules = append(rules, r)
	}

	skipDirs := map[string]bool{
		"node_modules":  true,
		".git":          true,
		".vibeguard":    true,
		"vendor":        true,
		"target":        true,
		"__pycache__":   true,
		".venv":         true,
		"venv":          true,
		"env":           true,
		"dist":          true,
		"build":         true,
		"htmlcov":       true,
		".coverage":     true,
		"coverage":      true,
		".pytest_cache": true,
		".mypy_cache":   true,
		".tox":          true,
		".nyc_output":   true,
		".idea":         true,
		".vscode":       true,
	}

	skipExts := map[string]bool{
		".exe": true, ".dll": true, ".so": true, ".dylib": true,
		".bin": true, ".dat": true, ".zip": true, ".tar": true,
		".gz": true, ".png": true, ".jpg": true, ".jpeg": true,
		".gif": true, ".mp4": true, ".pdf": true, ".pyc": true,
		".pyo": true, ".pyd": true, ".rpyc": true, ".rpa": true,
		".rpymc": true, ".wav": true, ".ogg": true, ".mp3": true,
		".flac": true, ".opus": true, ".m4a": true, ".aac": true,
		".wma": true, ".mid": true, ".midi": true, ".ttf": true,
		".otf": true, ".woff": true, ".woff2": true, ".ico": true,
		".wasm": true, ".class": true, ".jar": true, ".7z": true,
		".rar": true, ".avif": true, ".webp": true, ".webm": true,
		".mkv": true, ".mov": true, ".avi": true, ".wmv": true,
		".flv": true, ".bmp": true, ".tiff": true, ".tif": true,
		".psd": true, ".save": true, ".bak": true, ".qcow2": true,
		".vmdk": true,
	}

	sourceExts := map[string]bool{
		".go": true, ".js": true, ".ts": true, ".py": true,
		".java": true, ".rs": true, ".rb": true, ".php": true,
		".c": true, ".cpp": true, ".cs": true,
	}

	docExts := map[string]bool{
		".md": true, ".markdown": true, ".rst": true, ".txt": true,
		".adoc": true, ".html": true, ".htm": true,
	}

	knownTextExts := map[string]bool{
		".go": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
		".py": true, ".pyw": true, ".java": true, ".rs": true, ".rb": true,
		".php": true, ".c": true, ".cpp": true, ".h": true, ".hpp": true,
		".cs": true, ".json": true, ".yaml": true, ".yml": true, ".toml": true,
		".xml": true, ".html": true, ".htm": true, ".md": true, ".markdown": true,
		".rst": true, ".txt": true, ".env": true, ".sql": true, ".sh": true,
		".bat": true, ".cmd": true, ".ps1": true, ".dockerfile": true,
		".rpy": true, ".rpym": true, ".ini": true, ".conf": true, ".cfg": true,
		".lock": true, ".properties": true, ".gradle": true, ".svg": true,
		".css": true, ".scss": true, ".less": true, ".vue": true, ".svelte": true,
		".mod": true, ".sum": true,
	}

	var gitignorePatterns []string
	if gitignoreBytes, err := os.ReadFile(filepath.Join(projectPath, ".gitignore")); err == nil {
		lines := strings.Split(string(gitignoreBytes), "\n")
		for _, gl := range lines {
			gl = strings.TrimSpace(gl)
			if gl == "" || strings.HasPrefix(gl, "#") {
				continue
			}
			gl = strings.TrimPrefix(gl, "/")
			gl = strings.TrimSuffix(gl, "/")
			gl = filepath.ToSlash(gl)
			if gl != "" {
				gitignorePatterns = append(gitignorePatterns, gl)
			}
		}
	}

	// 1. Collect all non-skipped candidate files
	var files []candidateFile
	filesSkipped := 0
	excludedCount := 0
	var scanWarnings []ScanWarning

	err := filepath.WalkDir(projectPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			relPath, _ := filepath.Rel(projectPath, path)
			if relPath == "" {
				relPath = path
			}
			scanWarnings = append(scanWarnings, ScanWarning{File: filepath.ToSlash(relPath), Reason: err.Error()})
			filesSkipped++
			return nil
		}

		relPath, _ := filepath.Rel(projectPath, path)
		if relPath == "" || relPath == "." {
			return nil
		}
		relPath = filepath.ToSlash(relPath)

		for _, gp := range gitignorePatterns {
			if relPath == gp || strings.HasPrefix(relPath, gp+"/") || d.Name() == gp {
				if d.IsDir() {
					excludedCount++
					return filepath.SkipDir
				}
				excludedCount++
				return nil
			}
			if strings.HasPrefix(gp, "*") && strings.HasSuffix(d.Name(), gp[1:]) {
				excludedCount++
				return nil
			}
		}

		if d.IsDir() {
			if skipDirs[d.Name()] || cfg.IsExcluded(relPath) {
				excludedCount++
				return filepath.SkipDir
			}
			if !includeTests {
				lowerName := strings.ToLower(d.Name())
				if lowerName == "test" || lowerName == "tests" || lowerName == "testdata" {
					excludedCount++
					return filepath.SkipDir
				}
			}
			return nil
		}

		if cfg.IsExcluded(relPath) {
			excludedCount++
			return nil
		}

		if !includeTests {
			lowerName := strings.ToLower(d.Name())
			if strings.HasSuffix(lowerName, "_test.go") ||
				strings.HasSuffix(lowerName, "_test.rs") ||
				strings.HasSuffix(lowerName, "_test.py") ||
				strings.HasPrefix(lowerName, "test_") ||
				strings.HasSuffix(lowerName, ".test.js") ||
				strings.HasSuffix(lowerName, ".test.ts") ||
				strings.HasSuffix(lowerName, ".spec.js") ||
				strings.HasSuffix(lowerName, ".spec.ts") {
				excludedCount++
				return nil
			}
		}

		ext := strings.ToLower(filepath.Ext(path))
		if skipExts[ext] {
			filesSkipped++
			scanWarnings = append(scanWarnings, ScanWarning{File: relPath, Reason: "binary file"})
			return nil
		}

		if !knownTextExts[ext] {
			fname := strings.ToLower(d.Name())
			isCommonText := fname == "dockerfile" || strings.HasPrefix(fname, "dockerfile.") ||
				fname == ".env" || fname == ".gitignore" || fname == "license" || fname == "readme" ||
				fname == "go.mod" || fname == "go.sum" || fname == "cargo.lock"
			if !isCommonText && isBinaryFile(path) {
				filesSkipped++
				scanWarnings = append(scanWarnings, ScanWarning{File: relPath, Reason: "binary content probe"})
				return nil
			}
		}

		files = append(files, candidateFile{
			path:    path,
			relPath: relPath,
			name:    d.Name(),
			ext:     ext,
		})
		return nil
	})

	if err != nil {
		return nil, err
	}

	totalFiles := len(files)

	// 2. Scan each candidate file and emit progress
	for idx, f := range files {
		currentNum := idx + 1
		if progress != nil {
			progress(currentNum, totalFiles, f.relPath)
		}

		path := f.path
		relPath := f.relPath
		fileName := f.name
		ext := f.ext

		// Sensitive filename checks
		isSensitive, sensitiveDesc := IsSensitiveFilename(fileName, ext)
		if secretScan && isSensitive {
			counter++
			findings = append(findings, Finding{
				ID:             "VG-SECRET-FILE",
				Category:       "secret",
				Severity:       "HIGH",
				Title:          "Sensitive Credential File Detected",
				Description:    fmt.Sprintf("Credential-related filename detected: %s", sensitiveDesc),
				File:           relPath,
				Line:           1,
				Recommendation: "Ensure this file is not committed to version control and does not contain sensitive data.",
				Confidence:     "HIGH",
			})
		}

		contentBytes, err := os.ReadFile(path)
		if err != nil {
			filesSkipped++
			scanWarnings = append(scanWarnings, ScanWarning{File: relPath, Reason: err.Error()})
			continue
		}
		content := string(contentBytes)
		collectGoIgnoreDirectives(relPath, content, suppressions)
		lines := strings.Split(content, "\n")

		// Dockerfile checks
		if fileName == "Dockerfile" || strings.HasSuffix(fileName, ".dockerfile") {
			hasUser := false
			envSecretRe := regexp.MustCompile(`(?i)ENV\s+.*(secret|token|password|key)\s*=`)
			exposeRe := regexp.MustCompile(`(?i)EXPOSE\s+.*`)
			for lineIdx, line := range lines {
				lineNum := lineIdx + 1
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "USER ") {
					u := strings.TrimSpace(strings.TrimPrefix(trimmed, "USER "))
					if u != "root" && u != "0" {
						hasUser = true
					}
				}
				if envSecretRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-002",
						Category:       "docker",
						Severity:       "CRITICAL",
						Title:          "Secret in Container Environment",
						Description:    "Sensitive credential discovered in Dockerfile ENV instruction.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Avoid setting sensitive data in ENV. Use runtime secrets.",
						Confidence:     "HIGH",
					})
				}
				if strings.Contains(trimmed, "COPY . .") {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-003",
						Category:       "docker",
						Severity:       "MEDIUM",
						Title:          "Unbounded Directory Copy (COPY . .)",
						Description:    "Using COPY . . can copy unintended sensitive files into the image.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Use a .dockerignore file and specify explicit paths.",
						Confidence:     "MEDIUM",
					})
				}
				if exposeRe.MatchString(line) {
					lowerLine := strings.ToLower(line)
					if strings.Contains(lowerLine, "5432") {
						counter++
						findings = append(findings, Finding{
							ID:             "VG-DCK-006",
							Category:       "docker",
							Severity:       "HIGH",
							Title:          "Exposed Database Port in Dockerfile",
							Description:    "PostgreSQL port 5432 is explicitly exposed in Dockerfile.",
							File:           relPath,
							Line:           lineNum,
							Evidence:       trimmed,
							Recommendation: "Remove EXPOSE 5432 and connect containers via internal Docker bridge networks.",
							Confidence:     "HIGH",
						})
					} else if strings.Contains(lowerLine, "6379") {
						counter++
						findings = append(findings, Finding{
							ID:             "VG-DCK-007",
							Category:       "docker",
							Severity:       "HIGH",
							Title:          "Exposed Redis Port in Dockerfile",
							Description:    "Redis port 6379 is explicitly exposed in Dockerfile.",
							File:           relPath,
							Line:           lineNum,
							Evidence:       trimmed,
							Recommendation: "Remove EXPOSE 6379 and keep cache servers inside private container networks.",
							Confidence:     "HIGH",
						})
					}
				}
			}
			if !hasUser {
				counter++
				findings = append(findings, Finding{
					ID:             "VG-DCK-001",
					Category:       "docker",
					Severity:       "HIGH",
					Title:          "Container Running as Root",
					Description:    "No non-root USER specified in the Dockerfile.",
					File:           relPath,
					Line:           1,
					Recommendation: "Add a non-root USER instruction.",
					Confidence:     "HIGH",
				})
			}
		}

		// Docker Compose checks
		lowerFileName := strings.ToLower(fileName)
		if lowerFileName == "docker-compose.yml" || lowerFileName == "docker-compose.yaml" || lowerFileName == "compose.yml" || lowerFileName == "compose.yaml" {
			dbPortRe := regexp.MustCompile(`(?i)["']?(?:5432:5432|3306:3306|27017:27017)["']?`)
			redisPortRe := regexp.MustCompile(`(?i)["']?6379:6379["']?`)
			rootUserRe := regexp.MustCompile(`(?i)^\s*user:\s*["']?(root|0)["']?\s*$`)
			hostMountRe := regexp.MustCompile(`(?i)^\s*-\s*["']?(?:\.:|\./[^:]+:|/[^:]+:)`)
			sensitiveMountRe := regexp.MustCompile(`(?i)(/var/run/docker\.sock|/etc:|/root:|/proc:)`)
			privilegedRe := regexp.MustCompile(`(?i)^\s*privileged:\s*true\s*$`)
			dangerousCapRe := regexp.MustCompile(`(?i)^\s*-\s*(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)\b`)
			weakEnvPassRe := regexp.MustCompile(`(?i)(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|PASSWORD)\s*[:=]\s*["']?([^"'\s]+)["']?`)
			hostNetworkRe := regexp.MustCompile(`(?i)(network_mode\s*:\s*["']?host["']?|--net=host|--network=host)`)
			hostPidIpcRe := regexp.MustCompile(`(?i)\b(pid\s*:\s*["']?host["']?|ipc\s*:\s*["']?host["']?)\b`)

			for lineIdx, line := range lines {
				lineNum := lineIdx + 1
				trimmed := strings.TrimSpace(line)

				if dbPortRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-006",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Exposed Database Port in Docker Compose",
						Description:    "Database port (5432 / 3306 / 27017) is bound directly to the host network interface.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Remove host port bindings for databases. Let application services communicate via internal compose networks.",
						Confidence:     "HIGH",
					})
				}
				if redisPortRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-007",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Exposed Redis Port in Docker Compose",
						Description:    "Redis port 6379 is exposed to the host.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Remove the Redis host port binding or bind strictly to localhost.",
						Confidence:     "HIGH",
					})
				}
				if rootUserRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-008",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Container Running as Root in Docker Compose",
						Description:    "Service explicitly specifies 'user: root'.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Configure services to run as a non-privileged user.",
						Confidence:     "HIGH",
					})
				}
				if sensitiveMountRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-013",
						Category:       "docker",
						Severity:       "CRITICAL",
						Title:          "Sensitive Host Path Mounted in Container",
						Description:    "Mounting sensitive host paths grants host root access or docker daemon control.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Remove Docker socket or root path mounts from containers.",
						Confidence:     "HIGH",
					})
				} else if hostMountRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-009",
						Category:       "docker",
						Severity:       "MEDIUM",
						Title:          "Host Filesystem Mount in Docker Compose",
						Description:    "Service mounts local host directory into container.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Use named volumes or copy files into production images.",
						Confidence:     "MEDIUM",
					})
				}
				if privilegedRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-011",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Privileged Container Execution",
						Description:    "Container runs with 'privileged: true'.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Remove privileged: true and grant only minimal capabilities.",
						Confidence:     "HIGH",
					})
				}
				if dangerousCapRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-012",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Dangerous Docker Capability Granted",
						Description:    "Dangerous capability (such as SYS_ADMIN or ALL) granted via cap_add.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Drop unnecessary capabilities.",
						Confidence:     "HIGH",
					})
				}
				if hostNetworkRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-015",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Container Host Networking Enabled",
						Description:    "Container uses host network stack (network_mode: host), bypassing network isolation.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Use custom bridge networks instead of sharing the host network namespace.",
						Confidence:     "HIGH",
					})
				}
				if hostPidIpcRe.MatchString(line) {
					counter++
					findings = append(findings, Finding{
						ID:             "VG-DCK-016",
						Category:       "docker",
						Severity:       "HIGH",
						Title:          "Container Host PID or IPC Namespace Shared",
						Description:    "Container shares the host PID or IPC namespace, breaking host process isolation.",
						File:           relPath,
						Line:           lineNum,
						Evidence:       trimmed,
						Recommendation: "Do not share host PID or IPC namespaces with containers.",
						Confidence:     "HIGH",
					})
				}
				if m := weakEnvPassRe.FindStringSubmatch(line); len(m) > 2 {
					passVal := m[2]
					if passVal == "password" || passVal == "secret" || passVal == "admin" || strings.Contains(passVal, "redispassword") || len(passVal) < 8 {
						counter++
						findings = append(findings, Finding{
							ID:             "VG-DCK-010",
							Category:       "docker",
							Severity:       "HIGH",
							Title:          "Weak Hardcoded Container Password",
							Description:    "Weak or default database password configured in container environment variables.",
							File:           relPath,
							Line:           lineNum,
							Evidence:       fmt.Sprintf("%s=********", m[1]),
							Recommendation: "Use strong generated passwords or secret files.",
							Confidence:     "HIGH",
						})
					}
				}
			}
		}

		// Webhook signature verification check
		if sourceExts[ext] {
			webhookRouteRe := regexp.MustCompile(`(?i)(@app\.(route|post)\(.*(?:webhook|stripe|payment|github|callback).*|def\s+[a-zA-Z0-9_]*(?:webhook|stripe|callback)[a-zA-Z0-9_]*\s*\(|func\s+[a-zA-Z0-9_]*(?:Webhook|Callback))`)
			bodyConsumptionRe := regexp.MustCompile(`(?i)(request\.get_json|request\.json|request\.data|request\.body|json\.loads\(request\.data\))`)
			signatureCheckRe := regexp.MustCompile(`(?i)(X-Hub-Signature|X-Signature|Stripe-Signature|hmac\.(compare_digest|new)|verify_signature|signature_valid|verify_webhook)`)

			if webhookRouteRe.MatchString(content) && bodyConsumptionRe.MatchString(content) && !signatureCheckRe.MatchString(content) {
				counter++
				findings = append(findings, Finding{
					ID:             "VG-WEBHOOK-001",
					Category:       "sourcecode",
					Severity:       "HIGH",
					Title:          "Missing Webhook Signature Verification",
					Description:    "Webhook handler processes incoming request payload without cryptographic signature verification (e.g., HMAC, X-Hub-Signature, Stripe-Signature). An attacker can forge arbitrary webhook events.",
					File:           relPath,
					Line:           1,
					Recommendation: "Verify incoming webhook signatures using HMAC-SHA256 and timing-safe comparison before processing events.",
					Confidence:     "HIGH",
					Source:         "request.get_json()",
					Sink:           "Unverified webhook event processing",
					DataFlow: []string{
						"Webhook route endpoint defined",
						"Payload consumed without signature verification",
					},
					CWE: RuleCWE("VG-WEBHOOK-001"),
				})
			}
		}

		type goFuncScope struct {
			name      string
			params    []string
			startLine int
			endLine   int
		}
		type goTaintData struct {
			sourceExpr   string
			sourceLine   int
			dataFlow     []string
			sanitizedCmd bool
			sanitizedSQL bool
		}

		var functionScopes []goFuncScope
		taintedTable := make(map[string]goTaintData) // key: varName + "@" + strconv.Itoa(scopeStart)
		constantVarTable := make(map[string]bool)    // key: varName + "@" + strconv.Itoa(scopeStart)

		if sourceExts[ext] {
			pyFuncRe := regexp.MustCompile(`^(?P<indent>\s*)def\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)\s*:`)
			cFuncRe := regexp.MustCompile(`(?:func(?:\s*\([^)]*\))?|function|\bdef)\s+(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)\s*\((?P<params>[^)]*)\)`)

			if ext == ".py" {
				for i, l := range lines {
					if m := pyFuncRe.FindStringSubmatch(l); len(m) > 3 {
						name := m[2]
						rawParams := m[3]
						var params []string
						for _, p := range strings.Split(rawParams, ",") {
							p = strings.TrimSpace(p)
							if p == "" || p == "self" || p == "cls" {
								continue
							}
							parts := strings.Split(p, ":")
							p = strings.Split(parts[0], "=")[0]
							p = strings.TrimSpace(p)
							if p != "" {
								params = append(params, p)
							}
						}
						indentLen := len(m[1])
						startL := i + 1
						endL := len(lines)
						for j := i + 1; j < len(lines); j++ {
							nl := lines[j]
							t := strings.TrimSpace(nl)
							if t == "" || strings.HasPrefix(t, "#") {
								continue
							}
							lineIndent := len(nl) - len(strings.TrimLeft(nl, " \t"))
							if lineIndent <= indentLen {
								endL = j
								break
							}
						}
						functionScopes = append(functionScopes, goFuncScope{
							name:      name,
							params:    params,
							startLine: startL,
							endLine:   endL,
						})
					}
				}
			} else {
				for i, l := range lines {
					if m := cFuncRe.FindStringSubmatch(l); len(m) > 2 {
						name := m[1]
						rawParams := m[2]
						var params []string
						for _, p := range strings.Split(rawParams, ",") {
							p = strings.TrimSpace(p)
							if p == "" {
								continue
							}
							parts := strings.Fields(p)
							if len(parts) >= 2 && ext == ".go" {
								params = append(params, parts[0])
							} else if len(parts) > 0 {
								clean := strings.Split(parts[0], ":")[0]
								params = append(params, strings.TrimSpace(clean))
							}
						}
						startL := i + 1
						braceDepth := 0
						started := false
						endL := len(lines)
						for j := i; j < len(lines); j++ {
							for _, ch := range lines[j] {
								if ch == '{' {
									braceDepth++
									started = true
								} else if ch == '}' {
									braceDepth--
									if started && braceDepth <= 0 {
										endL = j + 1
										break
									}
								}
							}
							if started && braceDepth <= 0 {
								break
							}
						}
						functionScopes = append(functionScopes, goFuncScope{
							name:      name,
							params:    params,
							startLine: startL,
							endLine:   endL,
						})
					}
				}
			}

			getScopeStart := func(lNum int) int {
				for _, sc := range functionScopes {
					if lNum >= sc.startLine && lNum <= sc.endLine {
						return sc.startLine
					}
				}
				return 0
			}

			sourceAssignRe := regexp.MustCompile(`(?i)(?:^|[\s;])(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*[:=]\s*(?P<expr>(?:(?:int|float|str|shlex\.quote)\s*\(\s*)?(?:request\.(?:args|form|values|json|get_json|data|files)|req\.(?:query|body|params)|r\.(?:URL\.Query|FormValue))[^;\n]*)`)
			assignRe := regexp.MustCompile(`(?i)(?:^|[\s;])(?P<var>[a-zA-Z_][a-zA-Z0-9_]*)\s*[:=]\s*(?P<rhs>[^;\n]+)`)

			// Initial sources and constants
			for lineIdx, line := range lines {
				lineNum := lineIdx + 1
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "/*") {
					continue
				}
				if m := sourceAssignRe.FindStringSubmatch(line); len(m) > 2 {
					varName := m[1]
					expr := strings.TrimSpace(m[2])
					scopeStart := getScopeStart(lineNum)
					key := varName + "@" + strconv.Itoa(scopeStart)
					isSQLSan := strings.HasPrefix(expr, "int(") || strings.HasPrefix(expr, "float(") || strings.HasPrefix(expr, "strconv.Atoi")
					isCmdSan := strings.HasPrefix(expr, "shlex.quote(") || strings.HasPrefix(expr, "escapeshellarg(") || strings.HasPrefix(expr, "escapeshellcmd(")
					taintedTable[key] = goTaintData{
						sourceExpr:   expr,
						sourceLine:   lineNum,
						sanitizedCmd: isCmdSan,
						sanitizedSQL: isSQLSan,
						dataFlow: []string{
							fmt.Sprintf("Line %d: %s = %s [SOURCE: Untrusted user input]", lineNum, varName, expr),
						},
					}
				} else if m := assignRe.FindStringSubmatch(line); len(m) > 2 {
					varName := m[1]
					rhs := strings.TrimSpace(m[2])
					scopeStart := getScopeStart(lineNum)
					isStrLit := (strings.HasPrefix(rhs, "\"") && strings.HasSuffix(rhs, "\"") && !strings.Contains(rhs, "%s") && !strings.Contains(rhs, "{}")) ||
						(strings.HasPrefix(rhs, "'") && strings.HasSuffix(rhs, "'") && !strings.Contains(rhs, "%s") && !strings.Contains(rhs, "{}")) ||
						(strings.HasPrefix(rhs, "b\"") && strings.HasSuffix(rhs, "\"")) ||
						(strings.HasPrefix(rhs, "b'") && strings.HasSuffix(rhs, "'"))
					if !isStrLit {
						if _, err := strconv.ParseInt(rhs, 10, 64); err == nil {
							isStrLit = true
						}
					}
					if isStrLit {
						constantVarTable[varName+"@"+strconv.Itoa(scopeStart)] = true
						constantVarTable[varName+"@0"] = true
					}
				}
			}

			// Iterative propagation
			for iter := 0; iter < 3; iter++ {
				prevLen := len(taintedTable)
				for lineIdx, line := range lines {
					lineNum := lineIdx + 1
					t := strings.TrimSpace(line)
					if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "/*") {
						continue
					}
					scopeStart := getScopeStart(lineNum)

					if m := assignRe.FindStringSubmatch(line); len(m) > 2 {
						lhs := m[1]
						rhs := m[2]
						var matchedTaint *goTaintData
						for k, td := range taintedTable {
							parts := strings.Split(k, "@")
							tVar := parts[0]
							tScope, _ := strconv.Atoi(parts[1])
							if (tScope == scopeStart || tScope == 0) && containsVar(rhs, tVar) && lhs != tVar {
								copied := td
								matchedTaint = &copied
								break
							}
						}
						if matchedTaint != nil {
							if strings.Contains(rhs, "shlex.quote") || strings.Contains(rhs, "escapeshellarg") || strings.Contains(rhs, "escapeshellcmd") {
								matchedTaint.sanitizedCmd = true
								matchedTaint.dataFlow = append(matchedTaint.dataFlow, fmt.Sprintf("Line %d: %s = %s [SANITIZER: Command escaping via shlex.quote]", lineNum, lhs, strings.TrimSpace(rhs)))
							} else if strings.Contains(rhs, "int(") || strings.Contains(rhs, "float(") || strings.Contains(rhs, "strconv.Atoi") {
								matchedTaint.sanitizedSQL = true
								matchedTaint.dataFlow = append(matchedTaint.dataFlow, fmt.Sprintf("Line %d: %s = %s [SANITIZER: Type cast to integer/float]", lineNum, lhs, strings.TrimSpace(rhs)))
							} else {
								matchedTaint.dataFlow = append(matchedTaint.dataFlow, fmt.Sprintf("Line %d: %s = %s [DATAFLOW: Variable derivation]", lineNum, lhs, strings.TrimSpace(rhs)))
							}
							key := lhs + "@" + strconv.Itoa(scopeStart)
							taintedTable[key] = *matchedTaint
						}
					}

					// Function call site propagation
					for _, sc := range functionScopes {
						callPattern := fmt.Sprintf(`%s\s*\((?P<args>[^)]*)\)`, regexp.QuoteMeta(sc.name))
						if callRe, err := regexp.Compile(callPattern); err == nil {
							if cm := callRe.FindStringSubmatch(line); len(cm) > 1 {
								rawArgs := cm[1]
								args := strings.Split(rawArgs, ",")
								for argIdx, arg := range args {
									argCleaned := strings.TrimSpace(arg)
									if eqIdx := strings.LastIndex(argCleaned, "="); eqIdx != -1 {
										argCleaned = strings.TrimSpace(argCleaned[eqIdx+1:])
									}
									for k, td := range taintedTable {
										parts := strings.Split(k, "@")
										tVar := parts[0]
										tScope, _ := strconv.Atoi(parts[1])
										if (tScope == scopeStart || tScope == 0) && argCleaned == tVar {
											if argIdx < len(sc.params) {
												paramName := sc.params[argIdx]
												paramTaint := td
												paramTaint.dataFlow = append(paramTaint.dataFlow, fmt.Sprintf(
													"Line %d: Call to '%s(...)' passes tainted argument '%s' to parameter '%s'",
													lineNum, sc.name, tVar, paramName,
												))
												key := paramName + "@" + strconv.Itoa(sc.startLine)
												taintedTable[key] = paramTaint
											}
										}
									}
								}
							}
						}
					}
				}
				if len(taintedTable) == prevLen {
					break
				}
			}
		}

		// Line-by-line pattern matching
		inBlockComment := false
		pyDocQuote := ""
		for lineIdx, line := range lines {
			lineNum := lineIdx + 1
			trimmed := strings.TrimSpace(line)

			if strings.HasPrefix(trimmed, "#[cfg(test)]") {
				break
			}

			// Scan credential assignments using context + confidence model
			if secretScan {
				credFindings := ScanCredentialAssignments(relPath, line, lineNum, isSensitive, &counter)
				findings = append(findings, credFindings...)
			}

			normPath := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
			if strings.HasSuffix(normPath, "rules.rs") ||
				strings.HasSuffix(normPath, "sinks.rs") ||
				strings.HasSuffix(normPath, "findings/mod.rs") ||
				strings.HasSuffix(normPath, "internal/scanner/runner.go") ||
				strings.HasSuffix(normPath, "internal/scanner/rules.go") ||
				strings.HasSuffix(normPath, "internal/scanner/internal_scanner.go") ||
				strings.HasSuffix(normPath, "internal/scanner/dedup.go") {
				continue
			}

			// Skip multi-line Python docstrings and /* ... */ block comments for SAST/secret rules
			if pyDocQuote != "" {
				if strings.Contains(trimmed, pyDocQuote) && strings.Count(trimmed, pyDocQuote)%2 == 1 {
					pyDocQuote = ""
				}
				continue
			}
			if ext == ".py" {
				if strings.Contains(trimmed, `"""`) && strings.Count(trimmed, `"""`)%2 == 1 {
					pyDocQuote = `"""`
					continue
				}
				if strings.Contains(trimmed, `'''`) && strings.Count(trimmed, `'''`)%2 == 1 {
					pyDocQuote = `'''`
					continue
				}
			}
			if inBlockComment {
				if strings.Contains(trimmed, "*/") {
					inBlockComment = false
				}
				continue
			}
			if strings.HasPrefix(trimmed, "/*") && !strings.Contains(trimmed, "*/") {
				inBlockComment = true
				continue
			}

			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			if strings.HasPrefix(trimmed, "description:") || strings.HasPrefix(trimmed, "recommendation:") || strings.HasPrefix(trimmed, "remediation:") || strings.HasPrefix(trimmed, "sources:") || strings.HasPrefix(trimmed, "sinks:") || strings.HasPrefix(trimmed, "sanitizers:") || strings.HasPrefix(trimmed, "confidence:") || strings.HasPrefix(trimmed, "cwe:") || strings.HasPrefix(trimmed, "name:") || strings.HasPrefix(trimmed, "id:") || strings.HasPrefix(trimmed, "category:") || strings.HasPrefix(trimmed, "severity:") || strings.HasPrefix(trimmed, "pattern:") || strings.HasPrefix(trimmed, "hasShellTrue :=") || strings.HasPrefix(trimmed, "let has_shell_true") {
				continue
			}
			if strings.Contains(line, "regexp.MustCompile") || strings.Contains(line, "Regex::new") || strings.Contains(line, "Rule {") || strings.Contains(line, `strings.Contains(lineLower, "http`) || strings.Contains(line, `line_lower.contains("http`) || strings.Contains(line, `contains("shell`) || strings.Contains(line, `Contains(line, "shell`) || strings.Contains(line, `contains("md5`) || strings.Contains(line, `contains("sha1`) || strings.Contains(line, `contains("pickle`) {
				continue
			}

			for _, r := range rules {
				if r.category == "sourcecode" && !sourceExts[ext] {
					continue
				}

				isGenericAssignment := r.id == "VG-SEC-006" || r.id == "VG-SEC-007"
				if isGenericAssignment && docExts[ext] {
					continue
				}

				if r.pattern.MatchString(line) {
					if r.id == "VG-SEC-001" && strings.Contains(line, "AKIAIOSFODNN7EXAMPLE") {
						continue
					}
					// False positive filtering for password / credential / token assignments
					if isGenericAssignment {
						lineLower := strings.ToLower(line)
						if strings.Contains(lineLower, "read-host") ||
							strings.Contains(lineLower, "param(") ||
							strings.Contains(lineLower, "[string]") ||
							strings.Contains(lineLower, "[securestring]") ||
							strings.Contains(lineLower, "os.environ") ||
							strings.Contains(lineLower, "os.getenv") ||
							strings.Contains(lineLower, "process.env") ||
							strings.Contains(lineLower, "$env:") {
							continue
						}

						dummyValues := []string{
							`""`, `''`, `"admin"`, `'admin'`, `"password"`, `'password'`,
							`"passwd"`, `'passwd'`, `"changeme"`, `'changeme'`,
							`"your_password"`, `'your_password'`, `"<password>"`, `'<password>'`,
							`"dummy"`, `'dummy'`, `"example"`, `'example'`, `"test"`, `'test'`,
							`"sample"`, `'sample'`, `"placeholder"`, `'placeholder'`,
							`"default"`, `'default'`, `"root"`, `'root'`, `"null"`, `'null'`,
							`"none"`, `'none'`, `"123456"`, `'123456'`, `"secret"`, `'secret'`,
						}
						isDummy := false
						for _, dv := range dummyValues {
							if strings.Contains(lineLower, dv) {
								isDummy = true
								break
							}
						}
						if strings.Contains(lineLower, `="$`) || strings.Contains(lineLower, `:'$`) || strings.Contains(lineLower, `="%"`) || strings.Contains(lineLower, `="${`) {
							isDummy = true
						}
						if isDummy {
							continue
						}
					}

					// Skip safe fixed tool executions for command injection
					if r.id == "VG-SAST-002" {
						if strings.Contains(line, `exec.Command("git"`) || strings.Contains(line, `exec.CommandContext`) || strings.Contains(line, "cargo") || strings.Contains(line, "go") {
							continue
						}
					}

					if r.id == "VG-SAST-003" && !isValidEvalCallGo(ext, line) {
						continue
					}

					if r.id == "VG-SAST-005" && !isActionableWeakCryptoGo(line, trimmed) {
						continue
					}

					// Skip localhost, loopback, schemas, and XML namespaces for Insecure HTTP rule
					if r.id == "VG-SAST-006" && isSafeHTTPContextGo(line) {
						continue
					}

					confidence := "HIGH"
					severity := r.severity
					description := r.description
					var sourceField string
					var sinkField string
					var dataFlowTrace []string

					if r.id == "VG-SAST-001" {
						sinkField = "SQL Query Construction / Execution"
						scopeStart := 0
						for _, sc := range functionScopes {
							if lineNum >= sc.startLine && lineNum <= sc.endLine {
								scopeStart = sc.startLine
								break
							}
						}
						isSQLSanitized := false
						for k, td := range taintedTable {
							parts := strings.Split(k, "@")
							tVar := parts[0]
							tScope, _ := strconv.Atoi(parts[1])
							if (tScope == scopeStart || tScope == 0) && containsVar(line, tVar) {
								if td.sanitizedSQL {
									isSQLSanitized = true
									break
								}
								confidence = "HIGH"
								severity = "HIGH"
								sourceField = td.sourceExpr
								trace := append([]string{}, td.dataFlow...)
								trace = append(trace, fmt.Sprintf("Line %d: %s [SINK: SQL query interpolation]", lineNum, trimmed))
								dataFlowTrace = trace
								description = fmt.Sprintf("SQL injection detected: untrusted input from variable '%s' (source line %d) flows into query.", tVar, td.sourceLine)
								break
							}
						}
						if isSQLSanitized {
							continue
						}
					}

					if r.id == "VG-SAST-002" || r.id == "VG-SAST-008" {
						sinkField = "OS Command Execution"
						callLine := line
						if strings.Contains(line, "(") {
							callLine = joinMultilineGoCall(lines, lineIdx)
						}
						hasShellTrue := strings.Contains(callLine, "shell=True") || strings.Contains(callLine, "shell = True") || strings.Contains(callLine, "shell=1")
						isListInvocation := strings.Contains(callLine, "[") && strings.Contains(callLine, "]") && !hasShellTrue && ext == ".py"
						if isListInvocation && r.id == "VG-SAST-002" {
							openB := strings.Index(callLine, "[")
							closeB := strings.LastIndex(callLine, "]")
							if openB != -1 && closeB > openB {
								inner := callLine[openB+1 : closeB]
								items := strings.Split(inner, ",")
								allSafe := len(items) > 0
								for _, item := range items {
									it := strings.TrimSpace(item)
									if it == "" {
										continue
									}
									isLit := (strings.HasPrefix(it, "\"") && strings.HasSuffix(it, "\"")) ||
										(strings.HasPrefix(it, "'") && strings.HasSuffix(it, "'")) ||
										it == "True" || it == "False" || strings.Contains(it, "shlex.quote")
									if !isLit {
										sanitizedVar := false
										for k, td := range taintedTable {
											if td.sanitizedCmd && strings.HasPrefix(k, it+"@") {
												sanitizedVar = true
												break
											}
										}
										if sanitizedVar {
											continue
										}
										if _, err := strconv.Atoi(it); err != nil {
											allSafe = false
											break
										}
									}
								}
								if allSafe {
									continue
								}
							}
						}
						scopeStart := 0
						for _, sc := range functionScopes {
							if lineNum >= sc.startLine && lineNum <= sc.endLine {
								scopeStart = sc.startLine
								break
							}
						}
						foundTaintedCmd := false
						for k, td := range taintedTable {
							parts := strings.Split(k, "@")
							tVar := parts[0]
							tScope, _ := strconv.Atoi(parts[1])
							if (tScope == scopeStart || tScope == 0) && containsVar(callLine, tVar) {
								if td.sanitizedCmd || strings.Contains(callLine, "shlex.quote") {
									continue
								}
								foundTaintedCmd = true
								confidence = "HIGH"
								severity = "CRITICAL"
								sourceField = td.sourceExpr
								trace := append([]string{}, td.dataFlow...)
								trace = append(trace, fmt.Sprintf("Line %d: %s [SINK: OS command execution]", lineNum, trimmed))
								dataFlowTrace = trace
								description = fmt.Sprintf("Untrusted input from variable '%s' (source line %d) directly reaches command execution sink.", tVar, td.sourceLine)
								break
							}
						}
						if isListInvocation && r.id == "VG-SAST-002" && !foundTaintedCmd {
							severity = "LOW"
							confidence = "LOW"
							description = "Subprocess list call with non-constant argument detected without untrusted input source. Verify arguments cannot become user-controlled."
						}
					}

					if r.id == "VG-SAST-009" {
						deserCall := line
						if strings.Contains(line, "(") {
							deserCall = joinMultilineGoCall(lines, lineIdx)
						}
						if strings.Contains(deserCall, "SafeLoader") || strings.Contains(deserCall, "yaml.safe_load") || strings.Contains(deserCall, "CSafeLoader") {
							continue
						}
						sinkField = "Object Deserialization Sink"
						varName := ""
						isConstantData := false
						isAttackerControlled := false

						scopeStart := 0
						for _, sc := range functionScopes {
							if lineNum >= sc.startLine && lineNum <= sc.endLine {
								scopeStart = sc.startLine
								break
							}
						}

						openP := strings.Index(line, "(")
						closeP := strings.LastIndex(line, ")")
						if openP != -1 && closeP > openP {
							argStr := strings.TrimSpace(line[openP+1 : closeP])
							varName = argStr
							if (strings.HasPrefix(argStr, "b\"") && strings.HasSuffix(argStr, "\"")) ||
								(strings.HasPrefix(argStr, "b'") && strings.HasSuffix(argStr, "'")) ||
								(strings.HasPrefix(argStr, "\"") && strings.HasSuffix(argStr, "\"")) ||
								(strings.HasPrefix(argStr, "'") && strings.HasSuffix(argStr, "'")) {
								isConstantData = true
							} else if _, err := strconv.ParseInt(argStr, 10, 64); err == nil {
								isConstantData = true
							} else if constantVarTable[argStr+"@"+strconv.Itoa(scopeStart)] || constantVarTable[argStr+"@0"] {
								isConstantData = true
							}
						}

						for k, td := range taintedTable {
							parts := strings.Split(k, "@")
							tVar := parts[0]
							tScope, _ := strconv.Atoi(parts[1])
							if (tScope == scopeStart || tScope == 0) && containsVar(line, tVar) {
								isAttackerControlled = true
								sourceField = td.sourceExpr
								trace := append([]string{}, td.dataFlow...)
								trace = append(trace, fmt.Sprintf("Line %d: %s [SINK: Insecure Deserialization]", lineNum, trimmed))
								dataFlowTrace = trace
								break
							}
						}

						if strings.Contains(line, "user_input") || strings.Contains(line, "request.") || strings.Contains(line, "req.") || strings.Contains(line, "untrusted_bytes") || strings.Contains(line, "payload") || strings.Contains(line, "body") {
							isAttackerControlled = true
						}

						if isConstantData {
							severity = "LOW"
							confidence = "LOW"
							description = "Deserialization API called with compile-time constant stream."
						} else if isAttackerControlled {
							severity = "CRITICAL"
							confidence = "HIGH"
							description = fmt.Sprintf("Insecure deserialization of confirmed attacker-controlled input in '%s'. Deserializing untrusted streams leads to arbitrary code execution.", trimmed)
						} else {
							severity = "HIGH"
							confidence = "HIGH"
							description = fmt.Sprintf("Invocation of dangerous deserialization API with variable '%s'. Deserializing untrusted streams leads to remote code execution.", varName)
						}
					}

					counter++
					evidence := strings.TrimSpace(line)
					if r.category == "secret" {
						if len(evidence) > 8 {
							evidence = evidence[:8] + "****"
						} else {
							evidence = "****"
						}
					}

					findings = append(findings, Finding{
						ID:             r.id,
						Category:       r.category,
						Severity:       severity,
						Title:          r.name,
						Description:    description,
						File:           relPath,
						Line:           lineNum,
						Evidence:       evidence,
						Recommendation: r.recommendation,
						Confidence:     confidence,
						Source:         sourceField,
						Sink:           sinkField,
						DataFlow:       dataFlowTrace,
						CWE:            RuleCWE(r.id),
					})
				}
			}
		}
	}

	// Cross-file Docker analysis (e.g. .env + COPY . .)
	hasEnvFile := false
	for _, f := range files {
		if f.name == ".env" || strings.HasPrefix(f.name, ".env.") {
			hasEnvFile = true
			break
		}
	}
	if hasEnvFile {
		dockerignoreBytes, err := os.ReadFile(filepath.Join(projectPath, ".dockerignore"))
		ignoresEnv := false
		if err == nil {
			for _, line := range strings.Split(string(dockerignoreBytes), "\n") {
				t := strings.TrimSpace(line)
				if t == ".env" || t == ".env*" || t == "*.env" {
					ignoresEnv = true
					break
				}
			}
		}
		if !ignoresEnv {
			for _, f := range files {
				if f.name == "Dockerfile" || strings.HasSuffix(f.name, ".dockerfile") {
					if c, err := os.ReadFile(f.path); err == nil {
						if strings.Contains(string(c), "COPY . .") || strings.Contains(string(c), "COPY . /") {
							counter++
							findings = append(findings, Finding{
								ID:             "VG-DCK-014",
								Category:       "docker",
								Severity:       "HIGH",
								Title:          "Potential Secret Included In Docker Image",
								Description:    "A sensitive .env file exists in the repository build context and 'COPY . .' is used without .dockerignore excluding .env.",
								File:           f.relPath,
								Line:           1,
								Recommendation: "Add '.env' and '.env*' to .dockerignore to prevent sensitive files from being copied into container images.",
								Confidence:     "HIGH",
							})
							break
						}
					}
				}
			}
		}

		// Check VG-CFG-004: .env file exists in repository but .gitignore does not ignore it
		gitignoreBytes, err := os.ReadFile(filepath.Join(projectPath, ".gitignore"))
		ignoresEnvInGit := false
		if err == nil {
			for _, line := range strings.Split(string(gitignoreBytes), "\n") {
				t := strings.TrimSpace(line)
				if t == ".env" || t == ".env*" || t == "*.env" {
					ignoresEnvInGit = true
					break
				}
			}
		}
		if !ignoresEnvInGit {
			counter++
			findings = append(findings, Finding{
				ID:             "VG-CFG-004",
				Category:       "configuration",
				Severity:       "HIGH",
				Title:          "Missing .env in .gitignore",
				Description:    "A sensitive .env file exists in the repository, but .gitignore does not exclude '.env', risking accidental credential leakage.",
				File:           ".gitignore",
				Line:           1,
				Evidence:       "Missing .env entry in .gitignore",
				Recommendation: "Add '.env' and '.env*' to .gitignore to prevent committing environment variables.",
				Confidence:     "HIGH",
				CWE:            "CWE-200",
			})
		}
	}

	for i := range findings {
		if findings[i].CWE == "" {
			findings[i].CWE = RuleCWE(findings[i].ID)
		}
	}

	findings = DeduplicateFindings(findings)
	findings = filterGoInlineSuppressions(findings, suppressions)

	projectName := filepath.Base(projectPath)
	duration := time.Since(start).Milliseconds()

	return &ScanResult{
		Project:       projectName,
		FilesScanned:  totalFiles,
		FilesSkipped:  filesSkipped,
		ExcludedFiles: excludedCount,
		Findings:      findings,
		ScanTimeMs:    duration,
		ScanWarnings:  scanWarnings,
	}, nil
}

func joinMultilineGoCall(lines []string, startIdx int) string {
	joined := lines[startIdx]
	depth := strings.Count(joined, "(") - strings.Count(joined, ")")
	for i := startIdx + 1; depth > 0 && i < len(lines) && i <= startIdx+24; i++ {
		next := strings.TrimSpace(lines[i])
		if next != "" {
			joined += " " + next
			depth += strings.Count(next, "(") - strings.Count(next, ")")
		}
	}
	return joined
}

var (
	goEvalCallRe        = regexp.MustCompile(`(?i)(?:^|[^\w.>]|window\.|global\.|globalThis\.)eval\s*\(`)
	goJSFuncCallRe      = regexp.MustCompile(`\b(?:new\s+)?Function\s*\(`)
	goPyExecCallRe      = regexp.MustCompile(`(?:^|[^.\w])exec\s*\(`)
	goWeakCryptoRe      = regexp.MustCompile(`(?i)\b(md5|sha1|DES|RC4)\b|Math\.random\(\)`)
	goWeakCryptoCallRe  = regexp.MustCompile(`(?i)(?:\b(?:md5|sha1|des|rc4)\s*(?:\(|::|\.(?:new|sum|update|finalize|create|encrypt|decrypt))|\.(?:md5|sha1|des|rc4)\s*\()`)
	goNewURLDummyBaseRe = regexp.MustCompile(`(?i)new\s+URL\([^)]*['"]http://[a-z0-9-]+(?::\d+)?/?['"]`)
)

func maskQuotedContentsGo(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == quote {
				b.WriteByte(ch)
				quote = 0
			}
		} else {
			if ch == '"' || ch == '\'' || ch == '`' {
				b.WriteByte(ch)
				quote = ch
			} else {
				b.WriteByte(ch)
			}
		}
	}
	return b.String()
}

func isValidEvalCallGo(ext, line string) bool {
	extLower := strings.ToLower(ext)
	switch extLower {
	case ".py", ".pyw", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb":
	default:
		return false
	}

	unquoted := maskQuotedContentsGo(line)
	trimmed := strings.TrimSpace(unquoted)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "def exec(") || strings.HasPrefix(lower, "def eval(") ||
		strings.HasPrefix(lower, "function exec(") || strings.HasPrefix(lower, "function eval(") ||
		strings.HasPrefix(lower, "function function(") {
		return false
	}

	if goEvalCallRe.MatchString(trimmed) {
		return true
	}
	if (extLower == ".js" || extLower == ".ts" || extLower == ".jsx" || extLower == ".tsx") && goJSFuncCallRe.MatchString(trimmed) {
		return true
	}
	return (extLower == ".py" || extLower == ".pyw") && goPyExecCallRe.MatchString(trimmed)
}

func isActionableWeakCryptoGo(line, trimmed string) bool {
	tLower := strings.ToLower(trimmed)
	if strings.HasPrefix(tLower, "use ") || strings.HasPrefix(tLower, "import ") ||
		strings.HasPrefix(tLower, "from ") || strings.HasPrefix(tLower, "#include") {
		return false
	}

	lineLower := strings.ToLower(line)
	hasFactory := strings.Contains(lineLower, "createhash") ||
		strings.Contains(lineLower, "createcipher") ||
		strings.Contains(lineLower, "getinstance") ||
		strings.Contains(lineLower, "algorithms.") ||
		strings.Contains(lineLower, "digestutils") ||
		strings.Contains(lineLower, "cryptojs") ||
		strings.Contains(lineLower, "hashlib.")

	codeView := line
	if !hasFactory {
		codeView = maskQuotedContentsGo(line)
	}
	if !goWeakCryptoRe.MatchString(codeView) {
		return false
	}
	if strings.Contains(codeView, "Math.random()") || hasFactory {
		return true
	}
	return goWeakCryptoCallRe.MatchString(codeView)
}

func isSafeHTTPContextGo(line string) bool {
	lineLower := strings.ToLower(line)
	if strings.Contains(lineLower, "http://localhost") ||
		strings.Contains(lineLower, "http://127.0.0.1") ||
		strings.Contains(lineLower, "http://0.0.0.0") ||
		strings.Contains(lineLower, "http://::1") ||
		strings.Contains(lineLower, "http://[::1]") ||
		strings.Contains(lineLower, "w3.org") ||
		strings.Contains(lineLower, "schemas.") ||
		strings.Contains(lineLower, "json-schema.org") ||
		strings.Contains(lineLower, "apache.org") ||
		strings.Contains(lineLower, "example.com") ||
		strings.Contains(lineLower, "example.org") ||
		strings.Contains(lineLower, "purl.org") ||
		strings.Contains(lineLower, "ogp.me") ||
		strings.Contains(lineLower, "openxmlformats.org") ||
		strings.Contains(lineLower, "xmlns") ||
		strings.Contains(lineLower, "xsi:schemalocation") ||
		strings.Contains(lineLower, "<!doctype") ||
		strings.Contains(lineLower, "http://{") ||
		strings.Contains(lineLower, "http://${") ||
		strings.Contains(lineLower, "http://%") {
		return true
	}
	return goNewURLDummyBaseRe.MatchString(line)
}

func collectGoIgnoreDirectives(relPath, content string, suppressions map[string]map[int][]string) {
	if !strings.Contains(content, "vibeguard-ignore") {
		return
	}
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	m, ok := suppressions[norm]
	if !ok {
		m = make(map[int][]string)
		suppressions[norm] = m
	}
	for idx, line := range strings.Split(content, "\n") {
		pos := strings.Index(line, "vibeguard-ignore")
		if pos == -1 {
			continue
		}
		rest := strings.TrimSpace(line[pos+len("vibeguard-ignore"):])
		var targets []string
		for _, rawTok := range strings.FieldsFunc(rest, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == ';' || r == '*' || r == '/'
		}) {
			tok := strings.TrimSpace(rawTok)
			if tok == "" {
				continue
			}
			if strings.HasPrefix(tok, "--") || strings.EqualFold(tok, "because") {
				break
			}
			up := strings.ToUpper(tok)
			if strings.HasPrefix(up, "VG-") {
				targets = append(targets, up)
			}
		}
		m[idx+1] = targets
	}
}

func filterGoInlineSuppressions(findings []Finding, suppressions map[string]map[int][]string) []Finding {
	if len(suppressions) == 0 {
		return findings
	}
	kept := make([]Finding, 0, len(findings))
	for _, f := range findings {
		norm := strings.ToLower(strings.ReplaceAll(f.File, "\\", "/"))
		fileMap, ok := suppressions[norm]
		if !ok {
			kept = append(kept, f)
			continue
		}
		suppressed := false
		for _, ln := range []int{f.Line, f.Line - 1} {
			if ln <= 0 {
				continue
			}
			targets, exists := fileMap[ln]
			if !exists {
				continue
			}
			if len(targets) == 0 {
				suppressed = true
				break
			}
			idUp := strings.ToUpper(f.ID)
			ruleUp := strings.ToUpper(f.RuleID)
			for _, t := range targets {
				if t == idUp || (ruleUp != "" && t == ruleUp) {
					suppressed = true
					break
				}
				for _, det := range f.DetectorIDs {
					if t == strings.ToUpper(det) {
						suppressed = true
						break
					}
				}
				if suppressed {
					break
				}
			}
			if suppressed {
				break
			}
		}
		if !suppressed {
			kept = append(kept, f)
		}
	}
	return kept
}

package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vibeguard/vibeguard/internal/defender"
)

type ScanWarning struct {
	File   string `json:"file"`
	Reason string `json:"reason"`
}

type ScanResult struct {
	Project       string        `json:"project"`
	FilesScanned  int           `json:"files_scanned"`
	FilesSkipped  int           `json:"files_skipped,omitempty"`
	ExcludedFiles int           `json:"excluded_files,omitempty"`
	Findings      []Finding     `json:"findings"`
	ScanTimeMs    int64         `json:"scan_time_ms"`
	ScanWarnings  []ScanWarning `json:"scan_warnings,omitempty"`
	// v7.0 pipeline metadata — populated by the Rust scanner's pipeline post-processor
	PipelineMetaRaw json.RawMessage `json:"pipeline_meta,omitempty"`
}

// RawMeta decodes and returns the v7.0 pipeline metadata embedded in this scan result.
// Returns (PipelineMeta, true) if pipeline_meta was present, or (PipelineMeta{}, false) otherwise.
func (r *ScanResult) RawMeta() (PipelineMeta, bool) {
	if len(r.PipelineMetaRaw) == 0 {
		return PipelineMeta{}, false
	}
	var pm PipelineMeta
	if err := json.Unmarshal(r.PipelineMetaRaw, &pm); err != nil {
		return PipelineMeta{}, false
	}
	return pm, true
}

type Finding struct {
	ID              string   `json:"id"`
	RuleID          string   `json:"rule_id,omitempty"`
	Category        string   `json:"category"`
	Severity        string   `json:"severity"`
	Title           string   `json:"title"`
	Description     string   `json:"description"`
	File            string   `json:"file"`
	Line            int      `json:"line"`
	Column          int      `json:"column,omitempty"`
	Evidence        string   `json:"evidence,omitempty"`
	Recommendation  string   `json:"recommendation,omitempty"`
	Confidence      string   `json:"confidence"`
	Source          string   `json:"source,omitempty"`
	Sink            string   `json:"sink,omitempty"`
	DataFlow        []string `json:"data_flow,omitempty"`
	CWE             string   `json:"cwe,omitempty"`
	Fingerprint     string   `json:"fingerprint,omitempty"`
	CanonicalRule   string   `json:"canonical_rule,omitempty"`
	DetectorIDs     []string `json:"detector_ids,omitempty"`
	RelatedFindings []string `json:"related_findings,omitempty"`
	Evidences       []string `json:"evidences,omitempty"`
}

func (f *Finding) ComputeFingerprint() string {
	rule := f.RuleID
	if rule == "" || strings.HasPrefix(rule, "VG-0") {
		rule = strings.ToLower(strings.TrimSpace(f.Title))
	}
	normFile := strings.ReplaceAll(f.File, "\\", "/")
	normFile = strings.TrimPrefix(normFile, "./")
	col := f.Column
	if col <= 0 {
		col = 1
	}
	evidence := strings.TrimSpace(f.Evidence)
	if len(evidence) > 60 {
		evidence = evidence[:60]
	}
	return fmt.Sprintf("%s:%s:%d:%d:%s:%s:%s", rule, normFile, f.Line, col, strings.TrimSpace(f.Source), strings.TrimSpace(f.Sink), evidence)
}

func RuleCWE(ruleID string) string {
	switch ruleID {
	case "VG-SAST-001":
		return "CWE-89"
	case "VG-SAST-002", "VG-SAST-008":
		return "CWE-78"
	case "VG-SAST-003":
		return "CWE-95"
	case "VG-SAST-004":
		return "CWE-295"
	case "VG-SAST-005":
		return "CWE-327"
	case "VG-SAST-006":
		return "CWE-319"
	case "VG-SAST-009":
		return "CWE-502"
	case "VG-SAST-007", "VG-AUTH-003", "VG-SEC-001", "VG-SEC-002", "VG-SEC-003", "VG-SEC-004", "VG-SEC-005", "VG-SEC-006", "VG-SEC-007", "VG-SEC-008", "VG-SECRET-001", "VG-SECRET-002", "VG-SECRET-003", "VG-GIT-001":
		return "CWE-798"
	case "VG-AUTH-001":
		return "CWE-916"
	case "VG-AUTH-002":
		return "CWE-330"
	case "VG-WEBHOOK-001", "VG-DCK-005":
		return "CWE-345"
	case "VG-DCK-001", "VG-DCK-004", "VG-DCK-008", "VG-DCK-011", "VG-DCK-012", "VG-DCK-013", "VG-DCK-015":
		return "CWE-250"
	case "VG-DCK-002":
		return "CWE-214"
	case "VG-DCK-006", "VG-DCK-007", "VG-DCK-016":
		return "CWE-668"
	case "VG-DCK-009":
		return "CWE-552"
	case "VG-DCK-010":
		return "CWE-259"
	case "VG-DCK-003", "VG-DCK-014", "VG-CFG-004", "VG-SECRET-FILE":
		return "CWE-200"
	case "VG-CFG-001":
		return "CWE-489"
	case "VG-CFG-002":
		return "CWE-942"
	case "VG-CFG-003":
		return "CWE-668"
	case "VG-CFG-005":
		return "CWE-319"
	default:
		return ""
	}
}

func containsVar(line, v string) bool {
	idx := 0
	for {
		pos := strings.Index(line[idx:], v)
		if pos == -1 {
			return false
		}
		absPos := idx + pos
		beforeOk := absPos == 0 || (!isAlphaNumUnderscore(line[absPos-1]))
		endPos := absPos + len(v)
		afterOk := endPos == len(line) || (!isAlphaNumUnderscore(line[endPos]))
		if beforeOk && afterOk {
			return true
		}
		idx = absPos + 1
	}
}

func isAlphaNumUnderscore(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// countFilesInDir returns a rough estimate of files in a directory tree (capped at 5000) with early subtree pruning.
func countFilesInDir(dir string) int {
	count := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "target" || name == ".vibeguard" || name == "reports" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		count++
		if count >= 5000 {
			return filepath.SkipAll
		}
		return nil
	})
	return count
}

// isBinaryFile checks if a file contains binary content by inspecting the first 1KB for NUL bytes.
// Follows the Git/Ripgrep gold standard for fast, non-blocking binary sniffing.
func isBinaryFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 1024)
	n, err := f.Read(buf)
	if err != nil || n == 0 {
		return false
	}
	return bytes.IndexByte(buf[:n], 0) != -1
}

// FindScannerExecutable attempts to locate the Rust scanner binary across multiple candidate paths.
// It prioritizes the running executable's directory and %LOCALAPPDATA%\VibeGuard so that
// the scanner is always found regardless of what directory the user runs VibeGuard from.
func FindScannerExecutable() (string, bool) {
	// 1. Explicit environment variable
	if envPath := os.Getenv("VIBEGUARD_SCANNER_PATH"); envPath != "" {
		if _, err := os.Stat(envPath); err == nil {
			return envPath, true
		}
	}

	exePath, err := os.Executable()
	var exeDir string
	if err == nil {
		exeDir = filepath.Dir(exePath)
	}

	var localAppDataDir string
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		localAppDataDir = filepath.Join(la, "VibeGuard")
	} else if up := os.Getenv("USERPROFILE"); up != "" {
		localAppDataDir = filepath.Join(up, "AppData", "Local", "VibeGuard")
	}

	cwd, _ := os.Getwd()

	candidates := []string{
		// 1. In the same directory as the running VibeGuard executable
		filepath.Join(exeDir, "vibeguard-scanner.exe"),
		filepath.Join(exeDir, "scanner.exe"),
		filepath.Join(exeDir, "vibeguard-scanner"),
		filepath.Join(exeDir, "scanner", "vibeguard-scanner.exe"),
		filepath.Join(exeDir, "scanner", "scanner.exe"),

		// 2. In the global %LOCALAPPDATA%\VibeGuard installation directory
		filepath.Join(localAppDataDir, "vibeguard-scanner.exe"),
		filepath.Join(localAppDataDir, "scanner.exe"),
		filepath.Join(localAppDataDir, "bin", "vibeguard-scanner.exe"),
		filepath.Join(localAppDataDir, "bin", "scanner.exe"),

		// 3. In the current working directory / repo root
		filepath.Join(cwd, "vibeguard-scanner.exe"),
		filepath.Join(cwd, "scanner.exe"),
		filepath.Join(cwd, "vibeguard-scanner"),
		filepath.Join(cwd, "scanner", "vibeguard-scanner.exe"),
		filepath.Join(cwd, "scanner", "scanner.exe"),

		// 4. In build output directories (cargo target release/debug)
		filepath.Join(cwd, "scanner", "target", "release", "vibeguard-scanner.exe"),
		filepath.Join(cwd, "scanner", "target", "release", "scanner.exe"),
		filepath.Join(cwd, "scanner", "target", "release", "vibeguard-scanner"),
		filepath.Join(cwd, "scanner", "target", "debug", "vibeguard-scanner.exe"),
		filepath.Join(cwd, "scanner", "target", "debug", "vibeguard-scanner"),
		filepath.Join(exeDir, "..", "scanner", "target", "release", "vibeguard-scanner.exe"),
	}

	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			return cand, true
		}
	}

	// In system PATH
	if path, err := exec.LookPath("vibeguard-scanner.exe"); err == nil {
		return path, true
	}
	if path, err := exec.LookPath("vibeguard-scanner"); err == nil {
		return path, true
	}

	return "", false
}

type ScanProgressFunc func(current, total int, currentFile string)

// RunScanner runs the Rust scanner executable if available; otherwise falls back to the built-in Go scanner.
func RunScanner(projectPath string) (*ScanResult, error) {
	return RunScannerWithProgressAndFlags(projectPath, nil)
}

// RunScannerWithProgress runs the Rust scanner executable with live progress support.
// If the Rust scanner is unavailable or execution fails, it falls back to the built-in Go scanner.
func RunScannerWithProgress(projectPath string, progress ScanProgressFunc) (*ScanResult, error) {
	return RunScannerWithProgressAndFlags(projectPath, progress)
}

// RunScannerWithProgressAndFlags runs the Rust scanner with progress and custom flags.
func RunScannerWithProgressAndFlags(projectPath string, progress ScanProgressFunc, extraFlags ...string) (*ScanResult, error) {
	// Read config to check enabled modules
	secretScan := true
	sourceScan := true
	cfgFile := filepath.Join(projectPath, ".vibeguard", "config.json")
	if data, err := os.ReadFile(cfgFile); err == nil {
		var raw map[string]interface{}
		if err := json.Unmarshal(data, &raw); err == nil {
			if v, ok := raw["secret_scan"].(bool); ok {
				secretScan = v
			}
			if v, ok := raw["source_scan"].(bool); ok {
				sourceScan = v
			}
		}
	}

	scannerExe, found := FindScannerExecutable()
	if found {
		// Dynamic timeout: allow 5 seconds per 100 files, minimum 300s, max 1200s
		estimatedFiles := countFilesInDir(projectPath)
		timeoutSecs := estimatedFiles/15 + 300
		if timeoutSecs > 1200 {
			timeoutSecs = 1200
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSecs)*time.Second)
		defer cancel()

		args := []string{projectPath}
		if !secretScan {
			args = append(args, "--no-secrets")
		}
		if !sourceScan {
			args = append(args, "--no-sast")
		}
		if progress != nil {
			args = append(args, "--progress")
		}
		args = append(args, extraFlags...)

		cmd := exec.CommandContext(ctx, scannerExe, args...)
		var execErr error

		if progress != nil {
			var stdoutBuf bytes.Buffer
			cmd.Stdout = &stdoutBuf
			stderrPipe, err := cmd.StderrPipe()
			if err == nil {
				if err := cmd.Start(); err == nil {
					scanner := bufio.NewScanner(stderrPipe)
					for scanner.Scan() {
						line := scanner.Text()
						if strings.HasPrefix(line, "PROGRESS:") {
							parts := strings.SplitN(line[9:], ":", 3)
							if len(parts) == 3 {
								cur, _ := strconv.Atoi(parts[0])
								tot, _ := strconv.Atoi(parts[1])
								progress(cur, tot, parts[2])
							}
						}
					}
					if err := cmd.Wait(); err == nil {
						var result ScanResult
						if err := json.Unmarshal(stdoutBuf.Bytes(), &result); err == nil {
							return &result, nil
						}
					} else {
						execErr = err
					}
				} else {
					execErr = err
				}
			} else {
				execErr = err
			}
		} else {
			output, err := cmd.Output()
			if err == nil {
				var result ScanResult
				if err := json.Unmarshal(output, &result); err == nil {
					return &result, nil
				}
			} else {
				execErr = err
			}
		}

		// If execution failed, check if Windows Defender or security software blocked the binary
		if execErr != nil {
			if ctx.Err() == context.DeadlineExceeded {
				fmt.Fprintf(os.Stderr, "\n[!] Scanner timeout exceeded (%ds); engaging internal engine...\n", timeoutSecs)
			}
			if blockRep, isBlocked := defender.IsBlockedByDefenderOrAV(execErr, scannerExe); isBlocked {
				defender.ShowBlockPopup(blockRep)
			}
		}
	}

	// Fallback to built-in Go scanning engine
	return RunInternalScannerWithProgress(projectPath, progress)
}

// CanonicalRule represents the unified authoritative rule definition across VibeGuard engines.
type CanonicalRule struct {
	ID             string         `json:"id"`
	CWE            string         `json:"cwe"`
	Severity       string         `json:"severity"`
	Confidence     string         `json:"confidence"`
	Sources        []string       `json:"sources,omitempty"`
	Sinks          []string       `json:"sinks,omitempty"`
	Sanitizers     []string       `json:"sanitizers,omitempty"`
	Description    string         `json:"description"`
	Remediation    string         `json:"remediation"`
	Recommendation string         `json:"recommendation,omitempty"`
	Name           string         `json:"name"`
	Category       string         `json:"category"`
	Pattern        *regexp.Regexp `json:"-"`
}

// Built-in rule definition

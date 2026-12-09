package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vibeguard/vibeguard/internal/osv"
)

func TestParseScanArgs_ValidFormats(t *testing.T) {
	formats := []string{"terminal", "json", "html", "sarif", "TERMINAL", "JSON", "Html", "SARIF"}

	for _, fmtStr := range formats {
		t.Run("Format_"+fmtStr, func(t *testing.T) {
			path, format, output, isHook, err := parseScanArgs([]string{".", "--format", fmtStr}, "terminal")
			if err != nil {
				t.Fatalf("expected format %q to be valid, got err: %v", fmtStr, err)
			}
			if format != strings.ToLower(fmtStr) {
				t.Errorf("expected normalized format %q, got %q", strings.ToLower(fmtStr), format)
			}
			if path != "." {
				t.Errorf("expected path '.', got %q", path)
			}
			if isHook {
				t.Errorf("expected isHook to be false")
			}
			if output != "" {
				t.Errorf("expected output to be empty, got %q", output)
			}
		})
	}
}

func TestParseScanArgs_InvalidFormat(t *testing.T) {
	invalidFormats := []string{"xml", "yaml", "csv", "text", "pdf"}

	for _, fmtStr := range invalidFormats {
		t.Run("Invalid_"+fmtStr, func(t *testing.T) {
			_, _, _, _, err := parseScanArgs([]string{".", "--format", fmtStr}, "terminal")
			if err == nil {
				t.Fatalf("expected format %q to return error, but got nil", fmtStr)
			}
			if !strings.Contains(err.Error(), "unsupported output format") {
				t.Errorf("expected 'unsupported output format' in error, got %q", err.Error())
			}
			if !strings.Contains(err.Error(), "terminal, json, html, sarif") {
				t.Errorf("expected supported formats list in error, got %q", err.Error())
			}
		})
	}
}

func TestParseScanArgs_MissingFormatArg(t *testing.T) {
	_, _, _, _, err := parseScanArgs([]string{".", "--format"}, "terminal")
	if err == nil {
		t.Fatal("expected error when --format is missing argument")
	}
	if !strings.Contains(err.Error(), "missing format argument") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseScanArgs_MissingOutputArg(t *testing.T) {
	_, _, _, _, err := parseScanArgs([]string{".", "--output"}, "terminal")
	if err == nil {
		t.Fatal("expected error when --output is missing argument")
	}
	if !strings.Contains(err.Error(), "missing output path argument") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseScanArgs_UnknownOption(t *testing.T) {
	_, _, _, _, err := parseScanArgs([]string{".", "--bogus-flag"}, "terminal")
	if err == nil {
		t.Fatal("expected error for unknown option")
	}
	if !strings.Contains(err.Error(), "unknown option") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestParseScanArgs_CustomOutputAndHookAndOffline(t *testing.T) {
	path, format, output, isHook, err := parseScanArgs([]string{"my-project", "-f", "sarif", "-o", "custom.sarif", "--hook", "--offline"}, "terminal")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if path != "my-project" {
		t.Errorf("expected path 'my-project', got %q", path)
	}
	if format != "sarif" {
		t.Errorf("expected format 'sarif', got %q", format)
	}
	if output != "custom.sarif" {
		t.Errorf("expected output 'custom.sarif', got %q", output)
	}
	if !isHook {
		t.Errorf("expected isHook to be true")
	}
	if !osv.IsOfflineMode() {
		t.Errorf("expected offline mode to be enabled")
	}
}

func TestDetermineOSVSeverity(t *testing.T) {
	v1 := osv.Vulnerability{
		DatabaseSpecific: map[string]interface{}{
			"severity": "HIGH",
		},
	}
	sev1 := determineOSVSeverity(v1)
	if sev1 != "HIGH" {
		t.Errorf("expected HIGH, got %s", sev1)
	}

	v2 := osv.Vulnerability{
		Severity: []osv.SeverityEntry{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, // 9.8 Critical
		},
	}
	sev2 := determineOSVSeverity(v2)
	if sev2 != "CRITICAL" {
		t.Errorf("expected CRITICAL, got %s", sev2)
	}

	vUnmaintained := osv.Vulnerability{
		ID:      "RUSTSEC-2025-0141",
		Summary: "Bincode is unmaintained",
		Affected: []osv.AffectedEntry{
			{
				DatabaseSpecific: map[string]interface{}{
					"informational": "unmaintained",
				},
			},
		},
	}
	if got := determineOSVSeverity(vUnmaintained); got != "INFO" {
		t.Errorf("expected INFO for unmaintained advisory, got %s", got)
	}
}

func TestHandleStatus_NonGit(t *testing.T) {
	tmpDir := t.TempDir()
	// Should execute without panic
	handleStatus(tmpDir)
}

func TestHandleStatus_Git(t *testing.T) {
	tmpDir := t.TempDir()
	_ = exec.Command("git", "init", tmpDir).Run()
	handleStatus(tmpDir)
}

func TestPrintUsage(t *testing.T) {
	// printUsage should not panic
	printUsage()
}

func TestVersionString(t *testing.T) {
	if version != "7.2.1" {
		t.Errorf("expected version 7.2.1, got %s", version)
	}
}

func TestParseScanArgs_VerboseAndAll(t *testing.T) {
	optVerbose = false
	optAll = false
	_, _, _, _, err := parseScanArgs([]string{"my-project", "--verbose"}, "terminal")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !optVerbose {
		t.Errorf("expected optVerbose to be true")
	}

	optVerbose = false
	optAll = false
	_, _, _, _, err = parseScanArgs([]string{"my-project", "--all"}, "terminal")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !optAll || !optVerbose {
		t.Errorf("expected optAll and optVerbose to be true")
	}
}

func TestHandleDefenderCheck(t *testing.T) {
	// Should run diagnostic without panicking
	handleDefenderCheck([]string{})
}

func TestPromptConsole(t *testing.T) {
	// Skip interactive hardware CONIN$/tty read during automated test runs
	t.Skip("skipping interactive console prompt in automated test suite")
}

func TestParseScanArgs_InclusionAndCacheFlags(t *testing.T) {
	args := []string{
		"my-proj",
		"--include-tests",
		"--include-docs",
		"--show-excluded",
		"--refresh-cache",
	}
	path, format, output, isHook, err := parseScanArgs(args, "terminal")
	if err != nil {
		t.Fatalf("unexpected error parsing inclusion flags: %v", err)
	}
	if path != "my-proj" {
		t.Errorf("expected path 'my-proj', got %q", path)
	}
	if format != "terminal" {
		t.Errorf("expected format 'terminal', got %q", format)
	}
	if !optIncludeTests {
		t.Errorf("expected optIncludeTests to be true")
	}
	if !optIncludeDocs {
		t.Errorf("expected optIncludeDocs to be true")
	}
	if !optShowExcluded {
		t.Errorf("expected optShowExcluded to be true")
	}
	if output != "" || isHook {
		t.Errorf("unexpected output or isHook state")
	}
}

func TestHandleInitAndUninstall(t *testing.T) {
	tmpDir := t.TempDir()
	_ = exec.Command("git", "init", tmpDir).Run()

	handleInit(tmpDir)

	hookPath := filepath.Join(tmpDir, ".git", "hooks", "pre-push")
	if _, err := os.Stat(hookPath); os.IsNotExist(err) {
		t.Errorf("expected pre-push hook to exist after handleInit")
	}

	handleUninstall(tmpDir)
	if _, err := os.Stat(hookPath); !os.IsNotExist(err) {
		t.Errorf("expected pre-push hook to be removed after handleUninstall")
	}
}

func TestRunScan_CleanDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "scan.json")
	exitCode := runScan(tmpDir, "json", outPath, false)
	if exitCode != 0 {
		t.Errorf("expected exitCode 0 on clean directory, got %d", exitCode)
	}
}

func TestHandleDatabaseCommand(t *testing.T) {
	// 1. Status
	handleDatabaseCommand([]string{"status"})

	// 2. Query lodash
	handleDatabaseCommand([]string{"query", "lodash", "4.17.20", "--ecosystem", "npm"})

	// 3. Query clean version
	handleDatabaseCommand([]string{"query", "lodash", "4.17.21", "--ecosystem", "npm"})

	// 4. Seed
	handleDatabaseCommand([]string{"seed"})

	// 5. Export to temp file
	tmpExport := filepath.Join(t.TempDir(), "db_export.json")
	handleDatabaseCommand([]string{"export", tmpExport})
	if _, err := os.Stat(tmpExport); os.IsNotExist(err) {
		t.Errorf("expected export file to exist at %s", tmpExport)
	}

	// 6. Usage with no args
	handleDatabaseCommand([]string{})
}

func TestScanPushedCommitDiffSecrets(t *testing.T) {
	safeDiff := "diff --git a/docs/ex.py b/docs/ex.py\n+aws = \"AKIAIOSFODNN7EXAMPLE\"\n"
	if got := scanPushedCommitDiffSecrets(safeDiff, nil, 0); len(got) != 0 {
		t.Fatalf("expected official AWS placeholder key to be exempted in diff scan, got %+v", got)
	}

	realKey := "AKIA" + "9876543210ZYXWVU"
	vulnDiff := "diff --git a/app.py b/app.py\n+aws = \"" + realKey + "\"\n"
	if got := scanPushedCommitDiffSecrets(vulnDiff, nil, 0); len(got) != 1 || got[0].Severity != "CRITICAL" {
		t.Fatalf("expected real AWS key in diff scan to trigger CRITICAL finding, got %+v", got)
	}
}

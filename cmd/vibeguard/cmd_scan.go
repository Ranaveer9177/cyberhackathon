package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/vibeguard/vibeguard/internal/baseline"
	"github.com/vibeguard/vibeguard/internal/config"
	"github.com/vibeguard/vibeguard/internal/dependencies"
	"github.com/vibeguard/vibeguard/internal/gate"
	"github.com/vibeguard/vibeguard/internal/git"
	"github.com/vibeguard/vibeguard/internal/osv"
	"github.com/vibeguard/vibeguard/internal/report"
	"github.com/vibeguard/vibeguard/internal/risk"
	"github.com/vibeguard/vibeguard/internal/scanner"
)

var diffSecretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"AWS Access Key in Pushed Commit", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"Generic API Key in Pushed Commit", regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*['"][^'"]{8,}`)},
	{"Private Key in Pushed Commit", regexp.MustCompile(`-----BEGIN (RSA|DSA|EC|OPENSSH)? PRIVATE KEY-----`)},
	{"Password Assignment in Pushed Commit", regexp.MustCompile(`(?i)password\s*=\s*"[^"]+"`)},
}

func scanPushedCommitDiffSecrets(pushedCommitDiff string, cfg *config.Config, startID int) []scanner.Finding {
	if pushedCommitDiff == "" {
		return nil
	}
	var findings []scanner.Finding
	diffLines := strings.Split(pushedCommitDiff, "\n")
	var currentFile string
	for _, dLine := range diffLines {
		if strings.HasPrefix(dLine, "diff --git a/") {
			rest := strings.TrimPrefix(dLine, "diff --git a/")
			if idx := strings.LastIndex(rest, " b/"); idx != -1 {
				currentFile = rest[:idx]
			} else {
				currentFile = rest
			}
			currentFile = strings.Trim(currentFile, "\"")
		}
		if currentFile != "" && cfg != nil && cfg.IsExcluded(currentFile) {
			continue
		}
		if strings.HasPrefix(dLine, "+") && !strings.HasPrefix(dLine, "+++") {
			added := dLine[1:]
			for _, sp := range diffSecretPatterns {
				targetLine := added
				if sp.name == "AWS Access Key in Pushed Commit" {
					// Exempt official AWS documentation placeholder while still catching real keys on the same line.
					targetLine = strings.ReplaceAll(added, "AKIAIOSFODNN7EXAMPLE", "")
				}
				if sp.name == "Password Assignment in Pushed Commit" {
					ext := strings.ToLower(filepath.Ext(currentFile))
					if ext == ".md" || ext == ".markdown" || ext == ".rst" || ext == ".txt" || ext == ".html" || ext == ".htm" || ext == ".adoc" {
						continue
					}
					lineLower := strings.ToLower(added)
					if strings.Contains(lineLower, `"admin"`) || strings.Contains(lineLower, `"password"`) || strings.Contains(lineLower, `""`) || strings.Contains(lineLower, `"..."`) || strings.Contains(lineLower, `read-host`) || strings.Contains(lineLower, `param(`) {
						continue
					}
				}
				if sp.re.MatchString(targetLine) {
					masked := strings.TrimSpace(added)
					if len(masked) > 8 {
						masked = masked[:8] + "****"
					}
					findings = append(findings, scanner.Finding{
						ID:             fmt.Sprintf("VG-%03d", startID+len(findings)+1),
						Category:       "secret",
						Severity:       "CRITICAL",
						Title:          sp.name,
						Description:    "Secret detected in the commit being pushed to remote.",
						File:           currentFile,
						Line:           0,
						Evidence:       masked,
						Recommendation: "Rewrite commit history to remove secret before pushing.",
						Confidence:     "HIGH",
					})
					break
				}
			}
		}
	}
	return findings
}

func runScan(projectPath string, format string, customOutput string, isHook bool) int {
	return runScanWithRefs(projectPath, format, customOutput, isHook, nil, false)
}

func runScanWithRefs(projectPath string, format string, customOutput string, isHook bool, explicitRefs []git.PushRef, isVibePush bool) int {
	absPath, err := filepath.Abs(projectPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid project path: %v\n", err)
		return 2
	}

	info, err := os.Stat(absPath)
	if os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "Error: Project path does not exist: %s\n", absPath)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: cannot access project path: %v\n", err)
		return 2
	}
	if !info.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: project path is not a directory: %s\n", absPath)
		return 2
	}

	// Load configuration
	cfg, err := config.LoadConfig(absPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Configuration Error: %v\n", err)
		return 3
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "Configuration Error: %v\n", err)
		return 3
	}

	// Bind OSV cache directory to target project's .vibeguard/cache/osv
	projCache := filepath.Join(absPath, ".vibeguard", "cache", "osv")
	if info, err := os.Stat(filepath.Dir(filepath.Dir(projCache))); err == nil && info.IsDir() {
		osv.SetCacheDir(projCache)
	}

	if optIncludeTests {
		var filtered []string
		for _, ex := range cfg.Exclude {
			if !strings.Contains(strings.ToLower(ex), "test") {
				filtered = append(filtered, ex)
			}
		}
		cfg.Exclude = filtered
	}
	if optIncludeDocs {
		var filtered []string
		for _, ex := range cfg.Exclude {
			low := strings.ToLower(ex)
			if !strings.HasSuffix(low, ".md") && !strings.Contains(low, "doc") && !strings.Contains(low, "report") {
				filtered = append(filtered, ex)
			}
		}
		cfg.Exclude = filtered
	}

	if git.IsGitRepo(absPath) && isHook {
		root, _ := git.FindGitRoot(absPath)
		pushedRefs := explicitRefs
		if len(pushedRefs) == 0 {
			pushedRefs, _ = git.ReadAllPushedRefs()
		}

		if len(pushedRefs) == 0 {
			return scanSingleTarget(absPath, root, cfg, format, customOutput, true, nil, isVibePush, false)
		}

		var activeRefs []git.PushRef
		for _, pr := range pushedRefs {
			if strings.Trim(pr.LocalSHA, "0") == "" {
				continue // branch deletion
			}
			if pr.LocalSHA == pr.RemoteSHA {
				continue // already up to date on remote
			}
			activeRefs = append(activeRefs, pr)
		}

		if len(activeRefs) == 0 {
			return scanSingleTarget(absPath, root, cfg, format, customOutput, true, nil, isVibePush, false)
		}

		overallExitCode := 0
		failedCount := 0
		skipPrompt := len(activeRefs) > 1

		for idx, pRef := range activeRefs {
			if len(activeRefs) > 1 {
				fmt.Printf("\n========================================\n")
				fmt.Printf(" Verifying Pushed Ref [%d/%d]: %s\n", idx+1, len(activeRefs), pRef.RemoteRef)
				fmt.Printf("========================================\n")
			}

			code := scanSingleTarget(absPath, root, cfg, format, customOutput, true, &pRef, isVibePush, skipPrompt)
			if code != 0 {
				overallExitCode = code
				failedCount++
			}
		}

		if len(activeRefs) > 1 {
			fmt.Println()
			fmt.Println("========================================")
			if overallExitCode == 0 {
				fmt.Printf("STATUS: ALL %d PUSHED REFS PASSED\n", len(activeRefs))
				if isHook && !isVibePush {
					fmt.Println()
					ans, err := promptConsole("Proceed with Git push? [Y/N]: ")
					if err != nil {
						fmt.Println("Continuing Git push...")
						return 0
					}
					lower := strings.ToLower(ans)
					if lower == "n" || lower == "no" {
						fmt.Println("Push cancelled by user.")
						return 1
					}
					fmt.Println("Continuing Git push...")
					return 0
				}
			} else {
				fmt.Printf("STATUS: PUSH BLOCKED (%d of %d refs failed security gate)\n", failedCount, len(activeRefs))
			}
			fmt.Println("========================================")
		}

		return overallExitCode
	}

	// Single target scan (CLI scan, report command, or working tree scan)
	return scanSingleTarget(absPath, absPath, cfg, format, customOutput, isHook, nil, isVibePush, false)
}

func scanSingleTarget(absPath string, root string, cfg *config.Config, format string, customOutput string, isHook bool, pRef *git.PushRef, isVibePush bool, skipPrompt bool) int {
	projectName := filepath.Base(absPath)
	scanStart := time.Now()

	var commitHash, branchName, remoteURL string
	var pushedCommitDiff string
	var pushedFiles []string
	targetScanPath := absPath
	var cleanupSnapshot func()

	if git.IsGitRepo(absPath) {
		commitHash = git.GetCommitHash(root)
		branchName = git.GetBranch(root)
		remoteName := git.GetRemoteName(root)
		remoteURL = git.GetRemoteURL(root, remoteName)

		if isHook && pRef != nil {
			commitHash = pRef.LocalSHA
			if len(commitHash) > 7 {
				commitHash = commitHash[:7]
			}
			if pRef.RemoteRef != "" {
				remoteURL = pRef.RemoteRef
			}

			pushedFiles = git.GetPushedCommitFiles(root, pRef.RemoteSHA, pRef.LocalSHA)
			pushedCommitDiff = git.GetPushedCommitDiff(root, pRef.RemoteSHA, pRef.LocalSHA)

			// Create push snapshot of local commit so we scan the exact committed tree
			snapshotDir, err := git.CreatePushSnapshot(root, pRef.LocalSHA)
			if err == nil {
				targetScanPath = snapshotDir
				cleanupSnapshot = func() {
					os.RemoveAll(snapshotDir)
				}
				// Copy repo config to snapshot if absent
				snapCfgDir := filepath.Join(snapshotDir, ".vibeguard")
				_ = os.MkdirAll(snapCfgDir, 0755)
				cfgBytes, _ := os.ReadFile(config.ConfigPath(root))
				if len(cfgBytes) > 0 {
					_ = os.WriteFile(config.ConfigPath(snapshotDir), cfgBytes, 0644)
				}
			}
		}
	}
	if cleanupSnapshot != nil {
		defer cleanupSnapshot()
	}

	// Banner
	if isHook || isVibePush {
		fmt.Println("========================================")
		fmt.Println("       VIBEGUARD SECURITY GATE")
		fmt.Println("========================================")
		fmt.Println()
	} else {
		fmt.Println("========================================")
		fmt.Println("       VIBEGUARD SECURITY SCANNER")
		fmt.Println("========================================")
		fmt.Println()
	}

	passStr := report.ColorGreen + "PASS" + report.ColorReset
	failStr := report.ColorRed + "FAIL" + report.ColorReset

	// Step 1: Detecting project
	fmt.Printf("[1/5] Detecting project ........ %s\n", passStr)

	var extraFlags []string
	if optIncludeTests {
		extraFlags = append(extraFlags, "--include-tests")
	}
	if optIncludeDocs {
		extraFlags = append(extraFlags, "--include-docs")
	}
	if optShowExcluded {
		extraFlags = append(extraFlags, "--show-excluded")
	}

	// Step 2 & 3: Run scanner for secrets & source code
	liveProg := report.NewLiveProgress("Scanning", os.Stdout)
	scanResult, err := scanner.RunScannerWithProgressAndFlags(targetScanPath, func(cur, tot int, f string) {
		liveProg.UpdateWithFile(cur, tot, f)
	}, extraFlags...)
	liveProg.Clear()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Scanner error: %v\n", err)
		if cfg.FailClosed {
			fmt.Fprintln(os.Stderr, "Security policy failure: fail_closed is enabled.")
			return 2
		}
		scanResult = &scanner.ScanResult{
			Project:  projectName,
			Findings: []scanner.Finding{},
		}
	}
	for i := range scanResult.Findings {
		f := &scanResult.Findings[i]
		if rel, err := filepath.Rel(targetScanPath, f.File); err == nil && !strings.HasPrefix(rel, "..") {
			f.File = filepath.ToSlash(rel)
		}
	}

	// Combine findings
	allFindings := make([]scanner.Finding, len(scanResult.Findings))
	copy(allFindings, scanResult.Findings)

	// Scan pushed commit diff for secrets that exist in the commit history even if removed from working tree
	if cfg.SecretScan {
		allFindings = append(allFindings, scanPushedCommitDiffSecrets(pushedCommitDiff, cfg, len(allFindings))...)
	}

	// Filter findings to only changed files when scan_mode is "changed"
	if isHook && strings.ToLower(cfg.ScanMode) == "changed" && len(pushedFiles) > 0 {
		pushedMap := make(map[string]bool)
		for _, pf := range pushedFiles {
			pushedMap[filepath.ToSlash(filepath.Clean(pf))] = true
		}

		var filteredFindings []scanner.Finding
		for _, f := range allFindings {
			cleanF := filepath.ToSlash(filepath.Clean(f.File))
			if pushedMap[cleanF] {
				filteredFindings = append(filteredFindings, f)
			}
		}
		allFindings = filteredFindings
	}

	// Secret and Source findings evaluation
	secretCount := 0
	sourceCritHighCount := 0
	for _, f := range allFindings {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if strings.ToLower(f.Category) == "secret" {
			if sev != "LOW" && sev != "INFO" {
				secretCount++
			}
		} else if strings.ToLower(f.Category) != "dependency" {
			if sev == "CRITICAL" || sev == "HIGH" {
				sourceCritHighCount++
			}
		}
	}

	if secretCount > 0 {
		fmt.Printf("[2/5] Secret scan .............. %s\n", failStr)
	} else {
		fmt.Printf("[2/5] Secret scan .............. %s\n", passStr)
	}

	if sourceCritHighCount > 0 {
		fmt.Printf("[3/5] Source scan .............. %s\n", failStr)
	} else {
		fmt.Printf("[3/5] Source scan .............. %s\n", passStr)
	}

	// Step 4: Detect and check dependencies
	var vulnResults []osv.VulnResult
	depCritHighCount := 0

	isTTY := false
	if stat, err := os.Stdout.Stat(); err == nil && (stat.Mode()&os.ModeCharDevice) != 0 {
		isTTY = true
	}
	if os.Getenv("CI") != "" || os.Getenv("VIBEGUARD_NON_INTERACTIVE") != "" {
		isTTY = false
	}

	if isTTY {
		fmt.Print("[4/5] Dependency/CVE scan ...... checking dependencies...")
	}

	if cfg.DependencyScan {
		deps, err := dependencies.DetectDependencies(targetScanPath)
		if err != nil {
			deps = []dependencies.Dependency{}
		}

		var osvDeps []osv.DependencyInfo
		for _, d := range deps {
			osvDeps = append(osvDeps, osv.DependencyInfo{
				Name:       d.Name,
				Version:    d.Version,
				Ecosystem:  d.Ecosystem,
				SourceFile: d.SourceFile,
			})
		}

		if len(osvDeps) > 0 {
			var osvErr error
			vulnResults, osvErr = osv.CheckAllDependenciesWithProgress(osvDeps, func(cur, tot int) {
				if isTTY {
					fmt.Printf("\r[4/5] Dependency/CVE scan ...... checking vulnerabilities (%d/%d)...", cur, tot)
				}
			})
			if osvErr != nil && len(osvDeps) > 0 && cfg.FailClosed && !osv.IsOfflineMode() {
				if isTTY {
					fmt.Printf("\r[4/5] Dependency/CVE scan ...... %s                                      \n", failStr)
				}
				fmt.Fprintln(os.Stderr, "Security policy failure: OSV unavailable and fail_closed is enabled.")
				return 4
			}
		}

		for _, vr := range vulnResults {
			for _, v := range vr.Vulnerabilities {
				sev := determineOSVSeverity(v)
				if sev == "CRITICAL" || sev == "HIGH" {
					depCritHighCount++
				}
			}
		}
	}

	osvMode := "online (cloud + security.db)"
	if osv.IsOfflineMode() {
		osvMode = "offline (security.db)"
	}
	depStatusStr := passStr
	if depCritHighCount > 0 {
		depStatusStr = failStr
	}
	if isTTY {
		fmt.Printf("\r[4/5] Dependency/CVE scan ...... %s                                      \n", depStatusStr)
	} else {
		fmt.Printf("[4/5] Dependency/CVE scan ...... %s\n", depStatusStr)
	}

	depFindingCounter := len(allFindings) + 1
	for _, vr := range vulnResults {
		for _, v := range vr.Vulnerabilities {
			severity := determineOSVSeverity(v)

			desc := v.Summary
			if desc == "" {
				desc = v.Details
			}
			if len(desc) > 200 {
				desc = desc[:200] + "..."
			}

			fixedVersion := ""
			for _, aff := range v.Affected {
				for _, r := range aff.Ranges {
					for _, ev := range r.Events {
						if ev.Fixed != "" {
							fixedVersion = ev.Fixed
						}
					}
				}
			}

			relFile, _ := filepath.Rel(targetScanPath, vr.SourceFile)
			if relFile == "" || strings.HasPrefix(relFile, "..") {
				relFile, _ = filepath.Rel(absPath, vr.SourceFile)
				if relFile == "" {
					relFile = vr.SourceFile
				}
			}
			relFile = filepath.ToSlash(relFile)

			recommendation := fmt.Sprintf("Update %s from %s", vr.PackageName, vr.InstalledVersion)
			if fixedVersion != "" {
				recommendation += fmt.Sprintf(" to %s or later", fixedVersion)
			}

			evidence := fmt.Sprintf("Package: %s@%s, Advisory: %s", vr.PackageName, vr.InstalledVersion, v.ID)
			if len(v.Aliases) > 0 {
				evidence += fmt.Sprintf(" (%s)", strings.Join(v.Aliases, ", "))
			}

			finding := scanner.Finding{
				ID:             fmt.Sprintf("VG-%03d", depFindingCounter),
				Category:       "dependency",
				Severity:       severity,
				Title:          fmt.Sprintf("Vulnerable Dependency: %s", vr.PackageName),
				Description:    desc,
				File:           relFile,
				Line:           0,
				Evidence:       evidence,
				Recommendation: recommendation,
				Confidence:     "HIGH",
			}
			allFindings = append(allFindings, finding)
			depFindingCounter++
		}
	}

	// Deduplicate findings
	allFindings = scanner.DeduplicateFindings(allFindings)

	// Filter baseline suppressions
	baseDir := root
	if baseDir == "" {
		baseDir = absPath
	}
	suppressions, err := baseline.LoadBaseline(baseDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Baseline Error: %v\n", err)
		if cfg.FailClosed {
			fmt.Fprintln(os.Stderr, "Security policy failure: malformed baseline and fail_closed is enabled.")
			return 3
		}
	}
	activeFindings, suppressedCount := baseline.FilterSuppressedFindings(allFindings, suppressions)
	allFindings = activeFindings

	// Calculate risk score
	var findingInfos []risk.FindingInfo
	for _, f := range allFindings {
		findingInfos = append(findingInfos, risk.FindingInfo{
			Severity: f.Severity,
		})
	}
	scoreResult := risk.CalculateScore(findingInfos)

	// Evaluate deployment gate with config policy
	blockPolicy := []string{"critical", "high"}
	if cfg != nil && len(cfg.BlockOn) > 0 {
		blockPolicy = cfg.BlockOn
	}
	gateResult := gate.EvaluateGateWithPolicy(
		scoreResult.CriticalCount,
		scoreResult.HighCount,
		scoreResult.MediumCount,
		scoreResult.LowCount,
		blockPolicy,
	)

	// Step 5: Security policy
	if gateResult.Status == "PASSED" {
		fmt.Printf("[5/5] Security policy .......... %s\n", passStr)
	} else {
		fmt.Printf("[5/5] Security policy .......... %s\n", failStr)
	}
	fmt.Println()

	// Count categories
	catCounts := report.CategoryCounts{}
	for _, f := range allFindings {
		switch strings.ToLower(f.Category) {
		case "secret":
			catCounts.Secrets++
		case "sourcecode":
			catCounts.SourceCode++
		case "dependency":
			catCounts.Dependencies++
		case "configuration":
			catCounts.Configuration++
		case "docker":
			catCounts.Docker++
		case "git":
			catCounts.Git++
		}
	}

	scanDuration := time.Since(scanStart)

	// Build the report
	r := &report.Report{
		ProjectName:     projectName,
		CommitHash:      commitHash,
		Branch:          branchName,
		Remote:          remoteURL,
		ScanTime:        scanDuration.Round(time.Millisecond).String(),
		Timestamp:       time.Now().Format("2006-01-02 15:04:05 MST"),
		FilesScanned:    scanResult.FilesScanned,
		FilesSkipped:    scanResult.FilesSkipped,
		ExcludedFiles:   scanResult.ExcludedFiles,
		SuppressedCount: suppressedCount,
		OSVMode:         osvMode,
		ScanWarnings:    scanResult.ScanWarnings,
		Findings:        allFindings,
		Dependencies:    vulnResults,
		ScoreResult:     scoreResult,
		GateResult:      gateResult,
		CategoryCounts:  catCounts,
		Verbose:         optVerbose || optAll,
	}

	reportsDir := "reports"
	_ = os.MkdirAll(reportsDir, 0755)

	switch strings.ToLower(format) {
	case "json":
		jsonPath := customOutput
		if jsonPath == "" {
			jsonPath = filepath.Join(reportsDir, "scan.json")
		}
		if err := report.WriteJSONReport(r, jsonPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing JSON report: %v\n", err)
			return 2
		}
		fmt.Printf("JSON report saved to: %s\n\n", jsonPath)
		report.PrintTerminalReport(r)

	case "html":
		htmlPath := customOutput
		if htmlPath == "" {
			htmlPath = filepath.Join(reportsDir, "scan.html")
		}
		if err := report.WriteHTMLReport(r, htmlPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing HTML report: %v\n", err)
			return 2
		}
		fmt.Printf("HTML report saved to: %s\n\n", htmlPath)
		report.PrintTerminalReport(r)

	case "sarif":
		sarifPath := customOutput
		if sarifPath == "" {
			sarifPath = filepath.Join(reportsDir, "scan.sarif")
		}
		if err := report.WriteSarifReport(r, sarifPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing SARIF report: %v\n", err)
			return 2
		}
		fmt.Printf("SARIF report saved to: %s\n\n", sarifPath)
		report.PrintTerminalReport(r)

	default:
		report.PrintTerminalReport(r)
	}

	fmt.Println()
	fmt.Println("----------------------------------------")
	fmt.Printf("Security Score: %d/100\n", scoreResult.Score)
	fmt.Println("----------------------------------------")
	fmt.Println()
	fmt.Printf("%-8s : %d\n", "Critical", scoreResult.CriticalCount)
	fmt.Printf("%-8s : %d\n", "High", scoreResult.HighCount)
	fmt.Printf("%-8s : %d\n", "Medium", scoreResult.MediumCount)
	fmt.Printf("%-8s : %d\n", "Low", scoreResult.LowCount)
	fmt.Println()

	if gateResult.Status == "PASSED" {
		fmt.Println("STATUS: SAFE TO PUSH")
		fmt.Println()

		if isHook && !isVibePush && !skipPrompt {
			ans, err := promptConsole("Proceed with Git push? [Y/N]: ")
			if err != nil {
				fmt.Println("Continuing Git push...")
				return 0
			}
			lower := strings.ToLower(ans)
			if lower == "n" || lower == "no" {
				fmt.Println("Push cancelled by user.")
				return 1
			}
			fmt.Println("Continuing Git push...")
			return 0
		}
	} else {
		fmt.Println("STATUS: PUSH BLOCKED")
		if gateResult.Reason != "" {
			fmt.Printf("Reason: %s\n", gateResult.Reason)
		}
		fmt.Println("Resolve the findings above before pushing.")
		fmt.Println("========================================")
		return gateResult.ExitCode
	}

	return gateResult.ExitCode
}

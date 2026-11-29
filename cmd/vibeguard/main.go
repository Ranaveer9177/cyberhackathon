package main

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/vibeguard/vibeguard/internal/config"
	"github.com/vibeguard/vibeguard/internal/defender"
	"github.com/vibeguard/vibeguard/internal/osv"
	"github.com/vibeguard/vibeguard/internal/scanner"
)

const version = config.AppVersion

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	command := strings.ToLower(os.Args[1])

	switch command {
	case "init":
		targetDir := "."
		if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
			targetDir = os.Args[2]
		}
		handleInit(targetDir)
		os.Exit(0)

	case "uninstall":
		targetDir := "."
		if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
			targetDir = os.Args[2]
		}
		handleUninstall(targetDir)
		os.Exit(0)

	case "status":
		targetDir := "."
		if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
			targetDir = os.Args[2]
		}
		handleStatus(targetDir)
		os.Exit(0)

	case "push":
		targetDir := "."
		if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
			targetDir = os.Args[2]
		}
		exitCode := handlePush(targetDir)
		os.Exit(exitCode)

	case "scan":
		projectPath, format, outputPath, isHook, err := parseScanArgs(os.Args[2:], "terminal")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			if strings.Contains(err.Error(), "unsupported output format") || strings.Contains(err.Error(), "missing format") {
				os.Exit(3)
			}
			os.Exit(2)
		}
		if projectPath == "" {
			projectPath = "."
		}
		exitCode := runScan(projectPath, format, outputPath, isHook)
		os.Exit(exitCode)

	case "report":
		projectPath, format, outputPath, isHook, err := parseScanArgs(os.Args[2:], "html")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			if strings.Contains(err.Error(), "unsupported output format") || strings.Contains(err.Error(), "missing format") {
				os.Exit(3)
			}
			os.Exit(2)
		}
		if projectPath == "" {
			projectPath = "."
		}
		exitCode := runScan(projectPath, format, outputPath, isHook)
		os.Exit(exitCode)

	case "defender-check", "check-av", "check-defender":
		handleDefenderCheck(os.Args[2:])
		os.Exit(0)

	case "benchmark", "bench":
		targetDir := "."
		if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
			targetDir = os.Args[2]
		}
		handleBenchmark(targetDir, os.Args[2:])
		os.Exit(0)

	case "db", "database":
		handleDatabaseCommand(os.Args[2:])
		os.Exit(0)

	case "cache-refresh", "refresh-cache":
		if err := osv.ClearCache(); err != nil {
			fmt.Fprintf(os.Stderr, "Error clearing OSV cache: %v\n", err)
			os.Exit(2)
		}
		fmt.Println("✓ Local OSV vulnerability intelligence cache purged successfully.")
		os.Exit(0)

	case "version", "--version", "-v":
		fmt.Printf("VibeGuard v%s\n", version)
		os.Exit(0)

	case "help", "--help", "-h":
		printUsage()
		os.Exit(0)

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown command '%s'\n", command)
		printUsage()
		os.Exit(2)
	}
}

var (
	optIncludeTests bool
	optIncludeDocs  bool
	optShowExcluded bool
	optVerbose      bool
	optAll          bool
)

func parseScanArgs(args []string, defaultFormat string) (projectPath, format, outputPath string, isHook bool, err error) {
	format = defaultFormat
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--format" || arg == "-f" {
			if i+1 < len(args) {
				format = args[i+1]
				i++
			} else {
				return "", "", "", false, fmt.Errorf("Error: missing format argument\nSupported formats: terminal, json, html, sarif")
			}
		} else if arg == "--output" || arg == "-o" {
			if i+1 < len(args) {
				outputPath = args[i+1]
				i++
			} else {
				return "", "", "", false, fmt.Errorf("Error: missing output path argument")
			}
		} else if arg == "--hook" {
			isHook = true
		} else if arg == "--offline" {
			osv.SetOfflineMode(true)
		} else if arg == "--include-tests" {
			optIncludeTests = true
		} else if arg == "--include-docs" {
			optIncludeDocs = true
		} else if arg == "--show-excluded" {
			optShowExcluded = true
		} else if arg == "--verbose" || arg == "-v" {
			optVerbose = true
		} else if arg == "--all" {
			optAll = true
			optVerbose = true
		} else if arg == "--refresh-cache" {
			_ = osv.ClearCache()
		} else if !strings.HasPrefix(arg, "-") && projectPath == "" {
			projectPath = arg
		} else if strings.HasPrefix(arg, "-") {
			return "", "", "", false, fmt.Errorf("Error: unknown option '%s'", arg)
		}
	}

	normFormat := strings.ToLower(format)
	switch normFormat {
	case "terminal", "json", "html", "sarif":
		format = normFormat
	default:
		return "", "", "", false, fmt.Errorf("Error: unsupported output format: %s\nSupported formats: terminal, json, html, sarif", format)
	}

	return projectPath, format, outputPath, isHook, nil
}

func printUsage() {
	fmt.Printf("VibeGuard v%s — Pre-Deployment & Git Secure Push Verification CLI\n", version)
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  vibeguard init [<repo-path>]                     Install Git pre-push hook & initialize .vibeguard/")
	fmt.Println("  vibeguard uninstall [<repo-path>]                Remove VibeGuard Git pre-push hook")
	fmt.Println("  vibeguard status [<repo-path>]                   Show Git repository and security gate status")
	fmt.Println("  vibeguard push [<repo-path>]                     Controlled commit + scan + push interactive workflow")
	fmt.Println("  vibeguard scan [<project-path>] [options]        Run security scan")
	fmt.Println("  vibeguard report [<project-path>] [options]      Generate HTML/JSON security report")
	fmt.Println("  vibeguard benchmark [<project-path>] [options]   Run precision/recall quality benchmark (v7.0)")
	fmt.Println("  vibeguard defender-check [--test-popup]          Inspect Windows Defender / Antivirus status & test pop-up")
	fmt.Println("  vibeguard db <status|import|export|seed|query>   Manage local offline security intelligence database")
	fmt.Println("  vibeguard cache-refresh                          Purge local OSV vulnerability intelligence cache")
	fmt.Println("  vibeguard version                                Show VibeGuard version")
	fmt.Println("  vibeguard help                                   Show this help message")
	fmt.Println()
	fmt.Println("Scan Options:")
	fmt.Println("  --format, -f <fmt>     Output format: terminal (default), json, html, sarif")
	fmt.Println("  --output, -o <path>    Custom report output path (default: reports/scan.json or reports/scan.html)")
	fmt.Println("  --offline              Query only local security database & cache (zero network required)")
	fmt.Println("  --refresh-cache        Purge local vulnerability cache before querying")
	fmt.Println("  --include-tests        Include test fixtures and test files in security scan")
	fmt.Println("  --include-docs         Include markdown documentation and report files in scan")
	fmt.Println("  --show-excluded        Display count of files excluded by security configuration")
	fmt.Println("  --verbose, -v          Show verbose scan output including low severity/advisory findings")
	fmt.Println("  --all                  Show all findings including low severity and informational items")
	fmt.Println("  --hook                 Apply gate policy thresholds from .vibeguard/config.json")
	fmt.Println()
	fmt.Println("Exit Codes:")
	fmt.Println("  0  PASS — Security scan passed, safe to deploy/push")
	fmt.Println("  1  BLOCK — Security policy blocked push (critical or high findings)")
	fmt.Println("  2  ERROR — Scanner or runtime error")
	fmt.Println("  3  CONFIG / FORMAT ERROR — Unsupported format or configuration error")
	fmt.Println("  4  OSV UNAVAILABLE — Vulnerability intelligence unreachable with fail_closed enabled")
}

func handleDefenderCheck(args []string) {
	fmt.Println("============================================================")
	fmt.Printf("   VIBEGUARD v%s — SECURITY SOFTWARE & DEFENDER DIAGNOSTIC\n", version)
	fmt.Println("============================================================")

	blocker := defender.DetectActiveSecuritySoftware()
	fmt.Printf("Active Security Product : %s\n", blocker)

	homeDir := defender.GetVibeGuardHomeDir()
	fmt.Printf("VibeGuard Installation  : %s\n", homeDir)

	scannerPath, found := scanner.FindScannerExecutable()
	if found {
		fmt.Printf("Rust Scanner Engine     : %s [ACCESSIBLE]\n", scannerPath)
	} else {
		fmt.Printf("Rust Scanner Engine     : NOT FOUND (or quarantined by %s)\n", blocker)
		fmt.Println("                          VibeGuard will fallback to its internal Go scanner.")
	}

	fmt.Printf("Headless / Non-Interactive: %v\n", defender.IsNonInteractive())
	fmt.Println("------------------------------------------------------------")
	fmt.Println("Recommended Antivirus Exclusion:")
	fmt.Printf("  Folder: %s\n", homeDir)
	fmt.Println("------------------------------------------------------------")

	testPopup := false
	for _, arg := range args {
		if arg == "--test-popup" || arg == "-t" {
			testPopup = true
			break
		}
	}

	if testPopup {
		fmt.Println("Triggering simulated Windows Defender / Antivirus block modal alert...")
		fmt.Println("Waiting for user acknowledgement / cancellation in pop-up dialog...")
		testRep := &defender.BlockReport{
			Blocked:         true,
			Component:       "vibeguard-scanner.exe (Simulation Test)",
			DetectedBlocker: blocker,
			Reason:          "Simulated security block test requested via --test-popup flag.",
			Details:         "User executed 'vibeguard defender-check --test-popup' to verify the pop-up alert dialog.",
			Remediation: []string{
				"Open Windows Security -> Virus & threat protection -> Protection history.",
				"Locate the blocked entry and select 'Actions' -> 'Allow on device'.",
				"Add an exclusion folder for:\n   " + homeDir,
			},
		}
		defender.ShowBlockPopup(testRep)
		fmt.Println("[OK] Modal pop-up dialog closed by user.")
	} else {
		fmt.Println("Tip: Run 'vibeguard defender-check --test-popup' to test the modal alert window.")
	}
	fmt.Println("============================================================")
}

// handleInit: installs hook, creates default config, preserves existing user hook

func promptConsole(promptText string) (string, error) {
	if os.Getenv("CI") != "" || os.Getenv("VIBEGUARD_NON_INTERACTIVE") != "" {
		fmt.Println(promptText + "Y (non-interactive)")
		return "y", nil
	}
	fmt.Print(promptText)
	var f *os.File
	var err error
	if runtime.GOOS == "windows" {
		f, err = os.Open("CONIN$")
	} else {
		f, err = os.Open("/dev/tty")
	}
	if err != nil {
		reader := bufio.NewReader(os.Stdin)
		ans, err := reader.ReadString('\n')
		return strings.TrimSpace(ans), err
	}
	defer f.Close()
	reader := bufio.NewReader(f)
	ans, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(ans), nil
}

func determineOSVSeverity(v osv.Vulnerability) string {
	return osv.DetermineSeverity(v)
}

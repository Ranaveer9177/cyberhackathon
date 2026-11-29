package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vibeguard/vibeguard/internal/config"
	"github.com/vibeguard/vibeguard/internal/database"
	"github.com/vibeguard/vibeguard/internal/git"
)

func handleInit(dir string) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid directory: %v\n", err)
		os.Exit(2)
	}

	if !git.IsGitRepo(absDir) {
		fmt.Fprintf(os.Stderr, "Error: '%s' is not inside a Git repository.\n", absDir)
		fmt.Fprintln(os.Stderr, "Run 'git init' first, then run 'vibeguard init'.")
		os.Exit(2)
	}

	root, _ := git.FindGitRoot(absDir)
	projectName := filepath.Base(root)

	fmt.Println("========================================")
	fmt.Println("    VIBEGUARD GIT SECURITY GATE INIT")
	fmt.Println("========================================")
	fmt.Printf("Repository: %s\n", projectName)
	fmt.Printf("Path:       %s\n", root)
	fmt.Println()

	// 1. Install Hook
	if err := git.InstallHook(root); err != nil {
		fmt.Fprintf(os.Stderr, "Error installing Git pre-push hook: %v\n", err)
		os.Exit(2)
	}
	fmt.Println("✓ Git pre-push hook installed successfully (.git/hooks/pre-push)")

	// 2. Initialize .vibeguard/config.json if missing
	cfgPath := config.ConfigPath(root)
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := config.CreateDefaultConfig(root); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not create default config: %v\n", err)
		} else {
			fmt.Println("✓ Initialized default configuration (.vibeguard/config.json)")
		}
	} else {
		fmt.Println("✓ Existing configuration preserved (.vibeguard/config.json)")
	}

	// 3. Initialize offline security database (.vibeguard/database/security.db)
	dbPath := database.ResolveDatabasePath(root)
	if _, err := database.Open(dbPath); err == nil {
		fmt.Println("✓ Initialized offline security database (.vibeguard/database/security.db)")
	}

	fmt.Println()
	fmt.Println("Every future 'git push' will automatically run VibeGuard before code leaves your machine.")
	fmt.Println("========================================")
}

// handleUninstall: removes VibeGuard hook and restores user backup if present
func handleUninstall(dir string) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid directory: %v\n", err)
		os.Exit(2)
	}

	if !git.IsGitRepo(absDir) {
		fmt.Fprintf(os.Stderr, "Error: '%s' is not inside a Git repository.\n", absDir)
		os.Exit(2)
	}

	root, _ := git.FindGitRoot(absDir)
	if err := git.UninstallHook(root); err != nil {
		fmt.Fprintf(os.Stderr, "Error removing Git hook: %v\n", err)
		os.Exit(2)
	}

	fmt.Println("✓ VibeGuard Git pre-push hook removed successfully.")
}

// handleStatus: prints repository and security gate status
func handleStatus(dir string) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid directory: %v\n", err)
		os.Exit(2)
	}

	fmt.Println("========================================")
	fmt.Printf("      VIBEGUARD v%s — STATUS\n", version)
	fmt.Println("========================================")

	if !git.IsGitRepo(absDir) {
		fmt.Printf("Directory:     %s\n", absDir)
		fmt.Println("Git detected:  NO")
		fmt.Println("Status:        INACTIVE (not a git repository)")
		fmt.Println("========================================")
		return
	}

	root, _ := git.FindGitRoot(absDir)
	branch := git.GetBranch(root)
	remote := git.GetRemote(root)
	commit := git.GetCommitHash(root)
	hookInstalled := git.IsHookInstalled(root)

	fmt.Printf("Repository:     %s\n", root)
	fmt.Printf("Git detected:   YES\n")
	if branch != "" {
		fmt.Printf("Branch:         %s\n", branch)
	}
	if remote != "" {
		fmt.Printf("Remote:         %s\n", remote)
	}
	if commit != "" {
		fmt.Printf("Commit:         %s\n", commit)
	}

	if hookInstalled {
		fmt.Println("Pre-push hook:  INSTALLED (.git/hooks/pre-push)")
		fmt.Println("VibeGuard Gate: ACTIVE")
	} else {
		fmt.Println("Pre-push hook:  NOT INSTALLED")
		fmt.Println("VibeGuard Gate: INACTIVE (run 'vibeguard init' to enable)")
	}

	// Configuration
	cfg, err := config.LoadConfig(root)
	if err == nil {
		fmt.Printf("Config policy:  Block on %s\n", strings.Join(cfg.BlockOn, ", "))
		fmt.Printf("Scan mode:      %s\n", cfg.ScanMode)
		fmt.Printf("Fail closed:    %v\n", cfg.FailClosed)
	}

	// Security DB Status
	dbSt := database.GetDefaultDB().Status()
	fmt.Printf("Security DB:    %d advisories (%d packages, 100%% offline ready)\n", dbSt.TotalVulnerabilities, dbSt.TotalPackages)

	fmt.Println("========================================")
}

// handlePush: controlled interactive commit + scan + push workflow
func handlePush(dir string) int {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid directory: %v\n", err)
		return 2
	}

	if !git.IsGitRepo(absDir) {
		fmt.Fprintf(os.Stderr, "Error: '%s' is not inside a Git repository.\n", absDir)
		return 2
	}

	root, _ := git.FindGitRoot(absDir)

	fmt.Println("========================================")
	fmt.Println("       VIBEGUARD SECURE PUSH")
	fmt.Println("========================================")
	fmt.Println()

	// 1. Check for staged / changed files
	changed := git.GetChangedFiles(root)
	hasStaged := git.HasStagedChanges(root)
	reader := bufio.NewReader(os.Stdin)

	if hasStaged {
		fmt.Println("Detected changes already staged in Git index.")
	} else if len(changed) == 0 {
		fmt.Println("No modified or staged files detected in repository.")
		return 0
	} else {
		fmt.Printf("Modified files (%d):\n", len(changed))
		maxShow := 5
		for i, f := range changed {
			if i < maxShow {
				fmt.Printf("  • %s\n", f)
			}
		}
		if len(changed) > maxShow {
			fmt.Printf("  ... and %d more file(s)\n", len(changed)-maxShow)
		}
		fmt.Println()

		fmt.Print("Stage these modified files for commit? [Y/n]: ")
		stageAns, _ := reader.ReadString('\n')
		stageAns = strings.TrimSpace(strings.ToLower(stageAns))
		if stageAns != "" && stageAns != "y" && stageAns != "yes" {
			fmt.Println("Aborted: files were not staged. Stage desired files manually with 'git add <file>'.")
			return 0
		}

		fmt.Println("Staging changes (git add .)...")
		if err := git.GitAdd(root); err != nil {
			fmt.Fprintf(os.Stderr, "git add failed: %v\n", err)
			return 2
		}
	}

	// 2. Prompt for commit message
	fmt.Print("Enter commit message: ")
	commitMsg, _ := reader.ReadString('\n')
	commitMsg = strings.TrimSpace(commitMsg)
	if commitMsg == "" {
		fmt.Fprintln(os.Stderr, "Aborted: commit message cannot be empty.")
		return 2
	}

	// 3. git commit -m <message>
	fmt.Println("Creating commit...")
	if err := git.GitCommit(root, commitMsg); err != nil {
		fmt.Fprintf(os.Stderr, "git commit failed: %v\n", err)
		return 2
	}

	// 5. Run full security scan using exact same push verification model
	fmt.Println()
	fmt.Println("Running VibeGuard security verification scan...")
	branch := git.GetBranch(root)
	commitHash := git.GetFullCommitHash(root)
	upstreamHash := git.GetUpstreamHash(root)
	explicitRefs := []git.PushRef{
		{
			LocalRef:  "refs/heads/" + branch,
			LocalSHA:  commitHash,
			RemoteRef: "refs/heads/" + branch,
			RemoteSHA: upstreamHash,
		},
	}
	exitCode := runScanWithRefs(root, "terminal", "", true, explicitRefs, true)
	if exitCode != 0 {
		fmt.Println()
		fmt.Println("========================================")
		fmt.Println("  STATUS: PUSH BLOCKED")
		fmt.Println("  Security findings detected.")
		fmt.Println("  Commit created locally, but will NOT be pushed.")
		fmt.Println("  Resolve findings and run 'git push' when ready.")
		fmt.Println("========================================")
		return 1
	}

	// 6. If PASS -> prompt "Push to GitHub? [Y/n]"
	fmt.Println()
	fmt.Print("Push to GitHub? [Y/n]: ")
	ans, _ := reader.ReadString('\n')
	ans = strings.TrimSpace(strings.ToLower(ans))

	if ans == "" || ans == "y" || ans == "yes" {
		fmt.Println("Pushing to remote (git push --no-verify)...")
		if err := git.GitPushVerified(root); err != nil {
			fmt.Fprintf(os.Stderr, "git push failed: %v\n", err)
			return 2
		}
		fmt.Println("✓ Push to remote completed successfully!")
		return 0
	}

	fmt.Println("Push skipped by user. Local commit is preserved.")
	return 0
}

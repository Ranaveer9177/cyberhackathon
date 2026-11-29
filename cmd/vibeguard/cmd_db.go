package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vibeguard/vibeguard/internal/database"
)

func handleDatabaseCommand(args []string) {
	if len(args) == 0 {
		printDatabaseUsage()
		return
	}

	subcmd := strings.ToLower(args[0])
	switch subcmd {
	case "status":
		db := database.GetDefaultDB()
		st := db.Status()
		fmt.Println("==================================================")
		fmt.Printf("   VIBEGUARD v%s — OFFLINE SECURITY DATABASE\n", version)
		fmt.Println("==================================================")
		fmt.Printf("Database File:         %s\n", st.Path)
		fmt.Printf("Multi-dir DB Layout:   %s\n", st.MultiDirPath)
		fmt.Printf("Engine Status:         ACTIVE (100%% Offline Capable)\n")
		fmt.Printf("Total Vulnerabilities: %d\n", st.TotalVulnerabilities)
		fmt.Printf("Total Packages:        %d\n", st.TotalPackages)
		fmt.Printf("Supported Ecosystems:  %s\n", strings.Join(st.Ecosystems, ", "))
		fmt.Printf("Schema Version:        %s\n", st.Version)
		fmt.Printf("Last Updated:          %s\n", st.UpdatedAt.Format(time.RFC1123))
		fmt.Println("==================================================")

	case "import":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Error: missing file or directory path to import")
			fmt.Fprintln(os.Stderr, "Usage: vibeguard db import <path-to-json-or-dir>")
			os.Exit(2)
		}
		targetPath := args[1]
		db := database.GetDefaultDB()
		count, err := db.ImportFileOrDir(targetPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error importing vulnerability intelligence: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("✓ Successfully imported %d vulnerability records into local security database.\n", count)
		_ = db.Save("")

	case "export":
		outputPath := filepath.Join(".vibeguard", "database", "security_export.json")
		if len(args) >= 2 {
			outputPath = args[1]
		}
		db := database.GetDefaultDB()
		if err := db.Export(outputPath); err != nil {
			fmt.Fprintf(os.Stderr, "Error exporting database: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("✓ Successfully exported %d vulnerability records to %s\n", db.Status().TotalVulnerabilities, outputPath)

	case "seed", "reset":
		seed := database.GetSeedDatabase()
		db := database.GetDefaultDB()
		count, err := db.ImportRecords(seed.Vulnerabilities)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error seeding database: %v\n", err)
			os.Exit(2)
		}
		_ = db.Save("")
		fmt.Printf("✓ Offline intelligence database initialized with %d verified baseline advisories.\n", count)

	case "query":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "Error: missing package name")
			fmt.Fprintln(os.Stderr, "Usage: vibeguard db query <package> [version] [--ecosystem <eco>]")
			os.Exit(2)
		}
		pkgName := args[1]
		versionStr := ""
		ecosystem := ""
		for i := 2; i < len(args); i++ {
			if args[i] == "--ecosystem" || args[i] == "-e" {
				if i+1 < len(args) {
					ecosystem = args[i+1]
					i++
				}
			} else if !strings.HasPrefix(args[i], "-") && versionStr == "" {
				versionStr = args[i]
			}
		}

		db := database.GetDefaultDB()
		records := db.Lookup(pkgName, versionStr, ecosystem)
		fmt.Println("==================================================")
		fmt.Printf("Package: %s\n", pkgName)
		if versionStr != "" {
			fmt.Printf("Version: %s\n", versionStr)
		}
		if ecosystem != "" {
			fmt.Printf("Ecosystem: %s\n", ecosystem)
		}
		fmt.Printf("Matching Advisories: %d\n", len(records))
		fmt.Println("==================================================")
		for _, r := range records {
			fmt.Printf("• [%s] %s (%s)\n", r.Severity, r.ID, r.Package)
			fmt.Printf("  Summary: %s\n", r.Summary)
			if len(r.FixedVersions) > 0 {
				fmt.Printf("  Fixed in: >= %s\n", strings.Join(r.FixedVersions, ", "))
			}
			if len(r.CWE) > 0 {
				fmt.Printf("  CWE: %s\n", strings.Join(r.CWE, ", "))
			}
			fmt.Println()
		}

	default:
		fmt.Fprintf(os.Stderr, "Error: unknown database command '%s'\n", subcmd)
		printDatabaseUsage()
		os.Exit(2)
	}
}

func printDatabaseUsage() {
	fmt.Println("VibeGuard Database Management CLI")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  vibeguard db status                     Display database status and statistics")
	fmt.Println("  vibeguard db import <path>              Import vulnerability advisories from JSON or directory")
	fmt.Println("  vibeguard db export [<path>]            Export local database to JSON")
	fmt.Println("  vibeguard db seed                       Re-seed database with built-in verified advisories")
	fmt.Println("  vibeguard db query <package> [version]  Query vulnerability records offline")
}

// handleBenchmark runs the v7.0 precision/recall quality benchmark over a target project.
//
// It performs a full scan then reads the pipeline_meta block from the scanner output
// to display detection quality metrics: confidence breakdown, correlation chains,
// scope analysis (intra-function / cross-function / cross-file), and offline capability.

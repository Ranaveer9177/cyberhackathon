package dependencies

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetectDependenciesExcludesVibeGuardCache(t *testing.T) {
	root := t.TempDir()
	cacheDir := filepath.Join(root, ".vibeguard", "cache", "osv")
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		t.Fatalf("failed to create cache directory: %v", err)
	}
	cacheLock := `{"packages":{"node_modules/cache-only":{"version":"1.0.0"}}}`
	if err := os.WriteFile(filepath.Join(cacheDir, "package-lock.json"), []byte(cacheLock), 0644); err != nil {
		t.Fatalf("failed to write cache lockfile: %v", err)
	}

	deps, err := DetectDependencies(root)
	if err != nil {
		t.Fatalf("DetectDependencies failed: %v", err)
	}
	if len(deps) != 0 {
		t.Fatalf("expected no dependencies from VibeGuard cache, got %v", deps)
	}
}

func TestDetectDependenciesExcludesTargetAndNonManifests(t *testing.T) {
	root := t.TempDir()
	targetDir := filepath.Join(root, "scanner", "target", "release")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatalf("failed to create target dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "Cargo.toml"), []byte("[dependencies]\nserde = \"1.0\"\n"), 0644); err != nil {
		t.Fatalf("failed to write target Cargo.toml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/test\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.7\n"), 0644); err != nil {
		t.Fatalf("failed to write go.mod: %v", err)
	}

	deps, err := DetectDependencies(root)
	if err != nil {
		t.Fatalf("DetectDependencies failed: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "golang.org/x/text" {
		t.Fatalf("expected only go.mod dependency (target/ skipped), got %+v", deps)
	}
}

func TestDetectDependenciesPrefersWorkspaceCargoLockForSubcrates(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "Cargo.toml"), []byte("[workspace]\nmembers = [\"crates/a\"]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	lock := "[[package]]\nname = \"tokio\"\nversion = \"1.54.1\"\n"
	if err := os.WriteFile(filepath.Join(root, "Cargo.lock"), []byte(lock), 0644); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(root, "crates", "a")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "Cargo.toml"), []byte("[package]\nname = \"a\"\nversion = \"0.1.0\"\n\n[dependencies]\ntokio = \"1\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	deps, err := DetectDependencies(root)
	if err != nil {
		t.Fatalf("DetectDependencies failed: %v", err)
	}
	if len(deps) != 1 || deps[0].Name != "tokio" || deps[0].Version != "1.54.1" {
		t.Fatalf("expected only locked tokio 1.54.1 from workspace Cargo.lock, got %+v", deps)
	}
}

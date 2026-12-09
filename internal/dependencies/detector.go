package dependencies

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/vibeguard/vibeguard/internal/config"
)

type Dependency struct {
	Name       string
	Version    string
	Ecosystem  string
	SourceFile string
}

func isManifestFile(name string) bool {
	switch name {
	case "go.mod", "package-lock.json", "package.json", "requirements.txt", "Cargo.lock", "Cargo.toml":
		return true
	default:
		return false
	}
}

func isIgnoredDepDir(name string) bool {
	switch name {
	case "node_modules", ".git", ".vibeguard", "vendor", "target", "__pycache__", ".venv", "venv", "dist", "build", "htmlcov", ".pytest_cache":
		return true
	default:
		return false
	}
}

func DetectDependencies(projectPath string) ([]Dependency, error) {
	var deps []Dependency

	cfg, _ := config.LoadConfig(projectPath)
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	err := filepath.WalkDir(projectPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		relPath, _ := filepath.Rel(projectPath, path)
		if relPath == "" || relPath == "." {
			return nil
		}
		relPath = filepath.ToSlash(relPath)

		if d.IsDir() {
			if isIgnoredDepDir(d.Name()) || cfg.IsExcluded(relPath) {
				return filepath.SkipDir
			}
			return nil
		}

		if !isManifestFile(d.Name()) || cfg.IsExcluded(relPath) {
			return nil
		}

		contentBytes, err := os.ReadFile(path)
		if err != nil {
			return nil // skip unreadable files
		}
		content := string(contentBytes)

		var fileDeps []Dependency
		switch d.Name() {
		case "go.mod":
			fileDeps = ParseGoMod(content, path)
		case "package-lock.json":
			fileDeps = ParsePackageLockJSON(content, path)
		case "package.json":
			// Prefer package-lock.json in the same dir or an npm workspace root up to projectPath.
			if !hasLockfile(path, projectPath, "package-lock.json", "package.json", `"workspaces"`) {
				fileDeps = ParsePackageJSON(content, path)
			}
		case "requirements.txt":
			fileDeps = ParseRequirementsTxt(content, path)
		case "Cargo.lock":
			fileDeps = ParseCargoLock(content, path)
		case "Cargo.toml":
			// Prefer Cargo.lock in the same dir or a Cargo workspace root up to projectPath.
			if !hasLockfile(path, projectPath, "Cargo.lock", "Cargo.toml", "[workspace]") {
				fileDeps = ParseCargoToml(content, path)
			}
		}
		deps = append(deps, fileDeps...)

		return nil
	})

	if err != nil {
		return nil, err
	}

	return deps, nil
}

// hasLockfile checks for lockName next to manifestPath, or in an ancestor directory up to
// rootPath whose workspaceManifest contains workspaceMarker (e.g. Cargo "[workspace]").
func hasLockfile(manifestPath, rootPath, lockName, workspaceManifest, workspaceMarker string) bool {
	dir := filepath.Clean(filepath.Dir(manifestPath))
	if _, err := os.Stat(filepath.Join(dir, lockName)); err == nil {
		return true
	}

	rootClean := filepath.Clean(rootPath)
	for {
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		// Stay within the scanned project tree
		if dir == rootClean {
			break
		}
		dir = parent
		if _, err := os.Stat(filepath.Join(dir, lockName)); err == nil {
			if raw, err := os.ReadFile(filepath.Join(dir, workspaceManifest)); err == nil {
				if strings.Contains(string(raw), workspaceMarker) {
					return true
				}
			}
		}
		if dir == rootClean {
			break
		}
	}
	return false
}

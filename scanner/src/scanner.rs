use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

/// Checks if a file contains binary content by inspecting the first 1KB for NUL bytes.
/// Follows the Git/Ripgrep gold standard for binary detection without reading the entire file.
pub fn is_binary_file(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buffer = [0u8; 1024];
    match file.read(&mut buffer) {
        Ok(0) => false,
        Ok(n) => buffer[..n].contains(&0),
        Err(_) => false,
    }
}

#[allow(dead_code)]
pub fn scan_directory(path: &str) -> Vec<String> {
    scan_directory_ext(path, false, false).0
}

pub fn scan_directory_ext(
    path: &str,
    include_tests: bool,
    include_docs: bool,
) -> (Vec<String>, usize, usize) {
    let mut files = Vec::new();
    let mut excluded_count = 0;
    let mut binary_skipped = 0;

    let skipped_dirs = [
        "node_modules",
        "vendor",
        ".git",
        ".vibeguard",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "htmlcov",
        ".coverage",
        "coverage",
        ".pytest_cache",
        ".mypy_cache",
        ".tox",
        ".nyc_output",
        ".idea",
        ".vscode",
    ];

    let skipped_exts = [
        "exe", "dll", "so", "dylib", "bin", "dat", "zip", "tar", "gz", "png", "jpg", "jpeg", "gif",
        "mp4", "pdf", "pyc", "pyo", "pyd", "rpyc", "rpa", "rpymc", "wav", "ogg", "mp3", "flac",
        "opus", "m4a", "aac", "wma", "mid", "midi", "ttf", "otf", "woff", "woff2", "ico", "wasm",
        "class", "jar", "7z", "rar", "avif", "webp", "webm", "mkv", "mov", "avi", "wmv", "flv",
        "bmp", "tiff", "tif", "psd", "save", "bak", "qcow2", "vmdk",
    ];

    let known_text_exts = [
        "go",
        "js",
        "ts",
        "jsx",
        "tsx",
        "py",
        "pyw",
        "java",
        "rs",
        "rb",
        "php",
        "c",
        "cpp",
        "h",
        "hpp",
        "cs",
        "json",
        "yaml",
        "yml",
        "toml",
        "xml",
        "html",
        "htm",
        "md",
        "markdown",
        "rst",
        "txt",
        "env",
        "sql",
        "sh",
        "bat",
        "cmd",
        "ps1",
        "dockerfile",
        "rpy",
        "rpym",
        "ini",
        "conf",
        "cfg",
        "lock",
        "properties",
        "gradle",
        "svg",
        "css",
        "scss",
        "less",
        "vue",
        "svelte",
        "mod",
        "sum",
        "cargo",
    ];

    let mut config_excludes: Vec<String> = Vec::new();
    let config_path = Path::new(path).join(".vibeguard").join("config.json");
    if config_path.exists() {
        if let Ok(data) = std::fs::read_to_string(&config_path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(arr) = val.get("exclude").and_then(|e| e.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let s_norm = s.replace('\\', "/");
                            if include_tests && s_norm.to_lowercase().contains("test") {
                                continue;
                            }
                            if include_docs
                                && (s_norm.to_lowercase().contains("doc")
                                    || s_norm.to_lowercase().contains("report")
                                    || s_norm.to_lowercase().ends_with(".md")
                                    || s_norm.to_lowercase().ends_with(".markdown")
                                    || s_norm.to_lowercase().ends_with(".rst")
                                    || s_norm.to_lowercase().ends_with(".adoc"))
                            {
                                continue;
                            }
                            config_excludes.push(s_norm);
                        }
                    }
                }
            }
        }
    }

    let gitignore_path = Path::new(path).join(".gitignore");
    if gitignore_path.exists() {
        if let Ok(data) = std::fs::read_to_string(&gitignore_path) {
            for line in data.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let pat = trimmed
                    .trim_start_matches('/')
                    .trim_end_matches('/')
                    .replace('\\', "/");
                if !pat.is_empty() {
                    config_excludes.push(pat);
                }
            }
        }
    }

    // Use filter_entry to prune skipped directories BEFORE descending into them
    for entry in WalkDir::new(path)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    return !skipped_dirs.contains(&name);
                }
            }
            true
        })
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let file_path = entry.path();

        let mut skip = false;
        // Secondary check: catch any remaining skipped-dir components (e.g. the root itself)
        for component in file_path.components() {
            if let Some(comp_str) = component.as_os_str().to_str() {
                if skipped_dirs.contains(&comp_str) {
                    skip = true;
                    break;
                }
            }
        }

        let rel_path = file_path.strip_prefix(path).unwrap_or(file_path);
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");
        let rel_clean = rel_str.trim_start_matches('/');

        for exc in &config_excludes {
            let exc_clean = exc.trim_start_matches('/');
            if exc_clean.is_empty() {
                continue;
            }
            if exc_clean.starts_with("*.") {
                let ext_pattern = &exc_clean[1..]; // e.g. ".key"
                if rel_clean.ends_with(ext_pattern) {
                    skip = true;
                    excluded_count += 1;
                    break;
                }
            }
            if rel_clean == exc_clean || rel_clean.starts_with(&format!("{}/", exc_clean)) {
                skip = true;
                excluded_count += 1;
                break;
            }
            if let Some(file_name) = file_path.file_name().and_then(|f| f.to_str()) {
                if file_name == exc_clean {
                    skip = true;
                    excluded_count += 1;
                    break;
                }
            }
        }

        if !skip && !include_tests {
            if let Some(file_name) = file_path.file_name().and_then(|f| f.to_str()) {
                let lower_name = file_name.to_lowercase();
                if lower_name.ends_with("_test.go")
                    || lower_name.ends_with("_test.rs")
                    || lower_name.ends_with("_tests.rs")
                    || lower_name == "tests.rs"
                    || lower_name.ends_with("_test.py")
                    || lower_name.starts_with("test_")
                    || lower_name.ends_with(".test.js")
                    || lower_name.ends_with(".test.ts")
                    || lower_name.ends_with(".spec.js")
                    || lower_name.ends_with(".spec.ts")
                {
                    skip = true;
                    excluded_count += 1;
                }
            }
            if !skip {
                let lower_rel = rel_clean.to_lowercase();
                if lower_rel.starts_with("tests/")
                    || lower_rel.starts_with("test/")
                    || lower_rel.contains("/tests/")
                    || lower_rel.contains("/test/")
                    || lower_rel.contains("/testdata/")
                {
                    skip = true;
                    excluded_count += 1;
                }
            }
        }

        if !skip {
            if let Some(ext) = file_path.extension().and_then(|s| s.to_str()) {
                let ext_lower = ext.to_lowercase();
                if skipped_exts.contains(&ext_lower.as_str())
                    || (!known_text_exts.contains(&ext_lower.as_str()) && is_binary_file(file_path))
                {
                    skip = true;
                    binary_skipped += 1;
                }
            } else {
                let fname = file_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_common_text = fname.eq_ignore_ascii_case("dockerfile")
                    || fname.starts_with("dockerfile.")
                    || fname.eq_ignore_ascii_case(".env")
                    || fname.eq_ignore_ascii_case(".gitignore")
                    || fname.eq_ignore_ascii_case("license")
                    || fname.eq_ignore_ascii_case("readme")
                    || fname.eq_ignore_ascii_case("go.mod")
                    || fname.eq_ignore_ascii_case("go.sum")
                    || fname.eq_ignore_ascii_case("cargo.lock");
                if !is_common_text && is_binary_file(file_path) {
                    skip = true;
                    binary_skipped += 1;
                }
            }
        }

        if !skip {
            if let Some(path_str) = file_path.to_str() {
                files.push(path_str.to_string());
            }
        }
    }

    (files, excluded_count, binary_skipped)
}

#[cfg(test)]
mod tests {
    use super::scan_directory_ext;
    use std::fs;

    #[test]
    fn excludes_vibeguard_internal_files_without_config_pattern() {
        let root =
            std::env::temp_dir().join(format!("vibeguard-scanner-test-{}", std::process::id()));
        let cache_dir = root.join(".vibeguard").join("cache").join("osv");
        fs::create_dir_all(&cache_dir).expect("create test directories");
        fs::write(
            cache_dir.join("cached.json"),
            r#"{"url":"http://example.com"}"#,
        )
        .expect("write cache fixture");
        fs::write(root.join("main.rs"), "fn main() {}").expect("write source fixture");

        let (files, _, _) = scan_directory_ext(
            root.to_str().expect("temporary path is valid UTF-8"),
            false,
            false,
        );

        assert!(
            files.iter().all(|file| !file
                .replace('\\', "/")
                .ends_with(".vibeguard/cache/osv/cached.json")),
            "internal cache file was included in scan: {files:?}"
        );
        assert_eq!(files.len(), 1);

        fs::remove_dir_all(root).expect("remove test directory");
    }
}

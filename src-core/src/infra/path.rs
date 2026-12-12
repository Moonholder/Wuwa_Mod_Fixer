// Single source of truth for lexical path cleaning and case-consistent lookup keys.

use std::path::{Component, Path, PathBuf};

/// Collapses `.` and `..` path components without requiring filesystem existence.
pub fn lexically_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            _ => out.push(comp),
        }
    }
    if out.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        out
    }
}

/// Canonicalizes `path` when possible, falling back to canonical parent or lexical cleaning.
pub fn canonical_or_clean(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) {
        if !parent.as_os_str().is_empty() {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                return canon_parent.join(file_name);
            }
        }
    }
    lexically_clean(path)
}

/// Produces a normalized comparison key (lowercased on Windows to avoid case mismatch).
pub fn canonical_match_key(path: &Path) -> PathBuf {
    let key = canonical_or_clean(path);
    #[cfg(windows)]
    {
        PathBuf::from(key.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        key
    }
}

fn normalize_lexical_components(path: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if out.last().is_some_and(|last: &String| last != "..") {
                    out.pop();
                } else {
                    out.push("..".to_string());
                }
            }
            Component::Normal(s) => out.push(s.to_string_lossy().to_string()),
            Component::Prefix(p) => out.push(p.as_os_str().to_string_lossy().to_string()),
            Component::RootDir => out.push(String::new()),
        }
    }
    out
}

/// Computes a forward-slash relative path from `from_dir` to `target_file` lexically.
pub fn relative_forward_path(from_dir: &Path, target_file: &Path) -> String {
    let from_parts = normalize_lexical_components(from_dir);
    let target_parts = normalize_lexical_components(target_file);

    let mut common = 0usize;
    while common < from_parts.len()
        && common < target_parts.len()
        && from_parts[common].eq_ignore_ascii_case(&target_parts[common])
    {
        common += 1;
    }

    let mut rel_parts = Vec::new();
    for _ in common..from_parts.len() {
        rel_parts.push("..".to_string());
    }
    for part in &target_parts[common..] {
        rel_parts.push(part.clone());
    }
    if rel_parts.is_empty() {
        target_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string()
    } else {
        rel_parts.join("/")
    }
}

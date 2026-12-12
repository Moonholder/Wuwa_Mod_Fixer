// Backup scanning, global rollback, and package-isolated rollback operations.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use anyhow::{Result, anyhow};
use regex::Regex;
use walkdir::WalkDir;

use super::batch_runner::ModFixer;
use crate::{domain::package::group_into_packages, infra::path::canonical_match_key};

static BAK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*)_(\d{4}-\d{2}-\d{2} \d{2}-\d{2}-\d{2}(?:\.\d{3})?)\.BAK$").unwrap());

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupFile {
    pub current_path: PathBuf,
    pub original_path: PathBuf,
    pub timestamp: String,
    #[allow(dead_code)]
    pub group_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackupGroup {
    pub group_key: String,
    pub files: Vec<BackupFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PackageBackupSummary {
    pub package_root: PathBuf,
    pub display_name: String,
    pub latest_group_key: String,
    pub groups: Vec<BackupGroup>,
    pub total_files: usize,
}

/// Scans directory for .BAK backup files and groups them by session timestamp.
pub fn scan_backups(dir: &Path) -> Result<Vec<BackupGroup>> {
    let mut files_by_time: BTreeMap<String, Vec<BackupFile>> = BTreeMap::new();

    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_file() {
            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(caps) = BAK_RE.captures(file_name) {
                    if let (Some(orig), Some(ts)) = (caps.get(1), caps.get(2)) {
                        let original_name = orig.as_str();
                        let full_timestamp = ts.as_str();
                        let group_key = full_timestamp.to_string();
                        let original_path = path.with_file_name(original_name);

                        files_by_time.entry(group_key.clone()).or_default().push(BackupFile {
                            current_path: path.to_path_buf(),
                            original_path,
                            timestamp: full_timestamp.to_string(),
                            group_key,
                        });
                    }
                }
            }
        }
    }

    let mut groups: Vec<BackupGroup> = files_by_time
        .into_iter()
        .map(|(group_key, files)| BackupGroup { group_key, files })
        .collect();
    groups.sort_by(|a, b| b.group_key.cmp(&a.group_key));
    Ok(groups)
}

/// Restores modified files to the specified session state and deletes subsequent backups.
pub fn execute_rollback(dir: &Path, target_group_key: &str) -> Result<()> {
    let all_groups = scan_backups(dir)?;
    apply_rollback_groups(all_groups, target_group_key)
}

/// Scans `.BAK` backups under `dir` and groups them by logical mod package root.
pub fn scan_backups_by_package(dir: &Path) -> Result<Vec<PackageBackupSummary>> {
    let all_groups = scan_backups(dir)?;
    if all_groups.is_empty() {
        return Ok(Vec::new());
    }

    let mut known_inis = ModFixer::discover_target_files(dir);
    for group in &all_groups {
        for bf in &group.files {
            if ModFixer::is_target_file(&bf.original_path) && !known_inis.contains(&bf.original_path) {
                known_inis.push(bf.original_path.clone());
            }
        }
    }

    let mut package_roots: Vec<(PathBuf, PathBuf)> = group_into_packages(dir, &known_inis)
        .into_iter()
        .map(|pkg| {
            let key = canonical_match_key(&pkg.root_dir);
            (pkg.root_dir, key)
        })
        .collect();
    // Sort deepest path first so nested package roots win over ancestor roots.
    package_roots.sort_by(|a, b| b.1.as_os_str().len().cmp(&a.1.as_os_str().len()));

    let mut by_package: HashMap<PathBuf, (PathBuf, BTreeMap<String, Vec<BackupFile>>)> = HashMap::new();

    for group in all_groups {
        for bf in group.files {
            let orig_key = canonical_match_key(&bf.original_path);
            let pkg_root = package_roots
                .iter()
                .find(|(_, key)| orig_key.starts_with(key))
                .map(|(root, _)| root.clone())
                .unwrap_or_else(|| {
                    bf.original_path
                        .parent()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| dir.to_path_buf())
                });
            let pkg_key = canonical_match_key(&pkg_root);
            let entry = by_package.entry(pkg_key).or_insert_with(|| (pkg_root, BTreeMap::new()));
            entry.1.entry(bf.group_key.clone()).or_default().push(bf);
        }
    }

    let mut summaries: Vec<PackageBackupSummary> = by_package
        .into_values()
        .map(|(package_root, grouped)| {
            let mut groups: Vec<BackupGroup> = grouped
                .into_iter()
                .map(|(group_key, files)| BackupGroup { group_key, files })
                .collect();
            groups.sort_by(|a, b| b.group_key.cmp(&a.group_key));
            let latest_group_key = groups.first().map(|g| g.group_key.clone()).unwrap_or_default();
            let total_files = groups.iter().map(|g| g.files.len()).sum();
            let display_name = package_root
                .strip_prefix(dir)
                .ok()
                .filter(|rel| !rel.as_os_str().is_empty())
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|| {
                    package_root
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| package_root.display().to_string())
                });

            PackageBackupSummary {
                package_root,
                display_name,
                latest_group_key,
                groups,
                total_files,
            }
        })
        .collect();

    summaries.sort_by(|a, b| a.package_root.cmp(&b.package_root));
    Ok(summaries)
}

/// Restores a single logical mod package rooted at `package_root` within `dir`.
pub fn execute_package_rollback(dir: &Path, package_root: &Path, target_group_key: &str) -> Result<()> {
    let canon_dir = fs::canonicalize(dir).map_err(|e| anyhow!("Invalid root directory {}: {e}", dir.display()))?;
    let canon_pkg = fs::canonicalize(package_root)
        .map_err(|e| anyhow!("Invalid package directory {}: {e}", package_root.display()))?;

    if !canon_pkg.starts_with(&canon_dir) {
        return Err(anyhow!(
            "Package root {} is outside scan root {}",
            package_root.display(),
            dir.display()
        ));
    }

    let packages = scan_backups_by_package(dir)?;
    let target_key = canonical_match_key(&canon_pkg);
    let pkg = packages
        .into_iter()
        .find(|summary| canonical_match_key(&summary.package_root) == target_key)
        .ok_or_else(|| anyhow!("No backup groups found for package: {}", package_root.display()))?;

    apply_rollback_groups(pkg.groups, target_group_key)
}

fn apply_rollback_groups(all_groups: Vec<BackupGroup>, target_group_key: &str) -> Result<()> {
    let mut found = false;
    let mut all_candidates: Vec<BackupFile> = Vec::new();
    let mut files_to_delete: Vec<PathBuf> = Vec::new();

    for group in all_groups {
        if group.group_key.as_str() == target_group_key {
            found = true;
        }
        if group.group_key.as_str() >= target_group_key {
            for bf in group.files {
                files_to_delete.push(bf.current_path.clone());
                all_candidates.push(bf);
            }
        }
    }

    if !found {
        return Err(anyhow!("Backup group not found: {}", target_group_key));
    }

    let mut earliest_per_file: HashMap<PathBuf, BackupFile> = HashMap::new();
    for bf in all_candidates {
        let key = bf.original_path.clone();
        match earliest_per_file.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if bf.timestamp < entry.get().timestamp {
                    entry.insert(bf);
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(bf);
            }
        }
    }

    // Verify backup source files exist before mutating the filesystem.
    for (_, bf) in &earliest_per_file {
        if !bf.current_path.exists() {
            return Err(anyhow!("Backup source file missing: {}", bf.current_path.display()));
        }
    }

    // Restore files or delete newly injected files (tracked with 0-byte markers).
    for (original_path, bf) in &earliest_per_file {
        if let Ok(meta) = fs::metadata(&bf.current_path) {
            if meta.len() == 0 {
                if original_path.exists() {
                    fs::remove_file(original_path)?;
                    log::info!("Deleted added file during rollback: {}", original_path.display());
                }
                continue;
            }
        }
        if let Some(parent) = original_path.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::copy(&bf.current_path, original_path)?;
        log::info!("Restored: {} (from backup {})", original_path.display(), bf.timestamp);
    }

    // Clean up processed backup files.
    for bak_path in &files_to_delete {
        if bak_path.exists() {
            match fs::remove_file(bak_path) {
                Ok(_) => log::info!("Cleaned up: {}", bak_path.display()),
                Err(e) => log::warn!("Failed to clean {}: {}", bak_path.display(), e),
            }
        }
    }
    Ok(())
}

/// Computes total backup storage footprint, resolving zero-byte markers to target file sizes.
pub fn calculate_backup_size(dir: &Path) -> Result<(u64, usize)> {
    let mut total_size = 0;
    let mut total_count = 0;

    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }

        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(caps) = BAK_RE.captures(file_name) else {
            continue;
        };
        let Ok(metadata) = fs::metadata(path) else { continue };

        total_count += 1;

        if metadata.len() > 0 {
            total_size += metadata.len();
        } else if let Some(orig) = caps.get(1) {
            let original_name = orig.as_str();
            let original_path = path.with_file_name(original_name);
            if let Ok(orig_meta) = fs::metadata(&original_path) {
                total_size += orig_meta.len();
            }
        }
    }

    Ok((total_size, total_count))
}

/// Deletes all .BAK backup files within the specified directory.
pub fn delete_all_backups(dir: &Path) -> Result<()> {
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.is_file() {
            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                if BAK_RE.is_match(file_name) {
                    fs::remove_file(path)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_and_rollback() -> Result<()> {
        let temp_dir = std::env::temp_dir().join(format!(
            "test_rollback_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir)?;

        let target_file = temp_dir.join("test.ini");
        let added_file = temp_dir.join("added.dds");

        // Simulate session backup: test.ini modified, added.dds created (0-byte marker).
        let t1 = "2026-08-29 01-00-00";
        let bak1 = temp_dir.join(format!("test.ini_{}.BAK", t1));
        let added_bak = temp_dir.join(format!("added.dds_{}.BAK", t1));

        fs::write(&target_file, "version 2")?;
        fs::write(&added_file, "new content")?;
        fs::write(&bak1, "version 1")?;
        fs::File::create(&added_bak)?;

        let groups = scan_backups(&temp_dir)?;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].group_key, t1);
        assert_eq!(groups[0].files.len(), 2);

        let (size, count) = calculate_backup_size(&temp_dir)?;
        assert_eq!(count, 2);
        assert!(size > 0);

        execute_rollback(&temp_dir, t1)?;

        let content = fs::read_to_string(&target_file)?;
        assert_eq!(content, "version 1");
        assert!(!added_file.exists());
        assert!(!bak1.exists());
        assert!(!added_bak.exists());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn test_scan_and_rollback_single_package_isolation() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("test_pkg_rollback_{nanos}"));
        let outside = std::env::temp_dir().join(format!("test_pkg_outside_{nanos}"));
        let mod_a = root.join("ModA");
        let mod_b = root.join("ModB");
        fs::create_dir_all(&mod_a)?;
        fs::create_dir_all(&mod_b)?;
        fs::create_dir_all(&outside)?;

        let ts = "2026-08-29 01-00-00";
        let a_ini = mod_a.join("mod.ini");
        let a_ini_bak = mod_a.join(format!("mod.ini_{ts}.BAK"));
        let a_added = mod_a.join("added_a.dds");
        let a_added_bak = mod_a.join(format!("added_a.dds_{ts}.BAK"));

        let b_ini = mod_b.join("mod.ini");
        let b_ini_bak = mod_b.join(format!("mod.ini_{ts}.BAK"));
        let b_added = mod_b.join("added_b.dds");
        let b_added_bak = mod_b.join(format!("added_b.dds_{ts}.BAK"));

        fs::write(&a_ini, "a v2")?;
        fs::write(&a_ini_bak, "a v1")?;
        fs::write(&a_added, "new a")?;
        fs::File::create(&a_added_bak)?;

        fs::write(&b_ini, "b v2")?;
        fs::write(&b_ini_bak, "b v1")?;
        fs::write(&b_added, "new b")?;
        fs::File::create(&b_added_bak)?;

        let summaries = scan_backups_by_package(&root)?;
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].display_name, "ModA");
        assert_eq!(summaries[1].display_name, "ModB");

        // Reject rollback outside scan root.
        assert!(execute_package_rollback(&root, &outside, ts).is_err());

        // Rollback ModA only and confirm ModB stays untouched.
        execute_package_rollback(&root, &mod_a, ts)?;
        assert_eq!(fs::read_to_string(&a_ini)?, "a v1");
        assert!(!a_added.exists());
        assert!(!a_ini_bak.exists());
        assert!(!a_added_bak.exists());

        assert_eq!(fs::read_to_string(&b_ini)?, "b v2");
        assert!(b_added.exists());
        assert!(b_ini_bak.exists());
        assert!(b_added_bak.exists());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
        Ok(())
    }
}

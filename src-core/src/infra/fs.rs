use std::{
    collections::HashSet,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use log::{debug, info};

use crate::{errors::FixerError, t};

/// Returns a concise, localized troubleshooting hint for common filesystem I/O errors.
pub fn io_error_advice(err: &std::io::Error) -> Option<String> {
    match (err.kind(), err.raw_os_error()) {
        (ErrorKind::PermissionDenied, _) | (_, Some(5)) => {
            Some(crate::localization::config::get_text_for_current_lang(
                "io.advice_permission_denied",
                "Check the Read-Only attribute, whether the file is locked by the game/XXMI/editor, or blocked by antivirus; run as Administrator if needed.",
            ))
        }
        (_, Some(32 | 33)) => Some(crate::localization::config::get_text_for_current_lang(
            "io.advice_file_in_use",
            "File is in use by another process. Close the game, XXMI Launcher, or any editor holding it and retry.",
        )),
        (ErrorKind::NotFound, _) | (_, Some(2 | 3)) => Some(crate::localization::config::get_text_for_current_lang(
            "io.advice_not_found",
            "Target file or directory was not found (it may have been moved or deleted). Refresh and retry.",
        )),
        _ => None,
    }
}

/// Formats a filesystem I/O error with the exact operation, target path, OS error, and advice.
pub fn format_io_error(action: &str, path: &Path, err: &std::io::Error) -> String {
    if let Some(advice) = io_error_advice(err) {
        format!("{action} `{}`: {err} — {advice}", path.display())
    } else {
        format!("{action} `{}`: {err}", path.display())
    }
}

pub fn check_write_permission(path: &Path) -> Result<(), FixerError> {
    let temp_file_name = format!(".tmp_permission_check_{}", std::process::id());
    let temp_file_path = path.join(temp_file_name);

    match fs::File::create(&temp_file_path) {
        Ok(_) => {
            if let Err(e) = fs::remove_file(&temp_file_path) {
                Err(FixerError::PermissionRemoveFailed {
                    path: temp_file_path,
                    error: e,
                })
            } else {
                Ok(())
            }
        }
        Err(e) => Err(FixerError::PermissionCreateFailed {
            path: path.to_path_buf(),
            error: e,
        }),
    }
}

pub fn create_backup_with_time(path: &Path, datetime: &str) -> Result<PathBuf, FixerError> {
    if let Some(file_name) = path.file_name() {
        if let Some(name) = file_name.to_str() {
            let backup_name = format!("{}_{}.BAK", name, datetime);
            let backup_path = path.with_file_name(backup_name);
            fs::copy(path, &backup_path)
                .map_err(|e| FixerError::PathIo(format_io_error("Failed to create backup", &backup_path, &e)))?;
            info!("{}", t!(backup_created, backup_path = backup_path.display()));
            return Ok(backup_path);
        }
    }
    Err(FixerError::BackupFailed {
        path: path.to_path_buf(),
    })
}

pub fn create_backup(path: &Path) -> Result<PathBuf, FixerError> {
    let datetime = chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string();
    create_backup_with_time(path, &datetime)
}

/// Like `create_backup`, but skips if `path` was already backed up in this run.
/// This prevents backing up intermediate (already-modified) states when
/// multiple fix stages (VGs remap, stride fix) modify the same .buf file.
pub fn create_backup_once_with_time(
    path: &Path,
    backed_up: &mut HashSet<PathBuf>,
    datetime: &str,
) -> Result<PathBuf, FixerError> {
    let canonical = if path.exists() {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    if backed_up.contains(&canonical) {
        debug!("Skipping duplicate backup for: {}", path.display());
        return Ok(path.to_path_buf()); // already backed up, skip
    }
    let result = create_backup_with_time(path, datetime)?;
    backed_up.insert(canonical);
    Ok(result)
}

pub fn create_backup_once(path: &Path, backed_up: &mut HashSet<PathBuf>) -> Result<PathBuf, FixerError> {
    let datetime = chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string();
    create_backup_once_with_time(path, backed_up, &datetime)
}

/// Creates a session backup without ever clobbering an existing one.
///
/// This is what keeps a two-phase slot-fix session atomic: phase 1 snapshots the
/// pristine file, and phase 2 (running later, from another process or another
/// invocation) must keep that snapshot instead of overwriting it with the
/// already-fixed content — otherwise one `--rollback` could not restore the
/// original state.
pub fn create_session_backup_with_time(path: &Path, datetime: &str) -> Result<PathBuf, FixerError> {
    if let Some(file_name) = path.file_name() {
        if let Some(name) = file_name.to_str() {
            let backup_path = path.with_file_name(format!("{}_{}.BAK", name, datetime));
            if backup_path.exists() {
                debug!(
                    "Session backup already exists, keeping pristine snapshot: {}",
                    backup_path.display()
                );
                return Ok(backup_path);
            }
            fs::copy(path, &backup_path).map_err(|e| {
                FixerError::PathIo(format_io_error("Failed to create session backup", &backup_path, &e))
            })?;
            info!("{}", t!(backup_created, backup_path = backup_path.display()));
            return Ok(backup_path);
        }
    }
    Err(FixerError::BackupFailed {
        path: path.to_path_buf(),
    })
}

/// Create a 0-byte backup for a newly created file (which didn't exist before).
/// This is used for rolling back operations that create new files.
pub fn create_new_file_backup_with_time(
    path: &Path,
    backed_up: &mut HashSet<PathBuf>,
    datetime: &str,
) -> Result<(), FixerError> {
    let canonical = if path.exists() {
        path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    if backed_up.contains(&canonical) {
        return Ok(());
    }

    if let Some(file_name) = path.file_name() {
        if let Some(name) = file_name.to_str() {
            let backup_name = format!("{}_{}.BAK", name, datetime);
            let backup_path = path.with_file_name(backup_name);
            fs::File::create(&backup_path)
                .map_err(|e| FixerError::PathIo(format_io_error("Failed to create backup marker", &backup_path, &e)))?;
            info!("Create new file backup: {}", backup_path.display());
            backed_up.insert(canonical);
            return Ok(());
        }
    }
    Err(FixerError::BackupFailed {
        path: path.to_path_buf(),
    })
}

pub fn create_new_file_backup(path: &Path, backed_up: &mut HashSet<PathBuf>) -> Result<(), FixerError> {
    let datetime = chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string();
    create_new_file_backup_with_time(path, backed_up, &datetime)
}

pub fn ensure_subdir(base_dir: &Path, sub_dir: &str) -> Result<PathBuf, FixerError> {
    let dir_path = base_dir.join(sub_dir);
    if !dir_path.exists() {
        fs::create_dir_all(&dir_path)
            .map_err(|e| FixerError::PathIo(format_io_error("Failed to create directory", &dir_path, &e)))?;
    }
    Ok(dir_path)
}

/// Safely resolves a relative path against a base directory, trimming whitespace, quotes, and leading slashes.
/// Normalizes Windows-style backslashes (`\`) to `/` so INI asset references work on Linux/macOS, and falls
/// back to case-insensitive segment resolution when the exact-case path does not exist on disk.
pub fn resolve_relative_path(base_dir: &Path, raw_path: &str) -> Option<PathBuf> {
    let clean = raw_path.trim().trim_matches('"');
    let clean = clean.trim_start_matches(|c: char| c == '/' || c == '\\');
    if clean.is_empty() {
        return None;
    }
    let normalized = clean.replace('\\', "/");
    let exact = base_dir.join(&normalized);
    if !exact.exists() {
        if let Some(resolved) = resolve_case_insensitive_segments(base_dir, &normalized) {
            return Some(resolved);
        }
    }
    Some(exact)
}

fn resolve_case_insensitive_segments(base_dir: &Path, normalized_rel: &str) -> Option<PathBuf> {
    use std::path::Component;

    let mut current = base_dir.to_path_buf();
    for comp in Path::new(normalized_rel).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => current.push(".."),
            Component::Normal(seg) => {
                let direct = current.join(seg);
                if direct.exists() {
                    current = direct;
                    continue;
                }
                let seg_str = seg.to_string_lossy();
                let entries = std::fs::read_dir(&current).ok()?;
                let matched = entries.flatten().find_map(|entry| {
                    let name = entry.file_name();
                    if name.to_string_lossy().eq_ignore_ascii_case(&seg_str) {
                        Some(entry.path())
                    } else {
                        None
                    }
                })?;
                current = matched;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if current.exists() { Some(current) } else { None }
}

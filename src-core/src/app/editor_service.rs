// src-core/src/app/editor_service.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use image::ImageEncoder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{batch_runner::ModFixer, rollback};
use crate::{
    config::{CharacterConfig, CharacterDHashIndex, SharedTextureNode, try_config},
    domain::{
        editor::inspector::{PackageTextDocument, compute_sha256_hex, format_rel_path},
        editor::span_index::split_raw_lines,
        editor::{
            EditorValidationResult, IniDiffMode, IniDiffPayload, KeyBindPatch, PackageEditorSnapshot, PersistVarPatch,
            QuickFixAction, SymbolOutlineItem, apply_structured_patches, compute_line_diff, inspect_package_from_disk,
            validate_draft_buffer,
        },
        options::FixerOptions,
        package::{ModPackage, group_into_packages},
        package_workspace::PackageWorkspace,
        pipeline::FixerPipeline,
    },
    fixers::slot_fix::SlotFixSession,
    infra::{
        dds::codec::{read_dds_header_info_bytes, read_dds_rgba},
        fs as fs_utils,
        path::canonical_match_key,
    },
};

#[derive(Debug, Error)]
pub enum EditorError {
    #[error("Path violates editor workspace sandbox: {0}")]
    SandboxViolation(String),

    #[error("Invalid editor input: {0}")]
    InvalidInput(String),

    #[error("Revision conflict on {file_path}: expected {expected_revision}, found {actual_revision}")]
    RevisionConflict {
        file_path: String,
        expected_revision: String,
        actual_revision: String,
    },

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageListItem {
    pub root_dir: String,
    pub display_name: String,
    pub ini_count: usize,
    pub ini_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IniFileContent {
    pub path: String,
    pub rel_path: String,
    pub package_root: String,
    pub content: String,
    pub line_ending: String,
    pub revision_hash: String,
    pub outline: Vec<SymbolOutlineItem>,
    pub diagnostics: Vec<super::reports::Diagnostic>,
    pub quick_fixes: Vec<QuickFixAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveIniRequest {
    pub root_dir: String,
    pub file_path: String,
    pub new_content: String,
    pub expected_revision: String,
    #[serde(default = "default_true")]
    pub create_backup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveIniResult {
    pub saved: bool,
    pub file_path: String,
    pub new_revision: String,
    pub backup_created: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ts: Option<String>,
    pub validation: EditorValidationResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredPatchFileInput {
    pub file_path: String,
    pub expected_revision: String,
    #[serde(default)]
    pub key_patches: Vec<KeyBindPatch>,
    #[serde(default)]
    pub var_patches: Vec<PersistVarPatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveStructuredPatchesRequest {
    pub root_dir: String,
    pub package_root: String,
    pub patches: Vec<StructuredPatchFileInput>,
    #[serde(default = "default_true")]
    pub create_backup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFileSummary {
    pub file_path: String,
    pub new_revision: String,
    pub backup_created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveStructuredPatchesResult {
    pub saved_files: Vec<SavedFileSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_ts: Option<String>,
    pub snapshot: PackageEditorSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffIniRequest {
    pub root_dir: String,
    pub file_path: String,
    pub mode: IniDiffMode,
    #[serde(default)]
    pub draft_content: Option<String>,
    #[serde(default)]
    pub dhash_convert: Option<bool>,
    #[serde(default)]
    pub backup_group_key: Option<String>,
    #[serde(default)]
    pub options: Option<FixerOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffBackupOption {
    pub group_key: String,
    pub ini_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffFileSummary {
    pub file_path: String,
    pub rel_path: String,
    pub added_lines: usize,
    pub removed_lines: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDiffSummaryRequest {
    pub root_dir: String,
    pub package_path: String,
    pub mode: IniDiffMode,
    #[serde(default)]
    pub backup_group_key: Option<String>,
    #[serde(default)]
    pub draft_file_path: Option<String>,
    #[serde(default)]
    pub draft_content: Option<String>,
    #[serde(default)]
    pub dhash_convert: Option<bool>,
    #[serde(default)]
    pub options: Option<FixerOptions>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDiffSummary {
    pub mode: IniDiffMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_backup_group_key: Option<String>,
    pub available_backups: Vec<DiffBackupOption>,
    pub files: Vec<DiffFileSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TexturePreviewPayload {
    pub file_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_srgb: Option<bool>,
    pub width: u32,
    pub height: u32,
    pub preview_width: u32,
    pub preview_height: u32,
    pub data_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decode_error: Option<String>,
}

fn default_true() -> bool {
    true
}

#[cfg(windows)]
fn normalize_display_path(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

#[cfg(not(windows))]
fn normalize_display_path(path: PathBuf) -> PathBuf {
    path
}

/// Canonicalizes `root_dir` and enforces path containment and file-type allowlists.
struct SandboxPathGuard {
    canon_root: PathBuf,
}

impl SandboxPathGuard {
    fn new(root_dir: &Path) -> Result<Self, EditorError> {
        if !root_dir.is_dir() {
            return Err(EditorError::InvalidInput(format!(
                "Workspace root directory does not exist: {}",
                root_dir.display()
            )));
        }
        let canon_root = normalize_display_path(std::fs::canonicalize(root_dir)?);
        Ok(Self { canon_root })
    }

    fn ensure_inside_root(&self, target: &Path) -> Result<PathBuf, EditorError> {
        let canon_target =
            normalize_display_path(std::fs::canonicalize(target).map_err(|_| {
                EditorError::SandboxViolation(format!("Target path does not exist: {}", target.display()))
            })?);
        if !canon_target.starts_with(&self.canon_root) {
            return Err(EditorError::SandboxViolation(format!(
                "Path `{}` escapes workspace root `{}`",
                canon_target.display(),
                self.canon_root.display()
            )));
        }
        Ok(canon_target)
    }

    fn ensure_editable_ini(&self, target: &Path) -> Result<PathBuf, EditorError> {
        let canon_target = self.ensure_inside_root(target)?;
        if !canon_target.is_file() {
            return Err(EditorError::InvalidInput(format!(
                "Target is not a regular file: {}",
                canon_target.display()
            )));
        }
        if is_backup_or_reserved_path(&canon_target) {
            return Err(EditorError::SandboxViolation(format!(
                "Refusing to open or modify backup file: {}",
                canon_target.display()
            )));
        }
        let is_ini = canon_target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ini"));
        if !is_ini {
            return Err(EditorError::InvalidInput(format!(
                "Only .ini files are editable (got `{}`)",
                canon_target.display()
            )));
        }
        Ok(canon_target)
    }

    fn ensure_preview_texture(&self, target: &Path) -> Result<PathBuf, EditorError> {
        let canon_target = self.ensure_inside_root(target)?;
        if !canon_target.is_file() {
            return Err(EditorError::InvalidInput(format!(
                "Texture path is not a regular file: {}",
                canon_target.display()
            )));
        }
        let ext = canon_target
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "dds" | "png" | "jpg" | "jpeg" | "tga" | "webp" | "bmp") {
            return Err(EditorError::InvalidInput(format!(
                "Unsupported texture extension for preview: {}",
                canon_target.display()
            )));
        }
        Ok(canon_target)
    }
}

fn is_backup_or_reserved_path(path: &Path) -> bool {
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if fname.ends_with(".bak") || fname.contains(".bak") {
        return true;
    }
    path.components().any(|c| {
        let low = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        low == "disabled_backup"
    })
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_package_for_target(canon_root: &Path, canon_target: &Path) -> Result<ModPackage, EditorError> {
    let mut paths = ModFixer::discover_target_files(canon_root);
    paths.sort();
    let packages = group_into_packages(canon_root, &paths);
    let target_key = canonical_match_key(canon_target);

    if canon_target.is_file() {
        for pkg in &packages {
            if pkg.ini_files.iter().any(|p| canonical_match_key(p) == target_key) {
                return Ok(pkg.clone());
            }
        }
        let parent = canon_target.parent().unwrap_or(canon_root).to_path_buf();
        return Ok(ModPackage {
            root_dir: parent,
            ini_files: vec![canon_target.to_path_buf()],
        });
    }

    if let Some(exact) = packages
        .iter()
        .find(|pkg| canonical_match_key(&pkg.root_dir) == target_key)
    {
        return Ok(exact.clone());
    }

    if canon_target == canon_root && packages.len() == 1 {
        return Ok(packages[0].clone());
    }

    if let Some(nested) = packages
        .iter()
        .find(|pkg| canonical_match_key(&pkg.root_dir).starts_with(&target_key))
    {
        return Ok(nested.clone());
    }

    Err(EditorError::InvalidInput(format!(
        "No active .ini package found at `{}`",
        canon_target.display()
    )))
}

fn load_package_docs(pkg: &ModPackage) -> Result<Vec<PackageTextDocument>, EditorError> {
    let mut docs = Vec::with_capacity(pkg.ini_files.len());
    for path in &pkg.ini_files {
        let content = std::fs::read_to_string(path)?;
        docs.push(PackageTextDocument {
            path: path.clone(),
            content,
        });
    }
    Ok(docs)
}

fn build_hash_to_characters(configs: &HashMap<String, CharacterConfig>) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (char_name, config) in configs {
        for hr in &config.main_hashes {
            for old in &hr.old {
                map.entry(old.to_lowercase()).or_default().push(char_name.clone());
            }
            map.entry(hr.new.to_lowercase()).or_default().push(char_name.clone());
        }
        for (hash, node) in &config.textures {
            map.entry(hash.to_lowercase()).or_default().push(char_name.clone());
            for rep in &node.replace {
                map.entry(rep.to_lowercase()).or_default().push(char_name.clone());
            }
        }
    }
    for list in map.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    map
}

pub struct EditorService;

impl EditorService {
    /// Lists all active mod packages discovered inside `root_dir`.
    pub fn list_packages(root_dir: &Path) -> Result<Vec<PackageListItem>, EditorError> {
        let guard = SandboxPathGuard::new(root_dir)?;
        let mut paths = ModFixer::discover_target_files(&guard.canon_root);
        paths.sort();
        let mut packages = group_into_packages(&guard.canon_root, &paths);
        packages.sort_by(|a, b| a.root_dir.cmp(&b.root_dir));

        Ok(packages
            .into_iter()
            .map(|pkg| PackageListItem {
                display_name: format_rel_path(&guard.canon_root, &pkg.root_dir),
                root_dir: pkg.root_dir.to_string_lossy().to_string(),
                ini_count: pkg.ini_files.len(),
                ini_files: pkg
                    .ini_files
                    .into_iter()
                    .map(|p| p.to_string_lossy().to_string())
                    .collect(),
            })
            .collect())
    }

    /// Inspects the mod package located at or enclosing `package_or_ini_path` inside `root_dir`.
    pub fn inspect_package(root_dir: &Path, package_or_ini_path: &Path) -> Result<PackageEditorSnapshot, EditorError> {
        let guard = SandboxPathGuard::new(root_dir)?;
        let canon_target = guard.ensure_inside_root(package_or_ini_path)?;
        if canon_target.is_file() {
            let _ = guard.ensure_editable_ini(&canon_target)?;
        }
        let pkg = build_package_for_target(&guard.canon_root, &canon_target)?;
        Ok(inspect_package_from_disk(&pkg, Some(&guard.canon_root))?)
    }

    /// Reads an `.ini` file inside `root_dir` and returns raw content, SHA-256 revision, outline, and diagnostics.
    pub fn read_ini(root_dir: &Path, file_path: &Path) -> Result<IniFileContent, EditorError> {
        let guard = SandboxPathGuard::new(root_dir)?;
        let canon_file = guard.ensure_editable_ini(file_path)?;
        let pkg = build_package_for_target(&guard.canon_root, &canon_file)?;
        let docs = load_package_docs(&pkg)?;

        let file_key = canonical_match_key(&canon_file);
        let target_doc = docs
            .iter()
            .find(|d| canonical_match_key(&d.path) == file_key)
            .ok_or_else(|| EditorError::InvalidInput("Target INI not found inside enclosing package".to_string()))?;

        let (_, eol, _) = split_raw_lines(&target_doc.content);
        let line_ending = if eol == "\r\n" { "crlf" } else { "lf" }.to_string();
        let revision_hash = compute_sha256_hex(&target_doc.content);
        let rel_path = format_rel_path(&pkg.root_dir, &canon_file);
        let validation = validate_draft_buffer(&pkg.root_dir, &docs, &canon_file, &target_doc.content);

        Ok(IniFileContent {
            path: canon_file.to_string_lossy().to_string(),
            rel_path,
            package_root: pkg.root_dir.to_string_lossy().to_string(),
            content: target_doc.content.clone(),
            line_ending,
            revision_hash,
            outline: validation.outline,
            diagnostics: validation.diagnostics,
            quick_fixes: validation.quick_fixes,
        })
    }

    /// Validates an unsaved draft buffer against all sibling files of its enclosing package without touching disk.
    pub fn validate_buffer(
        root_dir: &Path,
        file_path: &Path,
        draft_content: &str,
    ) -> Result<EditorValidationResult, EditorError> {
        let guard = SandboxPathGuard::new(root_dir)?;
        let canon_file = guard.ensure_editable_ini(file_path)?;
        let pkg = build_package_for_target(&guard.canon_root, &canon_file)?;
        let docs = load_package_docs(&pkg)?;
        Ok(validate_draft_buffer(&pkg.root_dir, &docs, &canon_file, draft_content))
    }

    /// Atomically saves a raw `.ini` buffer with optimistic locking, net-diff guard, and `.BAK` backup.
    pub fn save_ini(req: &SaveIniRequest) -> Result<SaveIniResult, EditorError> {
        let root_path = Path::new(&req.root_dir);
        let file_path = Path::new(&req.file_path);
        let guard = SandboxPathGuard::new(root_path)?;
        let canon_file = guard.ensure_editable_ini(file_path)?;

        let disk_content = std::fs::read_to_string(&canon_file)?;
        let actual_revision = compute_sha256_hex(&disk_content);
        if actual_revision != req.expected_revision {
            return Err(EditorError::RevisionConflict {
                file_path: canon_file.to_string_lossy().to_string(),
                expected_revision: req.expected_revision.clone(),
                actual_revision,
            });
        }

        let pkg = build_package_for_target(&guard.canon_root, &canon_file)?;

        if req.new_content == disk_content {
            let docs = load_package_docs(&pkg)?;
            let validation = validate_draft_buffer(&pkg.root_dir, &docs, &canon_file, &disk_content);
            return Ok(SaveIniResult {
                saved: false,
                file_path: canon_file.to_string_lossy().to_string(),
                new_revision: actual_revision,
                backup_created: false,
                session_ts: None,
                validation,
            });
        }

        let mut backup_created = false;
        let mut session_ts = None;
        if req.create_backup {
            let ts = chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string();
            let mut backed_up = HashSet::new();
            let prev_len = backed_up.len();
            fs_utils::create_backup_once_with_time(&canon_file, &mut backed_up, &ts)
                .map_err(|e| EditorError::Internal(e.to_string()))?;
            backup_created = backed_up.len() > prev_len;
            if backup_created {
                session_ts = Some(ts);
            }
        }

        std::fs::write(&canon_file, &req.new_content)?;

        let docs = load_package_docs(&pkg)?;
        let validation = validate_draft_buffer(&pkg.root_dir, &docs, &canon_file, &req.new_content);
        let new_revision = compute_sha256_hex(&req.new_content);

        Ok(SaveIniResult {
            saved: true,
            file_path: canon_file.to_string_lossy().to_string(),
            new_revision,
            backup_created,
            session_ts,
            validation,
        })
    }

    /// Commits structured visual `[Key*]` and `[Constants]` patches across 1..N files sharing ONE `.BAK` session.
    pub fn save_structured_patches(
        req: &SaveStructuredPatchesRequest,
    ) -> Result<SaveStructuredPatchesResult, EditorError> {
        let root_path = Path::new(&req.root_dir);
        let pkg_path = Path::new(&req.package_root);
        let guard = SandboxPathGuard::new(root_path)?;
        let canon_pkg_target = guard.ensure_inside_root(pkg_path)?;

        struct PreparedWrite {
            canon_path: PathBuf,
            orig_revision: String,
            new_content: String,
            has_changes: bool,
        }

        let mut prepared = Vec::with_capacity(req.patches.len());
        let mut seen_paths = HashSet::new();

        // Phase 1: Validate every target path and optimistic revision before mutating any file on disk.
        for item in &req.patches {
            let canon_file = guard.ensure_editable_ini(Path::new(&item.file_path))?;
            if !seen_paths.insert(canonical_match_key(&canon_file)) {
                return Err(EditorError::InvalidInput(format!(
                    "Duplicate file entry in structured patch batch: {}",
                    canon_file.display()
                )));
            }

            let disk_content = std::fs::read_to_string(&canon_file)?;
            let actual_revision = compute_sha256_hex(&disk_content);
            if actual_revision != item.expected_revision {
                return Err(EditorError::RevisionConflict {
                    file_path: canon_file.to_string_lossy().to_string(),
                    expected_revision: item.expected_revision.clone(),
                    actual_revision,
                });
            }

            let (new_content, has_changes) =
                apply_structured_patches(&disk_content, &item.key_patches, &item.var_patches);
            prepared.push(PreparedWrite {
                canon_path: canon_file,
                orig_revision: actual_revision,
                new_content,
                has_changes,
            });
        }

        // Phase 2: Create backups under a single shared timestamp and write only modified files.
        let any_dirty = prepared.iter().any(|p| p.has_changes);
        let session_ts = if req.create_backup && any_dirty {
            Some(chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string())
        } else {
            None
        };
        let mut backed_up = HashSet::new();
        let mut saved_files = Vec::with_capacity(prepared.len());

        for entry in prepared {
            let mut backup_created = false;
            if entry.has_changes {
                if let Some(ref ts) = session_ts {
                    let prev_len = backed_up.len();
                    fs_utils::create_backup_once_with_time(&entry.canon_path, &mut backed_up, ts)
                        .map_err(|e| EditorError::Internal(e.to_string()))?;
                    backup_created = backed_up.len() > prev_len;
                }
                std::fs::write(&entry.canon_path, &entry.new_content)?;
                saved_files.push(SavedFileSummary {
                    file_path: entry.canon_path.to_string_lossy().to_string(),
                    new_revision: compute_sha256_hex(&entry.new_content),
                    backup_created,
                });
            } else {
                saved_files.push(SavedFileSummary {
                    file_path: entry.canon_path.to_string_lossy().to_string(),
                    new_revision: entry.orig_revision,
                    backup_created: false,
                });
            }
        }

        let pkg = build_package_for_target(&guard.canon_root, &canon_pkg_target)?;
        let snapshot = inspect_package_from_disk(&pkg, Some(&guard.canon_root))?;

        Ok(SaveStructuredPatchesResult {
            saved_files,
            session_ts,
            snapshot,
        })
    }

    /// Computes a line diff for LatestBackup, DryRunPreview, or UnsavedDraft using global config if available.
    pub fn diff_ini(req: &DiffIniRequest) -> Result<IniDiffPayload, EditorError> {
        let configs = try_config().map(|c| c.characters_ref().clone()).unwrap_or_default();
        let shared_textures = try_config()
            .map(|c| c.settings_ref().shared_textures.clone())
            .unwrap_or_default();
        Self::diff_ini_with_configs(req, &configs, Arc::new(shared_textures))
    }

    /// Lists available backup points and only the INI files that actually have changes under `req.mode`.
    pub fn list_package_diff_files(req: &PackageDiffSummaryRequest) -> Result<PackageDiffSummary, EditorError> {
        let configs = try_config().map(|c| c.characters_ref().clone()).unwrap_or_default();
        let shared_textures = try_config()
            .map(|c| c.settings_ref().shared_textures.clone())
            .unwrap_or_default();
        Self::list_package_diff_files_with_configs(req, &configs, Arc::new(shared_textures))
    }

    /// Computes package-level diff file list using explicit character configs (enables deterministic testing).
    pub fn list_package_diff_files_with_configs(
        req: &PackageDiffSummaryRequest,
        configs: &HashMap<String, CharacterConfig>,
        shared_textures: Arc<HashMap<String, SharedTextureNode>>,
    ) -> Result<PackageDiffSummary, EditorError> {
        let root_path = Path::new(&req.root_dir);
        let pkg_path = Path::new(&req.package_path);
        let guard = SandboxPathGuard::new(root_path)?;
        let canon_target = guard.ensure_inside_root(pkg_path)?;
        let pkg = build_package_for_target(&guard.canon_root, &canon_target)?;

        let mut pkg_inis: Vec<(PathBuf, PathBuf, String, String)> = Vec::new();
        let mut pkg_key_set: HashSet<PathBuf> = HashSet::new();
        for ini in &pkg.ini_files {
            if let Ok(canon_ini) = guard.ensure_editable_ini(ini) {
                let key = canonical_match_key(&canon_ini);
                if pkg_key_set.insert(key.clone()) {
                    let rel = format_rel_path(&guard.canon_root, &canon_ini);
                    let file_str = canon_ini.to_string_lossy().to_string();
                    pkg_inis.push((canon_ini, key, file_str, rel));
                }
            }
        }

        let groups = rollback::scan_backups(&guard.canon_root).map_err(|e| EditorError::Internal(e.to_string()))?;
        let mut available_backups = Vec::new();
        for grp in &groups {
            let mut matched_inis = HashSet::new();
            for bf in &grp.files {
                let orig_key = canonical_match_key(&bf.original_path);
                if pkg_key_set.contains(&orig_key) {
                    matched_inis.insert(orig_key);
                }
            }
            if !matched_inis.is_empty() {
                available_backups.push(DiffBackupOption {
                    group_key: grp.group_key.clone(),
                    ini_count: matched_inis.len(),
                });
            }
        }

        let requested_group = req
            .backup_group_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let effective_backup_group_key =
            requested_group.or_else(|| available_backups.first().map(|b| b.group_key.clone()));

        let mut files = Vec::new();
        match req.mode {
            IniDiffMode::LatestBackup => {
                if let Some(ref target_group_key) = effective_backup_group_key {
                    if let Some(grp) = groups.iter().find(|g| &g.group_key == target_group_key) {
                        let mut backup_by_orig: HashMap<PathBuf, &rollback::BackupFile> = HashMap::new();
                        for bf in &grp.files {
                            backup_by_orig
                                .entry(canonical_match_key(&bf.original_path))
                                .or_insert(bf);
                        }
                        for (canon_ini, key, file_str, rel_path) in &pkg_inis {
                            let Some(bf) = backup_by_orig.get(key) else {
                                continue;
                            };
                            let Ok(disk_content) = std::fs::read_to_string(canon_ini) else {
                                continue;
                            };
                            let Ok(backup_content) = std::fs::read_to_string(&bf.current_path) else {
                                continue;
                            };
                            if backup_content == disk_content {
                                continue;
                            }
                            let payload = compute_line_diff(
                                file_str.clone(),
                                rel_path.clone(),
                                IniDiffMode::LatestBackup,
                                format!("Backup ({})", bf.timestamp),
                                "Current File".to_string(),
                                &backup_content,
                                &disk_content,
                                0,
                                None,
                            );
                            if payload.has_changes {
                                files.push(DiffFileSummary {
                                    file_path: file_str.clone(),
                                    rel_path: rel_path.clone(),
                                    added_lines: payload.added_lines,
                                    removed_lines: payload.removed_lines,
                                });
                            }
                        }
                    }
                }
            }
            IniDiffMode::DryRunPreview => {
                let options = build_preview_options(req.options, req.dhash_convert);
                let workspace =
                    run_dry_run_package_workspace(&guard.canon_root, &pkg, options, configs, shared_textures)?;
                for (canon_ini, _key, file_str, rel_path) in &pkg_inis {
                    let Ok(disk_content) = std::fs::read_to_string(canon_ini) else {
                        continue;
                    };
                    let simulated = workspace
                        .doc_index(canon_ini)
                        .and_then(|idx| workspace.docs.get(idx))
                        .map(|doc| {
                            if doc.ini_modified {
                                doc.ini.to_string()
                            } else {
                                disk_content.clone()
                            }
                        })
                        .unwrap_or_else(|| disk_content.clone());
                    if simulated == disk_content {
                        continue;
                    }
                    let payload = compute_line_diff(
                        file_str.clone(),
                        rel_path.clone(),
                        IniDiffMode::DryRunPreview,
                        "Current File".to_string(),
                        "Dry-Run Preview".to_string(),
                        &disk_content,
                        &simulated,
                        0,
                        None,
                    );
                    if payload.has_changes {
                        files.push(DiffFileSummary {
                            file_path: file_str.clone(),
                            rel_path: rel_path.clone(),
                            added_lines: payload.added_lines,
                            removed_lines: payload.removed_lines,
                        });
                    }
                }
            }
            IniDiffMode::UnsavedDraft => {
                if let (Some(draft_path), Some(draft_text)) =
                    (req.draft_file_path.as_deref(), req.draft_content.as_deref())
                {
                    if let Ok(canon_draft) = guard.ensure_editable_ini(Path::new(draft_path)) {
                        if let Ok(disk_content) = std::fs::read_to_string(&canon_draft) {
                            if disk_content != draft_text {
                                let rel_path = format_rel_path(&guard.canon_root, &canon_draft);
                                let file_str = canon_draft.to_string_lossy().to_string();
                                let payload = compute_line_diff(
                                    file_str.clone(),
                                    rel_path.clone(),
                                    IniDiffMode::UnsavedDraft,
                                    "Saved Disk File".to_string(),
                                    "Unsaved Draft".to_string(),
                                    &disk_content,
                                    draft_text,
                                    0,
                                    None,
                                );
                                if payload.has_changes {
                                    files.push(DiffFileSummary {
                                        file_path: file_str,
                                        rel_path,
                                        added_lines: payload.added_lines,
                                        removed_lines: payload.removed_lines,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(PackageDiffSummary {
            mode: req.mode,
            effective_backup_group_key,
            available_backups,
            files,
        })
    }

    /// Computes a line diff using explicit character configs (enables deterministic hermetic testing).
    pub fn diff_ini_with_configs(
        req: &DiffIniRequest,
        configs: &HashMap<String, CharacterConfig>,
        shared_textures: Arc<HashMap<String, SharedTextureNode>>,
    ) -> Result<IniDiffPayload, EditorError> {
        let root_path = Path::new(&req.root_dir);
        let file_path = Path::new(&req.file_path);
        let guard = SandboxPathGuard::new(root_path)?;
        let canon_file = guard.ensure_editable_ini(file_path)?;
        let rel_path = format_rel_path(&guard.canon_root, &canon_file);
        let file_str = canon_file.to_string_lossy().to_string();
        let disk_content = std::fs::read_to_string(&canon_file)?;

        match req.mode {
            IniDiffMode::LatestBackup => {
                let requested_group = req.backup_group_key.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let groups =
                    rollback::scan_backups(&guard.canon_root).map_err(|e| EditorError::Internal(e.to_string()))?;
                let target_key = canonical_match_key(&canon_file);
                let mut found: Option<rollback::BackupFile> = None;
                'outer: for grp in groups {
                    if let Some(want_key) = requested_group {
                        if grp.group_key != want_key {
                            continue;
                        }
                    }
                    for bf in grp.files {
                        if canonical_match_key(&bf.original_path) == target_key {
                            found = Some(bf);
                            break 'outer;
                        }
                    }
                }
                if let Some(bf) = found {
                    let backup_content = std::fs::read_to_string(&bf.current_path)?;
                    Ok(compute_line_diff(
                        file_str,
                        rel_path,
                        IniDiffMode::LatestBackup,
                        format!("Backup ({})", bf.timestamp),
                        "Current File".to_string(),
                        &backup_content,
                        &disk_content,
                        3,
                        None,
                    ))
                } else {
                    Ok(compute_line_diff(
                        file_str,
                        rel_path,
                        IniDiffMode::LatestBackup,
                        requested_group
                            .map(|g| format!("Backup ({g})"))
                            .unwrap_or_else(|| "Backup".to_string()),
                        "Current File".to_string(),
                        &disk_content,
                        &disk_content,
                        3,
                        Some("no_backup_found".to_string()),
                    ))
                }
            }
            IniDiffMode::UnsavedDraft => {
                let draft = req.draft_content.as_deref().unwrap_or(&disk_content);
                Ok(compute_line_diff(
                    file_str,
                    rel_path,
                    IniDiffMode::UnsavedDraft,
                    "Saved Disk File".to_string(),
                    "Unsaved Draft".to_string(),
                    &disk_content,
                    draft,
                    3,
                    None,
                ))
            }
            IniDiffMode::DryRunPreview => {
                let pkg = build_package_for_target(&guard.canon_root, &canon_file)?;
                let options = build_preview_options(req.options, req.dhash_convert);
                let workspace =
                    run_dry_run_package_workspace(&guard.canon_root, &pkg, options, configs, shared_textures)?;

                let simulated = workspace
                    .doc_index(&canon_file)
                    .and_then(|idx| workspace.docs.get(idx))
                    .map(|doc| {
                        if doc.ini_modified {
                            doc.ini.to_string()
                        } else {
                            disk_content.clone()
                        }
                    })
                    .unwrap_or_else(|| disk_content.clone());

                let note = if simulated == disk_content {
                    Some("no_pipeline_changes".to_string())
                } else {
                    None
                };
                Ok(compute_line_diff(
                    file_str,
                    rel_path,
                    IniDiffMode::DryRunPreview,
                    "Current File".to_string(),
                    "Dry-Run Preview".to_string(),
                    &disk_content,
                    &simulated,
                    3,
                    note,
                ))
            }
        }
    }

    /// Decodes a sandboxed `.dds` or standard image texture into a downscaled Base64 PNG thumbnail.
    pub fn preview_texture(
        root_dir: &Path,
        texture_path: &Path,
        max_size: u32,
    ) -> Result<TexturePreviewPayload, EditorError> {
        let guard = SandboxPathGuard::new(root_dir)?;
        let canon_tex = guard.ensure_preview_texture(texture_path)?;
        let clamped_max = max_size.clamp(32, 1024);
        let file_str = canon_tex.to_string_lossy().to_string();

        let ext = canon_tex
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();

        if ext == "dds" {
            let bytes = std::fs::read(&canon_tex)?;
            let hdr_info = read_dds_header_info_bytes(&bytes);
            let hdr_dims = if bytes.len() >= 20 && &bytes[0..4] == b"DDS " {
                let h = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
                let w = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
                (w, h)
            } else {
                (0, 0)
            };

            let rgba = match read_dds_rgba(&canon_tex) {
                Ok(img) => img,
                Err(err) => {
                    return Ok(TexturePreviewPayload {
                        file_path: file_str,
                        format_name: hdr_info.and_then(|i| i.format_name.map(ToOwned::to_owned)),
                        is_srgb: hdr_info.and_then(|i| i.is_srgb),
                        width: hdr_dims.0,
                        height: hdr_dims.1,
                        preview_width: 0,
                        preview_height: 0,
                        data_url: String::new(),
                        decode_error: Some(err.to_string()),
                    });
                }
            };

            let (w, h) = (rgba.width(), rgba.height());
            let (pw, ph, png_bytes) = encode_rgba_thumbnail(&rgba, clamped_max)?;
            let data_url = format!("data:image/png;base64,{}", encode_base64(&png_bytes));
            return Ok(TexturePreviewPayload {
                file_path: file_str,
                format_name: hdr_info.and_then(|i| i.format_name.map(ToOwned::to_owned)),
                is_srgb: hdr_info.and_then(|i| i.is_srgb),
                width: w,
                height: h,
                preview_width: pw,
                preview_height: ph,
                data_url,
                decode_error: None,
            });
        }

        let rgba = match image::open(&canon_tex) {
            Ok(img) => img.to_rgba8(),
            Err(err) => {
                return Ok(TexturePreviewPayload {
                    file_path: file_str,
                    format_name: Some(ext.to_ascii_uppercase()),
                    is_srgb: None,
                    width: 0,
                    height: 0,
                    preview_width: 0,
                    preview_height: 0,
                    data_url: String::new(),
                    decode_error: Some(err.to_string()),
                });
            }
        };

        let (w, h) = (rgba.width(), rgba.height());
        let (pw, ph, png_bytes) = encode_rgba_thumbnail(&rgba, clamped_max)?;
        let data_url = format!("data:image/png;base64,{}", encode_base64(&png_bytes));

        Ok(TexturePreviewPayload {
            file_path: file_str,
            format_name: Some(ext.to_ascii_uppercase()),
            is_srgb: None,
            width: w,
            height: h,
            preview_width: pw,
            preview_height: ph,
            data_url,
            decode_error: None,
        })
    }
}

fn build_preview_options(options: Option<FixerOptions>, dhash_convert: Option<bool>) -> FixerOptions {
    let mut opts = options.unwrap_or_default();
    opts.dry_run = true;
    if options.is_none() {
        if let Some(dhash) = dhash_convert {
            opts.enable_dhash_convert = dhash;
        }
    }
    opts
}

fn run_dry_run_package_workspace(
    canon_root: &Path,
    pkg: &ModPackage,
    options: FixerOptions,
    configs: &HashMap<String, CharacterConfig>,
    shared_textures: Arc<HashMap<String, SharedTextureNode>>,
) -> Result<PackageWorkspace, EditorError> {
    let mut dhash_indices = HashMap::with_capacity(configs.len());
    for (name, cfg) in configs {
        dhash_indices.insert(
            name.clone(),
            Arc::new(CharacterDHashIndex::build(cfg, &shared_textures)),
        );
    }
    let hash_to_chars = build_hash_to_characters(configs);
    let slot_session = SlotFixSession::new(
        "editor-preview".to_string(),
        options.slot_overlap_policy,
        canon_root.to_path_buf(),
    );
    let mut workspace = PackageWorkspace::load(
        pkg,
        options,
        None,
        &slot_session,
        shared_textures,
        Arc::new(dhash_indices),
    );
    FixerPipeline::production()
        .execute_package(&mut workspace, configs, &hash_to_chars, options.enable_texture_override)
        .map_err(|e| EditorError::Internal(e.to_string()))?;
    workspace.reconcile_net_ini_modifications();
    Ok(workspace)
}

fn encode_rgba_thumbnail(rgba: &image::RgbaImage, max_size: u32) -> Result<(u32, u32, Vec<u8>), EditorError> {
    let (w, h) = (rgba.width(), rgba.height());
    if w == 0 || h == 0 {
        return Err(EditorError::InvalidInput("Image has zero width or height".to_string()));
    }

    let resized;
    let target_ref: &image::RgbaImage = if w > max_size || h > max_size {
        let scale = (max_size as f64) / (w.max(h) as f64);
        let nw = ((w as f64 * scale).round() as u32).max(1);
        let nh = ((h as f64 * scale).round() as u32).max(1);
        resized = image::imageops::resize(rgba, nw, nh, image::imageops::FilterType::Triangle);
        &resized
    } else {
        rgba
    };

    let (pw, ph) = (target_ref.width(), target_ref.height());
    let mut png_bytes = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut png_bytes);
    encoder
        .write_image(target_ref.as_raw(), pw, ph, image::ColorType::Rgba8)
        .map_err(|e| EditorError::Internal(e.to_string()))?;

    Ok((pw, ph, png_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("wuwa_editor_svc_{label}_{}_{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_encode_base64_matches_rfc4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn test_sandbox_rejects_escape_and_bak_files() {
        let outside = TempTestDir::new("outside");
        let root = TempTestDir::new("root");
        let outside_ini = outside.path().join("secret.ini");
        std::fs::write(&outside_ini, "[Constants]\n").unwrap();

        let bak_file = root.path().join("mod.ini_2026-01-01 00-00-00.BAK");
        std::fs::write(&bak_file, "[Constants]\n").unwrap();

        assert!(matches!(
            EditorService::read_ini(root.path(), &outside_ini),
            Err(EditorError::SandboxViolation(_))
        ));
        assert!(matches!(
            EditorService::read_ini(root.path(), &bak_file),
            Err(EditorError::SandboxViolation(_))
        ));
    }

    #[test]
    fn test_diff_ini_respects_selected_older_backup_group_key() {
        let root = TempTestDir::new("older_backup_diff");
        let pkg_dir = root.path().join("ModA");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let ini = pkg_dir.join("mod.ini");
        std::fs::write(&ini, "[Constants]\nglobal $v = 3\n").unwrap();
        std::fs::write(
            pkg_dir.join("mod.ini_2026-01-01 10-00-00.BAK"),
            "[Constants]\nglobal $v = 1\n",
        )
        .unwrap();
        std::fs::write(
            pkg_dir.join("mod.ini_2026-01-02 10-00-00.BAK"),
            "[Constants]\nglobal $v = 2\n",
        )
        .unwrap();

        let older_req = DiffIniRequest {
            root_dir: root.path().to_string_lossy().to_string(),
            file_path: ini.to_string_lossy().to_string(),
            mode: IniDiffMode::LatestBackup,
            draft_content: None,
            dhash_convert: None,
            backup_group_key: Some("2026-01-01 10-00-00".to_string()),
            options: None,
        };
        let older_diff =
            EditorService::diff_ini_with_configs(&older_req, &HashMap::new(), Arc::new(HashMap::new())).unwrap();
        assert!(older_diff.has_changes);
        assert!(older_diff.left_label.contains("2026-01-01 10-00-00"));
        assert!(
            older_diff
                .hunks
                .iter()
                .flat_map(|h| &h.lines)
                .any(|l| l.text.contains("$v = 1"))
        );

        let latest_req = DiffIniRequest {
            backup_group_key: None,
            ..older_req
        };
        let latest_diff =
            EditorService::diff_ini_with_configs(&latest_req, &HashMap::new(), Arc::new(HashMap::new())).unwrap();
        assert!(latest_diff.has_changes);
        assert!(latest_diff.left_label.contains("2026-01-02 10-00-00"));
        assert!(
            latest_diff
                .hunks
                .iter()
                .flat_map(|h| &h.lines)
                .any(|l| l.text.contains("$v = 2"))
        );
    }

    #[test]
    fn test_list_package_diff_files_filters_unchanged_inis() {
        let root = TempTestDir::new("filter_unchanged");
        let pkg_dir = root.path().join("ModB");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        let changed_ini = pkg_dir.join("changed.ini");
        let identical_ini = pkg_dir.join("identical.ini");
        let no_bak_ini = pkg_dir.join("nobak.ini");
        std::fs::write(&changed_ini, "[Constants]\nglobal $a = 2\n").unwrap();
        std::fs::write(&identical_ini, "[Constants]\nglobal $b = 1\n").unwrap();
        std::fs::write(&no_bak_ini, "[Constants]\nglobal $c = 1\n").unwrap();

        std::fs::write(
            pkg_dir.join("changed.ini_2026-01-01 12-00-00.BAK"),
            "[Constants]\nglobal $a = 1\n",
        )
        .unwrap();
        std::fs::write(
            pkg_dir.join("identical.ini_2026-01-01 12-00-00.BAK"),
            "[Constants]\nglobal $b = 1\n",
        )
        .unwrap();

        let req = PackageDiffSummaryRequest {
            root_dir: root.path().to_string_lossy().to_string(),
            package_path: pkg_dir.to_string_lossy().to_string(),
            mode: IniDiffMode::LatestBackup,
            backup_group_key: Some("2026-01-01 12-00-00".to_string()),
            draft_file_path: None,
            draft_content: None,
            dhash_convert: None,
            options: None,
        };
        let summary =
            EditorService::list_package_diff_files_with_configs(&req, &HashMap::new(), Arc::new(HashMap::new()))
                .unwrap();
        assert_eq!(
            summary.effective_backup_group_key.as_deref(),
            Some("2026-01-01 12-00-00")
        );
        assert_eq!(summary.available_backups.len(), 1);
        assert_eq!(summary.files.len(), 1);
        assert!(summary.files[0].rel_path.ends_with("changed.ini"));
        assert_eq!(summary.files[0].added_lines, 1);
        assert_eq!(summary.files[0].removed_lines, 1);
    }
}

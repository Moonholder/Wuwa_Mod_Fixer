// src-core/src/domain/asset_store.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use crate::{
    errors::FixerError,
    infra::{
        dds::{DdsHeaderInfo, MaterialmapMode, read_dds_header_info, read_dds_header_info_bytes, read_dds_rgba_bytes},
        fs as fs_utils,
        path::canonical_match_key,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedAssetKind {
    ModifyExisting,
    CreateNew,
}

#[derive(Debug, Clone)]
pub struct StagedAssetWrite {
    pub path: PathBuf,
    pub kind: StagedAssetKind,
    pub bytes: Vec<u8>,
}

/// Transactional in-memory store staging binary buffer modifications, DDS updates,
/// and newly generated texture files before atomic backup + writeback on commit.
#[derive(Debug, Default)]
pub struct AssetStore {
    read_cache: HashMap<PathBuf, Vec<u8>>,
    staged: HashMap<PathBuf, StagedAssetWrite>,
    staged_order: Vec<PathBuf>,
    dds_header_cache: Mutex<HashMap<PathBuf, Option<DdsHeaderInfo>>>,
    decoded_dds_cache: HashMap<PathBuf, Arc<image::RgbaImage>>,
    materialmap_cache: HashMap<(PathBuf, MaterialmapMode), (PathBuf, Arc<Vec<u8>>)>,
}

impl Clone for AssetStore {
    fn clone(&self) -> Self {
        let header_snapshot = self
            .dds_header_cache
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        Self {
            read_cache: self.read_cache.clone(),
            staged: self.staged.clone(),
            staged_order: self.staged_order.clone(),
            dds_header_cache: Mutex::new(header_snapshot),
            decoded_dds_cache: self.decoded_dds_cache.clone(),
            materialmap_cache: self.materialmap_cache.clone(),
        }
    }
}

fn normalize_store_key(path: &Path) -> PathBuf {
    canonical_match_key(path)
}

impl AssetStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn exists(&self, path: &Path) -> bool {
        let key = normalize_store_key(path);
        self.staged.contains_key(&key) || path.is_file()
    }

    pub fn peek_staged(&self, path: &Path) -> Option<&[u8]> {
        let key = normalize_store_key(path);
        self.staged.get(&key).map(|entry| entry.bytes.as_slice())
    }

    fn invalidate_derived_caches(&mut self, key: &PathBuf) {
        if let Ok(mut guard) = self.dds_header_cache.lock() {
            guard.remove(key);
        }
        self.decoded_dds_cache.remove(key);
        self.materialmap_cache.retain(|(src_key, _), _| src_key != key);
    }

    /// Reads DDS header metadata once per path, serving staged bytes first and caching disk reads.
    pub fn read_dds_header_info(&self, path: &Path) -> Option<DdsHeaderInfo> {
        let key = normalize_store_key(path);
        if let Some(staged_entry) = self.staged.get(&key) {
            return read_dds_header_info_bytes(&staged_entry.bytes);
        }
        if let Ok(guard) = self.dds_header_cache.lock() {
            if let Some(&cached) = guard.get(&key) {
                return cached;
            }
        }
        let info = read_dds_header_info(path);
        if let Ok(mut guard) = self.dds_header_cache.lock() {
            guard.insert(key, info);
        }
        info
    }

    /// Decodes and caches an RGBA DDS image across fixers in the same package workspace.
    pub fn get_or_decode_dds_rgba(&mut self, path: &Path) -> Result<Arc<image::RgbaImage>, FixerError> {
        let key = normalize_store_key(path);
        if let Some(cached) = self.decoded_dds_cache.get(&key) {
            return Ok(Arc::clone(cached));
        }
        let raw_bytes = self.read_bytes(path)?;
        let decoded = read_dds_rgba_bytes(raw_bytes).map_err(|e| {
            FixerError::AnyhowError(anyhow::anyhow!("Failed to decode DDS ({}): {}", path.display(), e))
        })?;
        let arc_img = Arc::new(decoded);
        self.decoded_dds_cache.insert(key, Arc::clone(&arc_img));
        Ok(arc_img)
    }

    pub fn get_cached_materialmap(&self, input_path: &Path, mode: MaterialmapMode) -> Option<(&Path, &Arc<Vec<u8>>)> {
        let key = normalize_store_key(input_path);
        self.materialmap_cache
            .get(&(key, mode))
            .map(|(out_path, bytes)| (out_path.as_path(), bytes))
    }

    pub fn cache_materialmap(
        &mut self,
        input_path: &Path,
        mode: MaterialmapMode,
        output_path: PathBuf,
        bytes: Arc<Vec<u8>>,
    ) {
        let key = normalize_store_key(input_path);
        self.materialmap_cache.insert((key, mode), (output_path, bytes));
    }

    pub fn read_bytes(&mut self, path: &Path) -> Result<&[u8], FixerError> {
        let key = normalize_store_key(path);
        if self.staged.contains_key(&key) {
            return self.staged.get(&key).map(|e| e.bytes.as_slice()).ok_or_else(|| {
                FixerError::IoError(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("Staged asset missing: {}", path.display()),
                ))
            });
        }
        if !self.read_cache.contains_key(&key) {
            let data = std::fs::read(path)?;
            self.read_cache.insert(key.clone(), data);
        }
        self.read_cache.get(&key).map(|b| b.as_slice()).ok_or_else(|| {
            FixerError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Asset not found: {}", path.display()),
            ))
        })
    }

    pub fn get_mut_bytes(&mut self, path: &Path) -> Result<&mut Vec<u8>, FixerError> {
        let key = normalize_store_key(path);
        self.invalidate_derived_caches(&key);
        if !self.staged.contains_key(&key) {
            let data = if let Some(cached) = self.read_cache.get(&key) {
                cached.clone()
            } else {
                std::fs::read(path)?
            };
            self.staged_order.push(key.clone());
            self.staged.insert(
                key.clone(),
                StagedAssetWrite {
                    path: path.to_path_buf(),
                    kind: StagedAssetKind::ModifyExisting,
                    bytes: data,
                },
            );
        }
        self.staged.get_mut(&key).map(|e| &mut e.bytes).ok_or_else(|| {
            FixerError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Asset not found: {}", path.display()),
            ))
        })
    }

    fn insert_staged(&mut self, key: PathBuf, path: &Path, kind: StagedAssetKind, bytes: Vec<u8>) {
        self.invalidate_derived_caches(&key);
        if let Some(existing) = self.staged.get_mut(&key) {
            existing.bytes = bytes;
            // Preserve `CreateNew` when a newly staged file receives follow-up mutations
            // before commit, so rollback creates a 0-byte deletion marker instead of failing fs::copy.
            if existing.kind == StagedAssetKind::ModifyExisting && kind == StagedAssetKind::CreateNew && !path.exists()
            {
                existing.kind = StagedAssetKind::CreateNew;
            }
            return;
        }
        self.staged_order.push(key.clone());
        self.staged.insert(
            key,
            StagedAssetWrite {
                path: path.to_path_buf(),
                kind,
                bytes,
            },
        );
    }

    pub fn stage_modify(&mut self, path: &Path, bytes: Vec<u8>) {
        let key = normalize_store_key(path);
        let kind = if path.exists() {
            StagedAssetKind::ModifyExisting
        } else {
            StagedAssetKind::CreateNew
        };
        self.insert_staged(key, path, kind, bytes);
    }

    pub fn stage_create_if_missing(&mut self, path: &Path, bytes: Vec<u8>) -> bool {
        if self.exists(path) {
            return false;
        }
        let key = normalize_store_key(path);
        self.insert_staged(key, path, StagedAssetKind::CreateNew, bytes);
        true
    }

    pub fn stage_create_or_overwrite(&mut self, path: &Path, bytes: Vec<u8>) {
        let key = normalize_store_key(path);
        let kind = if path.exists() {
            StagedAssetKind::ModifyExisting
        } else {
            StagedAssetKind::CreateNew
        };
        self.insert_staged(key, path, kind, bytes);
    }

    pub fn has_staged_writes(&self) -> bool {
        !self.staged.is_empty()
    }

    pub fn staged_writes(&self) -> Vec<(PathBuf, StagedAssetKind)> {
        self.staged_order
            .iter()
            .filter_map(|key| self.staged.get(key).map(|entry| (entry.path.clone(), entry.kind)))
            .collect()
    }

    pub fn commit(&self, backed_up: &mut HashSet<PathBuf>, session_time: Option<&str>) -> Result<usize, FixerError> {
        let mut written = 0usize;
        for key in &self.staged_order {
            let Some(entry) = self.staged.get(key) else {
                continue;
            };
            if let Some(parent) = entry.path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            match entry.kind {
                StagedAssetKind::ModifyExisting => {
                    if entry.path.exists() {
                        if let Some(st) = session_time {
                            fs_utils::create_backup_once_with_time(&entry.path, backed_up, st)?;
                        } else {
                            fs_utils::create_backup_once(&entry.path, backed_up)?;
                        }
                    } else if let Some(st) = session_time {
                        fs_utils::create_new_file_backup_with_time(&entry.path, backed_up, st)?;
                    } else {
                        fs_utils::create_new_file_backup(&entry.path, backed_up)?;
                    }
                }
                StagedAssetKind::CreateNew => {
                    if let Some(st) = session_time {
                        fs_utils::create_new_file_backup_with_time(&entry.path, backed_up, st)?;
                    } else {
                        fs_utils::create_new_file_backup(&entry.path, backed_up)?;
                    }
                }
            }
            std::fs::write(&entry.path, &entry.bytes)?;
            written += 1;
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wmf_asset_store_{}_{}",
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn stage_create_if_missing_is_visible_and_idempotent_before_commit() {
        let dir = temp_dir("create_if_missing");
        let new_file = dir.join("Textures").join("White.png");
        let mut store = AssetStore::new();

        assert!(!store.exists(&new_file));
        assert!(store.stage_create_if_missing(&new_file, vec![1, 2, 3]));
        assert!(store.exists(&new_file));
        assert!(!new_file.exists());
        assert!(!store.stage_create_if_missing(&new_file, vec![9, 9, 9]));
        assert_eq!(store.read_bytes(&new_file).unwrap(), &[1, 2, 3]);

        // Modifying a newly staged file must preserve CreateNew kind so commit creates a 0-byte marker.
        store.stage_modify(&new_file, vec![4, 5, 6]);
        assert_eq!(
            store.staged_writes(),
            vec![(new_file.clone(), StagedAssetKind::CreateNew)]
        );

        let mut backed_up = HashSet::new();
        let written = store.commit(&mut backed_up, Some("2026-12-10 10-00-00")).unwrap();
        assert_eq!(written, 1);
        assert_eq!(std::fs::read(&new_file).unwrap(), vec![4, 5, 6]);
        let bak = dir.join("Textures").join("White.png_2026-12-10 10-00-00.BAK");
        assert!(bak.exists());
        assert_eq!(std::fs::metadata(&bak).unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage_modify_existing_backs_up_original_and_reads_via_clean_key() {
        let dir = temp_dir("modify_existing");
        let tex_dir = dir.join("Textures");
        std::fs::create_dir_all(&tex_dir).unwrap();
        let existing = tex_dir.join("diffuse.dds");
        std::fs::write(&existing, b"OLD_DDS").unwrap();

        let alias_path = dir.join("Textures").join(".").join("diffuse.dds");
        let mut store = AssetStore::new();
        {
            let buf = store.get_mut_bytes(&alias_path).unwrap();
            buf.clear();
            buf.extend_from_slice(b"NEW_DDS");
        }
        assert_eq!(store.read_bytes(&existing).unwrap(), b"NEW_DDS");
        assert_eq!(std::fs::read(&existing).unwrap(), b"OLD_DDS");

        let mut backed_up = HashSet::new();
        let written = store.commit(&mut backed_up, Some("2026-12-10 10-00-01")).unwrap();
        assert_eq!(written, 1);
        assert_eq!(std::fs::read(&existing).unwrap(), b"NEW_DDS");
        let bak = tex_dir.join("diffuse.dds_2026-12-10 10-00-01.BAK");
        assert_eq!(std::fs::read(&bak).unwrap(), b"OLD_DDS");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dds_header_cache_serves_disk_and_invalidates_on_stage_modify() {
        let dir = temp_dir("dds_header_cache");
        let tex_path = dir.join("tex.dds");
        let mut hdr_srgb = vec![0u8; 132];
        hdr_srgb[0..4].copy_from_slice(b"DDS ");
        hdr_srgb[84..88].copy_from_slice(b"DX10");
        hdr_srgb[128..132].copy_from_slice(&99u32.to_le_bytes()); // BC7_UNORM_SRGB
        std::fs::write(&tex_path, &hdr_srgb).unwrap();

        let mut store = AssetStore::new();
        let first = store.read_dds_header_info(&tex_path).unwrap();
        assert_eq!(first.format_name, Some("BC7_UNORM_SRGB"));
        assert_eq!(first.is_srgb, Some(true));

        // Overwrite disk file directly without staging to prove cached hit returns original header.
        let mut hdr_linear = vec![0u8; 132];
        hdr_linear[0..4].copy_from_slice(b"DDS ");
        hdr_linear[84..88].copy_from_slice(b"DX10");
        hdr_linear[128..132].copy_from_slice(&98u32.to_le_bytes()); // BC7_UNORM
        std::fs::write(&tex_path, &hdr_linear).unwrap();
        let cached = store.read_dds_header_info(&tex_path).unwrap();
        assert_eq!(cached.format_name, Some("BC7_UNORM_SRGB"));

        // Staging an updated DDS invalidates the header cache and serves the staged header.
        let mut hdr_r8 = vec![0u8; 132];
        hdr_r8[0..4].copy_from_slice(b"DDS ");
        hdr_r8[84..88].copy_from_slice(b"DX10");
        hdr_r8[128..132].copy_from_slice(&61u32.to_le_bytes()); // R8_UNORM
        store.stage_modify(&tex_path, hdr_r8);
        let updated = store.read_dds_header_info(&tex_path).unwrap();
        assert_eq!(updated.format_name, Some("R8_UNORM"));
        assert_eq!(updated.is_srgb, Some(false));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

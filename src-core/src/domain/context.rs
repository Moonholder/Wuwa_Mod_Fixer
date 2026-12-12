// src-core/src/domain/context.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, SharedTextureNode, try_config},
    domain::{
        asset_inventory::ResourceInventory, asset_store::AssetStore, cst::IniCstDocument, options::FixerOptions,
        symbol_graph::SymbolGraph,
    },
    errors::FixerError,
    fixers::slot_fix::SlotFixSession,
    infra::fs as fs_utils,
};

/// Aggregate root and unit of work managing CST state, buffer caches, and writeback transactions.
pub struct ModContext {
    pub file_path: PathBuf,
    pub mod_dir: PathBuf,
    pub ini: IniCstDocument,
    pub original_content: String,
    pub original_hashes: HashSet<String>,
    pub backed_up: HashSet<PathBuf>,
    pub ini_modified: bool,
    pub session_time: Option<String>,

    /// Sections whose `vb0`/`ib` hash was rewritten earlier in this same session.
    /// Consumed by the slot-fix Level 2 co-mutation short-circuit.
    pub co_mutated_sections: HashSet<String>,

    /// Shared two-phase slot-fix session (ambiguity queue + session timestamp).
    pub slot_session: Arc<SlotFixSession>,

    /// Optional package-wide 3DMigoto symbol & call-graph index.
    pub symbol_graph: Option<Arc<SymbolGraph>>,

    /// Consolidated pipeline execution flags and policies.
    pub options: FixerOptions,

    pub shared_textures: Arc<HashMap<String, SharedTextureNode>>,
    pub(crate) dhash_indices: Arc<HashMap<String, Arc<CharacterDHashIndex>>>,
    pub(crate) local_dhash_indices: HashMap<String, Arc<CharacterDHashIndex>>,

    pub(crate) indices_cache: OnceLock<HashMap<u8, (usize, usize)>>,
    pub(crate) vg_offsets_cache: OnceLock<HashMap<u8, u16>>,

    pub assets: AssetStore,
}

impl ModContext {
    /// Creates a new `ModContext` from an explicit [`FixerOptions`] configuration.
    pub fn with_options(
        file_path: &Path,
        content: String,
        original_hashes: HashSet<String>,
        options: FixerOptions,
    ) -> Self {
        let mod_dir = file_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        let ini = IniCstDocument::parse(&content);

        Self {
            file_path: file_path.to_path_buf(),
            mod_dir,
            ini,
            original_content: content,
            original_hashes,
            backed_up: HashSet::new(),
            ini_modified: false,
            session_time: None,
            co_mutated_sections: HashSet::new(),
            slot_session: Arc::new(SlotFixSession::default()),
            symbol_graph: None,
            options,
            shared_textures: Arc::new(
                try_config()
                    .map(|c| c.settings_ref().shared_textures.clone())
                    .unwrap_or_default(),
            ),
            dhash_indices: Arc::new(HashMap::new()),
            local_dhash_indices: HashMap::new(),
            indices_cache: OnceLock::new(),
            vg_offsets_cache: OnceLock::new(),
            assets: AssetStore::new(),
        }
    }

    /// Builder: overrides whether legacy texture bindings are migrated to dhash filters.
    pub fn with_dhash_convert(mut self, enabled: bool) -> Self {
        self.options.enable_dhash_convert = enabled;
        self
    }

    /// Builder: toggles dry-run preview mode (skips disk writes and backups during commit).
    pub fn with_dry_run(mut self, enabled: bool) -> Self {
        self.options.dry_run = enabled;
        self
    }

    /// Builder: attaches prebuilt per-character dHash indices and shared texture map from `ModFixer`.
    pub fn with_shared_cache(
        mut self,
        shared_textures: Arc<HashMap<String, SharedTextureNode>>,
        indices: Arc<HashMap<String, Arc<CharacterDHashIndex>>>,
    ) -> Self {
        self.shared_textures = shared_textures;
        self.dhash_indices = indices;
        self
    }

    /// Builder: attaches a cross-section / cross-file [`SymbolGraph`] shared across package INIs.
    pub fn with_symbol_graph(mut self, graph: Arc<SymbolGraph>) -> Self {
        self.symbol_graph = Some(graph);
        self
    }

    /// Builder: attaches prebuilt per-character dHash indices shared from `ModFixer`.
    pub fn with_dhash_indices(mut self, indices: HashMap<String, Arc<CharacterDHashIndex>>) -> Self {
        self.dhash_indices = Arc::new(indices);
        self
    }

    /// Returns read-only view of cached per-character dHash indices.
    pub fn dhash_indices(&self) -> &HashMap<String, Arc<CharacterDHashIndex>> {
        &self.dhash_indices
    }

    /// Returns a cloned `Arc` handle to the shared dHash index map in O(1).
    pub fn dhash_indices_arc(&self) -> Arc<HashMap<String, Arc<CharacterDHashIndex>>> {
        Arc::clone(&self.dhash_indices)
    }

    /// Returns a cached [`CharacterDHashIndex`] reference for `char_name` if present.
    pub fn cached_dhash_index(&self, char_name: &str) -> Option<&CharacterDHashIndex> {
        self.dhash_indices
            .get(char_name)
            .or_else(|| self.local_dhash_indices.get(char_name))
            .map(|idx| idx.as_ref())
    }

    /// Returns a [`TextureBindingService`] borrowing `self.ini` and any prebuilt [`CharacterDHashIndex`].
    #[inline]
    pub fn texture_service_for<'a>(
        &'a mut self,
        config: &'a crate::config::CharacterConfig,
        char_name: &str,
    ) -> crate::domain::texture_binding::TextureBindingService<'a> {
        let cached_index = self
            .dhash_indices
            .get(char_name)
            .or_else(|| self.local_dhash_indices.get(char_name))
            .map(|idx| idx.as_ref());
        crate::domain::texture_binding::TextureBindingService::new(&mut self.ini, config, &self.options)
            .with_dhash_index(cached_index)
    }

    /// Returns a cached [`CharacterDHashIndex`] for `char_name`, lazily building one if absent.
    pub fn get_or_build_dhash_index(&mut self, char_name: &str, config: &CharacterConfig) -> Arc<CharacterDHashIndex> {
        if let Some(existing) = self
            .dhash_indices
            .get(char_name)
            .or_else(|| self.local_dhash_indices.get(char_name))
        {
            return Arc::clone(existing);
        }
        let built = Arc::new(CharacterDHashIndex::build(config, &self.shared_textures));
        self.local_dhash_indices
            .insert(char_name.to_string(), Arc::clone(&built));
        built
    }

    /// Invalidates cached CST-derived component indices and vertex-group offsets after CST edits.
    pub fn invalidate_cst_caches(&mut self) {
        self.indices_cache.take();
        self.vg_offsets_cache.take();
    }

    /// Creates an idempotent backup of the target file tagged with the session timestamp.
    pub fn backup_file(&mut self, path: &Path) -> Result<PathBuf, FixerError> {
        if let Some(ref st) = self.session_time {
            fs_utils::create_backup_once_with_time(path, &mut self.backed_up, st)
        } else {
            fs_utils::create_backup_once(path, &mut self.backed_up)
        }
    }

    /// Records a zero-byte marker backup for newly created files to support full rollback.
    pub fn backup_new_file(&mut self, path: &Path) -> Result<(), FixerError> {
        if let Some(ref st) = self.session_time {
            fs_utils::create_new_file_backup_with_time(path, &mut self.backed_up, st)
        } else {
            fs_utils::create_new_file_backup(path, &mut self.backed_up)
        }
    }

    /// Returns parsed component indices, lazily cached from the CST document.
    pub fn component_indices(&self) -> &HashMap<u8, (usize, usize)> {
        self.indices_cache.get_or_init(|| self.ini.collect_component_indices())
    }

    /// Returns parsed vertex group offsets, lazily cached from the CST document.
    pub fn vg_offsets(&self) -> &HashMap<u8, u16> {
        self.vg_offsets_cache.get_or_init(|| self.ini.collect_vg_offsets())
    }

    /// Reads buffer content, serving from staged or cached assets when available.
    pub fn read_buffer(&mut self, path: &Path) -> Result<&[u8], FixerError> {
        self.assets.read_bytes(path)
    }

    /// Retrieves a mutable reference to buffer data, queueing it for transactional writeback.
    pub fn get_buffer_mut(&mut self, path: &Path) -> Result<&mut Vec<u8>, FixerError> {
        self.assets.get_mut_bytes(path)
    }

    /// Stages modified buffer data for commit.
    pub fn write_buffer_bytes(&mut self, path: &Path, data: Vec<u8>) {
        self.assets.stage_modify(path, data);
    }

    pub fn asset_exists(&self, path: &Path) -> bool {
        self.assets.exists(path)
    }

    pub fn read_asset(&mut self, path: &Path) -> Result<&[u8], FixerError> {
        self.assets.read_bytes(path)
    }

    pub fn stage_modify_asset(&mut self, path: &Path, bytes: Vec<u8>) {
        self.assets.stage_modify(path, bytes);
    }

    pub fn stage_create_asset_if_missing(&mut self, path: &Path, bytes: Vec<u8>) -> bool {
        self.assets.stage_create_if_missing(path, bytes)
    }

    pub fn stage_create_or_overwrite_asset(&mut self, path: &Path, bytes: Vec<u8>) {
        self.assets.stage_create_or_overwrite(path, bytes);
    }

    pub fn inspect_resource_inventory(&self, read_dds_headers: bool) -> ResourceInventory {
        let base_dir = self.file_path.parent();
        ResourceInventory::inspect_with_package(
            &self.ini,
            base_dir,
            Some(&self.assets),
            self.symbol_graph.as_deref(),
            Some(&self.file_path),
            read_dds_headers,
        )
    }

    pub fn has_pending_changes(&self) -> bool {
        self.ini_modified || self.assets.has_staged_writes()
    }

    /// Marks the INI document as modified and invalidates stale CST-derived caches.
    pub fn mark_ini_modified(&mut self) {
        self.ini_modified = true;
        self.invalidate_cst_caches();
    }

    /// Commits staged mutations, writing dirty assets and INI changes to disk with backups.
    /// When `options.dry_run` is set, returns `Ok(has_pending_changes())` without touching disk.
    pub fn commit(&mut self) -> Result<bool, FixerError> {
        if self.ini_modified && self.ini.to_string() == self.original_content {
            self.ini_modified = false;
        }
        if !self.has_pending_changes() {
            return Ok(false);
        }
        if self.options.dry_run {
            return Ok(true);
        }

        // Flush staged binary assets (buffers, modified DDS, and newly generated files) with backups.
        let session_time = self.session_time.clone();
        self.assets.commit(&mut self.backed_up, session_time.as_deref())?;

        // Flush INI document if marked modified.
        if self.ini_modified {
            if self.file_path.exists() {
                if let Some(ref st) = self.session_time {
                    fs_utils::create_backup_once_with_time(&self.file_path, &mut self.backed_up, st)?;
                } else {
                    fs_utils::create_backup_once(&self.file_path, &mut self.backed_up)?;
                }
            } else if let Some(ref st) = self.session_time {
                fs_utils::create_new_file_backup_with_time(&self.file_path, &mut self.backed_up, st)?;
            } else {
                fs_utils::create_new_file_backup(&self.file_path, &mut self.backed_up)?;
            }
            if let Some(parent) = self.file_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&self.file_path, self.ini.to_string())?;
        }

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::cst::IniCstSection;

    #[test]
    fn fixer_options_defaults_and_mark_ini_modified_invalidates_cst_caches() {
        assert!(FixerOptions::default().enable_dhash_convert);
        let ini = "[TextureOverrideComponent0]\nhash = 91cff509\ndrawindexed = 100, 0, 0\n";
        let mut ctx = ModContext::with_options(
            Path::new("mod.ini"),
            ini.to_string(),
            HashSet::new(),
            FixerOptions::default(),
        );
        assert_eq!(ctx.component_indices().get(&0), Some(&(100, 0)));
        assert!(!ctx.component_indices().contains_key(&6));

        let mut comp6 = IniCstSection::new("TextureOverrideComponent6");
        comp6.lines.push("drawindexed = 50, 200, 0".to_string());
        ctx.ini.sections.push(comp6);
        // Before `mark_ini_modified`, cached view still reflects earlier snapshot.
        assert!(!ctx.component_indices().contains_key(&6));

        ctx.mark_ini_modified();
        assert_eq!(ctx.component_indices().get(&6), Some(&(50, 200)));
    }
}

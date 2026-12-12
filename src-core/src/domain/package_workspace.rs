// src-core/src/domain/package_workspace.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};

use crate::{
    config::{CharacterDHashIndex, SharedTextureNode},
    domain::{
        asset_store::AssetStore, context::ModContext, cst::IniCstDocument, invariant_verifier::InvariantReport,
        options::FixerOptions, package::ModPackage, symbol_graph::SymbolGraph,
    },
    errors::FixerError,
    fixers::slot_fix::{CrossFileIndex, SlotFixSession},
    infra::{fs as fs_utils, path::canonical_match_key},
};

/// In-memory representation of one `.ini` document belonging to a [`PackageWorkspace`].
pub struct PackageDocument {
    pub path: PathBuf,
    pub canonical_key: PathBuf,
    pub mod_dir: PathBuf,
    pub ini: IniCstDocument,
    pub original_content: String,
    pub original_hashes: HashSet<String>,
    pub ini_modified: bool,
    pub asset_modified: bool,
    pub co_mutated_sections: HashSet<String>,
    pub matched_characters: Vec<String>,
    pub applied_fixers: Vec<String>,
    pub invariant_report: Option<InvariantReport>,
    pub read_error: Option<String>,
    pub indices_cache: OnceLock<HashMap<u8, (usize, usize)>>,
    pub vg_offsets_cache: OnceLock<HashMap<u8, u16>>,
}

impl PackageDocument {
    /// Marks this document dirty and invalidates any cached CST-derived indices.
    pub fn mark_ini_modified(&mut self) {
        self.ini_modified = true;
        self.indices_cache.take();
        self.vg_offsets_cache.take();
    }

    pub fn record_matched_character(&mut self, ch: &str) {
        if !self.matched_characters.iter().any(|existing| existing == ch) {
            self.matched_characters.push(ch.to_string());
        }
    }

    pub fn record_applied_fixer(&mut self, fixer_name: &str) {
        if !self.applied_fixers.iter().any(|existing| existing == fixer_name) {
            self.applied_fixers.push(fixer_name.to_string());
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
}

/// Package-scoped unit of work owning all `.ini` documents, the live [`SymbolGraph`],
/// shared binary [`AssetStore`], and unified backup/commit state for one [`ModPackage`].
pub struct PackageWorkspace {
    pub root_dir: PathBuf,
    pub docs: Vec<PackageDocument>,
    pub doc_by_key: HashMap<PathBuf, usize>,
    pub graph: Arc<SymbolGraph>,
    pub assets: AssetStore,
    pub backed_up: HashSet<PathBuf>,
    pub options: FixerOptions,
    pub session_time: Option<String>,
    pub slot_session: Arc<SlotFixSession>,
    pub shared_textures: Arc<HashMap<String, SharedTextureNode>>,
    pub dhash_indices: Arc<HashMap<String, Arc<CharacterDHashIndex>>>,
}

impl PackageWorkspace {
    /// Loads and parses every `.ini` in `pkg` exactly once, constructing the live [`SymbolGraph`]
    /// and package-scoped [`AssetStore`] with zero redundant disk reads.
    pub fn load(
        pkg: &ModPackage,
        options: FixerOptions,
        session_time: Option<String>,
        batch_slot_session: &SlotFixSession,
        shared_textures: Arc<HashMap<String, SharedTextureNode>>,
        dhash_indices: Arc<HashMap<String, Arc<CharacterDHashIndex>>>,
    ) -> Self {
        let mut docs = Vec::with_capacity(pkg.ini_files.len());
        let mut doc_by_key = HashMap::with_capacity(pkg.ini_files.len());

        for (idx, path) in pkg.ini_files.iter().enumerate() {
            let canonical_key = canonical_match_key(path);
            let mod_dir = path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
            doc_by_key.insert(canonical_key.clone(), idx);

            match std::fs::read_to_string(path) {
                Ok(content) => {
                    let ini = IniCstDocument::parse(&content);
                    let original_hashes = ini.extract_hashes();
                    docs.push(PackageDocument {
                        path: path.clone(),
                        canonical_key,
                        mod_dir,
                        ini,
                        original_content: content,
                        original_hashes,
                        ini_modified: false,
                        asset_modified: false,
                        co_mutated_sections: HashSet::new(),
                        matched_characters: Vec::new(),
                        applied_fixers: Vec::new(),
                        invariant_report: None,
                        read_error: None,
                        indices_cache: OnceLock::new(),
                        vg_offsets_cache: OnceLock::new(),
                    });
                }
                Err(err) => {
                    docs.push(PackageDocument {
                        path: path.clone(),
                        canonical_key,
                        mod_dir,
                        ini: IniCstDocument::parse(""),
                        original_content: String::new(),
                        original_hashes: HashSet::new(),
                        ini_modified: false,
                        asset_modified: false,
                        co_mutated_sections: HashSet::new(),
                        matched_characters: Vec::new(),
                        applied_fixers: Vec::new(),
                        invariant_report: None,
                        read_error: Some(err.to_string()),
                        indices_cache: OnceLock::new(),
                        vg_offsets_cache: OnceLock::new(),
                    });
                }
            }
        }

        let valid_doc_refs: Vec<(PathBuf, &IniCstDocument)> = docs
            .iter()
            .filter(|d| d.read_error.is_none())
            .map(|d| (d.path.clone(), &d.ini))
            .collect();
        let graph = Arc::new(SymbolGraph::from_doc_refs(&valid_doc_refs));

        let slot_session = Arc::new(batch_slot_session.fork_with_cross_file(None));

        Self {
            root_dir: pkg.root_dir.clone(),
            docs,
            doc_by_key,
            graph,
            assets: AssetStore::new(),
            backed_up: HashSet::new(),
            options,
            session_time,
            slot_session,
            shared_textures,
            dhash_indices,
        }
    }

    pub fn doc_index(&self, path: &Path) -> Option<usize> {
        self.doc_by_key.get(&canonical_match_key(path)).copied()
    }

    /// Re-indexes `docs[doc_idx]` inside the live [`SymbolGraph`] after CST mutations.
    pub fn refresh_graph_for_doc(&mut self, doc_idx: usize) {
        let Some(doc) = self.docs.get(doc_idx) else {
            return;
        };
        if doc.read_error.is_some() {
            return;
        }
        if let Some(graph_idx) = self.graph.file_index(&doc.path) {
            Arc::make_mut(&mut self.graph).refresh_document(graph_idx, &doc.ini);
        }
    }

    /// Rebuilds the package-scoped [`CrossFileIndex`] directly from in-memory CSTs
    /// (preserving post-HashReplace hashes and `co_mutated_sections` with zero disk reads).
    pub fn rebuild_slot_cross_file(&mut self) {
        let valid_refs: Vec<(PathBuf, &IniCstDocument, &HashSet<String>)> = self
            .docs
            .iter()
            .filter(|d| d.read_error.is_none())
            .map(|d| (d.path.clone(), &d.ini, &d.co_mutated_sections))
            .collect();
        let cross_file = if valid_refs.len() >= 2 {
            Some(Arc::new(CrossFileIndex::from_doc_refs(&valid_refs)))
        } else {
            None
        };
        self.slot_session = Arc::new(self.slot_session.fork_with_cross_file(cross_file));
    }

    /// Borrows `docs[doc_idx]` and shared package state into a [`ModContext`] via zero-copy field swaps,
    /// executes `f`, restores state unconditionally, and refreshes [`SymbolGraph`] if modified.
    pub fn with_doc_context<R>(
        &mut self,
        doc_idx: usize,
        f: impl FnOnce(&mut ModContext) -> Result<R, FixerError>,
    ) -> Result<R, FixerError> {
        let doc = &mut self.docs[doc_idx];
        let empty_doc = IniCstDocument {
            pre_lines: Vec::new(),
            sections: Vec::new(),
            line_ending: "\n".to_string(),
        };

        let mut mod_ctx = ModContext {
            file_path: doc.path.clone(),
            mod_dir: doc.mod_dir.clone(),
            ini: std::mem::replace(&mut doc.ini, empty_doc),
            original_content: std::mem::take(&mut doc.original_content),
            original_hashes: std::mem::take(&mut doc.original_hashes),
            backed_up: std::mem::take(&mut self.backed_up),
            ini_modified: doc.ini_modified,
            session_time: self.session_time.clone(),
            co_mutated_sections: std::mem::take(&mut doc.co_mutated_sections),
            slot_session: Arc::clone(&self.slot_session),
            symbol_graph: Some(Arc::clone(&self.graph)),
            options: self.options,
            shared_textures: Arc::clone(&self.shared_textures),
            dhash_indices: Arc::clone(&self.dhash_indices),
            local_dhash_indices: HashMap::new(),
            indices_cache: std::mem::take(&mut doc.indices_cache),
            vg_offsets_cache: std::mem::take(&mut doc.vg_offsets_cache),
            assets: std::mem::take(&mut self.assets),
        };

        let result = f(&mut mod_ctx);

        let doc = &mut self.docs[doc_idx];
        doc.ini = mod_ctx.ini;
        doc.original_content = mod_ctx.original_content;
        doc.original_hashes = mod_ctx.original_hashes;
        doc.ini_modified = mod_ctx.ini_modified;
        doc.co_mutated_sections = mod_ctx.co_mutated_sections;
        doc.indices_cache = mod_ctx.indices_cache;
        doc.vg_offsets_cache = mod_ctx.vg_offsets_cache;
        self.backed_up = mod_ctx.backed_up;
        self.assets = mod_ctx.assets;

        if doc.ini_modified {
            self.refresh_graph_for_doc(doc_idx);
        }

        result
    }

    /// Clears false-positive dirty flags when intermediate stages cancelled out (zero net text diff).
    pub fn reconcile_net_ini_modifications(&mut self) {
        for doc in &mut self.docs {
            if doc.read_error.is_some() || !doc.ini_modified {
                continue;
            }
            if doc.ini.to_string() == doc.original_content {
                doc.ini_modified = false;
                doc.indices_cache.take();
                doc.vg_offsets_cache.take();
                if !doc.asset_modified {
                    doc.applied_fixers.clear();
                    doc.invariant_report = None;
                }
            }
        }
    }

    /// Commits all staged binary assets and modified INI documents atomically at package granularity.
    /// In `dry_run` mode, returns modified INI paths without creating backups or touching disk.
    pub fn commit(&mut self) -> Result<Vec<PathBuf>, FixerError> {
        self.reconcile_net_ini_modifications();

        let modified_paths: Vec<PathBuf> = self
            .docs
            .iter()
            .filter(|d| d.read_error.is_none() && d.ini_modified)
            .map(|d| d.path.clone())
            .collect();

        if self.options.dry_run {
            return Ok(modified_paths);
        }

        let session_time = self.session_time.as_deref();
        self.assets.commit(&mut self.backed_up, session_time)?;

        for doc in &self.docs {
            if doc.read_error.is_some() || !doc.ini_modified {
                continue;
            }
            if doc.path.exists() {
                if let Some(st) = session_time {
                    fs_utils::create_backup_once_with_time(&doc.path, &mut self.backed_up, st)?;
                } else {
                    fs_utils::create_backup_once(&doc.path, &mut self.backed_up)?;
                }
            } else if let Some(st) = session_time {
                fs_utils::create_new_file_backup_with_time(&doc.path, &mut self.backed_up, st)?;
            } else {
                fs_utils::create_new_file_backup(&doc.path, &mut self.backed_up)?;
            }
            if let Some(parent) = doc.path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&doc.path, doc.ini.to_string())?;
        }

        Ok(modified_paths)
    }
}

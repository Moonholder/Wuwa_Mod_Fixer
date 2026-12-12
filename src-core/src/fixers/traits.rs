// src-core/src/fixers/traits.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, SharedTextureNode},
    domain::{
        asset_inventory::ResourceInventory,
        context::ModContext,
        cst::IniCstDocument,
        options::FixerOptions,
        pipeline::PipelineFixer,
        symbol_graph::SymbolGraph,
        texture_binding::{TextureBindingQuery, TextureBindingService},
    },
    errors::FixerError,
};

/// Execution context passed to fixers, holding references to ModContext and character config.
pub struct FixerContext<'a> {
    pub mod_ctx: &'a mut ModContext,
    pub config: &'a CharacterConfig,
    pub char_name: &'a str,
}

impl<'a> FixerContext<'a> {
    pub fn new(mod_ctx: &'a mut ModContext, config: &'a CharacterConfig, char_name: &'a str) -> Self {
        Self {
            mod_ctx,
            config,
            char_name,
        }
    }

    #[inline]
    pub fn options(&self) -> &FixerOptions {
        &self.mod_ctx.options
    }

    #[inline]
    pub fn dhash_index(&mut self) -> Arc<CharacterDHashIndex> {
        self.mod_ctx.get_or_build_dhash_index(self.char_name, self.config)
    }

    #[inline]
    pub fn shared_textures(&self) -> Arc<HashMap<String, SharedTextureNode>> {
        Arc::clone(&self.mod_ctx.shared_textures)
    }

    #[inline]
    pub fn texture_query(&self) -> TextureBindingQuery<'_> {
        TextureBindingQuery::new(&self.mod_ctx.ini)
            .with_symbol_graph(self.mod_ctx.symbol_graph.as_deref(), Some(&self.mod_ctx.file_path))
    }

    #[inline]
    pub fn symbol_graph(&self) -> Option<&Arc<SymbolGraph>> {
        self.mod_ctx.symbol_graph.as_ref()
    }

    #[inline]
    pub fn texture_service(&mut self) -> TextureBindingService<'_> {
        self.mod_ctx.texture_service_for(self.config, self.char_name)
    }

    #[inline]
    pub fn file_path(&self) -> &Path {
        &self.mod_ctx.file_path
    }

    #[inline]
    pub fn original_content(&self) -> &str {
        &self.mod_ctx.original_content
    }

    #[inline]
    pub fn original_hashes(&self) -> &HashSet<String> {
        &self.mod_ctx.original_hashes
    }

    #[inline]
    pub fn backed_up(&mut self) -> &mut HashSet<PathBuf> {
        &mut self.mod_ctx.backed_up
    }

    #[inline]
    pub fn session_time(&self) -> Option<&str> {
        self.mod_ctx.session_time.as_deref()
    }

    #[inline]
    pub fn backup_file(&mut self, path: &Path) -> Result<PathBuf, FixerError> {
        self.mod_ctx.backup_file(path)
    }

    #[inline]
    pub fn backup_new_file(&mut self, path: &Path) -> Result<(), FixerError> {
        self.mod_ctx.backup_new_file(path)
    }

    #[inline]
    pub fn ini(&self) -> &IniCstDocument {
        &self.mod_ctx.ini
    }

    #[inline]
    pub fn ini_mut(&mut self) -> &mut IniCstDocument {
        &mut self.mod_ctx.ini
    }

    #[inline]
    pub fn mark_ini_modified(&mut self) {
        self.mod_ctx.mark_ini_modified();
    }

    #[inline]
    pub fn component_indices(&self) -> &HashMap<u8, (usize, usize)> {
        self.mod_ctx.component_indices()
    }

    #[inline]
    pub fn vg_offsets(&self) -> &HashMap<u8, u16> {
        self.mod_ctx.vg_offsets()
    }

    #[inline]
    pub fn read_buffer(&mut self, path: &Path) -> Result<&[u8], FixerError> {
        self.mod_ctx.read_buffer(path)
    }

    #[inline]
    pub fn get_buffer_mut(&mut self, path: &Path) -> Result<&mut Vec<u8>, FixerError> {
        self.mod_ctx.get_buffer_mut(path)
    }

    #[inline]
    pub fn write_buffer_bytes(&mut self, path: &Path, data: Vec<u8>) {
        self.mod_ctx.write_buffer_bytes(path, data);
    }

    #[inline]
    pub fn asset_exists(&self, path: &Path) -> bool {
        self.mod_ctx.asset_exists(path)
    }

    #[inline]
    pub fn read_asset(&mut self, path: &Path) -> Result<&[u8], FixerError> {
        self.mod_ctx.read_asset(path)
    }

    #[inline]
    pub fn stage_modify_asset(&mut self, path: &Path, bytes: Vec<u8>) {
        self.mod_ctx.stage_modify_asset(path, bytes);
    }

    #[inline]
    pub fn stage_create_asset_if_missing(&mut self, path: &Path, bytes: Vec<u8>) -> bool {
        self.mod_ctx.stage_create_asset_if_missing(path, bytes)
    }

    #[inline]
    pub fn stage_create_or_overwrite_asset(&mut self, path: &Path, bytes: Vec<u8>) {
        self.mod_ctx.stage_create_or_overwrite_asset(path, bytes);
    }

    #[inline]
    pub fn inspect_resource_inventory(&self, read_dds_headers: bool) -> ResourceInventory {
        self.mod_ctx.inspect_resource_inventory(read_dds_headers)
    }

    #[inline]
    pub fn collect_resource_buffers(
        &self,
        buf_type: crate::domain::mesh_buffer::BufferType,
    ) -> Vec<(PathBuf, Option<usize>)> {
        self.mod_ctx
            .ini
            .collect_resource_buffers(buf_type, &self.mod_ctx.file_path)
    }
}

pub trait Fixer: Send + Sync {
    /// Executes repair pass. Returns Ok(true) if modifications were made.
    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError>;
}

// Blanket implementation of Fixer for all PipelineFixer types.
impl<T: PipelineFixer> Fixer for T {
    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        PipelineFixer::run(self, ctx)
    }
}

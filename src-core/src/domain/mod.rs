// src-core/src/domain/mod.rs

pub mod asset_inventory;
pub mod asset_store;
pub mod context;
pub mod control_flow;
pub mod cst;
pub mod dhash_lifecycle;
pub mod editor;
pub mod embedded_assets;
pub mod filter_registry;
pub mod invariant_verifier;
pub mod mesh_buffer;
pub mod options;
pub mod package;
pub mod package_workspace;
pub mod pipeline;
pub mod scope_tree;
pub mod sections;
pub mod symbol_graph;
pub mod texture_binding;

pub use asset_inventory::{
    ResourceInventory, collect_host_components, collect_missing_resources, detect_companion_texture_ini, is_dxgi_srgb,
    normalize_resource_ref,
};
pub use asset_store::{AssetStore, StagedAssetKind, StagedAssetWrite};
pub use context::ModContext;
pub use control_flow::{ConditionBranch, ControlFlowBlock, Statement};
pub use cst::{IniCstDocument, IniCstSection};
pub use dhash_lifecycle::{
    compute_needed_legacy_slots, ensure_filters_and_bind_to_components, finalize_pipeline_dhash_lifecycle,
    is_ignored_pure_this_override, sync_lifecycle_commands_with_plan,
};
pub use embedded_assets::{list_embedded_asset_ids, resolve_embedded_asset};
pub use filter_registry::FilterRegistry;
pub use invariant_verifier::{
    InvariantKind, InvariantReport, InvariantSeverity, InvariantVerifier, InvariantViolation,
};
pub use mesh_buffer::BufferType;
pub use options::FixerOptions;
pub use package::{ModPackage, group_into_packages};
pub use package_workspace::{PackageDocument, PackageWorkspace};
pub use pipeline::{FixerPipeline, FixerPipelineBuilder, PipelineFixer, PipelineStage};
pub use scope_tree::{CfKeyword, ScopeTree, apply_section_patch, expand_drops_for_emptied_chains};
pub use sections::*;
pub use symbol_graph::SymbolGraph;
pub use texture_binding::{BindOutcome, BindTargetRequest, TextureBindingQuery, TextureBindingService, TextureTarget};

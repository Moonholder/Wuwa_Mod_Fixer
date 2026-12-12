// src-core/src/domain/dhash_lifecycle.rs

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, try_config},
    domain::{
        asset_inventory::{ResourceInventory, collect_host_components, detect_companion_texture_ini},
        asset_store::AssetStore,
        control_flow::ControlFlowBlock,
        cst::{IniCstDocument, IniCstSection},
        filter_registry::FilterRegistry,
        symbol_graph::SymbolGraph,
    },
    infra::ini_syntax::parse_line_ref,
};

pub enum OverridePlan<'a> {
    IgnoreNonPsSlot,
    IgnoreSharedOrMissing {
        resources: Vec<String>,
    },
    RemoveDeadMissingFile {
        host_cids: Vec<u32>,
        removed_obj_detected: bool,
        removed_active: bool,
    },
    RemoveDeadEmptyComponent,
    KeepLegacy {
        slots: Option<Vec<u32>>,
        resources: Vec<String>,
        is_pure_this: bool,
    },
    RemoveConvertedStub {
        host_cids: Vec<u32>,
        removed_obj_detected: bool,
        removed_active: bool,
    },
    ConvertPatternA {
        target: &'a ResolvedDHashTarget,
        host_cids: Vec<u32>,
        legacy_slots: Option<Vec<u32>>,
        binding_cf: ControlFlowBlock,
        residual_cf: ControlFlowBlock,
        resources: Vec<String>,
        removed_obj_detected: bool,
        removed_active: bool,
    },
}

pub fn strip_this_and_presence_flags(cf: &ControlFlowBlock) -> (ControlFlowBlock, Vec<String>, bool, bool, bool) {
    let mut residual = cf.clone();
    residual.remove_this_bindings();
    let removed_obj = residual.remove_object_detected_assignments();
    let removed_active = residual.remove_active_assignments();
    let is_pure_this = !residual.has_non_metadata_statements();
    let mut binding_cf = cf.clone();
    binding_cf.retain_this_bindings_only();
    binding_cf.strip_outer_object_detected();
    let resources = binding_cf.collect_referenced_resources();
    (residual, resources, is_pure_this, removed_obj, removed_active)
}

pub fn resolve_host_components(
    target: &ResolvedDHashTarget,
    all_components: &[u32],
    default_shared_components: &[u32],
) -> Vec<u32> {
    if !target.component_ids.is_empty() {
        target
            .component_ids
            .iter()
            .copied()
            .filter(|cid| all_components.contains(cid))
            .collect()
    } else {
        default_shared_components.to_vec()
    }
}

pub fn transform_this_for_filter(block: &mut ControlFlowBlock, filter_name: &str) {
    block.transform_resource_bindings(|key, val| {
        if key.eq_ignore_ascii_case("this") {
            Some(normalize_rhs_for_filter(val))
        } else {
            None
        }
    });
    let filter_key = format!("ps-t[{}]", filter_name);
    block.rename_key("this", &filter_key);
}

fn normalize_rhs_for_filter(val: &str) -> String {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "null" || lower == "none" {
        "null".to_string()
    } else if lower.starts_with("ref ") {
        trimmed.to_string()
    } else {
        format!("ref {}", trimmed)
    }
}

pub fn all_resources_missing(referenced_resources: &[String], missing_resources: &HashSet<String>) -> bool {
    !referenced_resources.is_empty()
        && referenced_resources
            .iter()
            .all(|r| missing_resources.contains(&r.to_ascii_lowercase()))
}

pub fn classify_override_section<'a>(
    sec: &IniCstSection,
    config: &CharacterConfig,
    index: &'a CharacterDHashIndex,
    all_components: &[u32],
    active_components: &[u32],
    missing_resources: &HashSet<String>,
    missing_file_resources: &HashSet<String>,
) -> OverridePlan<'a> {
    let name_low = sec.name.to_ascii_lowercase();
    if name_low == "textureoverridemarkbonedatacb" || name_low.contains("bonedatacb") {
        return OverridePlan::IgnoreNonPsSlot;
    }
    let cf = sec.to_control_flow();
    if !cf.has_non_metadata_statements() {
        return OverridePlan::IgnoreNonPsSlot;
    }
    let Some(hash_val) = sec.get_value_ref("hash") else {
        let (_, resources, is_pure_this, _, _) = strip_this_and_presence_flags(&cf);
        return OverridePlan::KeepLegacy {
            slots: None,
            resources,
            is_pure_this,
        };
    };
    if config.is_main_mesh_hash(hash_val) {
        return OverridePlan::IgnoreNonPsSlot;
    }

    let (residual_cf, resources, is_pure_this, removed_obj, removed_active) = strip_this_and_presence_flags(&cf);
    if !all_components.is_empty() && is_pure_this && all_resources_missing(&resources, missing_file_resources) {
        let host_cids = if let Some(target) = index.resolve_by_hash(hash_val) {
            resolve_host_components(target, active_components, active_components)
        } else {
            active_components.to_vec()
        };
        return OverridePlan::RemoveDeadMissingFile {
            host_cids,
            removed_obj_detected: removed_obj,
            removed_active,
        };
    }

    let legacy_slots = config
        .find_texture_by_hash(hash_val)
        .and_then(|(_, n)| n.meta.as_ref())
        .map(|m| m.legacy_check_slots())
        .filter(|v| !v.is_empty());

    let Some(target) = index.resolve_by_hash(hash_val) else {
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    };

    if target.is_shared {
        return if is_pure_this {
            OverridePlan::IgnoreSharedOrMissing { resources }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    if target.no_dhash {
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    }

    let all_host_cids = resolve_host_components(target, all_components, active_components);
    let host_cids = resolve_host_components(target, active_components, active_components);
    if host_cids.is_empty() {
        if !all_host_cids.is_empty() && is_pure_this {
            // Overrides targeting only empty (draw-skipped) components in this file are dead.
            return OverridePlan::RemoveDeadEmptyComponent;
        }
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    }

    let mut binding_cf = cf;
    binding_cf.retain_this_bindings_only();
    binding_cf.strip_outer_object_detected();
    if binding_cf.statements.is_empty() {
        return if (removed_obj || removed_active) && !residual_cf.has_non_metadata_statements() {
            OverridePlan::RemoveConvertedStub {
                host_cids,
                removed_obj_detected: removed_obj,
                removed_active,
            }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    if all_resources_missing(&resources, missing_resources) {
        log::warn!(
            "Skipping dhash conversion for `[{}]`: referenced resource file(s) missing on disk ({})",
            sec.name,
            resources.join(", ")
        );
        return if is_pure_this {
            OverridePlan::IgnoreSharedOrMissing { resources }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    OverridePlan::ConvertPatternA {
        target,
        host_cids,
        legacy_slots,
        binding_cf,
        residual_cf,
        resources,
        removed_obj_detected: removed_obj,
        removed_active,
    }
}

/// Returns true if a texture override has only `this = ...` bindings and targets either a global
/// shared texture or missing on-disk resources (so it should not force legacy `CheckTextureOverride` slots).
pub fn is_ignored_pure_this_override(
    hash_val: &str,
    cf: &ControlFlowBlock,
    index: &CharacterDHashIndex,
    missing_resources: &HashSet<String>,
) -> bool {
    let (_, resources, is_pure_this, _, _) = strip_this_and_presence_flags(cf);
    if !is_pure_this {
        return false;
    }
    if index.resolve_by_hash(hash_val).is_some_and(|t| t.is_shared) {
        return true;
    }
    all_resources_missing(&resources, missing_resources)
}

pub fn collect_remaining_override_vars(ini: &IniCstDocument) -> HashSet<String> {
    let mut vars = HashSet::new();
    for sec in ini.iter_texture_overrides() {
        if sec.component_id().is_some() {
            continue;
        }
        for line in &sec.lines {
            let code = line.split(';').next().unwrap_or("");
            let bytes = code.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'$' {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'\\')
                    {
                        i += 1;
                    }
                    if i > start + 1 {
                        let name = code[start..i].to_ascii_lowercase();
                        if name != "$object_detected" && !name.starts_with("$\\rabbitfx\\") {
                            vars.insert(name);
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
    vars
}

fn component_reaches_filter(symbol_graph: Option<&SymbolGraph>, file_idx: Option<usize>, cid: u32) -> bool {
    let (Some(graph), Some(f_idx)) = (symbol_graph, file_idx) else {
        return false;
    };
    let Some(file) = graph.files.get(f_idx) else {
        return false;
    };
    file.nodes
        .iter()
        .enumerate()
        .any(|(s_idx, node)| node.component_id == Some(cid) && graph.section_reaches_filter_binding(f_idx, s_idx))
}

pub fn sync_lifecycle_commands_with_plan(
    ini: &mut IniCstDocument,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    converted_any: bool,
) -> bool {
    sync_lifecycle_commands_with_package(
        ini,
        all_components,
        keep_slots,
        preserve_all_ps_t,
        converted_any,
        None,
        None,
    )
}

/// Synchronizes 3A `SnapshotInitialTextures` / `RestoreInitialTextures` / `CheckTextureOverride`
/// across components, accounting for transitive `ps-t[Filter*]` bindings reachable via `SymbolGraph`.
pub fn sync_lifecycle_commands_with_package(
    ini: &mut IniCstDocument,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    converted_any: bool,
    symbol_graph: Option<&SymbolGraph>,
    current_file: Option<&Path>,
) -> bool {
    let file_idx = symbol_graph.and_then(|g| current_file.and_then(|p| g.file_index(p)));
    let any_comp_has_dhash = ini
        .sections
        .iter()
        .any(|sec| sec.component_id().is_some() && sec.has_any_filter_binding())
        || symbol_graph
            .zip(file_idx)
            .is_some_and(|(g, f_idx)| g.file_has_effective_filter_binding(f_idx));

    if !converted_any && !any_comp_has_dhash {
        return false;
    }

    let mut modified = false;
    let doc_has_trigger = ini.has_section("CommandListTriggerResourceOverrides");
    let doc_has_cleanup = ini.has_section("CommandListCleanupSharedResources");

    if doc_has_trigger {
        if let Some(mut trigger_view) = ini.as_command_list_mut("CommandListTriggerResourceOverrides") {
            if trigger_view.prune_check_texture_override_slots(keep_slots, preserve_all_ps_t) {
                modified = true;
            }
        }
    }

    let trigger_checks_ps_t = doc_has_trigger
        && ini
            .sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case("CommandListTriggerResourceOverrides"))
            .is_some_and(|s| {
                s.lines.iter().any(|line| {
                    let (k, v, _) = parse_line_ref(line);
                    matches!((k, v), (Some(key), Some(val))
                        if key.eq_ignore_ascii_case("CheckTextureOverride")
                            && val.trim().to_ascii_lowercase().starts_with("ps-t"))
                })
            });
    let protected_vars = if trigger_checks_ps_t {
        collect_remaining_override_vars(ini)
    } else {
        HashSet::new()
    };

    if doc_has_cleanup {
        if let Some(mut cleanup_view) = ini.as_command_list_mut("CommandListCleanupSharedResources") {
            if cleanup_view.ensure_run_at_end("RestoreInitialTextures") {
                modified = true;
            }
        }
    }

    if doc_has_trigger {
        for &cid in all_components {
            let transitive_filter = component_reaches_filter(symbol_graph, file_idx, cid);
            if let Some(mut comp_view) = ini.as_component_mut(cid) {
                let has_filters = comp_view.has_any_filter_binding() || transitive_filter;
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target("CommandListCleanupSharedResources");
                if (trigger_checks_ps_t || has_filters || calls_cleanup)
                    && comp_view.ensure_trigger_before_texture_mutations(&protected_vars)
                {
                    modified = true;
                }
            }
        }
    }

    // Adaptive Snapshot placement (3A): place `SnapshotInitialTextures` inside
    // `[CommandListTriggerResourceOverrides]` (official WWMI-Tools convention) iff every
    // component needing snapshot invokes Trigger once strictly before any mutation and
    // non-snapshot components never invoke Trigger; otherwise place per-component.
    let mut any_needs_snapshot = false;
    let can_place_snapshot_in_trigger = doc_has_trigger
        && all_components.iter().all(|&cid| {
            let transitive_filter = component_reaches_filter(symbol_graph, file_idx, cid);
            let Some(comp_view) = ini.as_component_mut(cid) else {
                return true;
            };
            let has_filters = comp_view.has_any_filter_binding() || transitive_filter;
            let calls_cleanup = doc_has_cleanup && comp_view.has_run_target("CommandListCleanupSharedResources");
            if has_filters || calls_cleanup {
                any_needs_snapshot = true;
                comp_view.has_single_pre_mutation_trigger(calls_cleanup)
            } else {
                comp_view.count_run_target("CommandListTriggerResourceOverrides") == 0
            }
        })
        && any_needs_snapshot;

    if can_place_snapshot_in_trigger {
        if let Some(mut trigger_view) = ini.as_command_list_mut("CommandListTriggerResourceOverrides") {
            if trigger_view.ensure_run_at_top("SnapshotInitialTextures") {
                modified = true;
            }
        }
        for &cid in all_components {
            let transitive_filter = component_reaches_filter(symbol_graph, file_idx, cid);
            if let Some(mut comp_view) = ini.as_component_mut(cid) {
                if comp_view.remove_run_target("SnapshotInitialTextures") {
                    modified = true;
                }
                let has_filters = comp_view.has_any_filter_binding() || transitive_filter;
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target("CommandListCleanupSharedResources");
                if has_filters && !calls_cleanup && comp_view.ensure_unmanaged_dhash_lifecycle(false, true) {
                    modified = true;
                }
            }
        }
    } else {
        if doc_has_trigger {
            if let Some(mut trigger_view) = ini.as_command_list_mut("CommandListTriggerResourceOverrides") {
                if trigger_view.remove_run_target("SnapshotInitialTextures") {
                    modified = true;
                }
            }
        }
        for &cid in all_components {
            let transitive_filter = component_reaches_filter(symbol_graph, file_idx, cid);
            if let Some(mut comp_view) = ini.as_component_mut(cid) {
                let has_filters = comp_view.has_any_filter_binding() || transitive_filter;
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target("CommandListCleanupSharedResources");
                if (has_filters || calls_cleanup)
                    && comp_view.ensure_unmanaged_dhash_lifecycle(true, has_filters && !calls_cleanup)
                {
                    modified = true;
                }
            }
        }
    }

    modified
}

pub fn compute_needed_legacy_slots(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    all_components: &[u32],
    missing_resources: &HashSet<String>,
) -> (HashSet<u32>, bool) {
    let mut keep_slots = HashSet::new();
    let mut preserve_all_ps_t = false;

    for sec in ini.iter_texture_overrides() {
        match classify_override_section(
            sec,
            config,
            index,
            all_components,
            all_components,
            missing_resources,
            &HashSet::new(),
        ) {
            OverridePlan::IgnoreNonPsSlot
            | OverridePlan::IgnoreSharedOrMissing { .. }
            | OverridePlan::RemoveDeadMissingFile { .. }
            | OverridePlan::RemoveDeadEmptyComponent
            | OverridePlan::RemoveConvertedStub { .. } => {}
            OverridePlan::KeepLegacy { slots: Some(s), .. } => {
                keep_slots.extend(s);
            }
            OverridePlan::KeepLegacy {
                slots: None,
                is_pure_this: false,
                ..
            }
            | OverridePlan::ConvertPatternA { .. } => {
                preserve_all_ps_t = true;
            }
            OverridePlan::KeepLegacy {
                slots: None,
                is_pure_this: true,
                ..
            } => {}
        }
    }

    (keep_slots, preserve_all_ps_t)
}

/// Ensures `[Filter*]` sections exist for `dh_entries`, binds `template_cf` (`this = ...` AST) into
/// `target_cids`, and synchronizes dHash Snapshot/Restore lifecycle commands.
pub fn ensure_filters_and_bind_to_components(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    dh_entries: &[DHashEntry],
    target_cids: &[u32],
    template_cf: &ControlFlowBlock,
    anchor_section: Option<&str>,
) -> bool {
    ensure_filters_and_bind_to_components_with_index(
        ini,
        config,
        dh_entries,
        target_cids,
        template_cf,
        anchor_section,
        None,
    )
}

/// Same as [`ensure_filters_and_bind_to_components`], reusing a prebuilt [`CharacterDHashIndex`] when provided.
pub fn ensure_filters_and_bind_to_components_with_index(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    dh_entries: &[DHashEntry],
    target_cids: &[u32],
    template_cf: &ControlFlowBlock,
    anchor_section: Option<&str>,
    cached_index: Option<&CharacterDHashIndex>,
) -> bool {
    if dh_entries.is_empty() || target_cids.is_empty() || template_cf.statements.is_empty() {
        return false;
    }

    let (all_components, _) = collect_host_components(ini);
    if all_components.is_empty() {
        return false;
    }

    let mut clean_cf = template_cf.clone();
    clean_cf.strip_outer_object_detected();
    if clean_cf.statements.is_empty() {
        return false;
    }

    let mut filter_reg = FilterRegistry::from_document(ini);
    let mut modified = false;

    for entry in dh_entries {
        let filter_name = filter_reg.ensure_filter(entry, anchor_section);
        let mut block = clean_cf.clone();
        transform_this_for_filter(&mut block, &filter_name);

        for &cid in target_cids {
            if let Some(mut comp_view) = ini.as_component_mut(cid) {
                if !comp_view.has_filter_binding(&filter_name)
                    && comp_view.inject_dhash_blocks(std::slice::from_ref(&block))
                {
                    modified = true;
                }
            }
        }
    }

    if filter_reg.flush_into(ini) {
        modified = true;
    }

    let built_index;
    let index: &CharacterDHashIndex = if let Some(existing) = cached_index {
        existing
    } else {
        let shared_textures = try_config()
            .map(|c| c.settings_ref().shared_textures.clone())
            .unwrap_or_default();
        built_index = CharacterDHashIndex::build(config, &shared_textures);
        &built_index
    };
    let empty_missing = HashSet::new();
    let (keep_slots, _preserve_all_ps_t) =
        compute_needed_legacy_slots(ini, config, index, &all_components, &empty_missing);

    // Preserve legacy ps-t checks until PostProcess finalize_pipeline_dhash_lifecycle resolves sibling/multi-char scope.
    if sync_lifecycle_commands_with_plan(ini, &all_components, &keep_slots, true, modified) {
        modified = true;
    }

    modified
}

/// Converges final pipeline-level dHash lifecycle invariants after all fixers (including
/// component splits, materialmap/cutout/aero bindings, derive redirects, and resource overrides) finish.
pub fn finalize_pipeline_dhash_lifecycle(
    ini: &mut IniCstDocument,
    configs: &[(&str, &CharacterConfig)],
    dhash_indices: &HashMap<String, Arc<CharacterDHashIndex>>,
    original_hashes: &HashSet<String>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
) -> bool {
    finalize_pipeline_dhash_lifecycle_with_context(
        ini,
        configs,
        dhash_indices,
        original_hashes,
        mod_dir,
        current_ini_path,
        None,
        None,
    )
}

/// Converges final pipeline-level dHash lifecycle invariants while accounting for staged assets
/// in [`AssetStore`] and cross-file metadata in [`SymbolGraph`].
pub fn finalize_pipeline_dhash_lifecycle_with_context(
    ini: &mut IniCstDocument,
    configs: &[(&str, &CharacterConfig)],
    dhash_indices: &HashMap<String, Arc<CharacterDHashIndex>>,
    original_hashes: &HashSet<String>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    store: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> bool {
    let file_idx = symbol_graph.and_then(|g| current_ini_path.and_then(|p| g.file_index(p)));
    let any_comp_has_dhash = ini
        .sections
        .iter()
        .any(|sec| sec.component_id().is_some() && sec.has_any_filter_binding())
        || symbol_graph
            .zip(file_idx)
            .is_some_and(|(g, f_idx)| g.file_has_effective_filter_binding(f_idx));
    if !any_comp_has_dhash {
        return false;
    }

    let (all_components, _) = collect_host_components(ini);
    if all_components.is_empty() {
        return false;
    }

    let missing_resources =
        ResourceInventory::inspect_with_package(ini, mod_dir, store, symbol_graph, current_ini_path, false)
            .missing_resources;
    let mut keep_slots = HashSet::new();
    let mut preserve_all_ps_t = symbol_graph
        .map(|g| g.has_companion_texture_ini(current_ini_path))
        .unwrap_or_else(|| detect_companion_texture_ini(mod_dir, current_ini_path));
    let mut fallback_shared = None;

    for &(char_name, cfg) in configs {
        let local_idx;
        let idx_ref: &CharacterDHashIndex = if let Some(cached) = dhash_indices.get(char_name) {
            cached.as_ref()
        } else {
            let shared = fallback_shared.get_or_insert_with(|| {
                try_config()
                    .map(|c| c.settings_ref().shared_textures.clone())
                    .unwrap_or_default()
            });
            local_idx = CharacterDHashIndex::build(cfg, shared);
            &local_idx
        };

        let (slots, preserve) = compute_needed_legacy_slots(ini, cfg, idx_ref, &all_components, &missing_resources);
        keep_slots.extend(slots);
        preserve_all_ps_t |= preserve;

        // Preserve any non-dh legacy slot kept by ResourceOverrideFixer due to original_hashes
        // or still active in a sibling INI of the same package.
        for (hash_key, node) in &cfg.textures {
            let in_orig = node.dh.is_empty()
                && (original_hashes.contains(&hash_key.to_ascii_lowercase())
                    || node
                        .replace
                        .iter()
                        .any(|r| original_hashes.contains(&r.to_ascii_lowercase())));
            let in_sibling = symbol_graph.is_some_and(|g| {
                let mut hashes = HashSet::new();
                hashes.insert(hash_key.trim().to_ascii_lowercase());
                for r in &node.replace {
                    hashes.insert(r.trim().to_ascii_lowercase());
                }
                for d in node.derive.values().flatten() {
                    hashes.insert(d.trim().to_ascii_lowercase());
                }
                g.has_package_override_for_hashes(&hashes, current_ini_path)
            });
            if in_orig || in_sibling {
                if let Some(meta) = &node.meta {
                    keep_slots.extend(meta.legacy_check_slots());
                }
            }
        }
    }

    sync_lifecycle_commands_with_package(
        ini,
        &all_components,
        &keep_slots,
        preserve_all_ps_t,
        false,
        symbol_graph,
        current_ini_path,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TextureMeta, TextureNode};

    #[test]
    fn finalize_pipeline_dhash_lifecycle_converges_after_component_split() {
        // Simulate HairFixer splitting Component0 (with Filter binding and Cleanup) into a new Component6
        // whose `SnapshotInitialTextures` / Trigger state must converge across all components.
        let mut ini = IniCstDocument::parse(
            "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0
run = RestoreInitialTextures

[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
ps-t[FilterHair] = ref ResourceHairDiff
drawindexed = 500, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent6]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
ps-t[FilterHair] = ref ResourceHairDiff
drawindexed = 300, 500, 0
run = CommandListCleanupSharedResources

[FilterHair]
match_format = BC7_UNORM_SRGB
match_dhash = eeee111122223333

[ResourceHairDiff]
filename = Textures/HairDiff.dds
",
        );

        let mut cfg = CharacterConfig::default();
        cfg.textures.insert(
            "e8349ade".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("eeee111122223333:7s").unwrap()],
                ..Default::default()
            },
        );
        let indices = HashMap::from([(
            "TestChar".to_string(),
            Arc::new(CharacterDHashIndex::build(&cfg, &HashMap::new())),
        )]);

        assert!(finalize_pipeline_dhash_lifecycle(
            &mut ini,
            &[("TestChar", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
        let out = ini.to_string();
        assert!(out.contains("run = SnapshotInitialTextures"));
        // 3A places SnapshotInitialTextures cleanly at top of Trigger since both C0 and C6 trigger cleanly.
        let trig_pos = out.find("[CommandListTriggerResourceOverrides]").unwrap();
        let cleanup_pos = out.find("[CommandListCleanupSharedResources]").unwrap();
        assert!(out[trig_pos..cleanup_pos].contains("run = SnapshotInitialTextures"));
        // Idempotent second call.
        assert!(!finalize_pipeline_dhash_lifecycle(
            &mut ini,
            &[("TestChar", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
    }
}

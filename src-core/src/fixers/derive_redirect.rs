// src-core/src/fixers/derive_redirect.rs

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use crate::{
    config::CharacterConfig,
    domain::{
        cst::{IniCstDocument, IniCstSection},
        pipeline::{PipelineFixer, PipelineStage},
        sections::{TextureOverrideSectionView, expand_dh_specs, find_matching_filter_names},
        symbol_graph::SymbolGraph,
    },
    errors::FixerError,
    fixers::traits::FixerContext,
};

pub struct DeriveRedirectFixer;

impl PipelineFixer for DeriveRedirectFixer {
    fn name(&self) -> &'static str {
        "DeriveRedirectFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::PostProcess
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let in_state_removers = crate::config::try_config()
            .map(|cfg| {
                cfg.settings_ref()
                    .state_texture_removers
                    .iter()
                    .any(|s| s == ctx.char_name)
            })
            .unwrap_or(false);

        let should_run =
            ctx.options().enable_texture_override || in_state_removers || ctx.options().enable_dhash_convert;

        if should_run {
            let char_cfg = ctx.config;
            let active_only = !ctx.options().enable_texture_override && !in_state_removers;
            let mod_dir = ctx.file_path().parent().map(|p| p.to_path_buf());
            let file_path = ctx.file_path().to_path_buf();
            let symbol_graph = ctx.mod_ctx.symbol_graph.clone();
            let assets_ref = &ctx.mod_ctx.assets;
            let ini = &mut ctx.mod_ctx.ini;
            let res = Self::run_multi_with_package(
                ini,
                &[char_cfg],
                active_only,
                mod_dir.as_deref(),
                Some(assets_ref),
                symbol_graph.as_deref(),
                Some(file_path.as_path()),
            )?;
            if res {
                ctx.mark_ini_modified();
            }
            Ok(res)
        } else {
            Ok(false)
        }
    }
}

fn is_dead_or_superseded_pure_this(
    sec: &IniCstSection,
    missing_resources: &HashSet<String>,
    shared_hashes: &HashSet<String>,
    dhash_covered_hashes: &HashSet<String>,
    active_only: bool,
) -> bool {
    let cf = sec.to_control_flow();
    let mut residual = cf.clone();
    residual.remove_this_bindings();
    residual.remove_object_detected_assignments();
    if residual.has_non_metadata_statements() {
        return false;
    }

    let mut binding_cf = cf;
    binding_cf.retain_this_bindings_only();
    let resources = binding_cf.collect_referenced_resources();
    if !resources.is_empty()
        && resources
            .iter()
            .all(|r| missing_resources.contains(&r.to_ascii_lowercase()))
    {
        return true;
    }

    if active_only {
        if let Some(h) = sec.get_value_ref("hash") {
            let h_low = h.trim().to_ascii_lowercase();
            if shared_hashes.contains(&h_low) || dhash_covered_hashes.contains(&h_low) {
                return true;
            }
        }
    }

    false
}

impl DeriveRedirectFixer {
    pub fn run_multi(ini: &mut IniCstDocument, configs: &[&CharacterConfig]) -> Result<bool, FixerError> {
        Self::run_multi_with_scope(ini, configs, false)
    }

    pub fn run_multi_with_scope(
        ini: &mut IniCstDocument,
        configs: &[&CharacterConfig],
        active_only: bool,
    ) -> Result<bool, FixerError> {
        Self::run_multi_with_scope_and_dir(ini, configs, active_only, None)
    }

    pub fn run_multi_with_scope_and_dir(
        ini: &mut IniCstDocument,
        configs: &[&CharacterConfig],
        active_only: bool,
        mod_dir: Option<&std::path::Path>,
    ) -> Result<bool, FixerError> {
        Self::run_multi_with_context(ini, configs, active_only, mod_dir, None)
    }

    pub fn run_multi_with_context(
        ini: &mut IniCstDocument,
        configs: &[&CharacterConfig],
        active_only: bool,
        mod_dir: Option<&Path>,
        store: Option<&crate::domain::asset_store::AssetStore>,
    ) -> Result<bool, FixerError> {
        Self::run_multi_with_package(ini, configs, active_only, mod_dir, store, None, None)
    }

    pub fn run_multi_with_package(
        ini: &mut IniCstDocument,
        configs: &[&CharacterConfig],
        active_only: bool,
        mod_dir: Option<&Path>,
        store: Option<&crate::domain::asset_store::AssetStore>,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
    ) -> Result<bool, FixerError> {
        let missing_resources = crate::domain::asset_inventory::ResourceInventory::inspect_with_package(
            ini,
            mod_dir,
            store,
            symbol_graph,
            current_file,
            false,
        )
        .missing_resources;
        let shared_hashes: HashSet<String> = crate::config::try_config()
            .map(|cfg| {
                cfg.settings_ref()
                    .shared_textures
                    .iter()
                    .flat_map(|(k, node)| {
                        std::iter::once(k.trim().to_ascii_lowercase())
                            .chain(node.replace.iter().map(|r| r.trim().to_ascii_lowercase()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let doc_prefixes = ini.collect_component_prefixes();
        if doc_prefixes.is_empty() {
            return Self::run_for_prefix_scope(
                ini,
                configs,
                None,
                &doc_prefixes,
                &missing_resources,
                &shared_hashes,
                active_only,
                symbol_graph,
                current_file,
            );
        }

        let mut prefixes: Vec<Option<String>> = Vec::new();
        for sec in &ini.sections {
            if sec.component_id().is_none() {
                continue;
            }
            let pref = sec.component_prefix().map(str::to_string);
            let exists = prefixes.iter().any(|p| match (p.as_deref(), pref.as_deref()) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            });
            if !exists {
                prefixes.push(pref);
            }
        }

        let mut any_modified = false;
        for pref_opt in prefixes {
            let scoped_configs: Vec<&CharacterConfig> = configs
                .iter()
                .copied()
                .filter(|cfg| {
                    !crate::domain::asset_inventory::collect_host_components_for_config_in_prefix(
                        ini,
                        cfg,
                        pref_opt.as_deref(),
                    )
                    .0
                    .is_empty()
                })
                .collect();
            let active_cfgs = if scoped_configs.is_empty() {
                configs
            } else {
                &scoped_configs[..]
            };
            if Self::run_for_prefix_scope(
                ini,
                active_cfgs,
                pref_opt.as_deref(),
                &doc_prefixes,
                &missing_resources,
                &shared_hashes,
                active_only,
                symbol_graph,
                current_file,
            )? {
                any_modified = true;
            }
        }
        Ok(any_modified)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_for_prefix_scope(
        ini: &mut IniCstDocument,
        configs: &[&CharacterConfig],
        host_prefix: Option<&str>,
        doc_prefixes: &HashSet<String>,
        missing_resources: &HashSet<String>,
        shared_hashes: &HashSet<String>,
        active_only: bool,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
    ) -> Result<bool, FixerError> {
        let mut dhash_covered_hashes = HashSet::new();
        let mut all_aggregated_states: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();
        let mut required_hashes = HashSet::new();

        let mut present_hashes = HashSet::new();
        for sec in &ini.sections {
            if !sec.belongs_to_component_prefix(host_prefix, doc_prefixes) {
                continue;
            }
            if let Some(h) = sec.get_value("hash") {
                present_hashes.insert(h.trim().to_lowercase());
            }
        }

        for config in configs {
            for (base_hash, node) in &config.textures {
                let node_covered_by_filter =
                    !node.dh.is_empty() && !find_matching_filter_names(ini, &expand_dh_specs(&node.dh)).is_empty();
                if node_covered_by_filter {
                    dhash_covered_hashes.insert(base_hash.trim().to_ascii_lowercase());
                    for rep in &node.replace {
                        dhash_covered_hashes.insert(rep.trim().to_ascii_lowercase());
                    }
                    for d_hash in node.derive.values().flatten() {
                        dhash_covered_hashes.insert(d_hash.trim().to_ascii_lowercase());
                    }
                }
                if !node.derive.is_empty() {
                    let mut active_source_hash = None;
                    if present_hashes.contains(&base_hash.to_lowercase()) {
                        active_source_hash = Some(base_hash.clone());
                    } else {
                        for rep in &node.replace {
                            if present_hashes.contains(&rep.to_lowercase()) {
                                active_source_hash = Some(rep.clone());
                                break;
                            }
                        }
                    }

                    // Keep expanding LOD/state derives for remaining active `[TextureOverride*]` sections
                    // (e.g. state detection triggers like `$form2Check = 1`) even when dHash mode is active.
                    if active_source_hash.is_none() && (active_only || node_covered_by_filter) {
                        continue;
                    }

                    let source_hash = active_source_hash.unwrap_or_else(|| base_hash.clone());

                    for (state_name, hashes) in &node.derive {
                        let state_map = all_aggregated_states.entry(state_name.clone()).or_default();
                        let target_list = state_map.entry(source_hash.clone()).or_default();
                        for h in hashes {
                            if !target_list.contains(h) {
                                target_list.push(h.clone());
                            }
                            required_hashes.insert(h.trim().to_lowercase());
                        }
                    }
                }
            }
        }

        if all_aggregated_states.is_empty() {
            return Ok(false);
        }

        let mut modified = false;

        // Synchronize matching base sections across derived state sets.
        let known_state_suffixes: Vec<String> = all_aggregated_states
            .keys()
            .map(|s| format!("_{}", s.to_lowercase()))
            .collect();

        for (state_name, state_map) in all_aggregated_states {
            // Identify canonical base sections while excluding derived sections.
            let base_names: Vec<String> = ini
                .sections
                .iter()
                .filter(|sec| {
                    if !sec.is_texture_override() || !sec.belongs_to_component_prefix(host_prefix, doc_prefixes) {
                        return false;
                    }
                    let sec_hash = match sec.get_value("hash") {
                        Some(h) => h.trim().to_lowercase(),
                        None => return false,
                    };
                    if !state_map.contains_key(&sec_hash) {
                        return false;
                    }
                    // Exclude secondary sections bearing derived state suffixes.
                    let sec_name_lower = sec.name.to_lowercase();
                    for suffix_tag in &known_state_suffixes {
                        if sec_name_lower.ends_with(suffix_tag) || sec_name_lower.contains(&format!("{}_", suffix_tag))
                        {
                            return false;
                        }
                    }
                    if is_dead_or_superseded_pure_this(
                        sec,
                        &missing_resources,
                        &shared_hashes,
                        &dhash_covered_hashes,
                        active_only,
                    ) {
                        return false;
                    }
                    true
                })
                .map(|sec| sec.name.clone())
                .collect();

            // Process base sections in reverse order to preserve preceding index locations.
            for base_name in base_names.into_iter().rev() {
                let base_hash = {
                    match ini.get_section(&base_name).and_then(|s| s.get_value("hash")) {
                        Some(h) => h.trim().to_lowercase(),
                        None => continue,
                    }
                };

                if let Some(target_hashes) = state_map.get(&base_hash) {
                    let mut sorted_hashes = target_hashes.clone();
                    sorted_hashes.sort();
                    if Self::sync_derived_cluster(
                        ini,
                        &base_name,
                        &state_name,
                        &sorted_hashes,
                        &required_hashes,
                        &known_state_suffixes,
                        host_prefix,
                        doc_prefixes,
                        symbol_graph,
                        current_file,
                    ) {
                        modified = true;
                    }
                }
            }
        }

        Ok(modified)
    }

    /// Synchronizes derived section cluster associated with target base section.
    #[allow(clippy::too_many_arguments)]
    fn sync_derived_cluster(
        ini: &mut IniCstDocument,
        base_name: &str,
        suffix: &str,
        target_hashes: &[String],
        required_hashes: &HashSet<String>,
        known_state_suffixes: &[String],
        host_prefix: Option<&str>,
        doc_prefixes: &HashSet<String>,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
    ) -> bool {
        let base_idx = match ini.sections.iter().position(|s| s.name == base_name) {
            Some(idx) => idx,
            None => return false,
        };

        let suffix_lower = suffix.to_lowercase();
        let base_prefix_lower = format!("{}_{}", base_name.to_lowercase(), suffix_lower);

        // Extract body control flow AST from base section.
        let body_ast = {
            let base_view = TextureOverrideSectionView::new(&mut ini.sections[base_idx]);
            base_view.extract_body_ast()
        };

        let mut modified = false;

        // Check whether target hash is already covered by an independent override in the same prefix scope.
        let is_hash_covered_by_independent =
            |sections: &[IniCstSection], target_h: &str, current_d_idx: Option<usize>| -> bool {
                sections.iter().enumerate().any(|(idx, s)| {
                    if Some(idx) == current_d_idx
                        || !s.is_texture_override()
                        || !s.belongs_to_component_prefix(host_prefix, doc_prefixes)
                    {
                        return false;
                    }
                    let s_name_lower = s.name.to_lowercase();
                    if s_name_lower == base_name.to_lowercase()
                        || s_name_lower == base_prefix_lower
                        || s_name_lower.starts_with(&format!("{}_", base_prefix_lower))
                    {
                        return false;
                    }
                    // Suffix-tagged sections do not qualify as independent overrides.
                    for suffix_tag in known_state_suffixes {
                        if s_name_lower.ends_with(suffix_tag) || s_name_lower.contains(&format!("{}_", suffix_tag)) {
                            return false;
                        }
                    }
                    s.get_value("hash")
                        .map_or(false, |sh| sh.trim().eq_ignore_ascii_case(target_h))
                })
            };

        // Prune outdated or redundantly covered derived sections.
        let derive_indices_for_base: Vec<usize> = ini
            .sections
            .iter()
            .enumerate()
            .filter(|(_, sec)| {
                let sec_name_lower = sec.name.to_lowercase();
                sec_name_lower == base_prefix_lower || sec_name_lower.starts_with(&format!("{}_", base_prefix_lower))
            })
            .map(|(i, _)| i)
            .collect();

        for &d_idx in derive_indices_for_base.iter().rev() {
            let sec = &ini.sections[d_idx];
            let sec_hash = sec.get_value("hash").map(|h| h.trim().to_lowercase());

            let is_covered = match &sec_hash {
                Some(h) => {
                    is_hash_covered_by_independent(&ini.sections, h, Some(d_idx))
                        || symbol_graph.is_some_and(|g| {
                            let h_set = HashSet::from([h.clone()]);
                            g.has_package_override_for_hashes(&h_set, current_file)
                        })
                }
                None => false,
            };

            let is_outdated = match sec_hash {
                Some(h) => {
                    !required_hashes.contains(&h)
                        || !target_hashes.iter().any(|th| th.eq_ignore_ascii_case(&h))
                        || is_covered
                }
                None => true,
            };

            if is_outdated {
                log::info!("Removing outdated derive section: [{}] at index {}", sec.name, d_idx);
                ini.remove_section_at(d_idx);
                modified = true;
            }
        }

        // Reacquire current base section index after mutations.
        let current_base_idx = match ini.sections.iter().position(|s| s.name == base_name) {
            Some(idx) => idx,
            None => return modified,
        };

        // Compute insertion cursor immediately following existing derived cluster.
        let max_derive_idx = ini
            .sections
            .iter()
            .enumerate()
            .filter(|(_, sec)| {
                let sec_name_lower = sec.name.to_lowercase();
                sec_name_lower == base_prefix_lower || sec_name_lower.starts_with(&format!("{}_", base_prefix_lower))
            })
            .map(|(i, _)| i)
            .max()
            .unwrap_or(current_base_idx);

        let mut insert_cursor = max_derive_idx + 1;

        // Generate collision-free unique section identifier.
        let allocate_unique_derive_name = |sections: &[IniCstSection], exclude_idx: Option<usize>| -> String {
            let legacy_zero = format!("{}_{}_0", base_name, suffix);
            let has_legacy_zero = sections
                .iter()
                .enumerate()
                .any(|(i, s)| Some(i) != exclude_idx && s.name.eq_ignore_ascii_case(&legacy_zero));

            let mut candidate_idx = if has_legacy_zero { 1 } else { 0 };
            loop {
                let candidate = if candidate_idx == 0 {
                    format!("{}_{}", base_name, suffix)
                } else {
                    format!("{}_{}_{}", base_name, suffix, candidate_idx)
                };

                let is_occupied = sections
                    .iter()
                    .enumerate()
                    .any(|(i, s)| Some(i) != exclude_idx && s.name.eq_ignore_ascii_case(&candidate));

                if !is_occupied {
                    return candidate;
                }
                candidate_idx += 1;
            }
        };

        // Update existing section in place or insert adjacent derived section.
        for changed_hash in target_hashes {
            let changed_hash_lower = changed_hash.trim().to_lowercase();

            let existing_pos = ini.sections.iter().position(|sec| {
                let s_name_lower = sec.name.to_lowercase();
                if s_name_lower == base_prefix_lower || s_name_lower.starts_with(&format!("{}_", base_prefix_lower)) {
                    if let Some(h) = sec.get_value("hash") {
                        return h.trim().eq_ignore_ascii_case(&changed_hash_lower);
                    }
                }
                false
            });

            if let Some(pos) = existing_pos {
                // Self-heal naming collisions from legacy modifications.
                let is_name_duplicated = ini
                    .sections
                    .iter()
                    .enumerate()
                    .any(|(i, s)| i != pos && s.name.eq_ignore_ascii_case(&ini.sections[pos].name));

                if is_name_duplicated {
                    let new_name = allocate_unique_derive_name(&ini.sections, Some(pos));
                    log::warn!(
                        "De-duplicated existing derive section [{}] by renaming to [{}]",
                        ini.sections[pos].name,
                        new_name
                    );
                    ini.sections[pos].name = new_name;
                    modified = true;
                }

                // Update in place.
                let mut view = TextureOverrideSectionView::new(&mut ini.sections[pos]);
                if view.update_override(changed_hash, "0", &body_ast) {
                    modified = true;
                    log::info!(
                        "Updated in-place derive section [{}] for hash {}",
                        view.name(),
                        changed_hash
                    );
                }
            } else {
                // Skip insertion if hash is already covered independently in this INI or a sibling INI.
                let covered_in_package = symbol_graph.is_some_and(|g| {
                    let h_set = HashSet::from([changed_hash_lower.clone()]);
                    g.has_package_override_for_hashes(&h_set, current_file)
                });
                if is_hash_covered_by_independent(&ini.sections, &changed_hash_lower, None) || covered_in_package {
                    log::info!(
                        "Skipping derive section for hash {} on base [{}]: independent override section already present",
                        changed_hash,
                        base_name
                    );
                    continue;
                }

                // Insert derived section at computed cursor.
                let target_header_name = allocate_unique_derive_name(&ini.sections, None);

                let new_sec =
                    TextureOverrideSectionView::create_derived(&target_header_name, changed_hash, "0", &body_ast);

                log::info!(
                    "Inserting adjacent derive section: [{}] at index {} for hash {}",
                    target_header_name,
                    insert_cursor,
                    changed_hash
                );

                ini.sections.insert(insert_cursor, new_sec);
                insert_cursor += 1;
                modified = true;
            }
        }

        modified
    }
}

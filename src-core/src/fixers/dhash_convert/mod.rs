mod analyze;
mod cross_file;
mod format_dispatch;
mod native_format_guard;
mod pattern_a;
mod pattern_b;
mod ps_dispatch;
mod rabbitfx;
mod state_trigger;

pub(crate) use cross_file::run_package_cross_file_dhash_passes;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, SharedTextureNode},
    domain::{
        asset_store::AssetStore,
        control_flow::{ControlFlowBlock, Statement},
        cst::IniCstDocument,
        filter_registry::FilterRegistry,
        pipeline::{PipelineFixer, PipelineStage},
        symbol_graph::SymbolGraph,
    },
    errors::FixerError,
    fixers::traits::FixerContext,
};

pub use crate::domain::dhash_lifecycle::ensure_filters_and_bind_to_components;
pub use crate::domain::sections::expand_dh_specs;

use analyze::{ModAnalysis, analyze_mod_document_in_prefix};
use format_dispatch::{materialize_format_dispatch, stage_format_dispatch};
use pattern_a::{QueuedComponentBinding, materialize_pattern_a, stage_pattern_a};
use pattern_b::{
    PatternBSectionPlan, PatternBSiblingPropagation, materialize_pattern_b, parse_convertible_slot_line,
    stage_pattern_b,
};
use ps_dispatch::{materialize_ps_dispatch, stage_ps_dispatch};
use rabbitfx::{RabbitFxSectionPlan, finalize_rabbitfx_pruning, materialize_rabbitfx, stage_rabbitfx};

pub struct DHashConvertFixer;

impl PipelineFixer for DHashConvertFixer {
    fn name(&self) -> &'static str {
        "DHashConvertFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::PreProcess
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        if !ctx.options().enable_dhash_convert {
            return Ok(false);
        }

        let index = ctx.dhash_index();
        let pending_slots = collect_pending_slots_for_file(ctx);
        let deferred_pattern_a_slots =
            collect_deferred_pattern_a_slots_for_path(&ctx.mod_ctx.slot_session, ctx.file_path());
        let file_path = ctx.file_path().to_path_buf();
        let mod_dir = file_path.parent().map(|p| p.to_path_buf());
        let modified = convert_document_with_context_inner(
            &mut ctx.mod_ctx.ini,
            ctx.config,
            &index,
            &pending_slots,
            &deferred_pattern_a_slots,
            mod_dir.as_deref(),
            Some(file_path.as_path()),
            DHashConvertOptions {
                convert_pattern_b: true,
                // Defer legacy ps-t pruning until PostProcess when active characters and sibling INIs are resolved.
                prune_legacy_check_slots: false,
            },
            Some(&ctx.mod_ctx.assets),
            ctx.mod_ctx.symbol_graph.as_deref(),
        );
        if modified {
            ctx.mark_ini_modified();
        }
        Ok(modified)
    }
}

fn collect_pending_slots_for_file(ctx: &FixerContext) -> HashSet<(String, String)> {
    collect_pending_slots_for_path(&ctx.mod_ctx.slot_session, ctx.file_path())
}

pub(super) fn collect_pending_slots_for_path(
    slot_session: &crate::fixers::slot_fix::SlotFixSession,
    file_path: &Path,
) -> HashSet<(String, String)> {
    let target_key = crate::infra::path::canonical_match_key(file_path);
    let mut slots: HashSet<(String, String)> = slot_session
        .ambiguous_snapshot()
        .into_iter()
        .filter(|item| crate::infra::path::canonical_match_key(Path::new(&item.abs_ini_path)) == target_key)
        .flat_map(|item| {
            let sec_low = item.section_name.to_ascii_lowercase();
            item.affected_lines
                .into_iter()
                .map(move |l| (sec_low.clone(), l.current_slot.to_ascii_lowercase()))
        })
        .collect();
    slots.extend(slot_session.skipped_slots_for_file(file_path));
    slots
}

fn parse_ps_t_slot_id(slot: &str) -> Option<u32> {
    slot.trim()
        .to_ascii_lowercase()
        .strip_prefix("ps-t")?
        .parse::<u32>()
        .ok()
}

pub(super) fn collect_deferred_pattern_a_slots_for_path(
    slot_session: &crate::fixers::slot_fix::SlotFixSession,
    file_path: &Path,
) -> HashSet<(String, u32)> {
    let target_key = crate::infra::path::canonical_match_key(file_path);
    let mut deferred = HashSet::new();
    for item in slot_session.ambiguous_snapshot() {
        if crate::infra::path::canonical_match_key(Path::new(&item.abs_ini_path)) != target_key {
            continue;
        }
        let sec_low = item.section_name.to_ascii_lowercase();
        for line in item.affected_lines {
            for slot in std::iter::once(line.current_slot.as_str())
                .chain(std::iter::once(line.if_shifted_slot.as_str()))
                .chain(line.epoch_targets.values().map(String::as_str))
            {
                if let Some(slot_id) = parse_ps_t_slot_id(slot) {
                    deferred.insert((sec_low.clone(), slot_id));
                }
            }
        }
    }
    for (sec_low, slot) in slot_session.skipped_slots_for_file(file_path) {
        if let Some(slot_id) = parse_ps_t_slot_id(&slot) {
            deferred.insert((sec_low, slot_id));
        }
    }
    deferred
}

/// Configuration options controlling XXMI v1.3.3+ dHash conversion behavior.
#[derive(Debug, Clone, Copy)]
pub struct DHashConvertOptions {
    /// Converts valid, non-ambiguous component-internal `ps-tN = [ref] Resource*` bindings (Pattern B)
    /// into `ps-t[Filter*]` when true. Enabled by default with missing-file, format, and branch guards.
    pub convert_pattern_b: bool,
    /// Prunes unreferenced `CheckTextureOverride = ps-t*` entries during standalone conversion.
    /// Pipeline execution disables this in PreProcess and delegates authoritative pruning to PostProcess.
    pub prune_legacy_check_slots: bool,
}

impl Default for DHashConvertOptions {
    fn default() -> Self {
        Self {
            convert_pattern_b: true,
            prune_legacy_check_slots: true,
        }
    }
}

/// Converts legacy texture overrides & valid slot bindings to XXMI v1.3.3+ dhash filters.
pub fn convert_document(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    shared_textures: &HashMap<String, SharedTextureNode>,
    pending_slots: &HashSet<(String, String)>,
) -> bool {
    convert_document_with_path(
        ini,
        config,
        shared_textures,
        pending_slots,
        None,
        None,
        DHashConvertOptions::default(),
    )
}

/// Converts legacy texture overrides & valid slot bindings, using `mod_dir` for disk validation.
pub fn convert_document_with_dir(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    shared_textures: &HashMap<String, SharedTextureNode>,
    pending_slots: &HashSet<(String, String)>,
    mod_dir: Option<&Path>,
) -> bool {
    convert_document_with_path(
        ini,
        config,
        shared_textures,
        pending_slots,
        mod_dir,
        None,
        DHashConvertOptions::default(),
    )
}

/// Converts legacy texture overrides & slot bindings with explicit [`DHashConvertOptions`].
pub fn convert_document_with_options(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    shared_textures: &HashMap<String, SharedTextureNode>,
    pending_slots: &HashSet<(String, String)>,
    mod_dir: Option<&Path>,
    options: DHashConvertOptions,
) -> bool {
    convert_document_with_path(ini, config, shared_textures, pending_slots, mod_dir, None, options)
}

/// 3-stage (`Analyze -> Plan -> Apply`) compiler pipeline converting legacy mod INIs to dHash filters.
pub fn convert_document_with_path(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    shared_textures: &HashMap<String, SharedTextureNode>,
    pending_slots: &HashSet<(String, String)>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    options: DHashConvertOptions,
) -> bool {
    let index = CharacterDHashIndex::build(config, shared_textures);
    convert_document_with_index(ini, config, &index, pending_slots, mod_dir, current_ini_path, options)
}

fn convert_document_with_index(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    pending_slots: &HashSet<(String, String)>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    options: DHashConvertOptions,
) -> bool {
    convert_document_with_context(
        ini,
        config,
        index,
        pending_slots,
        mod_dir,
        current_ini_path,
        options,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn convert_document_with_context(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    pending_slots: &HashSet<(String, String)>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    options: DHashConvertOptions,
    assets: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> bool {
    let empty_deferred = HashSet::new();
    convert_document_with_context_inner(
        ini,
        config,
        index,
        pending_slots,
        &empty_deferred,
        mod_dir,
        current_ini_path,
        options,
        assets,
        symbol_graph,
    )
}

#[allow(clippy::too_many_arguments)]
fn convert_document_with_context_inner(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    pending_slots: &HashSet<(String, String)>,
    deferred_pattern_a_slots: &HashSet<(String, u32)>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    options: DHashConvertOptions,
    assets: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> bool {
    if !index.has_character_dhashes() {
        return false;
    }
    let host_prefixes = crate::domain::asset_inventory::collect_host_prefixes_for_config(ini, config);
    if host_prefixes.is_empty() {
        // Cross-file / multi-INI safety guard: never drop overrides when no host component exists.
        return false;
    }

    let mut any_modified = false;
    for host_prefix in host_prefixes {
        // Stage 1: Analyze (read-only facts)
        let analysis = analyze_mod_document_in_prefix(
            ini,
            config,
            host_prefix.as_deref(),
            mod_dir,
            current_ini_path,
            assets,
            symbol_graph,
        );
        if analysis.all_components.is_empty() {
            continue;
        }

        // Map deferred (component_section_low, slot_id) pairs to (cid, slot_id) within this host prefix
        // so Pattern A leaves ambiguous SlotFix targets untouched until phase 2 resolves them.
        let mut deferred_component_slots = HashSet::new();
        if !deferred_pattern_a_slots.is_empty() {
            for sec in &ini.sections {
                if let Some(cid) = sec.component_id() {
                    if analysis.section_matches_host_prefix(sec) {
                        let sec_low = sec.name.to_ascii_lowercase();
                        for (def_sec, slot_id) in deferred_pattern_a_slots {
                            if *def_sec == sec_low {
                                deferred_component_slots.insert((cid, *slot_id));
                            }
                        }
                    }
                }
            }
        }

        // Stage 2: Plan (pure decision table, zero CST mutations)
        let mut filter_reg = FilterRegistry::from_document(ini);
        let plan = build_conversion_plan(
            ini,
            config,
            index,
            &analysis,
            pending_slots,
            &deferred_component_slots,
            options,
            &mut filter_reg,
        );

        // Stage 3: Apply (mechanical CST mutations & lifecycle invariants)
        if apply_conversion_plan(ini, config, index, &analysis, plan, filter_reg, options) {
            any_modified = true;
        }
    }
    any_modified
}

struct ConversionPlan {
    rabbitfx_sections: HashMap<usize, RabbitFxSectionPlan>,
    pattern_b_sections: HashMap<usize, PatternBSectionPlan>,
    per_component_queue: HashMap<u32, Vec<QueuedComponentBinding>>,
    residual_updates: HashMap<usize, ControlFlowBlock>,
    sections_to_remove: HashSet<usize>,
    cids_needing_obj_detected: HashSet<u32>,
    cids_needing_active: HashSet<u32>,
    keep_slots: HashSet<u32>,
    preserve_all_ps_t: bool,
}

#[allow(clippy::too_many_arguments)]
fn build_conversion_plan(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    deferred_component_slots: &HashSet<(u32, u32)>,
    options: DHashConvertOptions,
    filter_reg: &mut FilterRegistry,
) -> ConversionPlan {
    let mut staged_rfx = stage_rabbitfx(ini, index, analysis);
    let staged_fd = if options.convert_pattern_b {
        Some(stage_format_dispatch(
            ini,
            index,
            analysis,
            pending_slots,
            &staged_rfx.shadow_index,
        ))
    } else {
        None
    };
    let empty_claimed: HashMap<usize, HashSet<usize>> = HashMap::new();
    let fd_claimed = staged_fd.as_ref().map_or(&empty_claimed, |f| &f.claimed_lines);
    let staged_ps = if options.convert_pattern_b {
        Some(stage_ps_dispatch(
            ini,
            index,
            analysis,
            pending_slots,
            &staged_rfx.shadow_index,
            fd_claimed,
        ))
    } else {
        None
    };
    let mut combined_claimed = fd_claimed.clone();
    if let Some(ref ps) = staged_ps {
        for (&sec_idx, lines) in &ps.claimed_lines {
            combined_claimed
                .entry(sec_idx)
                .or_default()
                .extend(lines.iter().copied());
        }
    }
    let staged_b = if options.convert_pattern_b {
        Some(stage_pattern_b(
            ini,
            index,
            analysis,
            pending_slots,
            &staged_rfx.shadow_index,
            &combined_claimed,
        ))
    } else {
        None
    };

    let mut prior_owned_slots = staged_rfx.owned_slots.clone();
    let mut prior_owned_filters = staged_rfx.owned_filters.clone();
    let mut prior_null_unbind_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut prior_preserved_direct_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut prior_converted_resources: HashSet<String> = HashSet::new();
    for sec in staged_rfx.by_section.values() {
        for line in &sec.lines {
            prior_converted_resources.insert(line.res_name.to_ascii_lowercase());
        }
    }
    if let Some(ref fd) = staged_fd {
        prior_owned_slots.extend(fd.owned_slots.iter().copied());
        prior_owned_filters.extend(fd.owned_filters.iter().cloned());
        for chains in fd.by_section.values() {
            for ch in chains {
                for b in &ch.bindings {
                    prior_converted_resources.insert(b.res_name.to_ascii_lowercase());
                }
            }
        }
    }
    if let Some(ref ps) = staged_ps {
        prior_owned_slots.extend(ps.owned_slots.iter().copied());
        prior_owned_filters.extend(ps.owned_filters.iter().cloned());
        prior_converted_resources.extend(ps.converted_resources.iter().cloned());
    }
    if let Some(ref b) = staged_b {
        prior_owned_slots.extend(b.owned_slots.iter().copied());
        prior_null_unbind_slots.extend(b.null_unbind_slots.iter().copied());
        prior_preserved_direct_slots.extend(b.preserved_direct_slots.iter().copied());
        prior_owned_filters.extend(b.owned_filters.iter().cloned());
        for sec in b.by_section.values() {
            for line in &sec.lines {
                if !line.is_null_unbind {
                    prior_converted_resources.insert(line.res_name.to_ascii_lowercase());
                }
            }
        }
    }

    let mut staged_a = stage_pattern_a(
        ini,
        config,
        index,
        analysis,
        &prior_null_unbind_slots,
        &prior_preserved_direct_slots,
        deferred_component_slots,
        &prior_owned_filters,
        &prior_converted_resources,
    );

    // Pre-register every resource reference per `(format, dhash)` so hybrid Filter naming sees
    // cross-branch and cross-pattern sharing before materializing `[Filter*]` names.
    for sec in staged_rfx.by_section.values() {
        for line in &sec.lines {
            for item in &line.entries {
                filter_reg.record_resource_usage(&item.fmt_upper, &item.dh_low, &line.res_name);
            }
        }
    }
    if let Some(ref fd) = staged_fd {
        for chains in fd.by_section.values() {
            for ch in chains {
                for b in &ch.bindings {
                    filter_reg.record_resource_usage(&b.fmt_upper, &b.dh_low, &b.res_name);
                }
            }
        }
    }
    if let Some(ref ps) = staged_ps {
        for groups in ps.by_section.values() {
            for g in groups {
                for em in &g.emissions {
                    filter_reg.record_resource_usage(&em.entry.fmt_upper, &em.entry.dh_low, &em.res_name);
                }
            }
        }
    }
    if let Some(ref b) = staged_b {
        for sec in b.by_section.values() {
            for line in &sec.lines {
                if line.is_null_unbind {
                    continue;
                }
                for item in &line.entries {
                    filter_reg.record_resource_usage(&item.fmt_upper, &item.dh_low, &line.res_name);
                }
            }
        }
    }
    for ov in &staged_a.overrides {
        for se in &ov.entries {
            for res in &ov.resources {
                filter_reg.record_resource_usage(&se.fmt_upper, &se.dh_low, res);
            }
        }
    }

    let mut pattern_a_converted_by_cid: HashMap<u32, HashSet<String>> = HashMap::new();
    for ov in &staged_a.overrides {
        for &cid in &ov.host_cids {
            let set = pattern_a_converted_by_cid.entry(cid).or_default();
            for res in &ov.resources {
                set.insert(res.to_ascii_lowercase());
            }
        }
    }
    finalize_rabbitfx_pruning(
        ini,
        analysis,
        &prior_owned_filters,
        &staged_a.pattern_a_owned_filters,
        &pattern_a_converted_by_cid,
        &mut staged_rfx,
    );

    let (rabbitfx_sections, mut per_component_queue) =
        materialize_rabbitfx(staged_rfx.by_section, staged_rfx.drop_set_textures_lines, filter_reg);
    let mut pattern_b_sections = match staged_fd {
        Some(fd) => {
            staged_a.sections_to_remove.extend(fd.sections_to_remove);
            materialize_format_dispatch(fd.by_section, fd.extra_drop_lines, filter_reg)
        }
        None => HashMap::new(),
    };
    if let Some(ps) = staged_ps {
        let ps_sections = materialize_ps_dispatch(ps.by_section, filter_reg);
        for (sec_idx, ps_plan) in ps_sections {
            let entry = pattern_b_sections
                .entry(sec_idx)
                .or_insert_with(|| PatternBSectionPlan {
                    line_replacements: HashMap::new(),
                    drop_lines: HashSet::new(),
                });
            entry.line_replacements.extend(ps_plan.line_replacements);
            entry.drop_lines.extend(ps_plan.drop_lines);
        }
    }
    let (pb_only_sections, propagations) = match staged_b {
        Some(b) => (materialize_pattern_b(b.by_section, filter_reg), b.propagations),
        None => (HashMap::new(), Vec::new()),
    };
    for (sec_idx, pb_plan) in pb_only_sections {
        let entry = pattern_b_sections
            .entry(sec_idx)
            .or_insert_with(|| PatternBSectionPlan {
                line_replacements: HashMap::new(),
                drop_lines: HashSet::new(),
            });
        entry.line_replacements.extend(pb_plan.line_replacements);
        entry.drop_lines.extend(pb_plan.drop_lines);
    }
    let materialized_a = materialize_pattern_a(
        staged_a.overrides,
        &prior_null_unbind_slots,
        &prior_owned_filters,
        filter_reg,
    );
    for (cid, items) in materialized_a.queue {
        per_component_queue.entry(cid).or_default().extend(items);
    }

    prune_pattern_a_shadowed_slot_lines(
        ini,
        analysis,
        &rabbitfx_sections,
        &materialized_a.owned_slot_resources,
        &mut pattern_b_sections,
    );

    propagate_pattern_b_to_active_siblings(
        &propagations,
        analysis,
        &prior_owned_slots,
        &prior_owned_filters,
        &staged_a.pattern_a_owned_filters,
        filter_reg,
        &mut per_component_queue,
    );

    ConversionPlan {
        rabbitfx_sections,
        pattern_b_sections,
        per_component_queue,
        residual_updates: staged_a.residual_updates,
        sections_to_remove: staged_a.sections_to_remove,
        cids_needing_obj_detected: staged_a.cids_needing_obj_detected,
        cids_needing_active: staged_a.cids_needing_active,
        keep_slots: staged_a.keep_slots,
        preserve_all_ps_t: staged_a.preserve_all_ps_t,
    }
}

fn prune_pattern_a_shadowed_slot_lines(
    ini: &IniCstDocument,
    analysis: &ModAnalysis,
    rabbitfx_sections: &HashMap<usize, RabbitFxSectionPlan>,
    pattern_a_owned_slot_resources: &HashSet<(u32, u32, String)>,
    pattern_b_sections: &mut HashMap<usize, PatternBSectionPlan>,
) {
    if pattern_a_owned_slot_resources.is_empty() {
        return;
    }
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.active_component_id(sec) else {
            continue;
        };
        let rfx_plan = rabbitfx_sections.get(&sec_idx);
        for (idx, line) in sec.lines.iter().enumerate() {
            if rfx_plan.is_some_and(|p| p.line_replacements.contains_key(&idx) || p.drop_lines.contains(&idx)) {
                continue;
            }
            if pattern_b_sections
                .get(&sec_idx)
                .is_some_and(|p| p.line_replacements.contains_key(&idx) || p.drop_lines.contains(&idx))
            {
                continue;
            }
            let Some((slot_id, _, res_name, _)) = parse_convertible_slot_line(line) else {
                continue;
            };
            if pattern_a_owned_slot_resources.contains(&(cid, slot_id, res_name.to_ascii_lowercase())) {
                let pb_plan = pattern_b_sections
                    .entry(sec_idx)
                    .or_insert_with(|| PatternBSectionPlan {
                        line_replacements: HashMap::new(),
                        drop_lines: HashSet::new(),
                    });
                pb_plan.drop_lines.insert(idx);
                if idx > 0
                    && sec.lines[idx - 1]
                        .trim_start()
                        .to_ascii_lowercase()
                        .starts_with("; @wmf(")
                {
                    pb_plan.drop_lines.insert(idx - 1);
                }
            }
        }
    }
}

fn propagate_pattern_b_to_active_siblings(
    propagations: &[PatternBSiblingPropagation],
    analysis: &ModAnalysis,
    prior_owned_slots: &HashSet<(u32, u32)>,
    prior_owned_filters: &HashSet<(u32, String, String)>,
    pattern_a_owned_filters: &HashSet<(u32, String, String)>,
    filter_reg: &mut FilterRegistry,
    per_component_queue: &mut HashMap<u32, Vec<QueuedComponentBinding>>,
) {
    if propagations.is_empty() {
        return;
    }
    let mut prop_groups: BTreeMap<(String, String, String), Vec<&PatternBSiblingPropagation>> = BTreeMap::new();
    for item in propagations {
        prop_groups
            .entry((item.canonical_hash.clone(), item.fmt_upper.clone(), item.dh_low.clone()))
            .or_default()
            .push(item);
    }
    let mut propagated_filters: HashSet<(u32, String, String)> = HashSet::new();
    for ((canonical_hash, fmt_upper, dh_low), group) in prop_groups {
        let Some(rep) = group.first().copied() else {
            continue;
        };
        let first_res_low = rep.res_name.to_ascii_lowercase();
        if group.iter().any(|p| p.res_name.to_ascii_lowercase() != first_res_low) {
            continue;
        }
        for &sib_cid in &rep.target_cids {
            if !analysis.active_components.contains(&sib_cid) {
                continue;
            }
            let sib_owns_slot = analysis
                .texture_slots_by_hash
                .get(&canonical_hash)
                .and_then(|m| m.get(&sib_cid))
                .is_some_and(|slots| slots.iter().any(|s| prior_owned_slots.contains(&(sib_cid, *s))));
            if sib_owns_slot {
                continue;
            }
            let key = (sib_cid, fmt_upper.clone(), dh_low.clone());
            if prior_owned_filters.contains(&key)
                || pattern_a_owned_filters.contains(&key)
                || analysis.existing_component_filters.contains(&key)
                || propagated_filters.contains(&key)
            {
                continue;
            }
            let filter_name = filter_reg.ensure_filter_with_hint(
                &rep.entry,
                rep.anchor_section.as_deref(),
                Some(&rep.res_name),
                Some(&rep.semantic_name),
            );
            let block = ControlFlowBlock {
                statements: vec![Statement::KeyValue {
                    indent: String::new(),
                    key: format!("ps-t[{}]", filter_name),
                    value: format!("ref {}", rep.res_name),
                    comment: None,
                }],
            };
            per_component_queue
                .entry(sib_cid)
                .or_default()
                .push(QueuedComponentBinding { block });
            propagated_filters.insert(key);
        }
    }
}

fn recompute_legacy_check_slot_requirements(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> (HashSet<u32>, bool) {
    let mut keep_slots = HashSet::new();
    let mut preserve_all_ps_t = analysis.has_companion_texture_ini;
    for sec in &ini.sections {
        if !sec.is_texture_override() || !analysis.override_matches_host_prefix(sec) {
            continue;
        }
        if let crate::domain::dhash_lifecycle::OverridePlan::KeepLegacy {
            slots, is_pure_this, ..
        } = crate::domain::dhash_lifecycle::classify_override_section(
            sec,
            config,
            index,
            &analysis.all_components,
            &analysis.active_components,
            &analysis.resources.missing_resources,
            &analysis.resources.missing_file_resources,
            &analysis.resources.empty_stub_resources,
        ) {
            match (slots, is_pure_this) {
                (Some(s), _) => keep_slots.extend(s),
                (None, false) => preserve_all_ps_t = true,
                (None, true) => {}
            }
        }
    }
    (keep_slots, preserve_all_ps_t)
}

fn is_submesh_draw_boundary(line: &str) -> bool {
    let trimmed = line.trim_start().trim_start_matches(';').trim_start();
    trimmed
        .get(..11)
        .is_some_and(|head| head.eq_ignore_ascii_case("drawindexed"))
        && trimmed
            .as_bytes()
            .get(11)
            .is_none_or(|b| b.is_ascii_whitespace() || *b == b'=')
}

/// Removes earlier `ps-t[Filter*]` bindings that are shadowed by a later binding to the exact
/// same filter key in the same active control-flow branch with no intervening draw boundary.
/// Preserves 3DMigoto last-write-wins semantics while satisfying the single-binding invariant
/// (e.g. when a mod contains both a leftover RabbitFX TSR assignment and an explicit `ps-t[Filter*]`).
fn dedup_same_branch_filter_bindings(lines: &mut Vec<String>) -> bool {
    let scope = crate::domain::scope_tree::ScopeTree::parse(lines);
    let mut seen_by_filter_key: HashMap<String, Vec<usize>> = HashMap::new();
    let mut to_drop: HashSet<usize> = HashSet::new();

    for (line_idx, line) in lines.iter().enumerate() {
        let (Some(k), _, _) = crate::infra::ini_syntax::parse_line_ref(line) else {
            continue;
        };
        let key_low = k.trim().to_ascii_lowercase();
        let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        if filter_name.trim().is_empty() {
            continue;
        }
        let bucket = seen_by_filter_key.entry(key_low).or_default();
        for &prev_idx in bucket.iter() {
            if !to_drop.contains(&prev_idx)
                && scope.same_branch(prev_idx, line_idx)
                && !lines[(prev_idx + 1)..line_idx]
                    .iter()
                    .any(|l| is_submesh_draw_boundary(l))
            {
                to_drop.insert(prev_idx);
            }
        }
        bucket.push(line_idx);
    }

    if to_drop.is_empty() {
        return false;
    }

    let mut idx = 0usize;
    lines.retain(|_| {
        let keep = !to_drop.contains(&idx);
        idx += 1;
        keep
    });
    true
}

/// Lowers or removes auto-inflated `match_confidence` on `[Filter*]` sections whose
/// close-dHash peers are bound to the exact same resource/file set in `ini`.
pub(super) fn reconcile_co_bound_filter_confidences(ini: &mut IniCstDocument, index: &CharacterDHashIndex) -> bool {
    let mut res_to_file: HashMap<String, String> = HashMap::new();
    for sec in &ini.sections {
        if !sec.name.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("resource")) {
            continue;
        }
        if let Some(filename) = sec.get_value_ref("filename") {
            let norm = filename
                .trim()
                .trim_matches('"')
                .replace('\\', "/")
                .to_ascii_lowercase();
            if !norm.is_empty() {
                res_to_file.insert(sec.name.to_ascii_lowercase(), format!("file:{}", norm));
            }
        }
    }

    let mut filter_name_to_spec: HashMap<String, (String, String)> = HashMap::new();
    for sec in ini.iter_filters() {
        let Some(fmt) = sec.get_value_ref("match_format") else {
            continue;
        };
        let Some(dh) = sec.get_value_ref("match_dhash") else {
            continue;
        };
        filter_name_to_spec.insert(
            sec.name.to_ascii_lowercase(),
            (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()),
        );
    }
    if filter_name_to_spec.is_empty() {
        return false;
    }

    let mut spec_to_bindings: HashMap<(String, String), std::collections::BTreeSet<String>> = HashMap::new();
    for sec in &ini.sections {
        if sec.is_filter_section() || sec.name.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("resource")) {
            continue;
        }
        for line in &sec.lines {
            let (Some(k), Some(v), _) = crate::infra::ini_syntax::parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) else {
                continue;
            };
            let Some(spec) = filter_name_to_spec.get(filter_name.trim()) else {
                continue;
            };
            let clean = v.trim().trim_matches('"');
            let res = clean
                .strip_prefix("ref ")
                .or_else(|| clean.strip_prefix("REF "))
                .unwrap_or(clean)
                .trim();
            let token = res.split_whitespace().next().unwrap_or(res).to_ascii_lowercase();
            if token.is_empty() || token == "null" || token == "none" || !token.starts_with("resource") {
                continue;
            }
            let norm_target = res_to_file
                .get(&token)
                .cloned()
                .unwrap_or_else(|| format!("res:{}", token));
            spec_to_bindings.entry(spec.clone()).or_default().insert(norm_target);
        }
    }

    let mut by_binding_set: HashMap<Vec<String>, HashSet<String>> = HashMap::new();
    for (spec, binds) in &spec_to_bindings {
        if binds.is_empty() {
            continue;
        }
        let Some(target) = index.resolve_by_dhash(&spec.1) else {
            continue;
        };
        if target.is_shared {
            continue;
        }
        let key: Vec<String> = binds.iter().cloned().collect();
        by_binding_set
            .entry(key)
            .or_default()
            .insert(target.canonical_hash.clone());
    }

    let empty_exclusions: HashSet<&str> = HashSet::new();
    let mut modified = false;
    for sec in &mut ini.sections {
        if !sec.is_filter_section() {
            continue;
        }
        let Some(fmt) = sec.get_value_ref("match_format").map(|s| s.trim().to_ascii_uppercase()) else {
            continue;
        };
        let Some(dh) = sec.get_value_ref("match_dhash").map(|s| s.trim().to_ascii_lowercase()) else {
            continue;
        };
        let Some(existing_raw) = sec.get_value_ref("match_confidence").map(|s| s.trim().to_string()) else {
            continue;
        };
        let Ok(parsed) = existing_raw.parse::<f64>() else {
            continue;
        };
        let current_bps = (parsed * 10000.0).round() as u16;
        let spec = (fmt.clone(), dh.clone());
        let owner = match index.resolve_by_dhash(&dh) {
            Some(o) if !o.is_shared => o,
            _ => continue,
        };
        let unfiltered_bps = index.effective_confidence_bps_for_spec(&fmt, &dh, &empty_exclusions);

        let excluded: HashSet<&str> = spec_to_bindings
            .get(&spec)
            .filter(|binds| !binds.is_empty())
            .and_then(|binds| {
                let binding_key: Vec<String> = binds.iter().cloned().collect();
                by_binding_set.get(&binding_key)
            })
            .filter(|group| group.len() >= 2)
            .map(|group| {
                group
                    .iter()
                    .filter(|h| h.as_str() != owner.canonical_hash.as_str())
                    .map(String::as_str)
                    .collect()
            })
            .unwrap_or_default();

        // Never strip or lower hand-written `match_confidence` values: only relax a filter when
        // its current value matches the exact auto-computed collision confidence AND a colliding
        // peer is co-bound to the identical resource set in `ini`.
        if excluded.is_empty() || unfiltered_bps != Some(current_bps) {
            continue;
        }

        let needed_bps = index.effective_confidence_bps_for_spec(&fmt, &dh, &excluded);

        match needed_bps {
            None => {
                if sec.remove_key("match_confidence") {
                    modified = true;
                }
            }
            Some(bps) if bps != current_bps => {
                let conf_str = format!("{:.2}", bps as f64 / 10000.0);
                let trimmed = conf_str.trim_end_matches('0').trim_end_matches('.');
                sec.set_key_value("match_confidence", trimmed, "");
                modified = true;
            }
            _ => {}
        }
    }

    modified
}

fn apply_conversion_plan(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    plan: ConversionPlan,
    filter_reg: FilterRegistry,
    options: DHashConvertOptions,
) -> bool {
    let mut modified = false;

    if !plan.rabbitfx_sections.is_empty() || !plan.pattern_b_sections.is_empty() {
        for (sec_idx, sec) in ini.sections.iter_mut().enumerate() {
            let rfx_plan = plan.rabbitfx_sections.get(&sec_idx);
            let pb_plan = plan.pattern_b_sections.get(&sec_idx);
            if rfx_plan.is_none() && pb_plan.is_none() {
                continue;
            }
            let mut drop_set: HashSet<usize> = HashSet::new();
            let mut replacements: HashMap<usize, Vec<String>> = HashMap::new();
            if let Some(p) = pb_plan {
                drop_set.extend(p.drop_lines.iter().copied());
                replacements.extend(p.line_replacements.iter().map(|(&idx, v)| (idx, v.clone())));
            }
            if let Some(p) = rfx_plan {
                drop_set.extend(p.drop_lines.iter().copied());
                // RabbitFX takes precedence over Pattern B when targeting the same source line.
                replacements.extend(p.line_replacements.iter().map(|(&idx, v)| (idx, v.clone())));
            }
            let (mut new_lines, mut sec_modified) =
                crate::domain::scope_tree::apply_section_patch(&sec.lines, &drop_set, &replacements);
            if dedup_same_branch_filter_bindings(&mut new_lines) {
                sec_modified = true;
            }
            if sec_modified {
                sec.lines = new_lines;
                modified = true;
            }
        }
    }

    let host_prefix = analysis.host_prefix.as_deref();
    for cid in plan.cids_needing_obj_detected {
        ini.for_each_component_in_prefix_mut(host_prefix, cid, |mut comp_view| {
            if analysis
                .owned_component_sections
                .contains(&comp_view.section.name.to_ascii_lowercase())
                && comp_view.ensure_object_detected_flag()
            {
                modified = true;
            }
        });
    }

    for cid in plan.cids_needing_active {
        ini.for_each_component_in_prefix_mut(host_prefix, cid, |mut comp_view| {
            if analysis
                .owned_component_sections
                .contains(&comp_view.section.name.to_ascii_lowercase())
                && comp_view.ensure_active_flag()
            {
                modified = true;
            }
        });
    }

    for (cid, items) in plan.per_component_queue {
        let blocks: Vec<crate::domain::control_flow::ControlFlowBlock> =
            items.into_iter().map(|item| item.block).collect();
        let target_names: Vec<String> = ini
            .sections
            .iter()
            .filter_map(|sec| {
                let (sec_pref, sec_cid) = crate::domain::cst::IniCstSection::parse_component_header(&sec.name)?;
                let pref_match = match (sec_pref, host_prefix) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => false,
                };
                (pref_match
                    && sec_cid == cid
                    && analysis
                        .owned_component_sections
                        .contains(&sec.name.to_ascii_lowercase()))
                .then(|| sec.name.clone())
            })
            .collect();
        for sec_name in target_names {
            if let Some(sec_idx) = ini.sections.iter().position(|s| s.name.eq_ignore_ascii_case(&sec_name)) {
                if crate::domain::dhash_lifecycle::inject_dhash_blocks_for_component(ini, sec_idx, &blocks) {
                    modified = true;
                }
            }
        }
    }

    if !plan.residual_updates.is_empty() {
        for (sec_idx, sec) in ini.sections.iter_mut().enumerate() {
            if sec.is_texture_override() {
                if let Some(residual) = plan.residual_updates.get(&sec_idx) {
                    sec.apply_control_flow(residual);
                    modified = true;
                }
            }
        }
    }

    if !plan.sections_to_remove.is_empty()
        && ini.retain_sections_by_index(|sec_idx, _| !plan.sections_to_remove.contains(&sec_idx))
    {
        modified = true;
    }

    if filter_reg.flush_into(ini) {
        modified = true;
    }

    if reconcile_co_bound_filter_confidences(ini, index) {
        modified = true;
    }

    let mut keep_slots = plan.keep_slots;
    let mut preserve_all_ps_t = plan.preserve_all_ps_t;
    if options.convert_pattern_b {
        let (trig_modified, removed_triggers) = state_trigger::upgrade_state_triggers(ini, index, analysis);
        if trig_modified {
            modified = true;
        }
        if removed_triggers {
            let (recomputed_keep, recomputed_all) =
                recompute_legacy_check_slot_requirements(ini, config, index, analysis);
            keep_slots = recomputed_keep;
            preserve_all_ps_t = recomputed_all;
        }
    }

    if crate::domain::dhash_lifecycle::sync_lifecycle_commands_for_owned_prefix(
        ini,
        host_prefix,
        &analysis.all_components,
        &keep_slots,
        preserve_all_ps_t || !options.prune_legacy_check_slots,
        None,
        None,
        Some(&analysis.owned_component_sections),
    ) {
        modified = true;
    }

    modified
}

#[cfg(test)]
mod dedup_tests {
    use super::dedup_same_branch_filter_bindings;

    #[test]
    fn dedup_drops_shadowed_same_branch_filter_and_keeps_distinct_branches_or_draws() {
        let mut lines: Vec<String> = vec![
            "run = CommandListTriggerResourceOverrides",
            "ps-t[FilterTexture1] = ref ResourceTexture1",
            "ps-t[FilterTexture0] = ref ResourceTexture0",
            "run = CommandListOverrideSharedResources",
            "ps-t[FilterTexture0] = ref ResourceTexture0",
            "drawindexed = 100, 0, 0",
            "ps-t[FilterTexture0] = ref ResourceTexture0Alt",
            "if $toggle == 1",
            "    ps-t[FilterTexture2] = ref ResourceA",
            "else",
            "    ps-t[FilterTexture2] = ref ResourceB",
            "endif",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        assert!(dedup_same_branch_filter_bindings(&mut lines));
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.trim().starts_with("ps-t[FilterTexture0]"))
                .count(),
            2,
            "should keep one binding before drawindexed and one after drawindexed: {:?}",
            lines
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.trim().starts_with("ps-t[FilterTexture2]"))
                .count(),
            2,
            "must preserve mutually exclusive branches"
        );
        assert!(!dedup_same_branch_filter_bindings(&mut lines));
    }

    #[test]
    fn reconcile_drops_cobound_dist1_confidence_and_keeps_distinct_resource_confidence() {
        use super::reconcile_co_bound_filter_confidences;
        use crate::config::{CharacterConfig, CharacterDHashIndex, DHashEntry, TextureMeta, TextureNode};
        use crate::domain::cst::IniCstDocument;
        use std::collections::HashMap;

        let mut cfg = CharacterConfig::default();
        // Same-slot state variants with dist=5 (> 4-bit UHD drift budget) -> auto confidence 0.95.
        cfg.textures.insert(
            "22932116".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "D".to_string(),
                    slot: Some(vec![3]),
                    ..Default::default()
                }),
                derive: HashMap::from([("Charged".to_string(), vec!["86c4b5fd".to_string()])]),
                dh: vec![DHashEntry::parse("75794dab59eca800:7s").unwrap()],
                ..Default::default()
            },
        );
        cfg.textures.insert(
            "86c4b5fd".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    slot: Some(vec![3]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("75794dab59eca81f:7s").unwrap()],
                ..Default::default()
            },
        );
        let idx = CharacterDHashIndex::build(&cfg, &HashMap::new());

        // Case 1: Co-bound to the same resource -> drop auto-inflated 0.95.
        let mut cobound = IniCstDocument::parse(
            "[TextureOverrideComponent3]\nhash = 8d8097bc\nps-t[FilterDiffuse] = ref ResourceDiffuse\nps-t[FilterDiffuse_2] = ref ResourceDiffuse\n\n[ResourceDiffuse]\nfilename = Textures/diffuse.dds\n\n[FilterDiffuse]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 75794dab59eca800\nmatch_confidence = 0.95\n\n[FilterDiffuse_2]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 75794dab59eca81f\nmatch_confidence = 0.95\n",
        );
        assert!(reconcile_co_bound_filter_confidences(&mut cobound, &idx));
        let out_cobound = cobound.to_string();
        assert!(!out_cobound.contains("match_confidence"), "{out_cobound}");
        assert!(!reconcile_co_bound_filter_confidences(&mut cobound, &idx));

        // Case 2: Bound to distinct resource files -> preserve 0.95.
        let mut distinct = IniCstDocument::parse(
            "[TextureOverrideComponent3]\nhash = 8d8097bc\nps-t[FilterDiffuse] = ref ResourceDiffuseA\nps-t[FilterDiffuse_2] = ref ResourceDiffuseB\n\n[ResourceDiffuseA]\nfilename = Textures/a.dds\n\n[ResourceDiffuseB]\nfilename = Textures/b.dds\n\n[FilterDiffuse]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 75794dab59eca800\nmatch_confidence = 0.95\n\n[FilterDiffuse_2]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 75794dab59eca81f\nmatch_confidence = 0.95\n",
        );
        assert!(!reconcile_co_bound_filter_confidences(&mut distinct, &idx));
        assert_eq!(distinct.to_string().matches("match_confidence = 0.95").count(), 2);

        // Case 3: Hand-written `match_confidence = 0.99` (does not match auto-computed 0.95) -> never touch.
        let mut handwritten = IniCstDocument::parse(
            "[TextureOverrideComponent3]\nhash = 8d8097bc\nps-t[FilterCustom] = ref ResourceDiffuse\n\n[ResourceDiffuse]\nfilename = Textures/diffuse.dds\n\n[FilterCustom]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 75794dab59eca800\nmatch_confidence = 0.99\n",
        );
        assert!(!reconcile_co_bound_filter_confidences(&mut handwritten, &idx));
        assert!(handwritten.to_string().contains("match_confidence = 0.99"));
    }
}

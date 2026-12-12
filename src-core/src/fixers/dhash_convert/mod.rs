mod analyze;
mod cross_file;
mod pattern_a;
mod pattern_b;
mod rabbitfx;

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

use analyze::{ModAnalysis, analyze_mod_document_with_context};
use pattern_a::{QueuedComponentBinding, materialize_pattern_a, stage_pattern_a};
use pattern_b::{
    PatternBSectionPlan, PatternBSiblingPropagation, materialize_pattern_b, parse_convertible_slot_line,
    stage_pattern_b,
};
use rabbitfx::{RabbitFxSectionPlan, materialize_rabbitfx, stage_rabbitfx};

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
        let file_path = ctx.file_path().to_path_buf();
        let mod_dir = file_path.parent().map(|p| p.to_path_buf());
        let modified = convert_document_with_context(
            &mut ctx.mod_ctx.ini,
            ctx.config,
            &index,
            &pending_slots,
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
    if index.is_empty() {
        return false;
    }
    // Stage 1: Analyze (read-only facts)
    let analysis = analyze_mod_document_with_context(ini, config, mod_dir, current_ini_path, assets, symbol_graph);
    if analysis.all_components.is_empty() {
        // Cross-file / multi-INI safety guard: never drop overrides when no host component exists.
        return false;
    }

    // Stage 2: Plan (pure decision table, zero CST mutations)
    let mut filter_reg = FilterRegistry::from_document(ini);
    let plan = build_conversion_plan(ini, config, index, &analysis, pending_slots, options, &mut filter_reg);

    // Stage 3: Apply (mechanical CST mutations & lifecycle invariants)
    apply_conversion_plan(ini, &analysis, plan, filter_reg, options)
}

struct ConversionPlan {
    rabbitfx_sections: HashMap<String, RabbitFxSectionPlan>,
    pattern_b_sections: HashMap<String, PatternBSectionPlan>,
    per_component_queue: HashMap<u32, Vec<QueuedComponentBinding>>,
    residual_updates: HashMap<String, ControlFlowBlock>,
    sections_to_remove: HashSet<String>,
    cids_needing_obj_detected: HashSet<u32>,
    cids_needing_active: HashSet<u32>,
    keep_slots: HashSet<u32>,
    preserve_all_ps_t: bool,
}

fn build_conversion_plan(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    options: DHashConvertOptions,
    filter_reg: &mut FilterRegistry,
) -> ConversionPlan {
    let staged_rfx = stage_rabbitfx(ini, index, analysis);
    let staged_b = if options.convert_pattern_b {
        Some(stage_pattern_b(
            ini,
            index,
            analysis,
            pending_slots,
            &staged_rfx.owned_slots,
            &staged_rfx.owned_slot_resources,
        ))
    } else {
        None
    };

    let mut prior_owned_slots = staged_rfx.owned_slots.clone();
    let mut prior_owned_filters = staged_rfx.owned_filters.clone();
    if let Some(ref b) = staged_b {
        prior_owned_slots.extend(b.owned_slots.iter().copied());
        prior_owned_filters.extend(b.owned_filters.iter().cloned());
    }

    let staged_a = stage_pattern_a(ini, config, index, analysis, &prior_owned_slots, &prior_owned_filters);

    // Pre-register every resource reference per `(format, dhash)` so hybrid Filter naming sees
    // cross-branch and cross-pattern sharing before materializing `[Filter*]` names.
    for sec in staged_rfx.by_section.values() {
        for line in &sec.lines {
            for item in &line.entries {
                filter_reg.record_resource_usage(&item.fmt_upper, &item.dh_low, &line.res_name);
            }
        }
    }
    if let Some(ref b) = staged_b {
        for sec in b.by_section.values() {
            for line in &sec.lines {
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

    let (rabbitfx_sections, mut per_component_queue) =
        materialize_rabbitfx(staged_rfx.by_section, staged_rfx.drop_set_textures_lines, filter_reg);
    let (mut pattern_b_sections, propagations) = match staged_b {
        Some(b) => (materialize_pattern_b(b.by_section, filter_reg), b.propagations),
        None => (HashMap::new(), Vec::new()),
    };
    let materialized_a =
        materialize_pattern_a(staged_a.overrides, &prior_owned_slots, &prior_owned_filters, filter_reg);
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
    rabbitfx_sections: &HashMap<String, RabbitFxSectionPlan>,
    pattern_a_owned_slot_resources: &HashSet<(u32, u32, String)>,
    pattern_b_sections: &mut HashMap<String, PatternBSectionPlan>,
) {
    if pattern_a_owned_slot_resources.is_empty() {
        return;
    }
    for sec in &ini.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        if !analysis.active_components.contains(&cid) {
            continue;
        }
        let sec_low = sec.name.to_ascii_lowercase();
        let rfx_plan = rabbitfx_sections.get(&sec_low);
        for (idx, line) in sec.lines.iter().enumerate() {
            if rfx_plan.is_some_and(|p| p.line_replacements.contains_key(&idx) || p.drop_lines.contains(&idx)) {
                continue;
            }
            if pattern_b_sections
                .get(&sec_low)
                .is_some_and(|p| p.line_replacements.contains_key(&idx) || p.drop_lines.contains(&idx))
            {
                continue;
            }
            let Some((slot_id, _, res_name, _)) = parse_convertible_slot_line(line) else {
                continue;
            };
            if pattern_a_owned_slot_resources.contains(&(cid, slot_id, res_name.to_ascii_lowercase())) {
                let pb_plan = pattern_b_sections
                    .entry(sec_low.clone())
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

fn apply_conversion_plan(
    ini: &mut IniCstDocument,
    analysis: &ModAnalysis,
    plan: ConversionPlan,
    filter_reg: FilterRegistry,
    options: DHashConvertOptions,
) -> bool {
    let mut modified = false;

    if !plan.rabbitfx_sections.is_empty() || !plan.pattern_b_sections.is_empty() {
        for sec in &mut ini.sections {
            let sec_low = sec.name.to_ascii_lowercase();
            let rfx_plan = plan.rabbitfx_sections.get(&sec_low);
            let pb_plan = plan.pattern_b_sections.get(&sec_low);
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
            let (new_lines, sec_modified) =
                crate::domain::scope_tree::apply_section_patch(&sec.lines, &drop_set, &replacements);
            if sec_modified {
                sec.lines = new_lines;
                modified = true;
            }
        }
    }

    for cid in plan.cids_needing_obj_detected {
        if let Some(mut comp_view) = ini.as_component_mut(cid) {
            if comp_view.ensure_object_detected_flag() {
                modified = true;
            }
        }
    }

    for cid in plan.cids_needing_active {
        if let Some(mut comp_view) = ini.as_component_mut(cid) {
            if comp_view.ensure_active_flag() {
                modified = true;
            }
        }
    }

    for (cid, items) in plan.per_component_queue {
        if let Some(mut comp_view) = ini.as_component_mut(cid) {
            let mut blocks_to_inject = Vec::new();
            let mut queued_blocks: HashSet<Vec<String>> = HashSet::new();
            for item in items {
                let normalized = item.block.normalized_trimmed_lines();
                if !normalized.is_empty()
                    && queued_blocks.insert(normalized)
                    && !comp_view.contains_normalized_block(&item.block)
                {
                    blocks_to_inject.push(item.block);
                }
            }
            if comp_view.inject_dhash_blocks(&blocks_to_inject) {
                modified = true;
            }
        }
    }

    if !plan.residual_updates.is_empty() {
        for sec in ini.iter_texture_overrides_mut() {
            if let Some(residual) = plan.residual_updates.get(&sec.name.to_ascii_lowercase()) {
                sec.apply_control_flow(residual);
                modified = true;
            }
        }
    }

    if !plan.sections_to_remove.is_empty() {
        let before = ini.sections.len();
        ini.sections
            .retain(|s| !plan.sections_to_remove.contains(&s.name.to_ascii_lowercase()));
        if ini.sections.len() != before {
            modified = true;
        }
    }

    if filter_reg.flush_into(ini) {
        modified = true;
    }

    if crate::domain::dhash_lifecycle::sync_lifecycle_commands_with_plan(
        ini,
        &analysis.all_components,
        &plan.keep_slots,
        plan.preserve_all_ps_t || !options.prune_legacy_check_slots,
        modified,
    ) {
        modified = true;
    }

    modified
}

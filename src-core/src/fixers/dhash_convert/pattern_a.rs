use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        control_flow::{ControlFlowBlock, Statement},
        cst::IniCstDocument,
        dhash_lifecycle::{OverridePlan, classify_override_section, transform_this_for_filter},
        filter_registry::FilterRegistry,
    },
};

use super::analyze::ModAnalysis;

pub(super) struct QueuedComponentBinding {
    pub(super) block: ControlFlowBlock,
}

pub(super) struct StagedPatternAEntry {
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) semantic_name: String,
}

pub(super) struct StagedPatternAOverride {
    pub(super) sec_idx: usize,
    pub(super) host_cids: Vec<u32>,
    pub(super) comp_slots: Option<HashMap<u32, Vec<u32>>>,
    pub(super) is_lod_override: bool,
    pub(super) match_priority: i32,
    pub(super) binding_cf: ControlFlowBlock,
    pub(super) resources: Vec<String>,
    pub(super) anchor_res: Option<String>,
    pub(super) name_hint: Option<String>,
    pub(super) entries: Vec<StagedPatternAEntry>,
}

pub(super) struct StagedPatternAPlan {
    pub(super) overrides: Vec<StagedPatternAOverride>,
    pub(super) pattern_a_owned_filters: HashSet<(u32, String, String)>,
    pub(super) residual_updates: HashMap<usize, ControlFlowBlock>,
    pub(super) sections_to_remove: HashSet<usize>,
    pub(super) cids_needing_obj_detected: HashSet<u32>,
    pub(super) cids_needing_active: HashSet<u32>,
    pub(super) keep_slots: HashSet<u32>,
    pub(super) preserve_all_ps_t: bool,
}

pub(super) fn collect_override_owned_dhashes(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
) -> HashMap<String, HashSet<String>> {
    let mut map = HashMap::new();
    for sec in ini.iter_texture_overrides() {
        if let Some(h) = sec.get_value_ref("hash") {
            if let Some(target) = index.resolve_by_hash(h) {
                let dset: HashSet<String> = target.dh.iter().map(|e| e.dhash.clone()).collect();
                map.insert(sec.name.to_ascii_lowercase(), dset);
            }
        }
    }
    map
}

pub(super) fn select_target_entries<'a>(
    target: &'a ResolvedDHashTarget,
    sec_low: &str,
    override_owned_dhashes: &HashMap<String, HashSet<String>>,
) -> Vec<&'a DHashEntry> {
    let base_dhashes: HashSet<String> = target.dh.iter().map(|e| e.dhash.clone()).collect();
    let claimed_by_other_overrides: HashSet<&str> = override_owned_dhashes
        .iter()
        .filter(|(k, _)| **k != sec_low)
        .flat_map(|(_, set)| set.iter().map(|s| s.as_str()))
        .collect();

    let mut entries_to_emit: Vec<&DHashEntry> = target.dh.iter().collect();
    for (_state_name, state_entries) in &target.state_variants {
        for se in state_entries {
            if !base_dhashes.contains(&se.dhash)
                && !claimed_by_other_overrides.contains(se.dhash.as_str())
                && !entries_to_emit
                    .iter()
                    .any(|e| e.dhash == se.dhash && e.format == se.format)
            {
                entries_to_emit.push(se);
            }
        }
    }
    entries_to_emit
}

fn is_suppressed_by_pattern_b(
    cid: u32,
    comp_slots: Option<&HashMap<u32, Vec<u32>>>,
    fmt_upper: &str,
    dh_low: &str,
    pattern_b_null_slots: &HashSet<(u32, u32)>,
    pattern_b_owned_filters: &HashSet<(u32, String, String)>,
) -> bool {
    let suppressed_by_null_slot = comp_slots
        .and_then(|m| m.get(&cid))
        .is_some_and(|slots| slots.iter().any(|s| pattern_b_null_slots.contains(&(cid, *s))));
    let suppressed_by_filter = pattern_b_owned_filters.contains(&(cid, fmt_upper.to_string(), dh_low.to_string()));
    suppressed_by_null_slot || suppressed_by_filter
}

fn is_deferred_by_slot_fix(
    comp_slots: Option<&HashMap<u32, Vec<u32>>>,
    host_cids: &[u32],
    legacy_slots: Option<&[u32]>,
    deferred_component_slots: &HashSet<(u32, u32)>,
) -> bool {
    if deferred_component_slots.is_empty() {
        return false;
    }
    host_cids.iter().any(|&cid| {
        comp_slots
            .and_then(|m| m.get(&cid))
            .map(|v| v.as_slice())
            .or(legacy_slots)
            .is_some_and(|slots| {
                slots
                    .iter()
                    .any(|slot| deferred_component_slots.contains(&(cid, *slot)))
            })
    })
}

fn preserve_deferred_override(
    comp_slots: Option<&HashMap<u32, Vec<u32>>>,
    host_cids: &[u32],
    legacy_slots: Option<&[u32]>,
    resources: &[String],
    keep_slots: &mut HashSet<u32>,
    preserve_all_ps_t: &mut bool,
    protected_resources: &mut HashSet<String>,
) {
    let mut found_slots = false;
    for &cid in host_cids {
        if let Some(slots) = comp_slots
            .and_then(|m| m.get(&cid))
            .map(|v| v.as_slice())
            .or(legacy_slots)
        {
            keep_slots.extend(slots.iter().copied());
            found_slots = true;
        }
    }
    if !found_slots {
        *preserve_all_ps_t = true;
    }
    for r in resources {
        protected_resources.insert(r.to_ascii_lowercase());
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_pattern_a(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    prior_null_unbind_slots: &HashSet<(u32, u32)>,
    prior_preserved_direct_slots: &HashSet<(u32, u32)>,
    deferred_component_slots: &HashSet<(u32, u32)>,
    prior_owned_filters: &HashSet<(u32, String, String)>,
    prior_converted_resources: &HashSet<String>,
) -> StagedPatternAPlan {
    let override_owned_dhashes = collect_override_owned_dhashes(ini, index);
    let mut overrides: Vec<StagedPatternAOverride> = Vec::new();
    let mut pattern_a_owned_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut residual_updates: HashMap<usize, ControlFlowBlock> = HashMap::new();
    let mut sections_to_remove: HashSet<usize> = HashSet::new();
    let mut cids_needing_obj_detected: HashSet<u32> = HashSet::new();
    let mut cids_needing_active: HashSet<u32> = HashSet::new();
    let mut converted_resources: HashSet<String> = analysis.existing_filter_bound_resources.clone();
    converted_resources.extend(prior_converted_resources.iter().cloned());
    let mut protected_resources: HashSet<String> = HashSet::new();
    let mut twin_candidates: Vec<(usize, Vec<String>)> = Vec::new();
    let mut keep_slots: HashSet<u32> = HashSet::new();
    let mut preserve_all_ps_t = analysis.has_companion_texture_ini;

    let mut deferred_missing_nulls: Vec<(usize, crate::domain::cst::IniCstSection, Box<OverridePlan<'_>>)> = Vec::new();
    let mut deferred_missing_prunes: Vec<(usize, Vec<u32>, bool, bool)> = Vec::new();

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if !sec.is_texture_override() || !analysis.override_matches_host_prefix(sec) {
            continue;
        }
        let sec_low = sec.name.to_ascii_lowercase();
        match classify_override_section(
            sec,
            config,
            index,
            &analysis.all_components,
            &analysis.active_components,
            &analysis.resources.missing_resources,
            &analysis.resources.missing_file_resources,
            &analysis.resources.empty_stub_resources,
        ) {
            OverridePlan::IgnoreNonPsSlot => {}
            OverridePlan::IgnoreSharedOrMissing { resources } => {
                for r in resources {
                    protected_resources.insert(r.to_ascii_lowercase());
                }
            }
            OverridePlan::RemoveDeadMissingFile {
                host_cids,
                removed_obj_detected,
                removed_active,
                null_fallback,
            } => {
                if let Some(fallback) = null_fallback {
                    if let OverridePlan::ConvertPatternA {
                        target,
                        host_cids: ref fb_cids,
                        ref legacy_slots,
                        ref resources,
                        ..
                    } = *fallback
                    {
                        let comp_slots = analysis.texture_slots_by_hash.get(&target.canonical_hash);
                        if is_deferred_by_slot_fix(
                            comp_slots,
                            fb_cids,
                            legacy_slots.as_deref(),
                            deferred_component_slots,
                        ) {
                            preserve_deferred_override(
                                comp_slots,
                                fb_cids,
                                legacy_slots.as_deref(),
                                resources,
                                &mut keep_slots,
                                &mut preserve_all_ps_t,
                                &mut protected_resources,
                            );
                            continue;
                        }
                    }
                    deferred_missing_nulls.push((sec_idx, sec.clone(), fallback));
                }
                deferred_missing_prunes.push((sec_idx, host_cids, removed_obj_detected, removed_active));
            }
            OverridePlan::RemoveDeadEmptyComponent => {
                sections_to_remove.insert(sec_idx);
            }
            OverridePlan::KeepLegacy {
                slots,
                resources,
                is_pure_this,
            } => {
                match (&slots, is_pure_this) {
                    (Some(s), _) => keep_slots.extend(s.iter().copied()),
                    (None, false) => preserve_all_ps_t = true,
                    (None, true) => {
                        // Candidate twin overrides that end up surviving conversion still require
                        // `CheckTextureOverride = ps-t*` so legacy `this = ...` bindings fire.
                    }
                }
                // Only unlisted pure-`this` overrides without known config slots can be pruned as twins;
                // every other kept section protects its referenced resources.
                if slots.is_none() && is_pure_this && !resources.is_empty() && sec.get_value_ref("hash").is_some() {
                    twin_candidates.push((sec_idx, resources));
                } else {
                    if slots.is_none() {
                        preserve_all_ps_t = true;
                    }
                    for r in resources {
                        protected_resources.insert(r.to_ascii_lowercase());
                    }
                }
            }
            OverridePlan::RemoveConvertedStub {
                host_cids,
                removed_obj_detected,
                removed_active,
            } => {
                if removed_obj_detected {
                    cids_needing_obj_detected.extend(host_cids.iter().copied());
                }
                if removed_active {
                    cids_needing_active.extend(host_cids);
                }
                sections_to_remove.insert(sec_idx);
            }
            OverridePlan::ConvertPatternA {
                target,
                host_cids,
                legacy_slots,
                binding_cf,
                residual_cf,
                resources,
                removed_obj_detected,
                removed_active,
            } => {
                let comp_slots = analysis.texture_slots_by_hash.get(&target.canonical_hash);
                if is_deferred_by_slot_fix(
                    comp_slots,
                    &host_cids,
                    legacy_slots.as_deref(),
                    deferred_component_slots,
                ) {
                    preserve_deferred_override(
                        comp_slots,
                        &host_cids,
                        legacy_slots.as_deref(),
                        &resources,
                        &mut keep_slots,
                        &mut preserve_all_ps_t,
                        &mut protected_resources,
                    );
                    continue;
                }
                stage_converted_override(
                    sec,
                    sec_idx,
                    &sec_low,
                    config,
                    analysis,
                    &override_owned_dhashes,
                    prior_null_unbind_slots,
                    prior_owned_filters,
                    target,
                    host_cids,
                    legacy_slots,
                    binding_cf,
                    residual_cf,
                    resources,
                    removed_obj_detected,
                    removed_active,
                    &mut converted_resources,
                    &mut cids_needing_obj_detected,
                    &mut cids_needing_active,
                    &mut keep_slots,
                    &mut preserve_all_ps_t,
                    &mut residual_updates,
                    &mut sections_to_remove,
                    &mut pattern_a_owned_filters,
                    &mut overrides,
                );
            }
        }
    }

    let has_active_filters = !overrides.is_empty()
        || !prior_owned_filters.is_empty()
        || !analysis.existing_component_filters.is_empty()
        || !prior_converted_resources.is_empty();

    if has_active_filters {
        let live_owned_filters: HashSet<(u32, String, String)> =
            prior_owned_filters.union(&pattern_a_owned_filters).cloned().collect();
        for (sec_idx, sec, fallback) in deferred_missing_nulls {
            let sec_low = sec.name.to_ascii_lowercase();
            if let OverridePlan::ConvertPatternA {
                target,
                host_cids,
                legacy_slots,
                binding_cf,
                residual_cf,
                resources,
                removed_obj_detected,
                removed_active,
            } = *fallback
            {
                // Skip emitting a Pattern A `null` filter on components where a live Pattern A/B
                // binding already owns that slot or filter; otherwise the unconditional `null`
                // filter wipes out or suppresses the live texture binding.
                let comp_slots = analysis.texture_slots_by_hash.get(&target.canonical_hash);
                let target_filter_keys: Vec<(String, String)> =
                    select_target_entries(target, &sec_low, &override_owned_dhashes)
                        .into_iter()
                        .map(|e| {
                            (
                                expand_dxgi_format_code(&e.format).trim().to_ascii_uppercase(),
                                e.dhash.trim().to_ascii_lowercase(),
                            )
                        })
                        .collect();
                let filtered_host_cids: Vec<u32> = host_cids
                    .iter()
                    .copied()
                    .filter(|&cid| {
                        let slots = comp_slots
                            .and_then(|m| m.get(&cid))
                            .map(|v| v.as_slice())
                            .or(legacy_slots.as_deref());
                        let preserved_by_direct = slots.is_some_and(|s| {
                            s.iter()
                                .any(|slot| prior_preserved_direct_slots.contains(&(cid, *slot)))
                        });
                        let owned_by_live_filter = !target_filter_keys.is_empty()
                            && target_filter_keys
                                .iter()
                                .all(|(fmt, dh)| live_owned_filters.contains(&(cid, fmt.clone(), dh.clone())));
                        !preserved_by_direct && !owned_by_live_filter
                    })
                    .collect();
                if filtered_host_cids.is_empty() {
                    if removed_obj_detected {
                        cids_needing_obj_detected.extend(host_cids.iter().copied());
                    }
                    if removed_active {
                        cids_needing_active.extend(host_cids);
                    }
                    sections_to_remove.insert(sec_idx);
                    continue;
                }
                stage_converted_override(
                    &sec,
                    sec_idx,
                    &sec_low,
                    config,
                    analysis,
                    &override_owned_dhashes,
                    prior_null_unbind_slots,
                    &live_owned_filters,
                    target,
                    filtered_host_cids,
                    legacy_slots,
                    binding_cf,
                    residual_cf,
                    resources,
                    removed_obj_detected,
                    removed_active,
                    &mut converted_resources,
                    &mut cids_needing_obj_detected,
                    &mut cids_needing_active,
                    &mut keep_slots,
                    &mut preserve_all_ps_t,
                    &mut residual_updates,
                    &mut sections_to_remove,
                    &mut pattern_a_owned_filters,
                    &mut overrides,
                );
            }
        }
    } else {
        for (sec_idx, host_cids, removed_obj_detected, removed_active) in deferred_missing_prunes {
            if removed_obj_detected {
                cids_needing_obj_detected.extend(host_cids.iter().copied());
            }
            if removed_active {
                cids_needing_active.extend(host_cids);
            }
            sections_to_remove.insert(sec_idx);
        }
    }

    // Drop stale `_LOD*` clones or unlisted hash-variant twins whose resources already converted.
    for (sec_idx, resources) in twin_candidates {
        if resources.iter().all(|r| {
            let rl = r.to_ascii_lowercase();
            converted_resources.contains(&rl) && !protected_resources.contains(&rl)
        }) {
            sections_to_remove.insert(sec_idx);
        } else if resources
            .iter()
            .any(|r| analysis.existing_sections.contains_key(&r.to_ascii_lowercase()))
        {
            preserve_all_ps_t = true;
        }
    }

    StagedPatternAPlan {
        overrides,
        pattern_a_owned_filters,
        residual_updates,
        sections_to_remove,
        cids_needing_obj_detected,
        cids_needing_active,
        keep_slots,
        preserve_all_ps_t,
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_converted_override(
    sec: &crate::domain::cst::IniCstSection,
    sec_idx: usize,
    sec_low: &str,
    config: &CharacterConfig,
    analysis: &ModAnalysis,
    override_owned_dhashes: &HashMap<String, HashSet<String>>,
    prior_null_unbind_slots: &HashSet<(u32, u32)>,
    prior_owned_filters: &HashSet<(u32, String, String)>,
    target: &ResolvedDHashTarget,
    host_cids: Vec<u32>,
    legacy_slots: Option<Vec<u32>>,
    binding_cf: ControlFlowBlock,
    residual_cf: ControlFlowBlock,
    resources: Vec<String>,
    removed_obj_detected: bool,
    removed_active: bool,
    converted_resources: &mut HashSet<String>,
    cids_needing_obj_detected: &mut HashSet<u32>,
    cids_needing_active: &mut HashSet<u32>,
    keep_slots: &mut HashSet<u32>,
    preserve_all_ps_t: &mut bool,
    residual_updates: &mut HashMap<usize, ControlFlowBlock>,
    sections_to_remove: &mut HashSet<usize>,
    pattern_a_owned_filters: &mut HashSet<(u32, String, String)>,
    overrides: &mut Vec<StagedPatternAOverride>,
) {
    for r in &resources {
        converted_resources.insert(r.to_ascii_lowercase());
    }
    if removed_obj_detected {
        cids_needing_obj_detected.extend(host_cids.iter().copied());
    }
    if removed_active {
        cids_needing_active.extend(host_cids.iter().copied());
    }
    if residual_cf.has_non_metadata_statements() {
        match &legacy_slots {
            Some(s) => keep_slots.extend(s.iter().copied()),
            None => *preserve_all_ps_t = true,
        }
        residual_updates.insert(sec_idx, residual_cf);
    } else {
        sections_to_remove.insert(sec_idx);
    }

    let anchor_res = resources
        .iter()
        .find_map(|r| analysis.existing_sections.get(&r.to_ascii_lowercase()).cloned());
    let name_hint = anchor_res.clone().or_else(|| resources.first().cloned());
    let comp_slots = analysis.texture_slots_by_hash.get(&target.canonical_hash).cloned();

    let mut staged_entries = Vec::new();
    for entry in select_target_entries(target, sec_low, override_owned_dhashes) {
        let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
        let dh_low = entry.dhash.trim().to_ascii_lowercase();
        let mut any_active_cid = false;
        for &cid in &host_cids {
            if !is_suppressed_by_pattern_b(
                cid,
                comp_slots.as_ref(),
                &fmt_upper,
                &dh_low,
                prior_null_unbind_slots,
                prior_owned_filters,
            ) {
                any_active_cid = true;
                pattern_a_owned_filters.insert((cid, fmt_upper.clone(), dh_low.clone()));
            }
        }
        if any_active_cid {
            staged_entries.push(StagedPatternAEntry {
                entry: entry.clone(),
                fmt_upper,
                dh_low: dh_low.clone(),
                semantic_name: FilterRegistry::semantic_target_name(target, &dh_low),
            });
        }
    }

    let is_lod_override = sec.get_value_ref("hash").is_some_and(|h| {
        let hl = h.trim().to_ascii_lowercase();
        hl != target.canonical_hash
            && !target.state_variant_hashes.iter().any(|sh| sh == &hl)
            && !config
                .textures
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&target.canonical_hash))
                .is_some_and(|(_, node)| node.replace.iter().any(|r| r.trim().eq_ignore_ascii_case(&hl)))
    });

    if !staged_entries.is_empty() {
        overrides.push(StagedPatternAOverride {
            sec_idx,
            host_cids,
            comp_slots,
            is_lod_override,
            match_priority: sec.match_priority(),
            binding_cf,
            resources,
            anchor_res,
            name_hint,
            entries: staged_entries,
        });
    }
}

pub(super) struct MaterializedPatternA {
    pub(super) queue: HashMap<u32, Vec<QueuedComponentBinding>>,
    pub(super) owned_slot_resources: HashSet<(u32, u32, String)>,
}

fn collect_unconditional_this_resources(cf: &ControlFlowBlock) -> Vec<String> {
    cf.statements
        .iter()
        .filter_map(|stmt| match stmt {
            Statement::KeyValue { key, value, .. } if key.eq_ignore_ascii_case("this") => {
                let clean = value.trim().trim_matches('"');
                let res = clean.strip_prefix("ref ").unwrap_or(clean).trim();
                res.split_whitespace()
                    .next()
                    .filter(|tok| {
                        !tok.is_empty() && !tok.eq_ignore_ascii_case("null") && !tok.eq_ignore_ascii_case("none")
                    })
                    .map(|tok| tok.to_ascii_lowercase())
            }
            _ => None,
        })
        .collect()
}

pub(super) fn materialize_pattern_a(
    mut overrides: Vec<StagedPatternAOverride>,
    pattern_b_null_slots: &HashSet<(u32, u32)>,
    pattern_b_owned_filters: &HashSet<(u32, String, String)>,
    filter_reg: &mut FilterRegistry,
) -> MaterializedPatternA {
    // Emit canonical/primary overrides before LOD overrides, honoring higher match_priority and later section order.
    overrides.sort_by_key(|ov| {
        (
            ov.is_lod_override,
            std::cmp::Reverse(ov.match_priority),
            std::cmp::Reverse(ov.sec_idx),
        )
    });

    let mut per_component_queue: HashMap<u32, Vec<QueuedComponentBinding>> = HashMap::new();
    let mut owned_slot_resources: HashSet<(u32, u32, String)> = HashSet::new();
    let mut emitted_uncond_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut emitted_any_filters: HashSet<(u32, String, String)> = HashSet::new();

    for ov in overrides {
        let is_conditional = ov
            .binding_cf
            .statements
            .iter()
            .any(|s| matches!(s, Statement::IfBlock { .. }));
        let uncond_resources = collect_unconditional_this_resources(&ov.binding_cf);
        for se in ov.entries {
            let filter_name = filter_reg.ensure_filter_with_hint(
                &se.entry,
                ov.anchor_res.as_deref(),
                ov.name_hint.as_deref(),
                Some(&se.semantic_name),
            );
            let mut block = ov.binding_cf.clone();
            transform_this_for_filter(&mut block, &filter_name);

            for &cid in &ov.host_cids {
                // Pattern B (component-internal direct slot bindings) strictly takes precedence over Pattern A.
                if is_suppressed_by_pattern_b(
                    cid,
                    ov.comp_slots.as_ref(),
                    &se.fmt_upper,
                    &se.dh_low,
                    pattern_b_null_slots,
                    pattern_b_owned_filters,
                ) {
                    continue;
                }
                let filter_key = (cid, se.fmt_upper.clone(), se.dh_low.clone());
                if emitted_uncond_filters.contains(&filter_key)
                    || (ov.is_lod_override && emitted_any_filters.contains(&filter_key))
                {
                    continue;
                }
                emitted_any_filters.insert(filter_key.clone());
                if !is_conditional {
                    emitted_uncond_filters.insert(filter_key);
                }
                if !uncond_resources.is_empty() {
                    if let Some(slots) = ov.comp_slots.as_ref().and_then(|m| m.get(&cid)) {
                        for &slot_id in slots {
                            for res_low in &uncond_resources {
                                owned_slot_resources.insert((cid, slot_id, res_low.clone()));
                            }
                        }
                    }
                }
                per_component_queue
                    .entry(cid)
                    .or_default()
                    .push(QueuedComponentBinding { block: block.clone() });
            }
        }
    }

    MaterializedPatternA {
        queue: per_component_queue,
        owned_slot_resources,
    }
}

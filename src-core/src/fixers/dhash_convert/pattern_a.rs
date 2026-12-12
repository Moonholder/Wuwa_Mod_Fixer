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
    pub(super) host_cids: Vec<u32>,
    pub(super) comp_slots: Option<HashMap<u32, Vec<u32>>>,
    pub(super) binding_cf: ControlFlowBlock,
    pub(super) resources: Vec<String>,
    pub(super) anchor_res: Option<String>,
    pub(super) name_hint: Option<String>,
    pub(super) entries: Vec<StagedPatternAEntry>,
}

pub(super) struct StagedPatternAPlan {
    pub(super) overrides: Vec<StagedPatternAOverride>,
    pub(super) pattern_a_owned_filters: HashSet<(u32, String, String)>,
    pub(super) residual_updates: HashMap<String, ControlFlowBlock>,
    pub(super) sections_to_remove: HashSet<String>,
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
    pattern_b_owned_slots: &HashSet<(u32, u32)>,
    pattern_b_owned_filters: &HashSet<(u32, String, String)>,
) -> bool {
    let suppressed_by_slot = comp_slots
        .and_then(|m| m.get(&cid))
        .is_some_and(|slots| slots.iter().any(|s| pattern_b_owned_slots.contains(&(cid, *s))));
    let suppressed_by_filter = pattern_b_owned_filters.contains(&(cid, fmt_upper.to_string(), dh_low.to_string()));
    suppressed_by_slot || suppressed_by_filter
}

pub(super) fn stage_pattern_a(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    prior_owned_slots: &HashSet<(u32, u32)>,
    prior_owned_filters: &HashSet<(u32, String, String)>,
) -> StagedPatternAPlan {
    let override_owned_dhashes = collect_override_owned_dhashes(ini, index);
    let mut overrides: Vec<StagedPatternAOverride> = Vec::new();
    let mut pattern_a_owned_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut residual_updates: HashMap<String, ControlFlowBlock> = HashMap::new();
    let mut sections_to_remove: HashSet<String> = HashSet::new();
    let mut cids_needing_obj_detected: HashSet<u32> = HashSet::new();
    let mut cids_needing_active: HashSet<u32> = HashSet::new();
    let mut converted_resources: HashSet<String> = analysis.existing_filter_bound_resources.clone();
    let mut protected_resources: HashSet<String> = HashSet::new();
    let mut twin_candidates: Vec<(String, Vec<String>)> = Vec::new();
    let mut keep_slots: HashSet<u32> = HashSet::new();
    let mut preserve_all_ps_t = analysis.has_companion_texture_ini;

    for sec in ini.iter_texture_overrides() {
        let sec_low = sec.name.to_ascii_lowercase();
        match classify_override_section(
            sec,
            config,
            index,
            &analysis.all_components,
            &analysis.active_components,
            &analysis.resources.missing_resources,
            &analysis.resources.missing_file_resources,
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
            } => {
                if removed_obj_detected {
                    cids_needing_obj_detected.extend(host_cids.iter().copied());
                }
                if removed_active {
                    cids_needing_active.extend(host_cids);
                }
                sections_to_remove.insert(sec_low);
            }
            OverridePlan::RemoveDeadEmptyComponent => {
                sections_to_remove.insert(sec_low);
            }
            OverridePlan::KeepLegacy {
                slots,
                resources,
                is_pure_this,
            } => {
                match (&slots, is_pure_this) {
                    (Some(s), _) => keep_slots.extend(s.iter().copied()),
                    (None, false) => preserve_all_ps_t = true,
                    (None, true) => {}
                }
                // Only unlisted pure-`this` overrides without known config slots can be pruned as twins;
                // every other kept section protects its referenced resources.
                if slots.is_none() && is_pure_this && !resources.is_empty() && sec.get_value_ref("hash").is_some() {
                    twin_candidates.push((sec_low, resources));
                } else {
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
                sections_to_remove.insert(sec_low);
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
                        None => preserve_all_ps_t = true,
                    }
                    residual_updates.insert(sec_low.clone(), residual_cf);
                } else {
                    sections_to_remove.insert(sec_low.clone());
                }

                let anchor_res = resources
                    .iter()
                    .find_map(|r| analysis.existing_sections.get(&r.to_ascii_lowercase()).cloned());
                let name_hint = anchor_res.clone().or_else(|| resources.first().cloned());
                let comp_slots = analysis.texture_slots_by_hash.get(&target.canonical_hash).cloned();

                let mut staged_entries = Vec::new();
                for entry in select_target_entries(target, &sec_low, &override_owned_dhashes) {
                    let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                    let dh_low = entry.dhash.trim().to_ascii_lowercase();
                    let mut any_active_cid = false;
                    for &cid in &host_cids {
                        if !is_suppressed_by_pattern_b(
                            cid,
                            comp_slots.as_ref(),
                            &fmt_upper,
                            &dh_low,
                            prior_owned_slots,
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

                if !staged_entries.is_empty() {
                    overrides.push(StagedPatternAOverride {
                        host_cids,
                        comp_slots,
                        binding_cf,
                        resources,
                        anchor_res,
                        name_hint,
                        entries: staged_entries,
                    });
                }
            }
        }
    }

    // Drop stale `_LOD*` clones or unlisted hash-variant twins whose resources already converted.
    for (sec_low, resources) in twin_candidates {
        if resources.iter().all(|r| {
            let rl = r.to_ascii_lowercase();
            converted_resources.contains(&rl) && !protected_resources.contains(&rl)
        }) {
            sections_to_remove.insert(sec_low);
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
    overrides: Vec<StagedPatternAOverride>,
    pattern_b_owned_slots: &HashSet<(u32, u32)>,
    pattern_b_owned_filters: &HashSet<(u32, String, String)>,
    filter_reg: &mut FilterRegistry,
) -> MaterializedPatternA {
    let mut per_component_queue: HashMap<u32, Vec<QueuedComponentBinding>> = HashMap::new();
    let mut owned_slot_resources: HashSet<(u32, u32, String)> = HashSet::new();

    for ov in overrides {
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
                    pattern_b_owned_slots,
                    pattern_b_owned_filters,
                ) {
                    continue;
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

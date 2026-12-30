mod candidates;
mod syntax;

use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, expand_dxgi_format_code},
    domain::{cst::IniCstDocument, filter_registry::FilterRegistry, scope_tree::ScopeTree},
    infra::ini_syntax::parse_line_ref,
};

use super::{
    analyze::ModAnalysis,
    native_format_guard::{
        NativeFormatGuardBlock, collect_format_capture_vars, collect_resource_filenames,
        find_native_format_guard_blocks,
    },
};

use candidates::{
    are_distinct_state_peers, collect_valid_pattern_a_target_resources, expand_embedded_hash_state_peers,
    filter_pattern_a_claimed_peers, intersect_enclosing_slot_formats, narrow_by_guard_formats,
    resolve_embedded_hash_target,
};
pub(super) use candidates::{
    collapse_state_variant_candidates, dxgi_compression_family, is_incompatible_float_hint, is_incompatible_srgb_hint,
    is_resource_compatible_with_r8, select_form_b_candidates, select_form_b_entry_matches,
};
use syntax::{
    SectionGuardContext, guard_block_has_cross_branch_filter_conflict, has_later_direct_slot_binding,
    has_reachable_draw_before, index_guard_blocks_by_line, is_before_mod_enabled_guard,
    is_in_local_slot_save_restore_bracket, is_slot_nulled_before, is_slot_restoring_line,
    parse_direct_ps_slot_unbind_parts,
};
pub(super) use syntax::{
    collect_existing_filter_bindings, has_same_branch_emitted_filter, parse_convertible_slot_line,
};

pub(super) struct PatternBSectionPlan {
    pub(super) line_replacements: HashMap<usize, Vec<String>>,
    pub(super) drop_lines: HashSet<usize>,
}

pub(super) struct PatternBSiblingPropagation {
    pub(super) canonical_hash: String,
    pub(super) target_cids: Vec<u32>,
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) res_name: String,
    pub(super) anchor_section: Option<String>,
    pub(super) semantic_name: String,
}

pub(super) struct StagedPatternBEntry {
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) semantic_name: String,
}

pub(super) struct StagedPatternBLine {
    pub(super) line_idx: usize,
    pub(super) drop_prev_wmf: bool,
    pub(super) guard_block_idx: Option<usize>,
    pub(super) is_null_unbind: bool,
    pub(super) indent: String,
    pub(super) res_name: String,
    pub(super) comment_suffix: String,
    pub(super) anchor_section: Option<String>,
    pub(super) entries: Vec<StagedPatternBEntry>,
}

pub(super) struct StagedPatternBSection {
    pub(super) sec_lines: Vec<String>,
    pub(super) lines: Vec<StagedPatternBLine>,
    pub(super) drop_lines: HashSet<usize>,
    pub(super) guard_blocks: Vec<NativeFormatGuardBlock>,
}

pub(super) struct StagedPatternBPlan {
    pub(super) by_section: HashMap<usize, StagedPatternBSection>,
    pub(super) owned_filters: HashSet<(u32, String, String)>,
    pub(super) owned_slots: HashSet<(u32, u32)>,
    pub(super) null_unbind_slots: HashSet<(u32, u32)>,
    pub(super) preserved_direct_slots: HashSet<(u32, u32)>,
    pub(super) propagations: Vec<PatternBSiblingPropagation>,
}

struct SlotResolveCtx<'a> {
    index: &'a CharacterDHashIndex,
    analysis: &'a ModAnalysis,
    pattern_a_target_resources: &'a HashMap<String, HashSet<String>>,
    state_ctx: &'a super::state_trigger::StateTriggerContext,
}

impl<'a> SlotResolveCtx<'a> {
    fn resolve_slot(
        &self,
        cid: u32,
        query_slot: u32,
        enclosing_scopes: &[&super::native_format_guard::GuardScope],
        res_low: &str,
        prefer_exact_when_all_claimed: bool,
        branch_info: Option<&super::state_trigger::BranchLineInfo<'_>>,
    ) -> (Vec<&'a crate::config::ResolvedDHashTarget>, bool) {
        let fmt_hint = self.analysis.resources.format_hints.get(res_low).copied();
        let srgb_hint = self.analysis.resources.srgb_hints.get(res_low).copied();
        let raw = narrow_by_guard_formats(
            self.index.resolve_by_component_slot(cid, query_slot),
            enclosing_scopes,
            query_slot,
            cid,
            self.index,
            fmt_hint,
            srgb_hint,
        );
        let (filtered_cands, narrowed_by_exact_match) = filter_pattern_a_claimed_peers(
            select_form_b_candidates(raw, fmt_hint, srgb_hint),
            cid,
            query_slot,
            res_low,
            self.analysis,
            self.pattern_a_target_resources,
            prefer_exact_when_all_claimed,
        );
        let mut cands = collapse_state_variant_candidates(filtered_cands);
        if let Some(info) = branch_info {
            cands = self.state_ctx.narrow_candidates_for_branch(cands, info);
        }
        (cands, narrowed_by_exact_match)
    }
}

pub(super) fn stage_pattern_b(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &super::rabbitfx::RabbitFxShadowIndex,
    format_dispatch_claimed_lines: &HashMap<usize, HashSet<usize>>,
) -> StagedPatternBPlan {
    let mut by_section: HashMap<usize, StagedPatternBSection> = HashMap::new();
    let mut owned_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut owned_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut null_unbind_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut preserved_direct_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut propagations: Vec<PatternBSiblingPropagation> = Vec::new();
    let claimed_override_dhashes: HashSet<String> = super::pattern_a::collect_override_owned_dhashes(ini, index)
        .into_values()
        .flatten()
        .collect();
    let (pattern_a_target_resources, unconditional_pattern_a_owners) =
        collect_valid_pattern_a_target_resources(ini, index, analysis);

    // Pass 1: collect non-R8 semantic bindings per resource across all components (both raw `ps-tN`
    // and already-converted `ps-t[Filter*]`) so pass 2 remains strictly idempotent and a resource
    // bound as Lightmap/Normalmap/Diffuse elsewhere cannot simultaneously map to an R8_UNORM Materialmap.
    let filter_formats: HashMap<String, String> = ini
        .iter_filters()
        .filter_map(|sec| {
            sec.get_value_ref("match_format")
                .map(|fmt| (sec.name.trim().to_ascii_lowercase(), fmt.trim().to_ascii_uppercase()))
        })
        .collect();
    let format_vars = collect_format_capture_vars(ini);
    let res_filenames = collect_resource_filenames(ini);
    let mut guard_blocks_by_sec: HashMap<usize, Vec<NativeFormatGuardBlock>> = HashMap::new();
    let mut guard_ctx_by_sec: HashMap<usize, SectionGuardContext> = HashMap::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let blocks = find_native_format_guard_blocks(&sec.lines, &format_vars);
        if !blocks.is_empty() {
            guard_blocks_by_sec.insert(sec_idx, blocks);
        }
        let ctx = SectionGuardContext::build(&sec.lines, cid, &format_vars, index, &res_filenames);
        guard_ctx_by_sec.insert(sec_idx, ctx);
    }

    let mut res_binds_non_r8: HashSet<String> = HashSet::new();
    let state_ctx = super::state_trigger::StateTriggerContext::analyze_for_pattern_b(ini, index, analysis);
    let resolve_ctx = SlotResolveCtx {
        index,
        analysis,
        pattern_a_target_resources: &pattern_a_target_resources,
        state_ctx: &state_ctx,
    };
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_name_low = sec.name.to_ascii_lowercase();
        let claimed_in_sec = format_dispatch_claimed_lines.get(&sec_idx);
        let guard_ctx = guard_ctx_by_sec.get(&sec_idx);
        let state_branches = state_ctx.resolve_binary_state_branches(&sec.lines);
        for (idx, line) in sec.lines.iter().enumerate() {
            if claimed_in_sec.is_some_and(|s| s.contains(&idx)) {
                continue;
            }
            if guard_ctx.is_some_and(|ctx| ctx.is_line_unsatisfiable(idx)) {
                continue;
            }
            if let (Some(k), Some(v), _) = parse_line_ref(line) {
                let key_low = k.trim().to_ascii_lowercase();
                if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                    if filter_formats
                        .get(filter_name.trim())
                        .is_some_and(|fmt| fmt != "R8_UNORM")
                    {
                        let clean = v.trim().trim_matches('"');
                        let rhs = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(clean, "ref ")
                            .map(str::trim)
                            .unwrap_or(clean);
                        if let Some(tok) = rhs.split_whitespace().next() {
                            let res_low = tok.to_ascii_lowercase();
                            if res_low.starts_with("resource") {
                                res_binds_non_r8.insert(res_low);
                            }
                        }
                    }
                    continue;
                }
            }

            let Some((slot_id, _, res_name, _)) = parse_convertible_slot_line(line) else {
                continue;
            };
            let slot_key = format!("ps-t{}", slot_id);
            if pending_slots.contains(&(sec_name_low.clone(), slot_key)) {
                continue;
            }
            let res_low = res_name.to_ascii_lowercase();
            if analysis.resources.missing_resources.contains(&res_low) {
                continue;
            }
            let enclosing_scopes = guard_ctx
                .map(|ctx| ctx.enclosing_scopes_for_line(idx))
                .unwrap_or_default();
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            let allowed_slot_formats = intersect_enclosing_slot_formats(&enclosing_scopes, slot_id);
            let branch_info = state_ctx.branch_info_for_line(&state_branches, idx);
            let candidates = if let Some(embedded) =
                resolve_embedded_hash_target(&res_name, &res_low, &res_filenames, index).filter(|t| {
                    select_form_b_entry_matches(&t.dh, fmt_hint, srgb_hint)
                        .iter()
                        .any(|entry| {
                            let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                            allowed_slot_formats
                                .as_ref()
                                .is_none_or(|allowed| allowed.iter().any(|a| fmt_upper.eq_ignore_ascii_case(a)))
                                && !is_incompatible_float_hint(fmt_hint, &fmt_upper)
                        })
                }) {
                let mut expanded = expand_embedded_hash_state_peers(embedded, cid, slot_id, index);
                if let Some(ref info) = branch_info {
                    expanded = state_ctx.narrow_candidates_for_branch(expanded, info);
                }
                expanded
            } else {
                resolve_ctx
                    .resolve_slot(cid, slot_id, &enclosing_scopes, &res_low, true, branch_info.as_ref())
                    .0
            };
            for target in &candidates {
                for entry in select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint) {
                    let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                    if is_incompatible_float_hint(fmt_hint, &fmt_upper) {
                        continue;
                    }
                    if fmt_upper != "R8_UNORM" {
                        res_binds_non_r8.insert(res_low.clone());
                    }
                }
            }
        }
    }

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_name_low = sec.name.to_ascii_lowercase();
        let claimed_in_sec = format_dispatch_claimed_lines.get(&sec_idx);
        let scope = ScopeTree::parse(&sec.lines);
        let guard_blocks = guard_blocks_by_sec.remove(&sec_idx).unwrap_or_default();
        let line_to_block = index_guard_blocks_by_line(&guard_blocks);
        let guard_ctx = guard_ctx_by_sec.get(&sec_idx);
        let state_branches = state_ctx.resolve_binary_state_branches(&sec.lines);
        let is_direct_component = sec.component_id().is_some();
        let mut staged_lines: Vec<StagedPatternBLine> = Vec::new();
        let mut drop_lines: HashSet<usize> = HashSet::new();
        let mut prior_nulls: Vec<(usize, u32)> = Vec::new();
        let mut restore_indices: Vec<usize> = Vec::new();

        for (idx, line) in sec.lines.iter().enumerate() {
            if is_slot_restoring_line(line) {
                restore_indices.push(idx);
            }
            if claimed_in_sec.is_some_and(|s| s.contains(&idx)) {
                continue;
            }
            if guard_ctx.is_some_and(|ctx| ctx.is_line_unsatisfiable(idx)) {
                continue;
            }
            if let Some((null_slot, indent, comment)) = parse_direct_ps_slot_unbind_parts(line) {
                let is_post_draw_in_component =
                    is_direct_component && has_reachable_draw_before(&sec.lines, &scope, idx);
                prior_nulls.push((idx, null_slot));
                if scope.is_unconditional_at(idx) && !is_post_draw_in_component {
                    owned_slots.insert((cid, null_slot));
                    null_unbind_slots.insert((cid, null_slot));
                }
                let slot_key = format!("ps-t{}", null_slot);
                let in_guard = line_to_block.contains_key(&idx)
                    || guard_ctx.is_some_and(|ctx| !ctx.enclosing_scopes_for_line(idx).is_empty());
                if !pending_slots.contains(&(sec_name_low.clone(), slot_key))
                    && !in_guard
                    && !has_later_direct_slot_binding(&sec.lines, idx, null_slot)
                    && !(is_direct_component && is_before_mod_enabled_guard(&sec.lines, idx))
                {
                    let raw: Vec<_> = index
                        .resolve_by_component_slot(cid, null_slot)
                        .into_iter()
                        .filter(|t| !t.no_dhash && !t.dh.is_empty())
                        .collect();
                    let mut cands = collapse_state_variant_candidates(raw);
                    if let Some(info) = state_ctx.branch_info_for_line(&state_branches, idx) {
                        cands = state_ctx.narrow_candidates_for_branch(cands, &info);
                    }
                    if cands.len() == 1 {
                        let target = cands[0];
                        let mut staged_entries = Vec::new();
                        let mut seen_entry_keys: HashSet<(String, String)> = HashSet::new();
                        let base_dhashes: HashSet<&str> = target.dh.iter().map(|e| e.dhash.as_str()).collect();
                        let mut all_entries: Vec<DHashEntry> = target.dh.clone();
                        for (_state_name, state_entries) in &target.state_variants {
                            for se in state_entries {
                                if !base_dhashes.contains(se.dhash.as_str())
                                    && !claimed_override_dhashes.contains(&se.dhash)
                                {
                                    all_entries.push(se.clone());
                                }
                            }
                        }
                        for entry in all_entries {
                            let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                            let dh_low = entry.dhash.trim().to_ascii_lowercase();
                            if !seen_entry_keys.insert((fmt_upper.clone(), dh_low.clone())) {
                                continue;
                            }
                            let semantic_name = FilterRegistry::semantic_target_name(target, &dh_low);
                            if !is_post_draw_in_component {
                                owned_filters.insert((cid, fmt_upper.clone(), dh_low.clone()));
                            }
                            staged_entries.push(StagedPatternBEntry {
                                entry,
                                fmt_upper,
                                dh_low,
                                semantic_name,
                            });
                        }
                        if !staged_entries.is_empty() {
                            let drop_prev_wmf = idx > 0
                                && sec.lines[idx - 1]
                                    .trim_start()
                                    .to_ascii_lowercase()
                                    .starts_with("; @wmf(");
                            let comment_suffix = comment.as_deref().map(|c| format!(" {}", c)).unwrap_or_default();
                            staged_lines.push(StagedPatternBLine {
                                line_idx: idx,
                                drop_prev_wmf,
                                guard_block_idx: None,
                                is_null_unbind: true,
                                indent,
                                res_name: "null".to_string(),
                                comment_suffix,
                                anchor_section: None,
                                entries: staged_entries,
                            });
                        }
                    }
                }
                continue;
            }

            let Some((slot_id, indent, res_name, comment)) = parse_convertible_slot_line(line) else {
                continue;
            };
            let is_post_draw_in_component = is_direct_component && has_reachable_draw_before(&sec.lines, &scope, idx);
            let has_pattern_a_for_slot = index
                .resolve_by_component_slot(cid, slot_id)
                .iter()
                .any(|t| pattern_a_target_resources.contains_key(&t.canonical_hash));
            if (is_post_draw_in_component || has_pattern_a_for_slot)
                && is_in_local_slot_save_restore_bracket(&sec.lines, &scope, idx, slot_id)
            {
                // Local save/override/restore bracket (`ResourceSaved = ref ps-tN` ... `ps-tN = ResourceSaved`)
                // temporarily overrides an already-bound texture for a single sub-mesh draw. Keep it as a direct
                // slot override without claiming component-level Pattern A ownership.
                continue;
            }
            if is_slot_nulled_before(&scope, &prior_nulls, &restore_indices, idx, slot_id) {
                // `ps-t<slot_id>` was already cleared to `null` on a dominating path with no
                // intervening texture restore; a dHash filter can never match `null`, so keep
                // the direct slot binding intact.
                preserved_direct_slots.insert((cid, slot_id));
                continue;
            }

            let slot_key = format!("ps-t{}", slot_id);
            if pending_slots.contains(&(sec_name_low.clone(), slot_key)) {
                continue;
            }
            let res_low = res_name.to_ascii_lowercase();
            let is_unconditional = scope.is_unconditional_at(idx);
            if rabbitfx_shadow.shadows_slot(sec_idx, &sec.lines, &scope, idx, slot_id) {
                // RabbitFX TSR shadows non-exclusive ps-tN bindings in the same draw segment;
                // drop duplicates referencing the same resource while leaving mutually exclusive
                // sibling branches (e.g. state-specific `else` fallbacks) and later draw segments
                // free to convert via Pattern B.
                if rabbitfx_shadow.shadows_slot_resource(sec_idx, &sec.lines, &scope, idx, slot_id, &res_low) {
                    drop_lines.insert(idx);
                    if idx > 0
                        && sec.lines[idx - 1]
                            .trim_start()
                            .to_ascii_lowercase()
                            .starts_with("; @wmf(")
                    {
                        drop_lines.insert(idx - 1);
                    }
                }
                continue;
            }
            if analysis.resources.missing_resources.contains(&res_low) {
                // Preserve direct `ps-tN = ref <Missing>` so XXMI still unbinds the slot cleanly as `null`
                // instead of converting to `ps-t[Filter*] = ref <Missing>` which fails to clear the slot.
                preserved_direct_slots.insert((cid, slot_id));
                log::warn!(
                    "Skipping dhash conversion for `{}` in `[{}]`: referenced resource file is missing or unbacked ({})",
                    line.trim(),
                    sec.name,
                    res_name
                );
                continue;
            }

            let guard_block_idx = line_to_block
                .get(&idx)
                .copied()
                .filter(|&bi| !guard_blocks[bi].has_nested_if);
            let enclosing_scopes = guard_ctx
                .map(|ctx| ctx.enclosing_scopes_for_line(idx))
                .unwrap_or_default();
            let allowed_slot_formats = intersect_enclosing_slot_formats(&enclosing_scopes, slot_id);
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            let branch_info = state_ctx.branch_info_for_line(&state_branches, idx);
            let resolve_for_slot = |query_slot: u32| {
                resolve_ctx.resolve_slot(
                    cid,
                    query_slot,
                    &enclosing_scopes,
                    &res_low,
                    is_unconditional,
                    branch_info.as_ref(),
                )
            };
            let has_compatible_entry = |cands: &[&crate::config::ResolvedDHashTarget]| {
                cands.iter().any(|target| {
                    select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint)
                        .iter()
                        .any(|entry| {
                            let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                            if let Some(ref allowed) = allowed_slot_formats {
                                if !allowed.iter().any(|a| fmt_upper.eq_ignore_ascii_case(a)) {
                                    return false;
                                }
                            }
                            if is_incompatible_float_hint(fmt_hint, &fmt_upper)
                                || (!is_unconditional && is_incompatible_srgb_hint(fmt_hint, &fmt_upper))
                            {
                                return false;
                            }
                            fmt_upper != "R8_UNORM"
                                || is_resource_compatible_with_r8(&res_low, analysis, &res_binds_non_r8)
                        })
                })
            };

            let mut effective_slot_id = slot_id;
            let (mut candidates, mut narrowed_by_exact_match, expanded_from_embedded) = if let Some(embedded) =
                resolve_embedded_hash_target(&res_name, &res_low, &res_filenames, index)
                    .filter(|t| has_compatible_entry(&[*t]))
            {
                let mut expanded = expand_embedded_hash_state_peers(embedded, cid, slot_id, index);
                expanded.retain(|t| has_compatible_entry(&[*t]));
                if let Some(ref info) = branch_info {
                    expanded = state_ctx.narrow_candidates_for_branch(expanded, info);
                }
                let was_expanded = expanded.len() > 1;
                (expanded, false, was_expanded)
            } else {
                let (cands, narrowed) = resolve_for_slot(slot_id);
                (cands, narrowed, false)
            };
            let mut shared_across_branches = branch_info.as_ref().is_some_and(|info| {
                super::state_trigger::sibling_branch_has_resource(&sec.lines, info.sibling_range, &res_low)
            });
            // Recover from single-branch slot swaps (e.g. Lightmap placed on the Materialmap slot
            // in the opposite state branch) when the sibling branch binds the exact same resource
            // on a format-compatible slot.
            if !has_compatible_entry(&candidates) {
                if let Some(ref info) = branch_info {
                    for sib_slot in
                        super::state_trigger::find_sibling_resource_slots(&sec.lines, info.sibling_range, &res_low)
                    {
                        if sib_slot == slot_id {
                            continue;
                        }
                        // Do not remap onto `sib_slot` if the current branch keeps a raw `ps-t<sib_slot>`
                        // binding (e.g. a missing resource) that would immediately clobber the converted filter.
                        if super::state_trigger::range_has_direct_ps_slot_binding(&sec.lines, info.own_range, sib_slot)
                        {
                            continue;
                        }
                        let (sib_cands, sib_narrowed) = resolve_for_slot(sib_slot);
                        if has_compatible_entry(&sib_cands) {
                            effective_slot_id = sib_slot;
                            candidates = sib_cands;
                            narrowed_by_exact_match = sib_narrowed;
                            shared_across_branches = true;
                            break;
                        }
                    }
                }
            }

            // Deterministic boundary: inside custom conditional branches, multi-candidate `(cid, slot)`
            // bindings cannot be disambiguated without guessing branch-to-form semantics, so stay native
            // -- unless all candidates are distinct-state peers (e.g. `normal` + `ult`) for the same
            // semantic slot, where only the active game state's texture can match at runtime.
            let distinct_state_peers = expanded_from_embedded && are_distinct_state_peers(&candidates);
            if candidates.is_empty()
                || (!is_unconditional && !shared_across_branches && !distinct_state_peers && candidates.len() > 1)
            {
                preserved_direct_slots.insert((cid, effective_slot_id));
                continue;
            }
            // When a conditional single-branch line binds an unconditionally Pattern-A-owned
            // resource (either disambiguated via exact-match ownership against an unclaimed peer,
            // or inside a resolved state-trigger branch whose sibling omits it like VF3.6 with
            // `; ps-t13 = ResourceS`), defer to Pattern A so the resource stays active in every
            // branch and the shadowed line is pruned.
            if !is_unconditional
                && !shared_across_branches
                && (narrowed_by_exact_match || branch_info.is_some())
                && candidates.len() == 1
                && unconditional_pattern_a_owners.contains(&(candidates[0].canonical_hash.clone(), res_low.clone()))
            {
                continue;
            }

            let anchor_section = analysis.existing_sections.get(&res_low).cloned();
            let comment_suffix = comment.as_deref().map(|c| format!(" {}", c)).unwrap_or_default();
            let sibling_hashes: HashSet<&str> = if candidates.len() > 1 {
                candidates.iter().map(|t| t.canonical_hash.as_str()).collect()
            } else {
                HashSet::new()
            };

            let mut staged_entries = Vec::new();
            let mut seen_entry_keys: HashSet<(String, String)> = HashSet::new();
            let mut had_any_entry = false;
            for target in &candidates {
                let mut target_entries: Vec<(DHashEntry, bool)> = Vec::new();
                for entry in select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint) {
                    let adjusted_entry: DHashEntry = if candidates.len() > 1 {
                        if let Some(entry_idx) = target.dh.iter().position(|e| std::ptr::eq(e, entry)) {
                            let mut cloned = entry.clone();
                            cloned.confidence_bps =
                                index.effective_confidence_bps_excluding(target, entry_idx, &sibling_hashes);
                            cloned
                        } else {
                            entry.clone()
                        }
                    } else {
                        entry.clone()
                    };
                    target_entries.push((adjusted_entry, true));
                }

                let base_dhashes: HashSet<&str> = target.dh.iter().map(|e| e.dhash.as_str()).collect();
                for (_state_name, state_entries) in &target.state_variants {
                    for se in select_form_b_entry_matches(state_entries, fmt_hint, srgb_hint) {
                        if !base_dhashes.contains(se.dhash.as_str()) && !claimed_override_dhashes.contains(&se.dhash) {
                            target_entries.push((se.clone(), false));
                        }
                    }
                }

                for (adjusted_entry, _is_base) in target_entries {
                    let fmt_upper = expand_dxgi_format_code(&adjusted_entry.format)
                        .trim()
                        .to_ascii_uppercase();
                    if let Some(ref allowed) = allowed_slot_formats {
                        if !allowed.iter().any(|a| fmt_upper.eq_ignore_ascii_case(a)) {
                            continue;
                        }
                    }
                    if is_incompatible_float_hint(fmt_hint, &fmt_upper)
                        || (!is_unconditional && is_incompatible_srgb_hint(fmt_hint, &fmt_upper))
                    {
                        continue;
                    }
                    had_any_entry = true;
                    if fmt_upper == "R8_UNORM" && !is_resource_compatible_with_r8(&res_low, analysis, &res_binds_non_r8)
                    {
                        continue;
                    }
                    let dh_low = adjusted_entry.dhash.trim().to_ascii_lowercase();
                    if !seen_entry_keys.insert((fmt_upper.clone(), dh_low.clone())) {
                        continue;
                    }
                    let semantic_name = FilterRegistry::semantic_target_name(target, &dh_low);
                    if !is_post_draw_in_component {
                        owned_filters.insert((cid, fmt_upper.clone(), dh_low.clone()));
                    }
                    if is_direct_component
                        && !is_post_draw_in_component
                        && is_unconditional
                        && candidates.len() == 1
                        && !target.is_shared
                        && !target.no_dhash
                        && target.component_ids.len() > 1
                    {
                        propagations.push(PatternBSiblingPropagation {
                            canonical_hash: target.canonical_hash.clone(),
                            target_cids: target.component_ids.clone(),
                            entry: adjusted_entry.clone(),
                            fmt_upper: fmt_upper.clone(),
                            dh_low: dh_low.clone(),
                            res_name: res_name.clone(),
                            anchor_section: anchor_section.clone(),
                            semantic_name: semantic_name.clone(),
                        });
                    }
                    staged_entries.push(StagedPatternBEntry {
                        entry: adjusted_entry,
                        fmt_upper,
                        dh_low,
                        semantic_name,
                    });
                }
            }

            if staged_entries.is_empty() {
                preserved_direct_slots.insert((cid, effective_slot_id));
                if had_any_entry {
                    log::warn!(
                        "Skipping dhash conversion for `{}` in `[{}]`: resource `{}` is incompatible with candidate slot format",
                        line.trim(),
                        sec.name,
                        res_name
                    );
                }
            } else {
                // Claim Pattern A precedence only for pre-draw component-level bindings that convert
                // a target belonging to this component (never post-draw sub-mesh overrides).
                if !is_post_draw_in_component
                    && candidates.iter().any(|t| t.is_shared || t.component_ids.contains(&cid))
                {
                    owned_slots.insert((cid, effective_slot_id));
                }
                let drop_prev_wmf = idx > 0
                    && sec.lines[idx - 1]
                        .trim_start()
                        .to_ascii_lowercase()
                        .starts_with("; @wmf(");
                staged_lines.push(StagedPatternBLine {
                    line_idx: idx,
                    drop_prev_wmf,
                    guard_block_idx,
                    is_null_unbind: false,
                    indent,
                    res_name,
                    comment_suffix,
                    anchor_section,
                    entries: staged_entries,
                });
            }
        }

        let has_unwrappable_nested_guard = guard_blocks.iter().any(|b| {
            b.has_nested_if
                && b.branches.len() == 1
                && !b.branches[0].active_body_lines.is_empty()
                && b.branches[0]
                    .active_body_lines
                    .iter()
                    .all(|&li| parse_materialized_filter_key(&sec.lines[li]).is_some())
        });
        if !staged_lines.is_empty() || !drop_lines.is_empty() || has_unwrappable_nested_guard {
            by_section.insert(
                sec_idx,
                StagedPatternBSection {
                    sec_lines: sec.lines.clone(),
                    lines: staged_lines,
                    drop_lines,
                    guard_blocks,
                },
            );
        }
    }

    StagedPatternBPlan {
        by_section,
        owned_filters,
        owned_slots,
        null_unbind_slots,
        preserved_direct_slots,
        propagations,
    }
}

fn render_filter_assignment_lines_dedup(
    line: &StagedPatternBLine,
    indent: &str,
    filter_reg: &mut FilterRegistry,
    emitted_pairs: &mut HashSet<(String, String)>,
) -> Vec<String> {
    let res_low = line.res_name.to_ascii_lowercase();
    let mut rendered = Vec::new();
    for item in &line.entries {
        let name_hint = (!line.is_null_unbind).then_some(line.res_name.as_str());
        let filter_name = filter_reg.ensure_filter_with_hint(
            &item.entry,
            line.anchor_section.as_deref(),
            name_hint,
            Some(&item.semantic_name),
        );
        if emitted_pairs.insert((filter_name.to_ascii_lowercase(), res_low.clone())) {
            if line.is_null_unbind {
                rendered.push(format!("{}ps-t[{}] = null{}", indent, filter_name, line.comment_suffix));
            } else {
                rendered.push(format!(
                    "{}ps-t[{}] = ref {}{}",
                    indent, filter_name, line.res_name, line.comment_suffix
                ));
            }
        }
    }
    rendered
}

pub(super) fn materialize_pattern_b(
    staged: HashMap<usize, StagedPatternBSection>,
    filter_reg: &mut FilterRegistry,
) -> HashMap<usize, PatternBSectionPlan> {
    let mut section_plans = HashMap::new();
    for (sec_idx, section_stage) in staged {
        let sec_lines = section_stage.sec_lines;
        let scope = ScopeTree::parse(&sec_lines);
        let mut emitted_in_section = collect_existing_filter_bindings(&sec_lines);
        let mut line_replacements = HashMap::new();
        let mut drop_lines = section_stage.drop_lines;
        let mut by_block: std::collections::BTreeMap<usize, Vec<StagedPatternBLine>> =
            std::collections::BTreeMap::new();

        for line in section_stage.lines {
            if let Some(block_idx) = line.guard_block_idx {
                by_block.entry(block_idx).or_default().push(line);
                continue;
            }
            if line.drop_prev_wmf {
                drop_lines.insert(line.line_idx - 1);
            }
            let res_low = line.res_name.to_ascii_lowercase();
            let mut emitted_pairs = HashSet::new();
            let mut replacement_lines = Vec::new();
            for item in &line.entries {
                let name_hint = (!line.is_null_unbind).then_some(line.res_name.as_str());
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &item.entry,
                    line.anchor_section.as_deref(),
                    name_hint,
                    Some(&item.semantic_name),
                );
                let fname_low = filter_name.to_ascii_lowercase();
                if !emitted_pairs.insert((fname_low.clone(), res_low.clone())) {
                    continue;
                }
                if has_same_branch_emitted_filter(
                    &emitted_in_section,
                    &sec_lines,
                    &scope,
                    &fname_low,
                    line.line_idx,
                    &res_low,
                ) {
                    continue;
                }
                emitted_in_section
                    .entry(fname_low)
                    .or_default()
                    .push((line.line_idx, res_low.clone()));
                if line.is_null_unbind {
                    replacement_lines.push(format!(
                        "{}ps-t[{}] = null{}",
                        line.indent, filter_name, line.comment_suffix
                    ));
                } else {
                    replacement_lines.push(format!(
                        "{}ps-t[{}] = ref {}{}",
                        line.indent, filter_name, line.res_name, line.comment_suffix
                    ));
                }
            }
            if !replacement_lines.is_empty() {
                line_replacements.insert(line.line_idx, replacement_lines);
            } else {
                drop_lines.insert(line.line_idx);
            }
        }

        for (block_idx, block_lines) in by_block {
            let block = &section_stage.guard_blocks[block_idx];
            if guard_block_has_cross_branch_filter_conflict(block, &block_lines) {
                // Different branches of this `if/elif` bind different resources to the same
                // dHash filter; preserve the format guard and rewrite each line in place.
                let mut branch_emitted: HashMap<usize, HashSet<(String, String)>> = HashMap::new();
                for line in block_lines {
                    if line.drop_prev_wmf {
                        drop_lines.insert(line.line_idx - 1);
                    }
                    let branch_idx = block
                        .branches
                        .iter()
                        .position(|b| b.active_body_lines.contains(&line.line_idx))
                        .unwrap_or(usize::MAX);
                    let emitted = branch_emitted.entry(branch_idx).or_default();
                    let replacement_lines =
                        render_filter_assignment_lines_dedup(&line, &line.indent, filter_reg, emitted);
                    if !replacement_lines.is_empty() {
                        line_replacements.insert(line.line_idx, replacement_lines);
                    } else {
                        drop_lines.insert(line.line_idx);
                    }
                }
                continue;
            }
            let converted_indices: HashSet<usize> = block_lines.iter().map(|l| l.line_idx).collect();
            let has_surviving_lines = block
                .branches
                .iter()
                .flat_map(|b| b.active_body_lines.iter())
                .any(|li| !converted_indices.contains(li) && !drop_lines.contains(li));

            let mut block_emitted = HashSet::new();
            if !has_surviving_lines {
                drop_lines.insert(block.start_idx);
                for branch in &block.branches {
                    drop_lines.insert(branch.header_idx);
                }
                drop_lines.insert(block.endif_idx);
                for line in block_lines {
                    if line.drop_prev_wmf {
                        drop_lines.insert(line.line_idx - 1);
                    }
                    let replacement_lines =
                        render_filter_assignment_lines_dedup(&line, &block.indent, filter_reg, &mut block_emitted);
                    if !replacement_lines.is_empty() {
                        line_replacements.insert(line.line_idx, replacement_lines);
                    } else {
                        drop_lines.insert(line.line_idx);
                    }
                }
            } else {
                // Hoist converted filters after `endif` so any surviving slot-format guard lines
                // still observe the unmodified game texture formats before custom overrides bind.
                let mut hoisted_lines = Vec::new();
                for line in block_lines {
                    drop_lines.insert(line.line_idx);
                    if line.drop_prev_wmf {
                        drop_lines.insert(line.line_idx - 1);
                    }
                    hoisted_lines.extend(render_filter_assignment_lines_dedup(
                        &line,
                        &block.indent,
                        filter_reg,
                        &mut block_emitted,
                    ));
                }
                if !hoisted_lines.is_empty() {
                    let mut repl = Vec::with_capacity(1 + hoisted_lines.len());
                    repl.push(block.endif_line.clone());
                    repl.extend(hoisted_lines);
                    line_replacements.insert(block.endif_idx, repl);
                }
            }
        }

        // Unwrap single-branch native format guards containing nested `if` blocks once every
        // active non-control-flow statement inside them is converted to a dHash filter (or dropped).
        for block in &section_stage.guard_blocks {
            if !block.has_nested_if || block.branches.len() != 1 {
                continue;
            }
            let branch = &block.branches[0];
            if branch.active_body_lines.is_empty() {
                continue;
            }
            let all_converted = branch.active_body_lines.iter().all(|li| {
                line_replacements.contains_key(li)
                    || drop_lines.contains(li)
                    || parse_materialized_filter_key(&sec_lines[*li]).is_some()
            });
            if all_converted {
                drop_lines.insert(block.start_idx);
                drop_lines.insert(block.endif_idx);
            }
        }

        defer_shadowed_dominating_defaults(&sec_lines, &scope, &mut line_replacements, &mut drop_lines);

        if !line_replacements.is_empty() || !drop_lines.is_empty() {
            section_plans.insert(
                sec_idx,
                PatternBSectionPlan {
                    line_replacements,
                    drop_lines,
                },
            );
        }
    }
    section_plans
}

fn parse_materialized_filter_key(line: &str) -> Option<String> {
    let (Some(k), _, _) = parse_line_ref(line) else {
        return None;
    };
    let key_low = k.trim().to_ascii_lowercase();
    let fname = key_low.strip_prefix("ps-t[")?.strip_suffix(']')?.trim();
    (!fname.is_empty()).then(|| fname.to_string())
}

fn has_restore_between(lines: &[String], a: usize, b: usize) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if hi <= lo + 1 {
        return false;
    }
    lines[(lo + 1)..hi].iter().any(|l| is_slot_restoring_line(l))
}

/// Preserves last-write-wins semantics when a dominating default `ps-tN = ref Default` sits
/// before a nested `if / elif` chain overriding the same slot. Because dHash filter bindings are
/// first-write-wins, moving the default after the enclosing `endif` lets specific branch overrides
/// match first while the default still catches any unmatched path.
fn defer_shadowed_dominating_defaults(
    sec_lines: &[String],
    scope: &ScopeTree,
    line_replacements: &mut HashMap<usize, Vec<String>>,
    drop_lines: &mut HashSet<usize>,
) {
    let mut filter_sites: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, line) in sec_lines.iter().enumerate() {
        if drop_lines.contains(&idx) || line_replacements.contains_key(&idx) {
            continue;
        }
        if let Some(fname) = parse_materialized_filter_key(line) {
            filter_sites.entry(fname).or_default().push(idx);
        }
    }
    for (&idx, repls) in line_replacements.iter() {
        for r in repls {
            if let Some(fname) = parse_materialized_filter_key(r) {
                filter_sites.entry(fname).or_default().push(idx);
            }
        }
    }

    let mut repl_indices: Vec<usize> = line_replacements.keys().copied().collect();
    repl_indices.sort_unstable();

    let mut deferred_to_endif: Vec<(usize, String)> = Vec::new();
    for prev_idx in repl_indices {
        let Some(orig_repls) = line_replacements.get(&prev_idx) else {
            continue;
        };
        let mut kept: Vec<String> = Vec::with_capacity(orig_repls.len());
        let mut moved_any = false;
        for repl_line in orig_repls {
            let target_endif = parse_materialized_filter_key(repl_line).and_then(|fname| {
                let sites = filter_sites.get(&fname)?;
                sites
                    .iter()
                    .copied()
                    .filter(|&child_idx| {
                        child_idx > prev_idx
                            && !syntax::has_draw_boundary_between(sec_lines, prev_idx, child_idx)
                            && !has_restore_between(sec_lines, prev_idx, child_idx)
                    })
                    .filter_map(|child_idx| scope.enclosing_endif_at_parent_depth(prev_idx, child_idx))
                    .filter(|&endif_idx| {
                        !syntax::has_draw_boundary_between(sec_lines, prev_idx, endif_idx)
                            && !has_restore_between(sec_lines, prev_idx, endif_idx)
                    })
                    .max()
            });
            if let Some(endif_idx) = target_endif {
                deferred_to_endif.push((endif_idx, repl_line.clone()));
                moved_any = true;
            } else {
                kept.push(repl_line.clone());
            }
        }
        if moved_any {
            if kept.is_empty() {
                line_replacements.remove(&prev_idx);
                drop_lines.insert(prev_idx);
            } else {
                line_replacements.insert(prev_idx, kept);
            }
        }
    }

    for (endif_idx, deferred_line) in deferred_to_endif {
        let entry = line_replacements
            .entry(endif_idx)
            .or_insert_with(|| vec![sec_lines[endif_idx].clone()]);
        if !entry
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case(deferred_line.trim()))
        {
            entry.push(deferred_line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CharacterConfig, TextureMeta, TextureNode};

    #[test]
    fn pattern_b_srgb_filter_short_code_avoids_bc7_family_collision() {
        let mut textures = HashMap::new();
        textures.insert(
            "0b71b442".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("152747b686823422:7s").unwrap()],
                ..Default::default()
            },
        );
        textures.insert(
            "4124fa59".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("d0ce5d8d65354b30:3u").unwrap()],
                ..Default::default()
            },
        );
        let cfg = CharacterConfig {
            textures,
            ..Default::default()
        };
        let index = CharacterDHashIndex::build(&cfg, &HashMap::new());
        let raw = index.resolve_by_component_slot(3, 0);
        // Linear BC7_UNORM must prefer linear 3u (color space match), not BC7_UNORM_SRGB (same BC7 family, wrong gamma).
        let picked = select_form_b_candidates(raw, Some("BC7_UNORM"), Some(false));
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].canonical_hash, "4124fa59");

        let mixed_entries = vec![
            DHashEntry::parse("152747b686823422:7s").unwrap(),
            DHashEntry::parse("d0ce5d8d65354b30:3u").unwrap(),
        ];
        let matched = select_form_b_entry_matches(&mixed_entries, Some("BC7_UNORM"), Some(false));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].format, "BC3_UNORM");
    }
}

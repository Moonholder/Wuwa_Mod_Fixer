use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        cst::IniCstDocument,
        scope_tree::{ScopeTree, expand_drops_for_emptied_chains, is_boilerplate_component_guard},
    },
    infra::ini_syntax::parse_line_ref,
};

use super::{analyze::ModAnalysis, pattern_b::parse_convertible_slot_line};

/// Minimum 64-bit dHash Hamming distance required before hoisting two distinct
/// resources out of a state branch (`if $form == 1 ... else ...`) into unconditional
/// competing filters. Keeps near-identical pairs (e.g. face/eye textures at distance 2)
/// anchored to the state variable driven by a higher-distance trigger texture.
pub(super) const MIN_FORM_HOIST_DIST: u32 = 6;

#[derive(Debug, Clone)]
struct StateLatch {
    state_var: String,
    check_var: String,
    is_countdown: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedStateTrigger {
    pub(super) state_var: String,
    pub(super) check_var: String,
    pub(super) check_var_raw: String,
    pub(super) assigned_value: i32,
    pub(super) is_countdown: bool,
    pub(super) target_hash: String,
    pub(super) trigger_cids: Vec<u32>,
    pub(super) trigger_state_label: Option<String>,
    pub(super) opposite_state_label: Option<String>,
    pub(super) section_indices: Vec<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct BinaryStateBranch {
    pub(super) if_idx: usize,
    pub(super) else_idx: usize,
    pub(super) endif_idx: usize,
    pub(super) then_is_trigger: bool,
    pub(super) trigger_idx: usize,
}

#[derive(Debug, Clone)]
pub(super) struct BranchLineInfo<'a> {
    pub(super) is_trigger_branch: bool,
    pub(super) trigger_hash: &'a str,
    pub(super) trigger_state_label: Option<&'a str>,
    pub(super) opposite_state_label: Option<&'a str>,
    pub(super) own_range: (usize, usize),
    pub(super) sibling_range: (usize, usize),
}

#[derive(Debug, Clone, Default)]
pub(super) struct StateTriggerContext {
    pub(super) triggers: Vec<ResolvedStateTrigger>,
}

impl StateTriggerContext {
    pub(super) fn analyze(ini: &IniCstDocument, index: &CharacterDHashIndex, analysis: &ModAnalysis) -> Self {
        Self::analyze_internal(ini, index, analysis, false)
    }

    /// Variant used during Pattern B staging before Pattern A strips `this = <Resource>`
    /// from combined texture-override + state-flag trigger sections.
    pub(super) fn analyze_for_pattern_b(
        ini: &IniCstDocument,
        index: &CharacterDHashIndex,
        analysis: &ModAnalysis,
    ) -> Self {
        Self::analyze_internal(ini, index, analysis, true)
    }

    fn analyze_internal(
        ini: &IniCstDocument,
        index: &CharacterDHashIndex,
        analysis: &ModAnalysis,
        allow_this_binding: bool,
    ) -> Self {
        let latches = collect_present_latches(ini);
        if latches.is_empty() {
            return Self::default();
        }
        let check_to_latch: HashMap<String, StateLatch> =
            latches.into_iter().map(|l| (l.check_var.clone(), l)).collect();

        // Group every section that assigns `$check_var = <val>` by `check_var`.
        // Only migrate when ALL known writers of that `check_var` map to the exact same
        // canonical character target; countdown latches also tolerate unknown-hash echo
        // sections that bind only unbacked/missing resources (never deleting them).
        struct RawWriter {
            sec_idx: usize,
            check_var_raw: String,
            assigned_value: i32,
            hash_low: String,
            is_known_target: bool,
        }

        let mut writers_by_check: HashMap<String, Vec<RawWriter>> = HashMap::new();
        let mut polluted_checks: HashSet<String> = HashSet::new();

        for (sec_idx, sec) in ini.sections.iter().enumerate() {
            if sec.name.eq_ignore_ascii_case("present")
                || sec.name.eq_ignore_ascii_case("constants")
                || sec.is_filter_section()
                || sec.name.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("resource"))
            {
                continue;
            }
            // Check whether any non-Present, non-Constants section writes a tracked `$check_var`.
            let touched_checks = collect_written_vars_in_set(&sec.lines, &check_to_latch);
            if touched_checks.is_empty() {
                continue;
            }
            if !sec.is_texture_override() || sec.component_id().is_some() || !analysis.override_matches_host_prefix(sec)
            {
                for cv in touched_checks {
                    polluted_checks.insert(cv);
                }
                continue;
            }
            if touched_checks.len() != 1 {
                for cv in touched_checks {
                    polluted_checks.insert(cv);
                }
                continue;
            }
            let check_low = touched_checks.into_iter().next().unwrap();
            let is_countdown = check_to_latch[&check_low].is_countdown;
            let Some(hash_val) = sec.get_value_ref("hash") else {
                polluted_checks.insert(check_low);
                continue;
            };
            let hash_low = hash_val.trim().to_ascii_lowercase();
            let is_known_target = index.resolve_by_hash(&hash_low).is_some();
            let parsed = if is_known_target {
                parse_flag_trigger_body(&sec.lines, &check_low, is_countdown, allow_this_binding, None)
            } else if is_countdown {
                parse_flag_trigger_body(
                    &sec.lines,
                    &check_low,
                    true,
                    false,
                    Some((
                        &analysis.resources.missing_resources,
                        &analysis.resources.valid_resources,
                    )),
                )
            } else {
                None
            };
            let Some((raw_var, val)) = parsed else {
                polluted_checks.insert(check_low);
                continue;
            };
            writers_by_check.entry(check_low).or_default().push(RawWriter {
                sec_idx,
                check_var_raw: raw_var,
                assigned_value: val,
                hash_low,
                is_known_target,
            });
        }

        let mut triggers = Vec::new();
        let mut check_keys: Vec<String> = writers_by_check.keys().cloned().collect();
        check_keys.sort();

        for check_low in check_keys {
            if polluted_checks.contains(&check_low) {
                continue;
            }
            let Some(latch) = check_to_latch.get(&check_low).cloned() else {
                continue;
            };
            let Some(writers) = writers_by_check.get(&check_low) else {
                continue;
            };
            let known_writers: Vec<&RawWriter> = writers.iter().filter(|w| w.is_known_target).collect();
            if known_writers.is_empty() {
                continue;
            }
            if !latch.is_countdown && known_writers.len() != writers.len() {
                continue;
            }
            let assigned_value = known_writers[0].assigned_value;
            if known_writers.iter().any(|w| w.assigned_value != assigned_value) {
                continue;
            }
            let Some(first_target) = index.resolve_by_hash(&known_writers[0].hash_low) else {
                continue;
            };
            if first_target.is_shared || first_target.no_dhash || first_target.dh.is_empty() {
                continue;
            }
            let canon_hash = first_target.canonical_hash.clone();
            if known_writers.iter().any(|w| {
                index.resolve_by_hash(&w.hash_low).map(|t| t.canonical_hash.as_str()) != Some(canon_hash.as_str())
            }) {
                continue;
            }

            let trigger_cids: Vec<u32> = first_target
                .component_ids
                .iter()
                .copied()
                .filter(|cid| {
                    analysis.active_components.contains(cid)
                        && analysis
                            .texture_slots_by_hash
                            .get(&canon_hash)
                            .and_then(|m| m.get(cid))
                            .is_some_and(|s| !s.is_empty() && (latch.is_countdown || s.len() == 1))
                })
                .collect();
            if trigger_cids.is_empty() {
                continue;
            }

            let (trigger_state_label, opposite_state_label) =
                infer_state_labels(first_target, &trigger_cids, index, analysis);
            let section_indices: Vec<usize> = known_writers.iter().map(|w| w.sec_idx).collect();
            triggers.push(ResolvedStateTrigger {
                state_var: latch.state_var,
                check_var: check_low,
                check_var_raw: known_writers[0].check_var_raw.clone(),
                assigned_value,
                is_countdown: latch.is_countdown,
                target_hash: canon_hash,
                trigger_cids,
                trigger_state_label,
                opposite_state_label,
                section_indices,
            });
        }

        Self { triggers }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.triggers.is_empty()
    }

    pub(super) fn resolve_binary_state_branches(&self, lines: &[String]) -> Vec<BinaryStateBranch> {
        if self.triggers.is_empty() {
            return Vec::new();
        }
        let mut stack: Vec<(usize, Option<usize>, bool, Option<(usize, bool)>)> = Vec::new();
        let mut out = Vec::new();

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            let low = trimmed.to_ascii_lowercase();
            if let Some(rest) = low.strip_prefix("if").filter(|r| r.starts_with(char::is_whitespace)) {
                let expr = rest.split(';').next().unwrap_or("").trim();
                let matched = self.triggers.iter().enumerate().find_map(|(t_idx, trig)| {
                    eval_binary_state_condition(expr, &trig.state_var, trig.assigned_value, trig.is_countdown)
                        .map(|then_is_trig| (t_idx, then_is_trig))
                });
                stack.push((idx, None, false, matched));
            } else if low.starts_with("elif") && low.get(4..5).is_some_and(|c| c.starts_with(char::is_whitespace)) {
                if let Some(top) = stack.last_mut() {
                    top.2 = true;
                }
            } else if low == "else" || (low.starts_with("else") && low[4..].trim_start().starts_with(';')) {
                if let Some(top) = stack.last_mut() {
                    if top.1.is_none() {
                        top.1 = Some(idx);
                    } else {
                        top.2 = true;
                    }
                }
            } else if low == "endif" || (low.starts_with("endif") && low[5..].trim_start().starts_with(';')) {
                if let Some((if_idx, else_opt, has_elif, Some((trigger_idx, then_is_trigger)))) = stack.pop() {
                    if !has_elif {
                        if let Some(else_idx) = else_opt {
                            out.push(BinaryStateBranch {
                                if_idx,
                                else_idx,
                                endif_idx: idx,
                                then_is_trigger,
                                trigger_idx,
                            });
                        }
                    }
                }
            }
        }
        out
    }

    pub(super) fn branch_info_for_line<'a>(
        &'a self,
        branches: &[BinaryStateBranch],
        line_idx: usize,
    ) -> Option<BranchLineInfo<'a>> {
        // Prefer the innermost enclosing binary state branch.
        branches
            .iter()
            .filter(|b| line_idx > b.if_idx && line_idx < b.endif_idx && line_idx != b.else_idx)
            .min_by_key(|b| b.endif_idx - b.if_idx)
            .map(|b| {
                let trig = &self.triggers[b.trigger_idx];
                let in_then = line_idx < b.else_idx;
                let is_trigger_branch = if in_then { b.then_is_trigger } else { !b.then_is_trigger };
                let (own_range, sibling_range) = if in_then {
                    ((b.if_idx + 1, b.else_idx), (b.else_idx + 1, b.endif_idx))
                } else {
                    ((b.else_idx + 1, b.endif_idx), (b.if_idx + 1, b.else_idx))
                };
                BranchLineInfo {
                    is_trigger_branch,
                    trigger_hash: &trig.target_hash,
                    trigger_state_label: trig.trigger_state_label.as_deref(),
                    opposite_state_label: trig.opposite_state_label.as_deref(),
                    own_range,
                    sibling_range,
                }
            })
    }

    pub(super) fn narrow_candidates_for_branch<'a>(
        &self,
        candidates: Vec<&'a ResolvedDHashTarget>,
        info: &BranchLineInfo<'_>,
    ) -> Vec<&'a ResolvedDHashTarget> {
        if candidates.len() < 2 {
            return candidates;
        }
        // Tier 1: directly on the trigger target's own `(cid, slot)` with a binary pair.
        if candidates.len() == 2 && candidates.iter().any(|t| t.canonical_hash == info.trigger_hash) {
            let narrowed: Vec<&ResolvedDHashTarget> = candidates
                .iter()
                .copied()
                .filter(|t| (t.canonical_hash == info.trigger_hash) == info.is_trigger_branch)
                .collect();
            if narrowed.len() == 1 {
                return narrowed;
            }
        }
        // Tier 2: cross-component disambiguation via explicit `meta.state` tags.
        if let (Some(trig_state), Some(opp_state)) = (info.trigger_state_label, info.opposite_state_label) {
            let desired = if info.is_trigger_branch { trig_state } else { opp_state };
            let other = if info.is_trigger_branch { opp_state } else { trig_state };
            let has_other = candidates.iter().any(|t| t.state.as_deref() == Some(other));
            if has_other {
                let narrowed: Vec<&ResolvedDHashTarget> = candidates
                    .iter()
                    .copied()
                    .filter(|t| t.state.as_deref() == Some(desired))
                    .collect();
                if !narrowed.is_empty() {
                    return narrowed;
                }
            }
        }
        candidates
    }
}

pub(super) fn sibling_branch_has_resource(lines: &[String], sibling_range: (usize, usize), res_low: &str) -> bool {
    let (start, end) = sibling_range;
    if start >= end || end > lines.len() {
        return false;
    }
    lines[start..end].iter().any(|l| {
        parse_convertible_slot_line(l).is_some_and(|(_, _, res_name, _)| res_name.eq_ignore_ascii_case(res_low))
    })
}

pub(super) fn range_has_direct_ps_slot_binding(lines: &[String], range: (usize, usize), slot_id: u32) -> bool {
    let (start, end) = range;
    if start >= end || end > lines.len() {
        return false;
    }
    let expected = format!("ps-t{slot_id}");
    lines[start..end].iter().any(|l| {
        let (Some(k), _, _) = parse_line_ref(l) else {
            return false;
        };
        k.trim().eq_ignore_ascii_case(&expected)
    })
}

pub(super) fn find_sibling_resource_slots(lines: &[String], sibling_range: (usize, usize), res_low: &str) -> Vec<u32> {
    let (start, end) = sibling_range;
    if start >= end || end > lines.len() {
        return Vec::new();
    }
    let mut slots = Vec::new();
    for l in &lines[start..end] {
        if let Some((slot_id, _, res_name, _)) = parse_convertible_slot_line(l) {
            if res_name.eq_ignore_ascii_case(res_low) && !slots.contains(&slot_id) {
                slots.push(slot_id);
            }
        }
    }
    slots
}

/// Upgrades materialized `ps-t[Filter*]` bindings inside resolved state branches
/// and replaces legacy hash-based form trigger `[TextureOverride*]` sections with
/// XXMI `@Resource != 0 && @ps-t<slot> == @Resource` pointer probes.
/// Returns `(modified, removed_trigger_sections)`.
pub(super) fn upgrade_state_triggers(
    ini: &mut IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> (bool, bool) {
    let ctx = StateTriggerContext::analyze(ini, index, analysis);
    if ctx.is_empty() {
        return (false, false);
    }

    let filter_meta = collect_filter_meta(ini);
    let mut modified = false;
    let mut removed_triggers = false;

    // Pass 1: Hoist identical and safely distinguishable paired `ps-t[Filter*]` lines
    // out of resolved binary state branches (`if $form2 == 1 ... else ...`).
    for sec in &mut ini.sections {
        let Some(cid) = analysis.active_component_id(sec) else {
            continue;
        };
        let branches = ctx.resolve_binary_state_branches(&sec.lines);
        if branches.is_empty() {
            continue;
        }
        if hoist_branch_filters_in_section(sec, cid, &branches, &ctx, index, analysis, &filter_meta) {
            modified = true;
        }
    }

    // Pass 2: Replace hash-based trigger sections with pointer probes on an unconditional
    // `ps-t[FilterTrig] = ref <ResTrig>` binding in the trigger's own active component.
    let mut sections_to_remove: HashSet<usize> = HashSet::new();
    for trig in &ctx.triggers {
        if document_already_probes_check_var(ini, &trig.check_var) {
            continue;
        }
        let Some((sec_idx, line_idx, indent, res_name, slot_ids)) =
            find_trigger_probe_anchor(ini, trig, index, analysis, &filter_meta)
        else {
            continue;
        };
        let slot_cond = if slot_ids.len() == 1 {
            format!("@ps-t{} == @{res_name}", slot_ids[0])
        } else {
            let joined = slot_ids
                .iter()
                .map(|s| format!("@ps-t{s} == @{res_name}"))
                .collect::<Vec<_>>()
                .join(" || ");
            format!("({joined})")
        };
        let probe_lines = vec![
            format!("{indent}if @{res_name} != 0 && {slot_cond}"),
            format!("{indent}    {} = {}", trig.check_var_raw, trig.assigned_value),
            format!("{indent}endif"),
        ];
        let sec = &mut ini.sections[sec_idx];
        let insert_at = line_idx + 1;
        sec.lines.splice(insert_at..insert_at, probe_lines);
        sections_to_remove.extend(trig.section_indices.iter().copied());
        modified = true;
    }

    if !sections_to_remove.is_empty() && ini.retain_sections_by_index(|idx, _| !sections_to_remove.contains(&idx)) {
        modified = true;
        removed_triggers = true;
    }

    (modified, removed_triggers)
}

#[derive(Debug, Clone)]
pub(super) struct FilterSectionMeta {
    pub(super) fmt_upper: String,
    pub(super) dhash_low: String,
    pub(super) dhash_bits: u64,
}

pub(super) fn collect_filter_meta(ini: &IniCstDocument) -> HashMap<String, FilterSectionMeta> {
    let mut out = HashMap::new();
    for sec in ini.iter_filters() {
        let (Some(fmt), Some(dh)) = (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) else {
            continue;
        };
        let dh_low = dh.trim().to_ascii_lowercase();
        let Ok(dhash_bits) = u64::from_str_radix(&dh_low, 16) else {
            continue;
        };
        out.insert(
            sec.name.trim().to_ascii_lowercase(),
            FilterSectionMeta {
                fmt_upper: fmt.trim().to_ascii_uppercase(),
                dhash_low: dh_low,
                dhash_bits,
            },
        );
    }
    out
}

#[derive(Debug, Clone)]
struct ParsedFilterBinding {
    line_idx: usize,
    filter_raw: String,
    filter_low: String,
    res_raw: String,
    res_low: String,
}

pub(super) fn parse_filter_ref_line(line: &str) -> Option<(String, String, String)> {
    let (Some(k), Some(v), _) = parse_line_ref(line) else {
        return None;
    };
    let k_trim = k.trim();
    let k_low = k_trim.to_ascii_lowercase();
    if !k_low.starts_with("ps-t[") || !k_low.ends_with(']') {
        return None;
    }
    let filter_raw = k_trim[5..k_trim.len() - 1].trim().to_string();
    if filter_raw.is_empty() {
        return None;
    }
    let (_, res_raw) = crate::domain::asset_inventory::normalize_resource_ref(v)?;
    let filter_low = filter_raw.to_ascii_lowercase();
    Some((filter_raw, filter_low, res_raw.to_string()))
}

fn collect_branch_filter_bindings(lines: &[String], start: usize, end: usize) -> Vec<ParsedFilterBinding> {
    let mut out = Vec::new();
    let mut nested_depth = 0usize;
    for (idx, line) in lines.iter().enumerate().take(end).skip(start) {
        let low = line.trim().to_ascii_lowercase();
        if low.starts_with("if") && low.get(2..3).is_some_and(|c| c.starts_with(char::is_whitespace)) {
            nested_depth += 1;
            continue;
        }
        if low == "endif" || (low.starts_with("endif") && low[5..].trim_start().starts_with(';')) {
            nested_depth = nested_depth.saturating_sub(1);
            continue;
        }
        if nested_depth > 0 {
            continue;
        }
        if low.starts_with("drawindexed") || low.starts_with("draw ") || low == "draw" {
            // Stop before the first draw call in this branch so hoisted bindings remain pre-draw.
            break;
        }
        if let Some((filter_raw, filter_low, res_raw)) = parse_filter_ref_line(line) {
            out.push(ParsedFilterBinding {
                line_idx: idx,
                filter_raw,
                filter_low,
                res_low: res_raw.to_ascii_lowercase(),
                res_raw,
            });
        }
    }
    out
}

pub(super) fn target_for_filter_on_component<'a>(
    index: &'a CharacterDHashIndex,
    cid: u32,
    meta: &FilterSectionMeta,
) -> Option<&'a ResolvedDHashTarget> {
    let target = index.resolve_by_dhash(&meta.dhash_low)?;
    if target.is_shared || !target.component_ids.contains(&cid) {
        return None;
    }
    let fmt_ok = target
        .dh
        .iter()
        .any(|e| e.dhash == meta.dhash_low && expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(&meta.fmt_upper));
    fmt_ok.then_some(target)
}

fn hoist_branch_filters_in_section(
    sec: &mut crate::domain::cst::IniCstSection,
    cid: u32,
    branches: &[BinaryStateBranch],
    ctx: &StateTriggerContext,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    filter_meta: &HashMap<String, FilterSectionMeta>,
) -> bool {
    let scope = ScopeTree::parse(&sec.lines);
    let mut drop_set: HashSet<usize> = HashSet::new();
    let mut insert_before: HashMap<usize, Vec<String>> = HashMap::new();

    // Pre-collect existing filter bindings per line to avoid duplicating a filter
    // already bound in the enclosing active branch.
    let existing_filters: Vec<(usize, String)> = sec
        .lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| parse_filter_ref_line(line).map(|(_, f_low, _)| (idx, f_low)))
        .collect();

    for branch in branches {
        if branch.if_idx >= sec.lines.len() || branch.endif_idx >= sec.lines.len() {
            continue;
        }
        let trig = &ctx.triggers[branch.trigger_idx];
        let indent = leading_whitespace(&sec.lines[branch.if_idx]);
        let (trig_start, trig_end, opp_start, opp_end) = if branch.then_is_trigger {
            (
                branch.if_idx + 1,
                branch.else_idx,
                branch.else_idx + 1,
                branch.endif_idx,
            )
        } else {
            (
                branch.else_idx + 1,
                branch.endif_idx,
                branch.if_idx + 1,
                branch.else_idx,
            )
        };
        let trig_bindings = collect_branch_filter_bindings(&sec.lines, trig_start, trig_end);
        let opp_bindings = collect_branch_filter_bindings(&sec.lines, opp_start, opp_end);
        if trig_bindings.is_empty() || opp_bindings.is_empty() {
            continue;
        }
        // Any direct `ps-tN = ...` remaining inside either branch would overwrite a filter
        // hoisted above the `if/else` block if that filter targets the same slot `N`.
        let mut raw_slots_in_branch: HashSet<u32> = HashSet::new();
        for range in [(trig_start, trig_end), (opp_start, opp_end)] {
            for line in &sec.lines[range.0..range.1] {
                if let (Some(k), _, _) = parse_line_ref(line) {
                    if let Some(slot_id) = k
                        .trim()
                        .to_ascii_lowercase()
                        .strip_prefix("ps-t")
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        raw_slots_in_branch.insert(slot_id);
                    }
                }
            }
        }

        let mut hoisted_lines: Vec<String> = Vec::new();
        let mut emitted_in_branch: HashSet<String> = HashSet::new();
        let mut consumed_trig: HashSet<usize> = HashSet::new();
        let mut consumed_opp: HashSet<usize> = HashSet::new();

        let is_outer_duplicate = |filter_low: &str| {
            existing_filters.iter().any(|(idx, f_low)| {
                f_low == filter_low
                    && (*idx < branch.if_idx || *idx > branch.endif_idx)
                    && scope.same_branch(*idx, branch.if_idx)
            })
        };

        // 1. Hoist identical `ps-t[FilterX] = ref Res` bindings present in both branches.
        for tb in &trig_bindings {
            if consumed_trig.contains(&tb.line_idx) || drop_set.contains(&tb.line_idx) {
                continue;
            }
            let Some(ob) = opp_bindings.iter().find(|o| {
                !consumed_opp.contains(&o.line_idx) && o.filter_low == tb.filter_low && o.res_low == tb.res_low
            }) else {
                continue;
            };
            if is_outer_duplicate(&tb.filter_low) || !emitted_in_branch.insert(tb.filter_low.clone()) {
                continue;
            }
            if let Some(meta) = filter_meta.get(&tb.filter_low) {
                if let Some(target) = target_for_filter_on_component(index, cid, meta) {
                    if analysis
                        .texture_slots_by_hash
                        .get(&target.canonical_hash)
                        .and_then(|m| m.get(&cid))
                        .is_some_and(|slots| slots.iter().any(|s| raw_slots_in_branch.contains(s)))
                    {
                        emitted_in_branch.remove(&tb.filter_low);
                        continue;
                    }
                }
            }
            consumed_trig.insert(tb.line_idx);
            consumed_opp.insert(ob.line_idx);
            drop_set.insert(tb.line_idx);
            drop_set.insert(ob.line_idx);
            hoisted_lines.push(format!("{indent}ps-t[{}] = ref {}", tb.filter_raw, tb.res_raw));
        }

        // 2. Hoist paired state-distinct filters `(FilterTrig, FilterOther)` sharing `(cid, slot, fmt)`.
        let trig_groups = group_bindings_by_slot_fmt(
            &trig_bindings,
            &consumed_trig,
            &drop_set,
            cid,
            index,
            analysis,
            filter_meta,
        );
        let opp_groups = group_bindings_by_slot_fmt(
            &opp_bindings,
            &consumed_opp,
            &drop_set,
            cid,
            index,
            analysis,
            filter_meta,
        );
        let mut group_keys: Vec<(u32, String)> = trig_groups.keys().cloned().collect();
        group_keys.sort();

        for key in group_keys {
            if raw_slots_in_branch.contains(&key.0) {
                continue;
            }
            let (Some(t_list), Some(o_list)) = (trig_groups.get(&key), opp_groups.get(&key)) else {
                continue;
            };
            let matches_trigger_state = |t: &ResolvedDHashTarget| {
                t.canonical_hash == trig.target_hash
                    || (trig.trigger_state_label.is_some() && t.state.as_deref() == trig.trigger_state_label.as_deref())
            };
            let matches_opp_state = |t: &ResolvedDHashTarget| {
                let is_direct_peer = key.0
                    == analysis
                        .texture_slots_by_hash
                        .get(&trig.target_hash)
                        .and_then(|m| m.get(&cid))
                        .and_then(|s| s.first().copied())
                        .unwrap_or(u32::MAX)
                    && t.canonical_hash != trig.target_hash
                    && t_list
                        .iter()
                        .chain(o_list.iter())
                        .any(|(_, _, x)| x.canonical_hash == trig.target_hash);
                is_direct_peer
                    || (trig.opposite_state_label.is_some()
                        && t.state.as_deref() == trig.opposite_state_label.as_deref())
            };

            let Some((tb, tm, _)) = t_list.iter().find(|(_, _, t)| matches_trigger_state(t)) else {
                continue;
            };
            let Some((ob, om, _)) = o_list.iter().find(|(_, _, t)| matches_opp_state(t)) else {
                continue;
            };
            if tm.dhash_low == om.dhash_low {
                continue;
            }
            if is_outer_duplicate(&tb.filter_low) || is_outer_duplicate(&ob.filter_low) {
                continue;
            }
            let same_res = tb.res_low == ob.res_low;
            let dist = (tm.dhash_bits ^ om.dhash_bits).count_ones();
            if !same_res && dist < MIN_FORM_HOIST_DIST {
                continue;
            }
            // Emit other-state first, then trigger-state so the trigger binding stays closest
            // to any pointer probe inserted right after it.
            let mut group_ok = true;
            if emitted_in_branch.contains(&ob.filter_low) || emitted_in_branch.contains(&tb.filter_low) {
                group_ok = false;
            }
            if !group_ok {
                continue;
            }
            emitted_in_branch.insert(ob.filter_low.clone());
            emitted_in_branch.insert(tb.filter_low.clone());
            hoisted_lines.push(format!("{indent}ps-t[{}] = ref {}", ob.filter_raw, ob.res_raw));
            hoisted_lines.push(format!("{indent}ps-t[{}] = ref {}", tb.filter_raw, tb.res_raw));

            // Drop both the matched bindings and any redundant cross-state RabbitFX expansions
            // inside the same `(slot, fmt)` group.
            for (b, _, _) in t_list {
                if b.filter_low == tb.filter_low || b.filter_low == ob.filter_low {
                    drop_set.insert(b.line_idx);
                }
            }
            for (b, _, _) in o_list {
                if b.filter_low == tb.filter_low || b.filter_low == ob.filter_low {
                    drop_set.insert(b.line_idx);
                }
            }
        }

        if !hoisted_lines.is_empty() {
            insert_before.entry(branch.if_idx).or_default().extend(hoisted_lines);
        }
    }

    if drop_set.is_empty() && insert_before.is_empty() {
        return false;
    }
    expand_drops_for_emptied_chains(&sec.lines, &mut drop_set);

    let mut new_lines = Vec::with_capacity(sec.lines.len() + insert_before.values().map(Vec::len).sum::<usize>());
    for (idx, line) in sec.lines.iter().enumerate() {
        if let Some(prefix) = insert_before.get(&idx) {
            new_lines.extend(prefix.iter().cloned());
        }
        if !drop_set.contains(&idx) {
            new_lines.push(line.clone());
        }
    }
    let changed = new_lines != sec.lines;
    sec.lines = new_lines;
    changed
}

fn group_bindings_by_slot_fmt<'a>(
    bindings: &'a [ParsedFilterBinding],
    consumed: &HashSet<usize>,
    drop_set: &HashSet<usize>,
    cid: u32,
    index: &'a CharacterDHashIndex,
    analysis: &ModAnalysis,
    filter_meta: &'a HashMap<String, FilterSectionMeta>,
) -> HashMap<(u32, String), Vec<(&'a ParsedFilterBinding, &'a FilterSectionMeta, &'a ResolvedDHashTarget)>> {
    let mut map: HashMap<
        (u32, String),
        Vec<(&'a ParsedFilterBinding, &'a FilterSectionMeta, &'a ResolvedDHashTarget)>,
    > = HashMap::new();
    for b in bindings {
        if consumed.contains(&b.line_idx) || drop_set.contains(&b.line_idx) {
            continue;
        }
        let Some(meta) = filter_meta.get(&b.filter_low) else {
            continue;
        };
        let Some(target) = target_for_filter_on_component(index, cid, meta) else {
            continue;
        };
        let Some(slots) = analysis
            .texture_slots_by_hash
            .get(&target.canonical_hash)
            .and_then(|m| m.get(&cid))
        else {
            continue;
        };
        if slots.len() != 1 {
            continue;
        }
        map.entry((slots[0], meta.fmt_upper.clone()))
            .or_default()
            .push((b, meta, target));
    }
    map
}

fn find_trigger_probe_anchor(
    ini: &IniCstDocument,
    trig: &ResolvedStateTrigger,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    filter_meta: &HashMap<String, FilterSectionMeta>,
) -> Option<(usize, usize, String, String, Vec<u32>)> {
    let target = index.resolve_by_hash(&trig.target_hash)?;
    for &cid in &trig.trigger_cids {
        let Some(slots) = analysis
            .texture_slots_by_hash
            .get(&trig.target_hash)
            .and_then(|m| m.get(&cid))
        else {
            continue;
        };
        if slots.is_empty() || (!trig.is_countdown && slots.len() != 1) {
            continue;
        }
        let mut sorted_slots = slots.clone();
        sorted_slots.sort_unstable();
        sorted_slots.dedup();

        for (sec_idx, sec) in ini.sections.iter().enumerate() {
            if analysis.active_component_id(sec) != Some(cid) {
                continue;
            }
            let scope = ScopeTree::parse(&sec.lines);
            let mut active_bindings: Vec<(usize, &FilterSectionMeta, String, String)> = Vec::new();
            for (line_idx, line) in sec.lines.iter().enumerate() {
                if !is_boilerplate_guarded(&sec.lines, &scope, line_idx) {
                    continue;
                }
                let Some((_, f_low, res_raw)) = parse_filter_ref_line(line) else {
                    continue;
                };
                let Some(meta) = filter_meta.get(&f_low) else {
                    continue;
                };
                let Some(bound_target) = target_for_filter_on_component(index, cid, meta) else {
                    continue;
                };
                let bound_slots = analysis
                    .texture_slots_by_hash
                    .get(&bound_target.canonical_hash)
                    .and_then(|m| m.get(&cid));
                if bound_slots.is_some_and(|s| s.iter().any(|slot_id| sorted_slots.contains(slot_id))) {
                    active_bindings.push((line_idx, meta, res_raw.to_ascii_lowercase(), res_raw));
                }
            }

            let Some((trig_line_idx, trig_meta, trig_res_low, trig_res_raw)) =
                active_bindings.iter().find(|(_, m, _, _)| {
                    target.dh.iter().any(|e| {
                        e.dhash == m.dhash_low && expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(&m.fmt_upper)
                    })
                })
            else {
                continue;
            };

            // Require every competing filter on any trigger slot in the same component scope
            // to bind a distinct resource so `@ps-t<slot> == @<ResTrig>` cannot false-positive.
            let mut has_competing_same_res = false;
            let mut has_any_peer_binding = false;
            for (_, other_meta, other_res_low, _) in &active_bindings {
                if other_meta.dhash_low == trig_meta.dhash_low {
                    continue;
                }
                if other_meta.fmt_upper != trig_meta.fmt_upper {
                    continue;
                }
                has_any_peer_binding = true;
                if other_res_low == trig_res_low {
                    has_competing_same_res = true;
                    break;
                }
            }
            if has_competing_same_res {
                continue;
            }
            if !has_any_peer_binding {
                let too_close_to_peer = sorted_slots.iter().any(|&slot_id| {
                    index.resolve_by_component_slot(cid, slot_id).iter().any(|peer| {
                        if peer.canonical_hash == target.canonical_hash {
                            return false;
                        }
                        peer.dh.iter().any(|e| {
                            expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(&trig_meta.fmt_upper)
                                && u64::from_str_radix(&e.dhash, 16)
                                    .is_ok_and(|pb| (pb ^ trig_meta.dhash_bits).count_ones() < MIN_FORM_HOIST_DIST)
                        })
                    })
                });
                if too_close_to_peer {
                    continue;
                }
            }

            let indent = leading_whitespace(&sec.lines[*trig_line_idx]).to_string();
            return Some((sec_idx, *trig_line_idx, indent, trig_res_raw.clone(), sorted_slots));
        }
    }
    None
}

fn is_boilerplate_guarded(lines: &[String], scope: &ScopeTree, line_idx: usize) -> bool {
    scope.open_ifs_before(line_idx).into_iter().all(|if_idx| {
        let low = lines[if_idx].trim().to_ascii_lowercase();
        let Some(rest) = low.strip_prefix("if").filter(|r| r.starts_with(char::is_whitespace)) else {
            return false;
        };
        let expr = rest.split(';').next().unwrap_or("").trim();
        is_boilerplate_component_guard(expr)
    })
}

fn document_already_probes_check_var(ini: &IniCstDocument, check_var_low: &str) -> bool {
    ini.sections.iter().any(|sec| {
        if !sec.is_texture_override() || sec.component_id().is_none() {
            return false;
        }
        sec.lines.iter().any(|line| {
            let (Some(k), _, _) = parse_line_ref(line) else {
                return false;
            };
            k.trim().eq_ignore_ascii_case(check_var_low)
        })
    })
}

fn infer_state_labels(
    target_trig: &ResolvedDHashTarget,
    trigger_cids: &[u32],
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> (Option<String>, Option<String>) {
    let Some(trig_state) = target_trig.state.as_deref() else {
        return (None, None);
    };
    let mut opp_states: HashSet<String> = HashSet::new();
    for &cid in trigger_cids {
        let Some(slots) = analysis
            .texture_slots_by_hash
            .get(&target_trig.canonical_hash)
            .and_then(|m| m.get(&cid))
        else {
            continue;
        };
        for &slot in slots {
            for peer in index.resolve_by_component_slot(cid, slot) {
                if peer.canonical_hash == target_trig.canonical_hash || peer.is_shared {
                    continue;
                }
                if let Some(st) = peer.state.as_deref() {
                    if st != trig_state {
                        opp_states.insert(st.to_string());
                    }
                }
            }
        }
    }
    let opp = if opp_states.len() == 1 {
        opp_states.into_iter().next()
    } else {
        None
    };
    (Some(trig_state.to_string()), opp)
}

fn collect_present_latches(ini: &IniCstDocument) -> Vec<StateLatch> {
    let mut latches = Vec::new();
    for sec in ini.sections.iter().filter(|s| s.name.eq_ignore_ascii_case("present")) {
        // Look for `if $state != $check { $state = $check }` paired with `$check = 0` / `post $check = 0`,
        // single-variable countdown latches like `post $check_val = $check_val - 1`, or top-level
        // direct per-frame resets like `post $body = 0` written by pure-flag texture overrides.
        let mut reset_vars: HashSet<String> = HashSet::new();
        let mut direct_post_resets: Vec<String> = Vec::new();
        let mut depth = 0usize;
        for line in &sec.lines {
            let trimmed = line.split(';').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let low = trimmed.to_ascii_lowercase();
            if low.starts_with("if") && low.get(2..3).is_some_and(|c| c.starts_with(char::is_whitespace)) {
                depth += 1;
                continue;
            }
            if low == "endif" {
                depth = depth.saturating_sub(1);
                continue;
            }
            let post_stripped =
                crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "post ").map(str::trim);
            let stripped = post_stripped.unwrap_or(trimmed);
            if let (Some(k), Some(v), _) = parse_line_ref(stripped) {
                let kl = k.trim().to_ascii_lowercase();
                if kl.starts_with('$') && v.trim() == "0" {
                    reset_vars.insert(kl.clone());
                    if depth == 0 && post_stripped.is_some() && !kl.contains('\\') && !direct_post_resets.contains(&kl)
                    {
                        direct_post_resets.push(kl);
                    }
                } else if kl.starts_with('$') && is_countdown_decrement_rhs(&kl, v.trim()) {
                    if !latches
                        .iter()
                        .any(|l: &StateLatch| l.state_var == kl && l.check_var == kl && l.is_countdown)
                    {
                        latches.push(StateLatch {
                            state_var: kl.clone(),
                            check_var: kl,
                            is_countdown: true,
                        });
                    }
                }
            }
        }

        let mut i = 0usize;
        while i < sec.lines.len() {
            let low = sec.lines[i].trim().to_ascii_lowercase();
            let Some(rest) = low.strip_prefix("if").filter(|r| r.starts_with(char::is_whitespace)) else {
                i += 1;
                continue;
            };
            let expr = rest.split(';').next().unwrap_or("").trim();
            let Some((lhs, rhs)) = expr.split_once("!=") else {
                i += 1;
                continue;
            };
            let state_var = lhs.trim();
            let check_var = rhs.trim();
            if !state_var.starts_with('$') || !check_var.starts_with('$') || state_var == check_var {
                i += 1;
                continue;
            }
            if !reset_vars.contains(check_var) {
                i += 1;
                continue;
            }
            // Confirm the next active lines are `$state = $check` followed by `endif`.
            let mut j = i + 1;
            let mut assigned = false;
            let mut closed = false;
            while j < sec.lines.len() {
                let t = sec.lines[j].trim();
                if t.is_empty() || t.starts_with(';') {
                    j += 1;
                    continue;
                }
                let tl = t.to_ascii_lowercase();
                if tl == "endif" {
                    closed = true;
                    break;
                }
                if !assigned {
                    if let (Some(k), Some(v), _) = parse_line_ref(t) {
                        if k.trim().eq_ignore_ascii_case(state_var) && v.trim().eq_ignore_ascii_case(check_var) {
                            assigned = true;
                            j += 1;
                            continue;
                        }
                    }
                }
                break;
            }
            if assigned && closed {
                let latch = StateLatch {
                    state_var: state_var.to_string(),
                    check_var: check_var.to_string(),
                    is_countdown: false,
                };
                if !latches
                    .iter()
                    .any(|l: &StateLatch| l.state_var == latch.state_var && l.check_var == latch.check_var)
                {
                    latches.push(latch);
                }
                i = j + 1;
                continue;
            }
            i += 1;
        }

        // Register top-level `post $var = 0` resets that are not already part of a
        // two-variable or countdown latch (e.g. direct `$body = 1` ult-form triggers).
        for var in direct_post_resets {
            if !latches.iter().any(|l| l.check_var == var || l.state_var == var) {
                latches.push(StateLatch {
                    state_var: var.clone(),
                    check_var: var,
                    is_countdown: false,
                });
            }
        }
    }
    latches
}

fn is_countdown_decrement_rhs(var_low: &str, rhs: &str) -> bool {
    let Some((lhs, step_str)) = rhs.split_once('-') else {
        return false;
    };
    lhs.trim().eq_ignore_ascii_case(var_low) && step_str.trim().parse::<i32>().is_ok_and(|n| n > 0)
}

fn collect_written_vars_in_set(lines: &[String], tracked: &HashMap<String, StateLatch>) -> HashSet<String> {
    let mut found = HashSet::new();
    for line in lines {
        let trimmed = line.trim();
        let stripped = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "post ")
            .map(str::trim)
            .unwrap_or(trimmed);
        let (Some(k), _, _) = parse_line_ref(stripped) else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        if tracked.contains_key(&kl) {
            found.insert(kl);
        }
    }
    found
}

fn parse_flag_trigger_body(
    lines: &[String],
    check_low: &str,
    is_countdown: bool,
    allow_this_binding: bool,
    unbacked_resource_sets: Option<(&HashSet<String>, &HashSet<String>)>,
) -> Option<(String, i32)> {
    let mut found: Option<(String, i32)> = None;
    let mut depth = 0usize;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("if").filter(|r| r.starts_with(char::is_whitespace)) {
            let expr = rest.split(';').next().unwrap_or("").trim();
            if !is_boilerplate_component_guard(expr) {
                return None;
            }
            depth += 1;
            continue;
        }
        if low == "endif" || (low.starts_with("endif") && low[5..].trim_start().starts_with(';')) {
            if depth == 0 {
                return None;
            }
            depth -= 1;
            continue;
        }
        if low == "else" || low.starts_with("elif ") {
            return None;
        }
        let (Some(k), Some(v), _) = parse_line_ref(trimmed) else {
            return None;
        };
        let k_trim = k.trim();
        let k_low = k_trim.to_ascii_lowercase();
        if matches!(
            k_low.as_str(),
            "hash" | "match_priority" | "match_type" | "allow_duplicate_hash"
        ) {
            continue;
        }
        if k_low == "this" {
            if allow_this_binding {
                if crate::domain::asset_inventory::normalize_resource_ref(v).is_some() {
                    continue;
                }
                return None;
            }
            if let Some((missing_res, valid_res)) = unbacked_resource_sets {
                if let Some((_, res_name)) = crate::domain::asset_inventory::normalize_resource_ref(v) {
                    let res_key = res_name.replace('/', "\\").to_ascii_lowercase();
                    // Tolerate both declared-empty/missing resources (e.g. VF3.61 `[ResourceEF2]`)
                    // and completely undeclared unqualified echo resources (e.g. VF3.6 `this = ResourceEF2`).
                    if missing_res.contains(&res_key) || (!valid_res.contains(&res_key) && !res_key.contains('\\')) {
                        continue;
                    }
                }
            }
            return None;
        }
        if k_low != check_low {
            return None;
        }
        let val: i32 = v.trim().parse().ok()?;
        let valid_val = if is_countdown { val > 0 } else { val == 0 || val == 1 };
        if !valid_val {
            return None;
        }
        if found.is_some() {
            return None;
        }
        found = Some((k_trim.to_string(), val));
    }
    if depth != 0 {
        return None;
    }
    found
}

fn eval_binary_state_condition(
    expr_low: &str,
    state_var_low: &str,
    assigned_val: i32,
    is_countdown: bool,
) -> Option<bool> {
    let expr = expr_low.trim();
    if is_countdown {
        for (op, then_is_trig) in [("<=", false), (">=", true), ("<", false), (">", true)] {
            if let Some((lhs, rhs)) = expr.split_once(op) {
                let (l, r) = (lhs.trim(), rhs.trim());
                if l == state_var_low && r == "0" {
                    return Some(then_is_trig);
                }
                if r == state_var_low && l == "0" {
                    return Some(!then_is_trig);
                }
                return None;
            }
        }
    }
    if expr == state_var_low {
        return Some(assigned_val != 0);
    }
    if let Some(inner) = expr.strip_prefix('!') {
        if inner.trim() == state_var_low {
            return Some(assigned_val == 0);
        }
    }
    if let Some((lhs, rhs)) = expr.split_once("==") {
        let (l, r) = (lhs.trim(), rhs.trim());
        let val_str = if l == state_var_low {
            r
        } else if r == state_var_low {
            l
        } else {
            return None;
        };
        let num: i32 = val_str.parse().ok()?;
        if num == 0 || num == 1 {
            return Some(num == assigned_val);
        }
        return None;
    }
    if let Some((lhs, rhs)) = expr.split_once("!=") {
        let (l, r) = (lhs.trim(), rhs.trim());
        let val_str = if l == state_var_low {
            r
        } else if r == state_var_low {
            l
        } else {
            return None;
        };
        let num: i32 = val_str.parse().ok()?;
        if num == 0 || num == 1 {
            return Some(num != assigned_val);
        }
        return None;
    }
    None
}

pub(super) fn leading_whitespace(line: &str) -> &str {
    let len = line.len() - line.trim_start().len();
    &line[..len]
}

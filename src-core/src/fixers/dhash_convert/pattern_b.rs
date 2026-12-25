use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        asset_inventory::is_dxgi_srgb, cst::IniCstDocument, filter_registry::FilterRegistry, scope_tree::ScopeTree,
    },
    infra::ini_syntax::parse_line_ref,
};

use super::{
    analyze::ModAnalysis,
    native_format_guard::{
        EnclosingGuardMap, GuardScope, NativeFormatGuardBlock, collect_enclosing_guards, collect_format_capture_vars,
        collect_resource_filenames, find_native_format_guard_blocks, is_guard_scope_satisfiable,
    },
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

pub(super) fn dxgi_compression_family(fmt: &str) -> Option<&'static str> {
    let u = fmt.trim().to_ascii_uppercase();
    if u.starts_with("BC7") {
        Some("BC7")
    } else if u.starts_with("BC5") {
        Some("BC5")
    } else if u.starts_with("BC4") {
        Some("BC4")
    } else if u.starts_with("BC3") {
        Some("BC3")
    } else if u.starts_with("BC2") {
        Some("BC2")
    } else if u.starts_with("BC1") {
        Some("BC1")
    } else if u.starts_with("R8_") {
        Some("R8")
    } else if u.starts_with("R8G8_") {
        Some("R8G8")
    } else if u.starts_with("R16_") {
        Some("R16")
    } else if u.starts_with("B8G8R8A8") {
        Some("BGRA8")
    } else if u.starts_with("R8G8B8A8") {
        Some("RGBA8")
    } else {
        None
    }
}

pub(super) fn select_form_b_candidates<'a>(
    candidates: Vec<&'a ResolvedDHashTarget>,
    res_fmt_hint: Option<&str>,
    res_srgb_hint: Option<bool>,
) -> Vec<&'a ResolvedDHashTarget> {
    let non_shared: Vec<&'a ResolvedDHashTarget> = candidates
        .into_iter()
        .filter(|t| !t.is_shared && !t.no_dhash && !t.dh.is_empty())
        .collect();
    if non_shared.len() <= 1 {
        return non_shared;
    }
    if let Some(fmt_hint) = res_fmt_hint {
        let exact: Vec<&'a ResolvedDHashTarget> = non_shared
            .iter()
            .copied()
            .filter(|t| {
                t.dh.iter()
                    .any(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt_hint))
            })
            .collect();
        if !exact.is_empty() {
            return exact;
        }
    }
    let want_srgb = res_srgb_hint.or_else(|| res_fmt_hint.map(is_dxgi_srgb));
    let pool: Vec<&'a ResolvedDHashTarget> = if let Some(srgb) = want_srgb {
        let srgb_matched: Vec<&'a ResolvedDHashTarget> = non_shared
            .iter()
            .copied()
            .filter(|t| {
                t.dh.iter()
                    .any(|e| is_dxgi_srgb(&expand_dxgi_format_code(&e.format)) == srgb)
            })
            .collect();
        if !srgb_matched.is_empty() {
            srgb_matched
        } else {
            non_shared
        }
    } else {
        non_shared
    };
    if pool.len() > 1 {
        if let Some(want_fam) = res_fmt_hint.and_then(dxgi_compression_family) {
            let fam_matched: Vec<&'a ResolvedDHashTarget> = pool
                .iter()
                .copied()
                .filter(|t| {
                    t.dh.iter()
                        .any(|e| dxgi_compression_family(&expand_dxgi_format_code(&e.format)) == Some(want_fam))
                })
                .collect();
            if !fam_matched.is_empty() {
                return fam_matched;
            }
        }
    }
    pool
}

pub(super) fn select_form_b_entry_matches<'a>(
    entries: &'a [DHashEntry],
    res_fmt_hint: Option<&str>,
    res_srgb_hint: Option<bool>,
) -> Vec<&'a DHashEntry> {
    if entries.len() <= 1 {
        return entries.iter().collect();
    }
    if let Some(fmt_hint) = res_fmt_hint {
        let exact: Vec<&DHashEntry> = entries
            .iter()
            .filter(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt_hint))
            .collect();
        if !exact.is_empty() {
            return exact;
        }
    }
    let want_srgb = res_srgb_hint.or_else(|| res_fmt_hint.map(is_dxgi_srgb));
    let pool: Vec<&'a DHashEntry> = if let Some(srgb) = want_srgb {
        let srgb_matched: Vec<&DHashEntry> = entries
            .iter()
            .filter(|e| is_dxgi_srgb(&expand_dxgi_format_code(&e.format)) == srgb)
            .collect();
        if !srgb_matched.is_empty() {
            srgb_matched
        } else {
            entries.iter().collect()
        }
    } else {
        entries.iter().collect()
    };
    if pool.len() > 1 {
        if let Some(want_fam) = res_fmt_hint.and_then(dxgi_compression_family) {
            let fam_matched: Vec<&DHashEntry> = pool
                .iter()
                .copied()
                .filter(|e| dxgi_compression_family(&expand_dxgi_format_code(&e.format)) == Some(want_fam))
                .collect();
            if !fam_matched.is_empty() {
                return fam_matched;
            }
        }
    }
    pool
}

/// Parses a non-`post` `ps-t<N> = null` / `none` direct slot unbind.
fn parse_direct_ps_slot_unbind(line: &str) -> Option<u32> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with(';')
        || trimmed
            .split_whitespace()
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("post"))
    {
        return None;
    }
    let (Some(k), Some(v), _) = parse_line_ref(line) else {
        return None;
    };
    let slot_num = k
        .trim()
        .to_ascii_lowercase()
        .strip_prefix("ps-t")?
        .parse::<u32>()
        .ok()?;
    let val_low = v.trim().to_ascii_lowercase();
    (val_low == "null" || val_low == "none").then_some(slot_num)
}

/// Parses a hardcoded `ps-t<N> = [ref] Resource...` statement line, ignoring `post` / `null` / `$var`.
pub(super) fn parse_convertible_slot_line(line: &str) -> Option<(u32, String, String, Option<String>)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return None;
    }
    if trimmed
        .split_whitespace()
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("post"))
    {
        return None;
    }

    let (Some(k), Some(v), comment) = parse_line_ref(line) else {
        return None;
    };
    let slot_str = k.trim().to_ascii_lowercase();
    let slot_num = slot_str.strip_prefix("ps-t")?.parse::<u32>().ok()?;

    let mut rhs = v.trim();
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(rhs, "ref ") {
        rhs = rest.trim();
    }
    let clean_rhs = rhs.trim_matches('"');
    let first_tok = clean_rhs.split_whitespace().next().unwrap_or("");
    let lower_tok = first_tok.to_ascii_lowercase();
    if !lower_tok.starts_with("resource") || first_tok != clean_rhs {
        return None;
    }

    let indent: String = line
        .chars()
        .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
        .collect();

    Some((slot_num, indent, first_tok.to_string(), comment.map(|s| s.to_string())))
}

pub(super) fn is_incompatible_float_hint(fmt_hint: Option<&str>, entry_fmt_upper: &str) -> bool {
    fmt_hint.is_some_and(|f| f.ends_with("_FLOAT")) && !entry_fmt_upper.ends_with("_FLOAT")
}

pub(super) fn is_incompatible_srgb_hint(fmt_hint: Option<&str>, entry_fmt_upper: &str) -> bool {
    fmt_hint.is_some_and(is_dxgi_srgb) && !is_dxgi_srgb(entry_fmt_upper)
}

fn is_slot_restoring_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }
    let (Some(k), Some(v), _) = parse_line_ref(line) else {
        return false;
    };
    if k.trim().eq_ignore_ascii_case("run") {
        let t = v.trim().to_ascii_lowercase();
        return t == "restoreinitialtextures"
            || t == "commandlistrestoretexture"
            || t == "commandlisttriggerresourceoverrides"
            || (t.starts_with("commandlist_") && t.ends_with("_triggerresourceoverrides"))
            || (t.contains("restore") && t.contains("texture"));
    }
    false
}

fn is_slot_nulled_before(
    scope: &ScopeTree,
    prior_nulls: &[(usize, u32)],
    restore_indices: &[usize],
    target_idx: usize,
    slot_id: u32,
) -> bool {
    prior_nulls.iter().any(|&(null_idx, null_slot)| {
        null_slot == slot_id
            && scope.dominates(null_idx, target_idx)
            && !restore_indices
                .iter()
                .any(|&r_idx| r_idx > null_idx && r_idx < target_idx && scope.dominates(r_idx, target_idx))
    })
}

fn collect_valid_pattern_a_target_resources(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> (HashMap<String, HashSet<String>>, HashSet<(String, String)>) {
    let mut map: HashMap<String, HashSet<String>> = HashMap::new();
    let mut unconditional_owners: HashSet<(String, String)> = HashSet::new();
    for sec in ini.iter_texture_overrides() {
        let Some(h) = sec.get_value_ref("hash") else {
            continue;
        };
        let Some(target) = index.resolve_by_hash(h) else {
            continue;
        };
        if target.is_shared || target.no_dhash {
            continue;
        }
        let cf = sec.to_control_flow();
        let (_, resources, _, _, _) = crate::domain::dhash_lifecycle::strip_this_and_presence_flags(&cf);
        if resources.is_empty()
            || crate::domain::dhash_lifecycle::all_resources_missing(&resources, &analysis.resources.missing_resources)
        {
            continue;
        }
        let mut binding_cf = cf;
        binding_cf.retain_this_bindings_only();
        binding_cf.strip_outer_object_detected();
        let is_uncond = !binding_cf.to_lines().iter().any(|l| {
            matches!(
                crate::domain::scope_tree::CfKeyword::parse(l),
                Some(
                    crate::domain::scope_tree::CfKeyword::If(_)
                        | crate::domain::scope_tree::CfKeyword::Elif(_)
                        | crate::domain::scope_tree::CfKeyword::Else
                )
            )
        });
        let entry = map.entry(target.canonical_hash.clone()).or_default();
        for res in resources {
            let res_low = res.to_ascii_lowercase();
            entry.insert(res_low.clone());
            if is_uncond {
                unconditional_owners.insert((target.canonical_hash.clone(), res_low));
            }
        }
    }

    // Also include already-converted `ps-t[Filter*] = ref <Res>` bindings so pass 2 stays idempotent
    // after legacy Pattern A overrides have been removed.
    let filter_specs: HashMap<String, (String, String)> = ini
        .iter_filters()
        .filter_map(|sec| {
            let fmt = sec.get_value_ref("match_format")?.trim().to_ascii_uppercase();
            let dh = sec.get_value_ref("match_dhash")?.trim().to_ascii_lowercase();
            Some((sec.name.trim().to_ascii_lowercase(), (fmt, dh)))
        })
        .collect();
    if !filter_specs.is_empty() {
        for sec in &ini.sections {
            if analysis.effective_component_id(sec).is_none() {
                continue;
            }
            for line in &sec.lines {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                let key_low = k.trim().to_ascii_lowercase();
                let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) else {
                    continue;
                };
                let Some((fmt_upper, dh_low)) = filter_specs.get(filter_name.trim()) else {
                    continue;
                };
                let Some((_, raw_res)) = crate::domain::asset_inventory::normalize_resource_ref(v) else {
                    continue;
                };
                let res_low = raw_res.to_ascii_lowercase();
                if analysis.resources.missing_resources.contains(&res_low) {
                    continue;
                }
                for canon_hash in analysis.texture_slots_by_hash.keys() {
                    let Some(target) = index.resolve_by_hash(canon_hash) else {
                        continue;
                    };
                    if target.is_shared || target.no_dhash {
                        continue;
                    }
                    let matches_entry = |e: &DHashEntry| {
                        expand_dxgi_format_code(&e.format)
                            .trim()
                            .eq_ignore_ascii_case(fmt_upper)
                            && e.dhash.trim().eq_ignore_ascii_case(dh_low)
                    };
                    let matches = target.dh.iter().any(matches_entry)
                        || target
                            .state_variants
                            .iter()
                            .any(|(_, entries)| entries.iter().any(matches_entry));
                    if matches {
                        map.entry(target.canonical_hash.clone())
                            .or_default()
                            .insert(res_low.clone());
                    }
                }
            }
        }
    }
    (map, unconditional_owners)
}

fn is_secondary_slot_hijacked(
    target: &ResolvedDHashTarget,
    cid: u32,
    slot_id: u32,
    res_low: &str,
    analysis: &ModAnalysis,
    pattern_a_target_resources: &HashMap<String, HashSet<String>>,
) -> bool {
    let is_non_primary = analysis
        .texture_slots_by_hash
        .get(&target.canonical_hash)
        .and_then(|m| m.get(&cid))
        .is_some_and(|slots| slots.len() > 1 && Some(slot_id) != slots.iter().copied().min());
    is_non_primary
        && pattern_a_target_resources
            .get(&target.canonical_hash)
            .is_some_and(|res_set| !res_set.contains(res_low))
}

fn filter_pattern_a_claimed_peers<'a>(
    candidates: Vec<&'a ResolvedDHashTarget>,
    cid: u32,
    slot_id: u32,
    res_low: &str,
    analysis: &ModAnalysis,
    pattern_a_target_resources: &HashMap<String, HashSet<String>>,
    prefer_exact_when_all_claimed: bool,
) -> (Vec<&'a ResolvedDHashTarget>, bool) {
    let filtered: Vec<&'a ResolvedDHashTarget> = candidates
        .into_iter()
        .filter(|t| !is_secondary_slot_hijacked(t, cid, slot_id, res_low, analysis, pattern_a_target_resources))
        .collect();
    if filtered.len() <= 1 {
        return (filtered, false);
    }
    let unclaimed_exists = filtered
        .iter()
        .any(|t| !pattern_a_target_resources.contains_key(&t.canonical_hash));
    // When every remaining candidate is already claimed by Pattern A on a conditional
    // line, keep all candidates so Pattern B defers to Pattern A unconditionally
    // instead of trapping one target behind the branch condition.
    if !prefer_exact_when_all_claimed && !unclaimed_exists {
        return (filtered, false);
    }
    // Prefer targets explicitly claimed by Pattern A for this exact resource over
    // unclaimed peers on the same `(cid, slot)` (e.g. `ResourceS` owned by `63e009b9`
    // must not also match an unclaimed `0c9de429` lightmap sharing slot 2).
    let exact_matches: Vec<&'a ResolvedDHashTarget> = filtered
        .iter()
        .copied()
        .filter(|t| {
            pattern_a_target_resources
                .get(&t.canonical_hash)
                .is_some_and(|res_set| res_set.contains(res_low))
        })
        .collect();
    if !exact_matches.is_empty() {
        let narrowed = exact_matches.len() < filtered.len();
        return (exact_matches, narrowed);
    }
    // Otherwise exclude targets explicitly claimed by Pattern A for a different resource
    // only when at least one unclaimed candidate remains on this `(cid, slot)`.
    let remaining: Vec<&'a ResolvedDHashTarget> = filtered
        .iter()
        .copied()
        .filter(|t| {
            !pattern_a_target_resources
                .get(&t.canonical_hash)
                .is_some_and(|res_set| !res_set.contains(res_low))
        })
        .collect();
    if remaining.is_empty() {
        (filtered, false)
    } else {
        (remaining, false)
    }
}

fn intersect_enclosing_slot_formats(enclosing_scopes: &[&GuardScope], slot_id: u32) -> Option<Vec<&'static str>> {
    let mut result: Option<Vec<&'static str>> = None;
    for scope in enclosing_scopes {
        if let Some(fmts) = scope.guard.slot_formats.get(&slot_id) {
            result = Some(match result {
                None => fmts.clone(),
                Some(prev) => prev.into_iter().filter(|f| fmts.contains(f)).collect(),
            });
        }
    }
    result
}

fn target_matches_allowed_formats(target: &ResolvedDHashTarget, allowed_fmts: &[&'static str]) -> bool {
    let any_matches = |entries: &[DHashEntry]| {
        entries.iter().any(|e| {
            let entry_fmt = expand_dxgi_format_code(&e.format);
            allowed_fmts.iter().any(|f| entry_fmt.eq_ignore_ascii_case(f))
        })
    };
    any_matches(&target.dh) || target.state_variants.iter().any(|(_, list)| any_matches(list))
}

fn narrow_by_guard_formats<'a>(
    raw_candidates: Vec<&'a ResolvedDHashTarget>,
    enclosing_scopes: &[&GuardScope],
    slot_id: u32,
    cid: u32,
    index: &'a CharacterDHashIndex,
    fmt_hint: Option<&str>,
    srgb_hint: Option<bool>,
) -> Vec<&'a ResolvedDHashTarget> {
    let Some(allowed_fmts) = intersect_enclosing_slot_formats(enclosing_scopes, slot_id) else {
        return raw_candidates;
    };
    if allowed_fmts.is_empty() {
        return Vec::new();
    }
    let filtered: Vec<&'a ResolvedDHashTarget> = raw_candidates
        .into_iter()
        .filter(|t| target_matches_allowed_formats(t, &allowed_fmts))
        .collect();
    if !filtered.is_empty() {
        return filtered;
    }

    // Secondary-pass Diffuse binding on `ps-t0` (`if ps-t0->format == 99`) when primary C(cid) Diffuse is at slot 3.
    let srgb_only = allowed_fmts.iter().all(|f| f.eq_ignore_ascii_case("BC7_UNORM_SRGB"));
    let hint_srgb_ok = srgb_hint != Some(false) && fmt_hint.is_none_or(is_dxgi_srgb);
    if slot_id == 0 && srgb_only && hint_srgb_ok {
        return index
            .resolve_by_component_type(cid, "D")
            .into_iter()
            .filter(|t| !t.is_shared && !t.no_dhash && target_matches_allowed_formats(t, &allowed_fmts))
            .collect();
    }

    Vec::new()
}

pub(super) fn collapse_state_variant_candidates<'a>(
    candidates: Vec<&'a ResolvedDHashTarget>,
) -> Vec<&'a ResolvedDHashTarget> {
    if candidates.len() <= 1 {
        return candidates;
    }
    let child_hashes: HashSet<&str> = candidates
        .iter()
        .flat_map(|t| t.state_variant_hashes.iter().map(String::as_str))
        .collect();
    if child_hashes.is_empty() {
        return candidates;
    }
    let roots: Vec<&'a ResolvedDHashTarget> = candidates
        .iter()
        .copied()
        .filter(|t| !child_hashes.contains(t.canonical_hash.as_str()))
        .collect();
    if roots.len() == 1 { roots } else { candidates }
}

struct SectionGuardContext {
    enclosing_map: EnclosingGuardMap,
    scope_satisfiable: Vec<bool>,
}

impl SectionGuardContext {
    fn build(
        lines: &[String],
        cid: u32,
        format_vars: &HashMap<String, u32>,
        index: &CharacterDHashIndex,
        res_filenames: &HashMap<String, String>,
    ) -> Self {
        let enclosing_map = collect_enclosing_guards(lines, format_vars);
        let scope_satisfiable = enclosing_map
            .scopes
            .iter()
            .map(|scope| is_guard_scope_satisfiable(scope, lines, cid, index, res_filenames))
            .collect();
        Self {
            enclosing_map,
            scope_satisfiable,
        }
    }

    fn is_line_unsatisfiable(&self, line_idx: usize) -> bool {
        self.enclosing_map
            .line_scopes
            .get(&line_idx)
            .is_some_and(|ids| ids.iter().any(|&id| !self.scope_satisfiable[id]))
    }

    fn enclosing_scopes_for_line(&self, line_idx: usize) -> Vec<&GuardScope> {
        self.enclosing_map
            .line_scopes
            .get(&line_idx)
            .map(|ids| ids.iter().map(|&id| &self.enclosing_map.scopes[id]).collect())
            .unwrap_or_default()
    }
}

fn index_guard_blocks_by_line(blocks: &[NativeFormatGuardBlock]) -> HashMap<usize, usize> {
    let mut map = HashMap::new();
    for (block_idx, block) in blocks.iter().enumerate() {
        for branch in &block.branches {
            for li in branch.body_start..branch.body_end {
                map.insert(li, block_idx);
            }
        }
    }
    map
}

pub(super) fn is_resource_compatible_with_r8(
    res_low: &str,
    analysis: &ModAnalysis,
    res_binds_non_r8: &HashSet<String>,
) -> bool {
    if res_binds_non_r8.contains(res_low) {
        return false;
    }
    if analysis.resources.srgb_hints.get(res_low) == Some(&true)
        || analysis
            .resources
            .format_hints
            .get(res_low)
            .is_some_and(|f| is_dxgi_srgb(f))
    {
        return false;
    }
    true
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
            let raw_candidates = narrow_by_guard_formats(
                index.resolve_by_component_slot(cid, slot_id),
                &enclosing_scopes,
                slot_id,
                cid,
                index,
                fmt_hint,
                srgb_hint,
            );
            let (filtered_cands, _) = filter_pattern_a_claimed_peers(
                select_form_b_candidates(raw_candidates, fmt_hint, srgb_hint),
                cid,
                slot_id,
                &res_low,
                analysis,
                &pattern_a_target_resources,
                true,
            );
            let mut candidates: Vec<_> = collapse_state_variant_candidates(filtered_cands);
            if let Some(info) = state_ctx.branch_info_for_line(&state_branches, idx) {
                candidates = state_ctx.narrow_candidates_for_branch(candidates, &info);
            }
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
            if let Some(null_slot) = parse_direct_ps_slot_unbind(line) {
                prior_nulls.push((idx, null_slot));
                if scope.is_unconditional_at(idx) {
                    owned_slots.insert((cid, null_slot));
                    null_unbind_slots.insert((cid, null_slot));
                }
                continue;
            }

            let Some((slot_id, indent, res_name, comment)) = parse_convertible_slot_line(line) else {
                continue;
            };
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

            let guard_block_idx = line_to_block.get(&idx).copied();
            let enclosing_scopes = guard_ctx
                .map(|ctx| ctx.enclosing_scopes_for_line(idx))
                .unwrap_or_default();
            let allowed_slot_formats = intersect_enclosing_slot_formats(&enclosing_scopes, slot_id);
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            let branch_info = state_ctx.branch_info_for_line(&state_branches, idx);
            let resolve_for_slot = |query_slot: u32| {
                let raw = narrow_by_guard_formats(
                    index.resolve_by_component_slot(cid, query_slot),
                    &enclosing_scopes,
                    query_slot,
                    cid,
                    index,
                    fmt_hint,
                    srgb_hint,
                );
                let (filtered_cands, narrowed_by_exact_match) = filter_pattern_a_claimed_peers(
                    select_form_b_candidates(raw, fmt_hint, srgb_hint),
                    cid,
                    query_slot,
                    &res_low,
                    analysis,
                    &pattern_a_target_resources,
                    is_unconditional,
                );
                let mut cands: Vec<_> = collapse_state_variant_candidates(filtered_cands);
                if let Some(ref info) = branch_info {
                    cands = state_ctx.narrow_candidates_for_branch(cands, info);
                }
                (cands, narrowed_by_exact_match)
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
            let (mut candidates, mut narrowed_by_exact_match) = resolve_for_slot(slot_id);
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
            // bindings cannot be disambiguated without guessing branch-to-form semantics, so stay native.
            if candidates.is_empty() || (!is_unconditional && !shared_across_branches && candidates.len() > 1) {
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
                    owned_filters.insert((cid, fmt_upper.clone(), dh_low.clone()));
                    if is_direct_component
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
                // Claim Pattern A precedence only when Pattern B actually converts this slot line,
                // so skipped conditional multi-candidate `ps-tN` slots fall back to Pattern A instead
                // of suppressing both Pattern B and Pattern A.
                owned_slots.insert((cid, effective_slot_id));
                let drop_prev_wmf = idx > 0
                    && sec.lines[idx - 1]
                        .trim_start()
                        .to_ascii_lowercase()
                        .starts_with("; @wmf(");
                staged_lines.push(StagedPatternBLine {
                    line_idx: idx,
                    drop_prev_wmf,
                    guard_block_idx,
                    indent,
                    res_name,
                    comment_suffix,
                    anchor_section,
                    entries: staged_entries,
                });
            }
        }

        if !staged_lines.is_empty() || !drop_lines.is_empty() {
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

pub(super) fn has_draw_boundary_between(lines: &[String], a: usize, b: usize) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if hi <= lo + 1 {
        return false;
    }
    lines[(lo + 1)..hi].iter().any(|l| {
        let trimmed = l.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            return false;
        }
        let (Some(k), v, _) = parse_line_ref(l) else {
            return false;
        };
        let key_low = k.trim().to_ascii_lowercase();
        matches!(
            key_low.as_str(),
            "drawindexed" | "draw" | "drawauto" | "drawindexedinstanced"
        ) || (key_low == "run"
            && v.is_some_and(|val| {
                let vl = val.trim().to_ascii_lowercase();
                vl.starts_with("customshader")
            }))
    })
}

pub(super) fn collect_existing_filter_bindings(lines: &[String]) -> HashMap<String, Vec<(usize, String)>> {
    let mut map: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    for (idx, line) in lines.iter().enumerate() {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        let key_low = k.trim().to_ascii_lowercase();
        let Some(fname) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        let fname_low = fname.trim().to_string();
        if fname_low.is_empty() {
            continue;
        }
        let res_low = crate::domain::asset_inventory::normalize_resource_ref(v)
            .map(|(_, r)| r.replace('/', "\\").to_ascii_lowercase())
            .unwrap_or_else(|| {
                let trimmed = v.trim();
                if trimmed.eq_ignore_ascii_case("null") {
                    "null".to_string()
                } else {
                    String::new()
                }
            });
        if !res_low.is_empty() {
            map.entry(fname_low).or_default().push((idx, res_low));
        }
    }
    map
}

pub(super) fn has_same_branch_emitted_filter(
    emitted: &HashMap<String, Vec<(usize, String)>>,
    lines: &[String],
    scope: &ScopeTree,
    filter_name_low: &str,
    line_idx: usize,
    _res_low: &str,
) -> bool {
    let Some(prevs) = emitted.get(filter_name_low) else {
        return false;
    };
    prevs.iter().any(|(prev_idx, _)| {
        scope.same_branch(*prev_idx, line_idx) && !has_draw_boundary_between(lines, *prev_idx, line_idx)
    })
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
        let filter_name = filter_reg.ensure_filter_with_hint(
            &item.entry,
            line.anchor_section.as_deref(),
            Some(&line.res_name),
            Some(&item.semantic_name),
        );
        if emitted_pairs.insert((filter_name.to_ascii_lowercase(), res_low.clone())) {
            rendered.push(format!(
                "{}ps-t[{}] = ref {}{}",
                indent, filter_name, line.res_name, line.comment_suffix
            ));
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
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &item.entry,
                    line.anchor_section.as_deref(),
                    Some(&line.res_name),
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
                replacement_lines.push(format!(
                    "{}ps-t[{}] = ref {}{}",
                    line.indent, filter_name, line.res_name, line.comment_suffix
                ));
            }
            if !replacement_lines.is_empty() {
                line_replacements.insert(line.line_idx, replacement_lines);
            } else {
                drop_lines.insert(line.line_idx);
            }
        }

        for (block_idx, block_lines) in by_block {
            let block = &section_stage.guard_blocks[block_idx];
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

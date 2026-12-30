use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{asset_inventory::is_dxgi_srgb, cst::IniCstDocument},
    infra::ini_syntax::parse_line_ref,
};

use super::super::{
    analyze::ModAnalysis,
    native_format_guard::{GuardScope, extract_embedded_tex_hash},
};

pub(in super::super) fn dxgi_compression_family(fmt: &str) -> Option<&'static str> {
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

pub(in super::super) fn select_form_b_candidates<'a>(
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

pub(in super::super) fn select_form_b_entry_matches<'a>(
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

pub(in super::super) fn is_incompatible_float_hint(fmt_hint: Option<&str>, entry_fmt_upper: &str) -> bool {
    fmt_hint.is_some_and(|f| f.ends_with("_FLOAT")) && !entry_fmt_upper.ends_with("_FLOAT")
}

pub(in super::super) fn is_incompatible_srgb_hint(fmt_hint: Option<&str>, entry_fmt_upper: &str) -> bool {
    fmt_hint.is_some_and(is_dxgi_srgb) && !is_dxgi_srgb(entry_fmt_upper)
}

pub(super) fn collect_valid_pattern_a_target_resources(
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

pub(super) fn filter_pattern_a_claimed_peers<'a>(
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

pub(super) fn intersect_enclosing_slot_formats(
    enclosing_scopes: &[&GuardScope],
    slot_id: u32,
) -> Option<Vec<&'static str>> {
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

pub(super) fn narrow_by_guard_formats<'a>(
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

pub(in super::super) fn collapse_state_variant_candidates<'a>(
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

pub(in super::super) fn is_resource_compatible_with_r8(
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

pub(super) fn resolve_embedded_hash_target<'a>(
    res_name: &str,
    res_low: &str,
    res_filenames: &HashMap<String, String>,
    index: &'a CharacterDHashIndex,
) -> Option<&'a ResolvedDHashTarget> {
    let fname = res_filenames.get(res_low).map(String::as_str);
    let hash = extract_embedded_tex_hash(res_name, fname)?;
    let target = index.resolve_by_hash(&hash)?;
    if target.dh.is_empty() || target.no_dhash || target.is_shared {
        return None;
    }
    Some(target)
}

/// Expands an embedded-hash target with its opposite-state peers (e.g. `normal` + `ult`)
/// occupying the same `(cid, slot)` and texture type so mods that name resources after the
/// `normal` hash still match during `ult` and other character states.
pub(super) fn expand_embedded_hash_state_peers<'a>(
    embedded: &'a ResolvedDHashTarget,
    cid: u32,
    slot_id: u32,
    index: &'a CharacterDHashIndex,
) -> Vec<&'a ResolvedDHashTarget> {
    let mut out = vec![embedded];
    let Some(embedded_state) = embedded.state.as_deref() else {
        return out;
    };
    if !embedded.component_ids.contains(&cid) {
        return out;
    }
    for peer in index.resolve_by_component_slot(cid, slot_id) {
        if peer.canonical_hash == embedded.canonical_hash || peer.is_shared || peer.no_dhash || peer.dh.is_empty() {
            continue;
        }
        let Some(peer_state) = peer.state.as_deref() else {
            continue;
        };
        if peer_state.eq_ignore_ascii_case(embedded_state) {
            continue;
        }
        if !embedded.meta_type.is_empty()
            && !peer.meta_type.is_empty()
            && !embedded.meta_type.eq_ignore_ascii_case(&peer.meta_type)
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing| existing.canonical_hash == peer.canonical_hash)
        {
            out.push(peer);
        }
    }
    out
}

/// Returns true when `candidates` consists exclusively of distinct-state peers
/// (e.g. `normal` + `ult`) for the same semantic texture slot.
pub(super) fn are_distinct_state_peers(candidates: &[&ResolvedDHashTarget]) -> bool {
    if candidates.len() < 2 {
        return false;
    }
    let mut seen_states: HashSet<String> = HashSet::new();
    for t in candidates {
        let Some(st) = t.state.as_deref() else {
            return false;
        };
        if !seen_states.insert(st.to_ascii_lowercase()) {
            return false;
        }
    }
    true
}

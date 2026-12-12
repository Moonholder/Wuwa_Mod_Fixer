use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        asset_inventory::is_dxgi_srgb, cst::IniCstDocument, filter_registry::FilterRegistry, scope_tree::ScopeTree,
    },
    infra::ini_syntax::parse_line_ref,
};

use super::analyze::ModAnalysis;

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
    pub(super) indent: String,
    pub(super) res_name: String,
    pub(super) comment_suffix: String,
    pub(super) anchor_section: Option<String>,
    pub(super) entries: Vec<StagedPatternBEntry>,
}

pub(super) struct StagedPatternBSection {
    pub(super) lines: Vec<StagedPatternBLine>,
    pub(super) drop_lines: HashSet<usize>,
}

pub(super) struct StagedPatternBPlan {
    pub(super) by_section: HashMap<String, StagedPatternBSection>,
    pub(super) owned_filters: HashSet<(u32, String, String)>,
    pub(super) owned_slots: HashSet<(u32, u32)>,
    pub(super) propagations: Vec<PatternBSiblingPropagation>,
}

fn dxgi_compression_family(fmt: &str) -> Option<&'static str> {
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
    if rhs.len() >= 4 && rhs[..4].eq_ignore_ascii_case("ref ") {
        rhs = rhs[4..].trim();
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
    rabbitfx_owned_slots: &HashSet<(u32, u32)>,
    rabbitfx_owned_slot_resources: &HashSet<(u32, u32, String)>,
) -> StagedPatternBPlan {
    let mut by_section: HashMap<String, StagedPatternBSection> = HashMap::new();
    let mut owned_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut owned_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut propagations: Vec<PatternBSiblingPropagation> = Vec::new();
    let claimed_override_dhashes: HashSet<String> = super::pattern_a::collect_override_owned_dhashes(ini, index)
        .into_values()
        .flatten()
        .collect();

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
    let mut res_binds_non_r8: HashSet<String> = HashSet::new();
    for sec in &ini.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        if !analysis.active_components.contains(&cid) {
            continue;
        }
        let sec_name_low = sec.name.to_ascii_lowercase();
        for line in &sec.lines {
            if let (Some(k), Some(v), _) = parse_line_ref(line) {
                let key_low = k.trim().to_ascii_lowercase();
                if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                    if filter_formats
                        .get(filter_name.trim())
                        .is_some_and(|fmt| fmt != "R8_UNORM")
                    {
                        let clean = v.trim().trim_matches('"');
                        let rhs = if clean.len() >= 4 && clean[..4].eq_ignore_ascii_case("ref ") {
                            clean[4..].trim()
                        } else {
                            clean
                        };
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
            let raw_candidates = index.resolve_by_component_slot(cid, slot_id);
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            let candidates = select_form_b_candidates(raw_candidates, fmt_hint, srgb_hint);
            for target in &candidates {
                for entry in select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint) {
                    let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                    if fmt_upper != "R8_UNORM" {
                        res_binds_non_r8.insert(res_low.clone());
                    }
                }
            }
        }
    }

    for sec in &ini.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        if !analysis.active_components.contains(&cid) {
            continue;
        }
        let sec_name_low = sec.name.to_ascii_lowercase();
        let scope = ScopeTree::parse(&sec.lines);
        let mut staged_lines: Vec<StagedPatternBLine> = Vec::new();
        let mut drop_lines: HashSet<usize> = HashSet::new();

        for (idx, line) in sec.lines.iter().enumerate() {
            if let Some(null_slot) = parse_direct_ps_slot_unbind(line) {
                if scope.is_unconditional_at(idx) {
                    owned_slots.insert((cid, null_slot));
                }
                continue;
            }

            let Some((slot_id, indent, res_name, comment)) = parse_convertible_slot_line(line) else {
                continue;
            };

            let slot_key = format!("ps-t{}", slot_id);
            if pending_slots.contains(&(sec_name_low.clone(), slot_key)) {
                continue;
            }
            let res_low = res_name.to_ascii_lowercase();
            let is_unconditional = scope.is_unconditional_at(idx);
            if rabbitfx_owned_slots.contains(&(cid, slot_id)) {
                // RabbitFX TSR has higher runtime precedence; drop shadowed ps-tN bindings
                // referencing a resource already converted via RabbitFX TSR in this component.
                // Any control-flow shells emptied by these drops are pruned during apply.
                if rabbitfx_owned_slot_resources.contains(&(cid, slot_id, res_low)) {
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
                log::warn!(
                    "Skipping dhash conversion for `{}` in `[{}]`: referenced resource file is missing or unbacked ({})",
                    line.trim(),
                    sec.name,
                    res_name
                );
                continue;
            }

            let raw_candidates = index.resolve_by_component_slot(cid, slot_id);
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            let candidates = select_form_b_candidates(raw_candidates, fmt_hint, srgb_hint);

            // Deterministic boundary: inside custom conditional branches, multi-candidate `(cid, slot)`
            // bindings cannot be disambiguated without guessing branch-to-form semantics, so stay native.
            if candidates.is_empty() || (!is_unconditional && candidates.len() > 1) {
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
                    had_any_entry = true;
                    let fmt_upper = expand_dxgi_format_code(&adjusted_entry.format)
                        .trim()
                        .to_ascii_uppercase();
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
                    if is_unconditional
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
                owned_slots.insert((cid, slot_id));
                let drop_prev_wmf = idx > 0
                    && sec.lines[idx - 1]
                        .trim_start()
                        .to_ascii_lowercase()
                        .starts_with("; @wmf(");
                staged_lines.push(StagedPatternBLine {
                    line_idx: idx,
                    drop_prev_wmf,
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
                sec_name_low,
                StagedPatternBSection {
                    lines: staged_lines,
                    drop_lines,
                },
            );
        }
    }

    StagedPatternBPlan {
        by_section,
        owned_filters,
        owned_slots,
        propagations,
    }
}

pub(super) fn materialize_pattern_b(
    staged: HashMap<String, StagedPatternBSection>,
    filter_reg: &mut FilterRegistry,
) -> HashMap<String, PatternBSectionPlan> {
    let mut section_plans = HashMap::new();
    for (sec_name_low, section_stage) in staged {
        let mut line_replacements = HashMap::new();
        let mut drop_lines = section_stage.drop_lines;

        for line in section_stage.lines {
            if line.drop_prev_wmf {
                drop_lines.insert(line.line_idx - 1);
            }
            let mut emitted_filters = HashSet::new();
            let mut replacement_lines = Vec::new();
            for item in &line.entries {
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &item.entry,
                    line.anchor_section.as_deref(),
                    Some(&line.res_name),
                    Some(&item.semantic_name),
                );
                if emitted_filters.insert(filter_name.to_ascii_lowercase()) {
                    replacement_lines.push(format!(
                        "{}ps-t[{}] = ref {}{}",
                        line.indent, filter_name, line.res_name, line.comment_suffix
                    ));
                }
            }
            if !replacement_lines.is_empty() {
                line_replacements.insert(line.line_idx, replacement_lines);
            }
        }

        if !line_replacements.is_empty() || !drop_lines.is_empty() {
            section_plans.insert(
                sec_name_low,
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

use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        asset_inventory::is_dxgi_srgb,
        cst::IniCstDocument,
        dhash_lifecycle::is_pure_format_tag_section,
        filter_registry::FilterRegistry,
        scope_tree::{CfKeyword, ScopeTree},
    },
    infra::ini_syntax::parse_line_ref,
};

use super::{
    analyze::ModAnalysis,
    pattern_a::collect_override_owned_dhashes,
    pattern_b::{
        PatternBSectionPlan, dxgi_compression_family, is_incompatible_float_hint, is_resource_compatible_with_r8,
        parse_convertible_slot_line, select_form_b_entry_matches,
    },
};

const RESERVED_EXTERNAL_SHADER_FIS: [f64; 4] = [1718.1, 3381.3333, 3381.4444, 3381.7777];

pub(super) struct FormatFilterRegistry {
    tags: Vec<(f64, &'static str)>,
    section_tags: Vec<(usize, f64)>,
    defined_shader_fis: Vec<f64>,
}

impl FormatFilterRegistry {
    /// Discovers pure hashless `[TextureOverride*]` format-tag sections and defined shader `filter_index` values.
    pub(super) fn from_document(ini: &IniCstDocument) -> Self {
        let mut tags = Vec::new();
        let mut section_tags = Vec::new();
        let mut defined_shader_fis = RESERVED_EXTERNAL_SHADER_FIS.to_vec();

        for (sec_idx, sec) in ini.sections.iter().enumerate() {
            let name_low = sec.name.to_ascii_lowercase();
            if name_low.starts_with("shaderoverride") {
                if let Some(fi) = sec.get_value_ref("filter_index").and_then(parse_finite_f64) {
                    defined_shader_fis.push(fi);
                }
                continue;
            }
            if !is_pure_format_tag_section(sec) {
                continue;
            }
            let Some(fmt) = sec.get_value_ref("match_format") else {
                continue;
            };
            let Some(fam) = dxgi_compression_family(fmt) else {
                continue;
            };
            let Some(fi) = sec.get_value_ref("filter_index").and_then(parse_finite_f64) else {
                continue;
            };
            tags.push((fi, fam));
            section_tags.push((sec_idx, fi));
        }

        Self {
            tags,
            section_tags,
            defined_shader_fis,
        }
    }

    pub(super) fn has_tags(&self) -> bool {
        !self.tags.is_empty()
    }

    pub(super) fn allowed_families(&self, val: f64) -> HashSet<&'static str> {
        self.tags
            .iter()
            .filter(|(tag_val, _)| (*tag_val - val).abs() < 1e-6)
            .map(|(_, fam)| *fam)
            .collect()
    }

    fn is_shader_fi_defined(&self, val: f64) -> bool {
        self.defined_shader_fis.iter().any(|&fi| (fi - val).abs() < 1e-6)
    }
}

pub(super) struct StagedFormatDispatchBinding {
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) res_name: String,
    pub(super) anchor_section: Option<String>,
    pub(super) semantic_name: String,
}

pub(super) struct StagedFormatDispatchChain {
    pub(super) replace_line_idx: usize,
    pub(super) endif_idx: usize,
    pub(super) indent: String,
    pub(super) drop_lines: Vec<usize>,
    pub(super) unconditional: bool,
    pub(super) resets_before: bool,
    pub(super) bindings: Vec<StagedFormatDispatchBinding>,
}

pub(super) struct StagedFormatDispatchPlan {
    pub(super) by_section: HashMap<usize, Vec<StagedFormatDispatchChain>>,
    pub(super) extra_drop_lines: HashMap<usize, HashSet<usize>>,
    pub(super) claimed_lines: HashMap<usize, HashSet<usize>>,
    pub(super) owned_filters: HashSet<(u32, String, String)>,
    pub(super) owned_slots: HashSet<(u32, u32)>,
    pub(super) sections_to_remove: HashSet<usize>,
}

impl Default for StagedFormatDispatchPlan {
    fn default() -> Self {
        Self {
            by_section: HashMap::new(),
            extra_drop_lines: HashMap::new(),
            claimed_lines: HashMap::new(),
            owned_filters: HashSet::new(),
            owned_slots: HashSet::new(),
            sections_to_remove: HashSet::new(),
        }
    }
}

struct ParsedSlotAssign {
    slot_id: u32,
    res_name: String,
}

struct RawBranch {
    cond: Vec<(u32, HashSet<&'static str>)>,
    body: Vec<ParsedSlotAssign>,
}

struct RawFormatChain {
    start_idx: usize,
    endif_idx: usize,
    indent: String,
    branches: Vec<RawBranch>,
}

fn parse_finite_f64(raw: &str) -> Option<f64> {
    let v: f64 = raw.trim().parse().ok()?;
    v.is_finite().then_some(v)
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if let Some(inner) = trimmed.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
            let mut depth = 0i32;
            let mut balanced = true;
            for ch in inner.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            balanced = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if balanced && depth == 0 {
                s = inner;
                continue;
            }
        }
        return trimmed;
    }
}

/// Parses a pure format-guard condition (`ps-t<N> == <tag> [&& ...]`), rejecting `$var`, `||`, or `ps ==`.
fn parse_format_guard_condition(
    cond: &str,
    registry: &FormatFilterRegistry,
) -> Option<Vec<(u32, HashSet<&'static str>)>> {
    if cond.contains("||") || cond.contains('$') {
        return None;
    }
    let mut clauses = Vec::new();
    for raw_clause in cond.split("&&") {
        let clause = strip_outer_parens(raw_clause);
        if clause == "1" {
            continue;
        }
        let (lhs, rhs) = clause.split_once("==")?;
        if rhs.contains('=') || lhs.contains(['!', '<', '>']) || rhs.contains(['!', '<', '>']) {
            return None;
        }
        let slot_id = lhs
            .trim()
            .to_ascii_lowercase()
            .strip_prefix("ps-t")?
            .parse::<u32>()
            .ok()?;
        let val = parse_finite_f64(rhs)?;
        let fams = registry.allowed_families(val);
        if fams.is_empty() {
            return None;
        }
        clauses.push((slot_id, fams));
    }
    (!clauses.is_empty()).then_some(clauses)
}

/// Parses a shader-pass guard consisting solely of undefined `ps == <float>` clauses.
fn parse_dead_ps_condition(cond: &str, registry: &FormatFilterRegistry) -> bool {
    if cond.contains('$') {
        return false;
    }
    let mut saw_clause = false;
    for or_part in cond.split("||") {
        for and_part in or_part.split("&&") {
            let clause = strip_outer_parens(and_part);
            let Some((lhs, rhs)) = clause.split_once("==") else {
                return false;
            };
            if rhs.contains('=') || lhs.contains(['!', '<', '>']) || rhs.contains(['!', '<', '>']) {
                return false;
            }
            if !lhs.trim().eq_ignore_ascii_case("ps") {
                return false;
            }
            let Some(val) = parse_finite_f64(rhs) else {
                return false;
            };
            if registry.is_shader_fi_defined(val) {
                return false;
            }
            saw_clause = true;
        }
    }
    saw_clause
}

/// Returns true if `cond` contains any `ps-t<N> == <val>` matching a registered format tag.
fn cond_references_format_tag(cond: &str, registry: &FormatFilterRegistry) -> bool {
    cond.split("||").flat_map(|p| p.split("&&")).any(|part| {
        let clause = strip_outer_parens(part);
        let Some((lhs, rhs)) = clause.split_once("==") else {
            return false;
        };
        if !lhs.trim().to_ascii_lowercase().starts_with("ps-t") {
            return false;
        }
        parse_finite_f64(rhs).is_some_and(|val| !registry.allowed_families(val).is_empty())
    })
}

/// Finds all leaf, non-nested `if/elif` chains whose headers and bodies match pure format-guard dispatch.
fn find_pure_format_guard_chains(
    lines: &[String],
    sec_idx: usize,
    sec_name_low: &str,
    registry: &FormatFilterRegistry,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &super::rabbitfx::RabbitFxShadowIndex,
) -> Vec<RawFormatChain> {
    struct OpenChain {
        start_idx: usize,
        indent: String,
        has_else: bool,
        has_nested_if: bool,
        valid: bool,
        branches: Vec<Option<RawBranch>>,
    }

    let scope = ScopeTree::parse(lines);
    let mut stack: Vec<OpenChain> = Vec::new();
    let mut found = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        match CfKeyword::parse(line) {
            Some(CfKeyword::If(cond)) => {
                if let Some(parent) = stack.last_mut() {
                    parent.has_nested_if = true;
                }
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                let parsed_cond = parse_format_guard_condition(cond, registry);
                let valid = parsed_cond.is_some();
                stack.push(OpenChain {
                    start_idx: idx,
                    indent,
                    has_else: false,
                    has_nested_if: false,
                    valid,
                    branches: vec![parsed_cond.map(|c| RawBranch {
                        cond: c,
                        body: Vec::new(),
                    })],
                });
            }
            Some(CfKeyword::Elif(cond)) => {
                if let Some(top) = stack.last_mut() {
                    if let Some(parsed_cond) = parse_format_guard_condition(cond, registry) {
                        top.branches.push(Some(RawBranch {
                            cond: parsed_cond,
                            body: Vec::new(),
                        }));
                    } else {
                        top.valid = false;
                        top.branches.push(None);
                    }
                }
            }
            Some(CfKeyword::Else) => {
                if let Some(top) = stack.last_mut() {
                    top.has_else = true;
                }
            }
            Some(CfKeyword::Endif) => {
                if let Some(chain) = stack.pop() {
                    if chain.valid
                        && !chain.has_else
                        && !chain.has_nested_if
                        && !chain.branches.is_empty()
                        && chain.branches.iter().all(|b| b.is_some())
                    {
                        let branches: Vec<RawBranch> = chain.branches.into_iter().flatten().collect();
                        if branches.iter().any(|b| !b.body.is_empty()) {
                            found.push(RawFormatChain {
                                start_idx: chain.start_idx,
                                endif_idx: idx,
                                indent: chain.indent,
                                branches,
                            });
                        }
                    }
                }
            }
            None => {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with(';') {
                    continue;
                }
                if let Some(top) = stack.last_mut() {
                    if !top.valid {
                        continue;
                    }
                    if let Some((slot_id, _, res_name, _)) = parse_convertible_slot_line(line) {
                        let slot_key = format!("ps-t{}", slot_id);
                        if pending_slots.contains(&(sec_name_low.to_string(), slot_key))
                            || rabbitfx_shadow.shadows_slot(sec_idx, lines, &scope, idx, slot_id)
                        {
                            top.valid = false;
                            continue;
                        }
                        if let Some(Some(branch)) = top.branches.last_mut() {
                            branch.body.push(ParsedSlotAssign { slot_id, res_name });
                        }
                    } else {
                        top.valid = false;
                    }
                }
            }
        }
    }

    found
}

fn is_branch_condition_possible(branch: &RawBranch, cid: u32, index: &CharacterDHashIndex) -> bool {
    branch.cond.iter().all(|(slot_id, allowed_fams)| {
        index
            .resolve_by_component_slot(cid, *slot_id)
            .into_iter()
            .filter(|t| !t.is_shared && !t.no_dhash && !t.dh.is_empty())
            .any(|t| {
                t.dh.iter().any(|e| {
                    let fmt_upper = expand_dxgi_format_code(&e.format).trim().to_ascii_uppercase();
                    dxgi_compression_family(&fmt_upper).is_some_and(|fam| allowed_fams.contains(fam))
                })
            })
    })
}

#[derive(Clone)]
struct ResolvedMatch<'a> {
    target: &'a ResolvedDHashTarget,
    entry: DHashEntry,
    fmt_upper: String,
    dh_low: String,
}

/// Strictly resolves a body slot binding within a condition-possible branch using DDS header & gamma hints.
fn resolve_body_line_strict<'a>(
    cid: u32,
    slot_id: u32,
    res_low: &str,
    branch_cond: &[(u32, HashSet<&'static str>)],
    index: &'a CharacterDHashIndex,
    analysis: &ModAnalysis,
    res_binds_non_r8: &HashSet<String>,
) -> Vec<ResolvedMatch<'a>> {
    let cond_fams = branch_cond.iter().find(|(s, _)| *s == slot_id).map(|(_, f)| f);
    let fmt_hint = analysis.resources.format_hints.get(res_low).copied();
    let srgb_hint = analysis.resources.srgb_hints.get(res_low).copied();

    let raw_candidates = index.resolve_by_component_slot(cid, slot_id);
    let mut eligible: Vec<(&ResolvedDHashTarget, Vec<DHashEntry>)> = Vec::new();

    for target in raw_candidates {
        if target.is_shared || target.no_dhash || target.dh.is_empty() {
            continue;
        }
        let mut matched_entries = Vec::new();
        for entry in select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint) {
            let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
            if is_incompatible_float_hint(fmt_hint, &fmt_upper) {
                continue;
            }
            if let Some(fams) = cond_fams {
                if dxgi_compression_family(&fmt_upper).is_none_or(|f| !fams.contains(f)) {
                    continue;
                }
            }
            if fmt_upper == "R8_UNORM" {
                if !is_resource_compatible_with_r8(res_low, analysis, res_binds_non_r8)
                    || fmt_hint.is_some_and(|f| dxgi_compression_family(f) != Some("R8"))
                {
                    continue;
                }
            } else {
                if let Some(f) = fmt_hint {
                    if dxgi_compression_family(f) != dxgi_compression_family(&fmt_upper) {
                        continue;
                    }
                }
                if let Some(want_srgb) = srgb_hint {
                    if is_dxgi_srgb(&fmt_upper) != want_srgb {
                        continue;
                    }
                }
            }
            matched_entries.push(entry.clone());
        }
        if !matched_entries.is_empty() {
            eligible.push((target, matched_entries));
        }
    }

    let sibling_hashes: HashSet<&str> = if eligible.len() > 1 {
        eligible.iter().map(|(t, _)| t.canonical_hash.as_str()).collect()
    } else {
        HashSet::new()
    };

    let mut out = Vec::new();
    for (target, entries) in eligible {
        for mut entry in entries {
            if !sibling_hashes.is_empty() {
                if let Some(entry_idx) = target
                    .dh
                    .iter()
                    .position(|e| e.dhash.eq_ignore_ascii_case(&entry.dhash) && e.format == entry.format)
                {
                    entry.confidence_bps = index.effective_confidence_bps_excluding(target, entry_idx, &sibling_hashes);
                }
            }
            let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
            let dh_low = entry.dhash.trim().to_ascii_lowercase();
            out.push(ResolvedMatch {
                target,
                entry,
                fmt_upper,
                dh_low,
            });
        }
    }
    out
}

/// Checks if the lines right after `endif_idx` form a dead `if ps == ...` block referencing only `emitted_res`.
fn find_adjacent_dead_ps_block(
    lines: &[String],
    after_idx: usize,
    emitted_res: &HashSet<String>,
    registry: &FormatFilterRegistry,
) -> Option<(usize, usize)> {
    let mut idx = after_idx + 1;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            idx += 1;
            continue;
        }
        break;
    }
    if idx >= lines.len() {
        return None;
    }
    let Some(CfKeyword::If(cond)) = CfKeyword::parse(&lines[idx]) else {
        return None;
    };
    if !parse_dead_ps_condition(cond, registry) {
        return None;
    }
    let start_idx = idx;
    let mut cur = start_idx + 1;
    while cur < lines.len() {
        match CfKeyword::parse(&lines[cur]) {
            Some(CfKeyword::Endif) => {
                return Some((start_idx, cur));
            }
            Some(_) => return None,
            None => {
                let trimmed = lines[cur].trim();
                if trimmed.is_empty() || trimmed.starts_with(';') {
                    cur += 1;
                    continue;
                }
                let (_, _, res_name, _) = parse_convertible_slot_line(&lines[cur])?;
                if !emitted_res.contains(&res_name.to_ascii_lowercase()) {
                    return None;
                }
                cur += 1;
            }
        }
    }
    None
}

type TargetKey = (String, String, String);

struct ChainMatchCandidate<'a> {
    target_key: TargetKey,
    res_low: String,
    res_name: String,
    slot_id: u32,
    branch_idx: usize,
    is_single_slot_match: bool,
    resolved: ResolvedMatch<'a>,
}

fn collect_non_r8_resources(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    chains_by_sec: &HashMap<usize, (u32, Vec<RawFormatChain>)>,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &super::rabbitfx::RabbitFxShadowIndex,
) -> HashSet<String> {
    let mut res_binds_non_r8 = HashSet::new();
    let filter_formats: HashMap<String, String> = ini
        .iter_filters()
        .filter_map(|sec| {
            sec.get_value_ref("match_format")
                .map(|fmt| (sec.name.trim().to_ascii_lowercase(), fmt.trim().to_ascii_uppercase()))
        })
        .collect();

    let mut chain_line_sets: HashMap<usize, HashSet<usize>> = HashMap::new();
    for (&sec_idx, (cid, chains)) in chains_by_sec {
        let line_set = chain_line_sets.entry(sec_idx).or_default();
        for ch in chains {
            for li in ch.start_idx..=ch.endif_idx {
                line_set.insert(li);
            }
            for branch in &ch.branches {
                if !is_branch_condition_possible(branch, *cid, index) {
                    continue;
                }
                for assign in &branch.body {
                    let res_low = assign.res_name.to_ascii_lowercase();
                    if let Some(fmt) = analysis.resources.format_hints.get(&res_low) {
                        if dxgi_compression_family(fmt) != Some("R8") {
                            res_binds_non_r8.insert(res_low);
                        }
                    }
                }
            }
        }
    }

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_low = sec.name.to_ascii_lowercase();
        let skip_lines = chain_line_sets.get(&sec_idx);
        let scope = ScopeTree::parse(&sec.lines);
        for (idx, line) in sec.lines.iter().enumerate() {
            if skip_lines.is_some_and(|s| s.contains(&idx)) {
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
            if pending_slots.contains(&(sec_low.clone(), slot_key))
                || rabbitfx_shadow.shadows_slot(sec_idx, &sec.lines, &scope, idx, slot_id)
            {
                continue;
            }
            let res_low = res_name.to_ascii_lowercase();
            if analysis.resources.missing_resources.contains(&res_low) {
                continue;
            }
            let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
            let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
            for target in index.resolve_by_component_slot(cid, slot_id) {
                if target.is_shared || target.no_dhash {
                    continue;
                }
                for entry in select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint) {
                    if !expand_dxgi_format_code(&entry.format).eq_ignore_ascii_case("R8_UNORM") {
                        res_binds_non_r8.insert(res_low.clone());
                    }
                }
            }
        }
    }

    res_binds_non_r8
}

fn build_chain_candidates<'a>(
    chain: &RawFormatChain,
    cid: u32,
    index: &'a CharacterDHashIndex,
    analysis: &ModAnalysis,
    res_binds_non_r8: &HashSet<String>,
) -> Option<Vec<ChainMatchCandidate<'a>>> {
    let mut candidates = Vec::new();
    for (branch_idx, branch) in chain.branches.iter().enumerate() {
        if !is_branch_condition_possible(branch, cid, index) {
            continue;
        }
        for assign in &branch.body {
            let res_low = assign.res_name.to_ascii_lowercase();
            if analysis.resources.missing_resources.contains(&res_low) {
                return None;
            }
            let matches = resolve_body_line_strict(
                cid,
                assign.slot_id,
                &res_low,
                &branch.cond,
                index,
                analysis,
                res_binds_non_r8,
            );
            let is_single_slot_match = matches.len() == 1;
            for m in matches {
                let target_key = (m.target.canonical_hash.clone(), m.fmt_upper.clone(), m.dh_low.clone());
                candidates.push(ChainMatchCandidate {
                    target_key,
                    res_low: res_low.clone(),
                    res_name: assign.res_name.clone(),
                    slot_id: assign.slot_id,
                    branch_idx,
                    is_single_slot_match,
                    resolved: m,
                });
            }
        }
    }
    Some(candidates)
}

fn eliminate_chain_conflicts<'a>(candidates: Vec<ChainMatchCandidate<'a>>) -> Option<Vec<ChainMatchCandidate<'a>>> {
    // Prefer single-slot anchor matches so a shared multi-slot target (e.g. `slot: [1, 6]`)
    // propagates its unambiguous resource from the dedicated slot (`6`) and prunes impostor
    // resources on the overloaded slot (`1`).
    let mut anchored_res_by_target: HashMap<TargetKey, HashSet<String>> = HashMap::new();
    for c in &candidates {
        if c.is_single_slot_match {
            anchored_res_by_target
                .entry(c.target_key.clone())
                .or_default()
                .insert(c.res_low.clone());
        }
    }
    let candidates: Vec<ChainMatchCandidate<'a>> = candidates
        .into_iter()
        .filter(|c| {
            let Some(anchored) = anchored_res_by_target.get(&c.target_key) else {
                return true;
            };
            if anchored.len() != 1 || c.is_single_slot_match {
                return true;
            }
            anchored.contains(&c.res_low)
        })
        .collect();

    let mut resources_by_target: HashMap<TargetKey, HashSet<String>> = HashMap::new();
    for c in &candidates {
        resources_by_target
            .entry(c.target_key.clone())
            .or_default()
            .insert(c.res_low.clone());
    }

    let mut unambiguous_by_res_branch: HashMap<(String, usize), HashSet<TargetKey>> = HashMap::new();
    let mut unambiguous_by_res_meta: HashMap<String, Vec<(TargetKey, &str)>> = HashMap::new();
    for c in &candidates {
        if resources_by_target.get(&c.target_key).is_some_and(|s| s.len() == 1) {
            unambiguous_by_res_branch
                .entry((c.res_low.clone(), c.branch_idx))
                .or_default()
                .insert(c.target_key.clone());
            let meta_list = unambiguous_by_res_meta.entry(c.res_low.clone()).or_default();
            let entry = (c.target_key.clone(), c.resolved.target.meta_type.as_str());
            if !meta_list.contains(&entry) {
                meta_list.push(entry);
            }
        }
    }

    // Resolve conflicts per target across 3 non-destructive tiers; skip a tier for a target if it would leave 0 candidates.
    let mut dropped_res_by_target: HashMap<TargetKey, HashSet<String>> = HashMap::new();
    for (tkey, res_set) in &resources_by_target {
        if res_set.len() <= 1 {
            continue;
        }
        let target_cands: Vec<&ChainMatchCandidate<'a>> = candidates.iter().filter(|c| &c.target_key == tkey).collect();

        let distinct_surviving_res = |dropped: &HashSet<String>| -> usize {
            target_cands
                .iter()
                .filter(|c| !dropped.contains(&c.res_low))
                .map(|c| c.res_low.as_str())
                .collect::<HashSet<_>>()
                .len()
        };

        let mut dropped: HashSet<String> = HashSet::new();

        // Tier 1: same-branch ownership of another unambiguous target indicates an accidental slot collision.
        let tier1: HashSet<String> = target_cands
            .iter()
            .filter(|c| {
                unambiguous_by_res_branch
                    .get(&(c.res_low.clone(), c.branch_idx))
                    .is_some_and(|owned| owned.iter().any(|other| other != &c.target_key))
            })
            .map(|c| c.res_low.clone())
            .collect();
        if !tier1.is_empty() && distinct_surviving_res(&tier1) >= 1 {
            dropped.extend(tier1);
        }

        // Tier 2: cross-branch ownership of an unambiguous target with a different semantic type (e.g. FX vs Lightmap).
        if distinct_surviving_res(&dropped) > 1 {
            let tier2: HashSet<String> = target_cands
                .iter()
                .filter(|c| !dropped.contains(&c.res_low))
                .filter(|c| {
                    let cur_meta = c.resolved.target.meta_type.as_str();
                    unambiguous_by_res_meta.get(&c.res_low).is_some_and(|owned| {
                        owned
                            .iter()
                            .any(|(other, other_meta)| other != &c.target_key && *other_meta != cur_meta)
                    })
                })
                .map(|c| c.res_low.clone())
                .collect();
            let mut next_dropped = dropped.clone();
            next_dropped.extend(tier2);
            if distinct_surviving_res(&next_dropped) >= 1 {
                dropped = next_dropped;
            }
        }

        // Tier 3: clean-competitor fallback if an unambiguous owner still collides with an otherwise unowned competitor.
        if distinct_surviving_res(&dropped) > 1 {
            let tier3: HashSet<String> = target_cands
                .iter()
                .filter(|c| !dropped.contains(&c.res_low))
                .filter(|c| {
                    unambiguous_by_res_meta
                        .get(&c.res_low)
                        .is_some_and(|owned| owned.iter().any(|(other, _)| other != &c.target_key))
                })
                .map(|c| c.res_low.clone())
                .collect();
            let mut next_dropped = dropped.clone();
            next_dropped.extend(tier3);
            if distinct_surviving_res(&next_dropped) >= 1 {
                dropped = next_dropped;
            }
        }

        if !dropped.is_empty() {
            dropped_res_by_target.insert(tkey.clone(), dropped);
        }
    }

    let filtered: Vec<ChainMatchCandidate<'a>> = candidates
        .into_iter()
        .filter(|c| {
            !dropped_res_by_target
                .get(&c.target_key)
                .is_some_and(|dropped| dropped.contains(&c.res_low))
        })
        .collect();

    let mut post_resources_by_target: HashMap<TargetKey, HashSet<String>> = HashMap::new();
    for c in &filtered {
        post_resources_by_target
            .entry(c.target_key.clone())
            .or_default()
            .insert(c.res_low.clone());
    }
    if post_resources_by_target.values().any(|s| s.len() > 1) {
        return None;
    }

    Some(filtered)
}

pub(super) fn stage_format_dispatch(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &super::rabbitfx::RabbitFxShadowIndex,
) -> StagedFormatDispatchPlan {
    let registry = FormatFilterRegistry::from_document(ini);
    if !registry.has_tags() {
        return StagedFormatDispatchPlan::default();
    }

    let mut chains_by_sec: HashMap<usize, (u32, Vec<RawFormatChain>)> = HashMap::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_low = sec.name.to_ascii_lowercase();
        let chains =
            find_pure_format_guard_chains(&sec.lines, sec_idx, &sec_low, &registry, pending_slots, rabbitfx_shadow);
        if !chains.is_empty() {
            chains_by_sec.insert(sec_idx, (cid, chains));
        }
    }
    if chains_by_sec.is_empty() {
        return StagedFormatDispatchPlan::default();
    }

    let res_binds_non_r8 =
        collect_non_r8_resources(ini, index, analysis, &chains_by_sec, pending_slots, rabbitfx_shadow);

    // Pre-scan resolved resources across all active components so component-specific fallback
    // slots (e.g. a shared FX resource mapped only on C3/C5) are recognized on C2/C4/C6.
    let mut res_resolved_globally: HashMap<String, HashSet<String>> = HashMap::new();
    for (cid, chains) in chains_by_sec.values() {
        for ch in chains {
            let Some(raw) = build_chain_candidates(ch, *cid, index, analysis, &res_binds_non_r8) else {
                continue;
            };
            let Some(resolved) = eliminate_chain_conflicts(raw) else {
                continue;
            };
            for c in resolved {
                res_resolved_globally
                    .entry(c.res_low)
                    .or_default()
                    .insert(c.target_key.0);
            }
        }
    }

    let claimed_override_dhashes: HashSet<String> = collect_override_owned_dhashes(ini, index)
        .into_values()
        .flatten()
        .collect();

    let mut plan = StagedFormatDispatchPlan::default();

    // Claim all lines inside any block guarded by a registered format-tag condition (e.g.
    // RabbitFX `if ps-t1 == 83.666755 && ps == 1718.1` or conservatively preserved chains) so
    // Pattern B never partially converts individual slot lines inside a surviving format guard.
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if analysis.active_component_id(sec).is_none() {
            continue;
        }
        let mut guard_stack: Vec<bool> = Vec::new();
        for (idx, line) in sec.lines.iter().enumerate() {
            let mut is_format_guarded = guard_stack.iter().any(|&flag| flag);
            match CfKeyword::parse(line) {
                Some(CfKeyword::If(cond)) => {
                    let has_tag = cond_references_format_tag(cond, &registry);
                    is_format_guarded |= has_tag;
                    guard_stack.push(has_tag);
                }
                Some(CfKeyword::Elif(cond)) => {
                    let has_tag = cond_references_format_tag(cond, &registry);
                    if let Some(top) = guard_stack.last_mut() {
                        *top |= has_tag;
                    }
                    is_format_guarded = guard_stack.iter().any(|&flag| flag);
                }
                Some(CfKeyword::Else) => {
                    is_format_guarded = guard_stack.iter().any(|&flag| flag);
                }
                Some(CfKeyword::Endif) => {
                    is_format_guarded = guard_stack.iter().any(|&flag| flag);
                    guard_stack.pop();
                }
                None => {}
            }
            if is_format_guarded {
                plan.claimed_lines.entry(sec_idx).or_default().insert(idx);
            }
        }
    }

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some((cid, chains)) = chains_by_sec.get(&sec_idx) else {
            continue;
        };
        let scope = crate::domain::scope_tree::ScopeTree::parse(&sec.lines);

        let mut sec_chains = Vec::new();
        for ch in chains {
            let claimed_set = plan.claimed_lines.entry(sec_idx).or_default();
            for li in ch.start_idx..=ch.endif_idx {
                claimed_set.insert(li);
            }

            let Some(raw) = build_chain_candidates(ch, *cid, index, analysis, &res_binds_non_r8) else {
                continue;
            };
            let Some(resolved) = eliminate_chain_conflicts(raw) else {
                continue;
            };
            if resolved.is_empty() {
                continue;
            }

            let emitted_res: HashSet<String> = resolved.iter().map(|c| c.res_low.clone()).collect();
            let all_chain_res_accounted = ch.branches.iter().flat_map(|b| b.body.iter()).all(|assign| {
                let r_low = assign.res_name.to_ascii_lowercase();
                emitted_res.contains(&r_low) || res_resolved_globally.get(&r_low).is_some_and(|s| !s.is_empty())
            });
            if !all_chain_res_accounted {
                continue;
            }

            let mut bindings = Vec::new();
            let mut seen_filter_keys: HashSet<(String, String)> = HashSet::new();

            let mut push_binding = |item: &ChainMatchCandidate<'_>,
                                    entry: DHashEntry,
                                    fmt_upper: String,
                                    dh_low: String,
                                    plan: &mut StagedFormatDispatchPlan| {
                if fmt_upper == "R8_UNORM"
                    && !is_resource_compatible_with_r8(&item.res_low, analysis, &res_binds_non_r8)
                {
                    return;
                }
                if !seen_filter_keys.insert((fmt_upper.clone(), dh_low.clone())) {
                    return;
                }
                let anchor_section = analysis.existing_sections.get(&item.res_low).cloned();
                plan.owned_filters.insert((*cid, fmt_upper.clone(), dh_low.clone()));
                let semantic_name = FilterRegistry::semantic_target_name(item.resolved.target, &dh_low);
                bindings.push(StagedFormatDispatchBinding {
                    entry,
                    fmt_upper,
                    dh_low,
                    res_name: item.res_name.clone(),
                    anchor_section,
                    semantic_name,
                });
            };

            // Emit all direct base bindings first so explicit per-state textures in sibling
            // `if/elif` branches (e.g. `qunzi_L2` for `0c9de429`) always take precedence over
            // inferred `state_variants` expanded from another branch's texture (e.g. `qunzi_L`).
            for item in &resolved {
                plan.owned_slots.insert((*cid, item.slot_id));
                push_binding(
                    item,
                    item.resolved.entry.clone(),
                    item.resolved.fmt_upper.clone(),
                    item.resolved.dh_low.clone(),
                    &mut plan,
                );
            }

            for item in &resolved {
                let base_dhashes: HashSet<&str> = item.resolved.target.dh.iter().map(|e| e.dhash.as_str()).collect();
                let fmt_hint = analysis.resources.format_hints.get(&item.res_low).copied();
                let srgb_hint = analysis.resources.srgb_hints.get(&item.res_low).copied();
                for (_state_name, state_entries) in &item.resolved.target.state_variants {
                    for se in select_form_b_entry_matches(state_entries, fmt_hint, srgb_hint) {
                        if !base_dhashes.contains(se.dhash.as_str()) && !claimed_override_dhashes.contains(&se.dhash) {
                            let se_fmt = expand_dxgi_format_code(&se.format).trim().to_ascii_uppercase();
                            let se_dh = se.dhash.trim().to_ascii_lowercase();
                            push_binding(item, se.clone(), se_fmt, se_dh, &mut plan);
                        }
                    }
                }
            }

            if bindings.is_empty() {
                continue;
            }

            let claimed_set = plan.claimed_lines.entry(sec_idx).or_default();
            if let Some((dead_start, dead_end)) =
                find_adjacent_dead_ps_block(&sec.lines, ch.endif_idx, &emitted_res, &registry)
            {
                let drops = plan.extra_drop_lines.entry(sec_idx).or_default();
                for li in dead_start..=dead_end {
                    drops.insert(li);
                    claimed_set.insert(li);
                }
            }

            sec_chains.push(StagedFormatDispatchChain {
                replace_line_idx: ch.start_idx,
                endif_idx: ch.endif_idx,
                indent: ch.indent.clone(),
                drop_lines: ((ch.start_idx + 1)..=ch.endif_idx).collect(),
                unconditional: ch.start_idx == 0 || scope.is_unconditional_at(ch.start_idx - 1),
                resets_before: false,
                bindings,
            });
        }

        if sec_chains.len() > 1 {
            let extra_drops = plan.extra_drop_lines.get(&sec_idx);
            for i in 1..sec_chains.len() {
                let prev_end = sec_chains[i - 1].endif_idx;
                let cur_start = sec_chains[i].replace_line_idx;
                sec_chains[i].resets_before = ((prev_end + 1)..cur_start).any(|li| {
                    if extra_drops.is_some_and(|s| s.contains(&li)) {
                        return false;
                    }
                    let line = &sec.lines[li];
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with(';') {
                        return false;
                    }
                    parse_line_ref(line).0.is_some_and(|k| {
                        let kl = k.trim().to_ascii_lowercase();
                        kl == "run" || kl.starts_with("ps-t")
                    })
                });
            }
        }

        if !sec_chains.is_empty() {
            plan.by_section.insert(sec_idx, sec_chains);
        }
    }

    // Prune hashless format-tag sections only if zero surviving conditions still reference their tag.
    let mut referenced_tags: Vec<f64> = Vec::new();
    let tag_sec_indices: HashSet<usize> = registry.section_tags.iter().map(|(idx, _)| *idx).collect();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if tag_sec_indices.contains(&sec_idx) {
            continue;
        }
        let converted_lines: HashSet<usize> = plan
            .by_section
            .get(&sec_idx)
            .into_iter()
            .flat_map(|chains| chains.iter())
            .flat_map(|ch| std::iter::once(ch.replace_line_idx).chain(ch.drop_lines.iter().copied()))
            .chain(
                plan.extra_drop_lines
                    .get(&sec_idx)
                    .into_iter()
                    .flat_map(|s| s.iter().copied()),
            )
            .collect();
        for (idx, line) in sec.lines.iter().enumerate() {
            if converted_lines.contains(&idx) {
                continue;
            }
            let cond = match CfKeyword::parse(line) {
                Some(CfKeyword::If(c) | CfKeyword::Elif(c)) => c,
                _ => continue,
            };
            for part in cond.split("||").flat_map(|p| p.split("&&")) {
                let clause = strip_outer_parens(part);
                if let Some((lhs, rhs)) = clause.split_once("==") {
                    if lhs.trim().to_ascii_lowercase().starts_with("ps-t") {
                        if let Some(val) = parse_finite_f64(rhs) {
                            if !registry.allowed_families(val).is_empty() {
                                referenced_tags.push(val);
                            }
                        }
                    }
                }
            }
        }
    }

    for &(tag_sec_idx, fi) in &registry.section_tags {
        if !referenced_tags.iter().any(|&r| (r - fi).abs() < 1e-6) {
            plan.sections_to_remove.insert(tag_sec_idx);
        }
    }

    plan
}

pub(super) fn materialize_format_dispatch(
    by_section: HashMap<usize, Vec<StagedFormatDispatchChain>>,
    extra_drop_lines: HashMap<usize, HashSet<usize>>,
    filter_reg: &mut FilterRegistry,
) -> HashMap<usize, PatternBSectionPlan> {
    let mut section_plans: HashMap<usize, PatternBSectionPlan> = HashMap::new();

    for (sec_idx, chains) in by_section {
        let mut line_replacements = HashMap::new();
        let mut drop_lines = extra_drop_lines.get(&sec_idx).cloned().unwrap_or_default();

        // Detect component-invariant filter bindings (e.g. a shared FX map bound identically across
        // all submeshes) so they are emitted once at the first unconditional chain rather than repeated.
        let mut invariant_keys: HashSet<(String, String)> = HashSet::new();
        if chains.len() > 1 {
            let mut res_by_target: HashMap<(String, String), (usize, HashSet<String>)> = HashMap::new();
            for ch in &chains {
                let mut seen_in_chain: HashSet<(String, String)> = HashSet::new();
                for item in &ch.bindings {
                    let key = (item.fmt_upper.clone(), item.dh_low.clone());
                    let entry = res_by_target.entry(key.clone()).or_default();
                    if seen_in_chain.insert(key) {
                        entry.0 += 1;
                    }
                    entry.1.insert(item.res_name.to_ascii_lowercase());
                }
            }
            for (key, (count, res_set)) in res_by_target {
                if count >= 2 && res_set.len() == 1 {
                    invariant_keys.insert(key);
                }
            }
        }

        let mut active_invariants: HashSet<(String, String)> = HashSet::new();
        for ch in chains {
            if ch.resets_before {
                active_invariants.clear();
            }
            let mut emitted_filters = HashSet::new();
            let mut replacement_lines = Vec::new();
            for item in &ch.bindings {
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &item.entry,
                    item.anchor_section.as_deref(),
                    Some(&item.res_name),
                    Some(&item.semantic_name),
                );
                let filter_low = filter_name.to_ascii_lowercase();
                let res_low = item.res_name.to_ascii_lowercase();
                if !emitted_filters.insert(filter_low.clone()) {
                    continue;
                }
                let inv_key = (item.fmt_upper.clone(), item.dh_low.clone());
                if ch.unconditional
                    && invariant_keys.contains(&inv_key)
                    && !active_invariants.insert((filter_low, res_low))
                {
                    continue;
                }
                replacement_lines.push(format!("{}ps-t[{}] = ref {}", ch.indent, filter_name, item.res_name));
            }
            if !replacement_lines.is_empty() {
                line_replacements.insert(ch.replace_line_idx, replacement_lines);
                drop_lines.extend(ch.drop_lines);
            } else if !ch.bindings.is_empty() {
                drop_lines.insert(ch.replace_line_idx);
                drop_lines.extend(ch.drop_lines);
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

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, expand_dxgi_format_code},
    domain::{
        asset_inventory::is_dxgi_srgb,
        cst::IniCstDocument,
        filter_registry::FilterRegistry,
        scope_tree::{CfKeyword, ScopeTree},
    },
    infra::ini_syntax::parse_line_ref,
};

use super::{
    analyze::ModAnalysis,
    native_format_guard::is_active_draw_command,
    pattern_b::{
        PatternBSectionPlan, collapse_state_variant_candidates, is_incompatible_float_hint,
        is_resource_compatible_with_r8, parse_convertible_slot_line, select_form_b_candidates,
        select_form_b_entry_matches,
    },
    rabbitfx::RabbitFxShadowIndex,
};

const RESERVED_EXTERNAL_SHADER_FIS: [f64; 4] = [1718.1, 3381.3333, 3381.4444, 3381.7777];

pub(super) struct StagedPsDispatchEntry {
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) semantic_name: String,
}

pub(super) struct StagedPsDispatchEmission {
    pub(super) res_name: String,
    pub(super) anchor_section: Option<String>,
    pub(super) comment_suffix: String,
    pub(super) entry: StagedPsDispatchEntry,
}

pub(super) struct StagedPsDispatchGroup {
    pub(super) replace_line_idx: usize,
    pub(super) indent: String,
    pub(super) drop_lines: Vec<usize>,
    pub(super) emissions: Vec<StagedPsDispatchEmission>,
    pub(super) verbatim_lines: Vec<(usize, String)>,
}

#[derive(Default)]
pub(super) struct StagedPsDispatchPlan {
    pub(super) by_section: HashMap<usize, Vec<StagedPsDispatchGroup>>,
    pub(super) claimed_lines: HashMap<usize, HashSet<usize>>,
    pub(super) owned_filters: HashSet<(u32, String, String)>,
    pub(super) owned_slots: HashSet<(u32, u32)>,
    pub(super) converted_resources: HashSet<String>,
}

#[derive(Debug, Clone)]
struct PsBindingLine {
    line_idx: usize,
    slot_id: u32,
    res_name: String,
    comment: Option<String>,
}

#[derive(Debug, Clone)]
struct PsDispatchBranch {
    bindings: Vec<PsBindingLine>,
}

#[derive(Debug, Clone)]
struct PsDispatchBlock {
    start_idx: usize,
    endif_idx: usize,
    indent: String,
    group_key: (Vec<usize>, usize),
    branches: Vec<PsDispatchBranch>,
}

/// Collects non-reserved `filter_index` values declared on local `[ShaderOverride*]` sections.
pub(super) fn collect_local_shader_override_fis(ini: &IniCstDocument) -> Vec<f64> {
    let mut fis = Vec::new();
    for sec in &ini.sections {
        if !sec.name.trim().to_ascii_lowercase().starts_with("shaderoverride") {
            continue;
        }
        let Some(hash) = sec.get_value_ref("hash") else {
            continue;
        };
        if hash.trim().is_empty() {
            continue;
        }
        let Some(fi) = sec
            .get_value_ref("filter_index")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite())
        else {
            continue;
        };
        if RESERVED_EXTERNAL_SHADER_FIS.iter().any(|&res| (res - fi).abs() < 1e-6) {
            continue;
        }
        if !fis.iter().any(|&prev: &f64| (prev - fi).abs() < 1e-6) {
            fis.push(fi);
        }
    }
    fis
}

fn strip_balanced_parens(mut s: &str) -> Option<&str> {
    loop {
        let trimmed = s.trim();
        let Some(inner) = trimmed.strip_prefix('(').and_then(|t| t.strip_suffix(')')) else {
            return Some(trimmed);
        };
        let mut depth = 0i32;
        let mut wraps_all = true;
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 || !wraps_all {
            return (depth == 0).then_some(trimmed);
        }
        s = inner;
    }
}

fn split_top_level<'a>(expr: &'a str, op: &str) -> Option<Vec<&'a str>> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ if depth == 0 && bytes[i..].starts_with(op_bytes) => {
                parts.push(&expr[start..i]);
                i += op_bytes.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return None;
    }
    parts.push(&expr[start..]);
    Some(parts)
}

fn parse_ps_cond_expr(expr: &str, local_fis: &[f64], saw_ps: &mut bool) -> bool {
    let Some(clean) = strip_balanced_parens(expr) else {
        return false;
    };
    if clean.is_empty() {
        return false;
    }
    let Some(or_parts) = split_top_level(clean, "||") else {
        return false;
    };
    if or_parts.len() > 1 {
        return or_parts.into_iter().all(|p| parse_ps_cond_expr(p, local_fis, saw_ps));
    }
    let Some(and_parts) = split_top_level(clean, "&&") else {
        return false;
    };
    if and_parts.len() > 1 {
        return and_parts.into_iter().all(|p| parse_ps_cond_expr(p, local_fis, saw_ps));
    }
    if clean == "1" || clean.eq_ignore_ascii_case("true") {
        return true;
    }
    if clean.contains("!=") || clean.contains("===") || clean.contains("<=") || clean.contains(">=") {
        return false;
    }
    let Some((lhs, rhs)) = clean.split_once("==") else {
        return false;
    };
    if lhs.contains('=') || rhs.contains('=') {
        return false;
    }
    let l = lhs.trim();
    let r = rhs.trim();
    if (l.eq_ignore_ascii_case("draw_type") && r.parse::<i64>().is_ok())
        || (r.eq_ignore_ascii_case("draw_type") && l.parse::<i64>().is_ok())
    {
        return true;
    }
    let num = if l.eq_ignore_ascii_case("ps") || l.eq_ignore_ascii_case("vs") {
        r.parse::<f64>().ok()
    } else if r.eq_ignore_ascii_case("ps") || r.eq_ignore_ascii_case("vs") {
        l.parse::<f64>().ok()
    } else {
        None
    };
    let Some(fi) = num.filter(|v| v.is_finite()) else {
        return false;
    };
    if !local_fis.iter().any(|&local| (local - fi).abs() < 1e-6) {
        return false;
    }
    *saw_ps = true;
    true
}

/// Returns true if `cond` is a pure pixel-shader `filter_index` dispatch matching `local_fis`.
pub(super) fn parse_local_ps_dispatch_cond(cond: &str, local_fis: &[f64]) -> bool {
    if local_fis.is_empty() {
        return false;
    }
    let mut saw_ps = false;
    parse_ps_cond_expr(cond, local_fis, &mut saw_ps) && saw_ps
}

fn find_ps_dispatch_blocks(lines: &[String], local_fis: &[f64]) -> Vec<PsDispatchBlock> {
    if local_fis.is_empty() {
        return Vec::new();
    }

    struct OpenFrame {
        start_idx: usize,
        indent: String,
        scope_id: usize,
        parent_group_key: (Vec<usize>, usize),
        is_ps_dispatch: bool,
        has_nested_if: bool,
        has_invalid_body: bool,
        branches: Vec<PsDispatchBranch>,
        current_bindings: Vec<PsBindingLine>,
    }

    let mut next_scope_id = 1usize;
    let mut draw_segment = 0usize;
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut blocks = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        match CfKeyword::parse(line) {
            Some(CfKeyword::If(cond)) => {
                if let Some(parent) = stack.last_mut() {
                    parent.has_nested_if = true;
                }
                let parent_scope_path: Vec<usize> = stack.iter().map(|f| f.scope_id).collect();
                let scope_id = next_scope_id;
                next_scope_id += 1;
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                let is_ps_dispatch = parse_local_ps_dispatch_cond(cond, local_fis);
                stack.push(OpenFrame {
                    start_idx: idx,
                    indent,
                    scope_id,
                    parent_group_key: (parent_scope_path, draw_segment),
                    is_ps_dispatch,
                    has_nested_if: false,
                    has_invalid_body: false,
                    branches: Vec::new(),
                    current_bindings: Vec::new(),
                });
            }
            Some(CfKeyword::Elif(cond)) => {
                if let Some(top) = stack.last_mut() {
                    let prev_bindings = std::mem::take(&mut top.current_bindings);
                    if top.is_ps_dispatch && !prev_bindings.is_empty() {
                        top.branches.push(PsDispatchBranch {
                            bindings: prev_bindings,
                        });
                    } else if top.is_ps_dispatch {
                        top.has_invalid_body = true;
                    }
                    top.scope_id = next_scope_id;
                    next_scope_id += 1;
                    if !parse_local_ps_dispatch_cond(cond, local_fis) {
                        top.is_ps_dispatch = false;
                    }
                }
            }
            Some(CfKeyword::Else) => {
                if let Some(top) = stack.last_mut() {
                    let prev_bindings = std::mem::take(&mut top.current_bindings);
                    if top.is_ps_dispatch && !prev_bindings.is_empty() {
                        top.branches.push(PsDispatchBranch {
                            bindings: prev_bindings,
                        });
                    } else if top.is_ps_dispatch {
                        top.has_invalid_body = true;
                    }
                    top.scope_id = next_scope_id;
                    next_scope_id += 1;
                }
            }
            Some(CfKeyword::Endif) => {
                if let Some(mut top) = stack.pop() {
                    if top.is_ps_dispatch && !top.has_nested_if && !top.has_invalid_body {
                        let last_bindings = std::mem::take(&mut top.current_bindings);
                        if !last_bindings.is_empty() {
                            top.branches.push(PsDispatchBranch {
                                bindings: last_bindings,
                            });
                            blocks.push(PsDispatchBlock {
                                start_idx: top.start_idx,
                                endif_idx: idx,
                                indent: top.indent,
                                group_key: top.parent_group_key,
                                branches: top.branches,
                            });
                        }
                    }
                }
            }
            None => {
                if is_active_draw_command(line) {
                    draw_segment += 1;
                    if let Some(top) = stack.last_mut() {
                        top.has_invalid_body = true;
                    }
                    continue;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with(';') {
                    continue;
                }
                if let Some(top) = stack.last_mut() {
                    if top.is_ps_dispatch {
                        if let Some((slot_id, _, res_name, comment)) = parse_convertible_slot_line(line) {
                            top.current_bindings.push(PsBindingLine {
                                line_idx: idx,
                                slot_id,
                                res_name,
                                comment,
                            });
                        } else {
                            top.has_invalid_body = true;
                        }
                    }
                }
            }
        }
    }

    blocks
}

#[derive(Debug, Clone)]
enum NestedShaderLine {
    Binding {
        binding: PsBindingLine,
        dedented_indent: String,
    },
    KeepDedented {
        line_idx: usize,
        rendered: String,
    },
}

#[derive(Debug, Clone)]
struct NestedShaderGuardBlock {
    start_idx: usize,
    endif_idx: usize,
    lines: Vec<NestedShaderLine>,
}

fn dedent_one_level(line: &str, outer_indent: &str) -> String {
    if let Some(rest) = line.strip_prefix(outer_indent) {
        let trimmed_one = rest
            .strip_prefix("    ")
            .or_else(|| rest.strip_prefix('\t'))
            .or_else(|| rest.strip_prefix("  "))
            .unwrap_or(rest);
        format!("{outer_indent}{trimmed_one}")
    } else {
        line.to_string()
    }
}

/// Finds single-branch local shader-guarded blocks (`if vs/ps == <local_fi> [&& draw_type == N]`)
/// whose body consists exclusively of convertible `ps-t<N> = [ref] Resource*` bindings and
/// optional nested user-variable `if`/`elif`/`else`/`endif` toggles.
fn find_nested_shader_guard_blocks(lines: &[String], local_fis: &[f64]) -> Vec<NestedShaderGuardBlock> {
    if local_fis.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < lines.len() {
        match CfKeyword::parse(&lines[i]) {
            Some(CfKeyword::If(cond)) if depth == 0 && parse_local_ps_dispatch_cond(cond, local_fis) => {
                let start_idx = i;
                let outer_indent: String = lines[i]
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                let mut inner_depth = 1usize;
                let mut valid = true;
                let mut has_binding = false;
                let mut items = Vec::new();
                let mut j = i + 1;
                let mut endif_idx = None;
                while j < lines.len() {
                    match CfKeyword::parse(&lines[j]) {
                        Some(CfKeyword::If(_)) => {
                            inner_depth += 1;
                            items.push(NestedShaderLine::KeepDedented {
                                line_idx: j,
                                rendered: dedent_one_level(&lines[j], &outer_indent),
                            });
                        }
                        Some(CfKeyword::Elif(_) | CfKeyword::Else) => {
                            if inner_depth == 1 {
                                valid = false;
                            } else {
                                items.push(NestedShaderLine::KeepDedented {
                                    line_idx: j,
                                    rendered: dedent_one_level(&lines[j], &outer_indent),
                                });
                            }
                        }
                        Some(CfKeyword::Endif) => {
                            inner_depth -= 1;
                            if inner_depth == 0 {
                                endif_idx = Some(j);
                                break;
                            }
                            items.push(NestedShaderLine::KeepDedented {
                                line_idx: j,
                                rendered: dedent_one_level(&lines[j], &outer_indent),
                            });
                        }
                        None => {
                            let trimmed = lines[j].trim();
                            if trimmed.is_empty() || trimmed.starts_with(';') {
                                items.push(NestedShaderLine::KeepDedented {
                                    line_idx: j,
                                    rendered: dedent_one_level(&lines[j], &outer_indent),
                                });
                            } else if is_active_draw_command(&lines[j]) {
                                valid = false;
                            } else if let Some((slot_id, _, res_name, comment)) = parse_convertible_slot_line(&lines[j])
                            {
                                has_binding = true;
                                let dedented = dedent_one_level(&lines[j], &outer_indent);
                                let dedented_indent: String = dedented
                                    .chars()
                                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                                    .collect();
                                items.push(NestedShaderLine::Binding {
                                    binding: PsBindingLine {
                                        line_idx: j,
                                        slot_id,
                                        res_name,
                                        comment,
                                    },
                                    dedented_indent,
                                });
                            } else {
                                valid = false;
                            }
                        }
                    }
                    j += 1;
                }
                if let Some(end) = endif_idx {
                    if valid && has_binding {
                        out.push(NestedShaderGuardBlock {
                            start_idx,
                            endif_idx: end,
                            lines: items,
                        });
                    }
                    i = end + 1;
                    continue;
                } else {
                    break;
                }
            }
            Some(CfKeyword::If(_)) => depth += 1,
            Some(CfKeyword::Endif) => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    out
}

fn srgb_match_score(branch: &PsDispatchBranch, cid: u32, index: &CharacterDHashIndex, analysis: &ModAnalysis) -> usize {
    let mut score = 0usize;
    for b in &branch.bindings {
        let res_low = b.res_name.to_ascii_lowercase();
        let Some(want_srgb) = analysis
            .resources
            .srgb_hints
            .get(&res_low)
            .copied()
            .or_else(|| analysis.resources.format_hints.get(&res_low).copied().map(is_dxgi_srgb))
        else {
            continue;
        };
        let has_matching_srgb = index
            .resolve_by_component_slot(cid, b.slot_id)
            .into_iter()
            .filter(|t| !t.is_shared && !t.no_dhash)
            .any(|t| {
                t.dh.iter()
                    .any(|e| is_dxgi_srgb(&expand_dxgi_format_code(&e.format)) == want_srgb)
            });
        if has_matching_srgb {
            score += 1;
        }
    }
    score
}

fn collect_non_r8_resources(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    blocks_by_sec: &HashMap<usize, Vec<PsDispatchBlock>>,
    pending_slots: &HashSet<(String, String)>,
    format_dispatch_claimed_lines: &HashMap<usize, HashSet<usize>>,
    rabbitfx_shadow: &RabbitFxShadowIndex,
) -> HashSet<String> {
    let mut res_binds_non_r8 = HashSet::new();
    let filter_formats: HashMap<String, String> = ini
        .iter_filters()
        .filter_map(|sec| {
            sec.get_value_ref("match_format")
                .map(|fmt| (sec.name.trim().to_ascii_lowercase(), fmt.trim().to_ascii_uppercase()))
        })
        .collect();

    let mut ps_claimed: HashMap<usize, HashSet<usize>> = HashMap::new();
    for (&sec_idx, blocks) in blocks_by_sec {
        let set = ps_claimed.entry(sec_idx).or_default();
        for blk in blocks {
            for li in blk.start_idx..=blk.endif_idx {
                set.insert(li);
            }
        }
    }

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_low = sec.name.to_ascii_lowercase();
        let scope = ScopeTree::parse(&sec.lines);
        let fd_skip = format_dispatch_claimed_lines.get(&sec_idx);
        let ps_skip = ps_claimed.get(&sec_idx);
        for (idx, line) in sec.lines.iter().enumerate() {
            if fd_skip.is_some_and(|s| s.contains(&idx)) || ps_skip.is_some_and(|s| s.contains(&idx)) {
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
            for target in collapse_state_variant_candidates(select_form_b_candidates(
                index.resolve_by_component_slot(cid, slot_id),
                fmt_hint,
                srgb_hint,
            )) {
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

#[allow(clippy::too_many_arguments)]
fn resolve_binding_entries(
    cid: u32,
    b: &PsBindingLine,
    is_primary: bool,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    res_binds_non_r8: &HashSet<String>,
    claimed_override_dhashes: &HashSet<String>,
) -> Option<Vec<StagedPsDispatchEntry>> {
    let res_low = b.res_name.to_ascii_lowercase();
    let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
    let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();

    let candidates = collapse_state_variant_candidates(select_form_b_candidates(
        index.resolve_by_component_slot(cid, b.slot_id),
        fmt_hint,
        srgb_hint,
    ));
    if candidates.len() != 1 {
        return None;
    }
    let target = candidates[0];
    let want_srgb = srgb_hint.or_else(|| fmt_hint.map(is_dxgi_srgb));

    let mut target_entries: Vec<DHashEntry> = select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint)
        .into_iter()
        .cloned()
        .collect();
    let base_dhashes: HashSet<&str> = target.dh.iter().map(|e| e.dhash.as_str()).collect();
    for (_, state_entries) in &target.state_variants {
        for se in select_form_b_entry_matches(state_entries, fmt_hint, srgb_hint) {
            if !base_dhashes.contains(se.dhash.as_str()) && !claimed_override_dhashes.contains(&se.dhash) {
                target_entries.push(se.clone());
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();
    for entry in target_entries {
        let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
        if is_incompatible_float_hint(fmt_hint, &fmt_upper) {
            continue;
        }
        if fmt_upper == "R8_UNORM" && !is_resource_compatible_with_r8(&res_low, analysis, res_binds_non_r8) {
            continue;
        }
        // In secondary passes referencing an unseen resource, never misbind sRGB onto Linear or vice versa.
        if !is_primary {
            if let Some(srgb) = want_srgb {
                if is_dxgi_srgb(&fmt_upper) != srgb {
                    continue;
                }
            }
        }
        let dh_low = entry.dhash.trim().to_ascii_lowercase();
        if !seen_keys.insert((fmt_upper.clone(), dh_low.clone())) {
            continue;
        }
        let semantic_name = super::FilterRegistry::semantic_target_name(target, &dh_low);
        out.push(StagedPsDispatchEntry {
            entry,
            fmt_upper,
            dh_low,
            semantic_name,
        });
    }

    (!out.is_empty()).then_some(out)
}

pub(super) fn stage_ps_dispatch(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &RabbitFxShadowIndex,
    format_dispatch_claimed_lines: &HashMap<usize, HashSet<usize>>,
) -> StagedPsDispatchPlan {
    let local_fis = collect_local_shader_override_fis(ini);
    if local_fis.is_empty() {
        return StagedPsDispatchPlan::default();
    }

    let mut blocks_by_sec: HashMap<usize, Vec<PsDispatchBlock>> = HashMap::new();
    let mut nested_by_sec: HashMap<usize, Vec<NestedShaderGuardBlock>> = HashMap::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let cids = analysis.effective_component_ids(sec);
        if cids.is_empty() {
            continue;
        }
        if cids.len() == 1 {
            let blocks = find_ps_dispatch_blocks(&sec.lines, &local_fis);
            if !blocks.is_empty() {
                blocks_by_sec.insert(sec_idx, blocks);
            }
        }
        let nested = find_nested_shader_guard_blocks(&sec.lines, &local_fis);
        if !nested.is_empty() {
            nested_by_sec.insert(sec_idx, nested);
        }
    }
    if blocks_by_sec.is_empty() && nested_by_sec.is_empty() {
        return StagedPsDispatchPlan::default();
    }

    let claimed_override_dhashes: HashSet<String> = super::pattern_a::collect_override_owned_dhashes(ini, index)
        .into_values()
        .flatten()
        .collect();
    let res_binds_non_r8 = collect_non_r8_resources(
        ini,
        index,
        analysis,
        &blocks_by_sec,
        pending_slots,
        format_dispatch_claimed_lines,
        rabbitfx_shadow,
    );

    let mut plan = StagedPsDispatchPlan::default();

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.effective_component_id(sec) else {
            continue;
        };
        let sec_low = sec.name.to_ascii_lowercase();
        let Some(blocks) = blocks_by_sec.remove(&sec_idx) else {
            continue;
        };
        let fd_claimed = format_dispatch_claimed_lines.get(&sec_idx);
        let scope = ScopeTree::parse(&sec.lines);

        let mut grouped_indices: BTreeMap<(usize, Vec<usize>, usize), Vec<usize>> = BTreeMap::new();
        let mut group_order: HashMap<(Vec<usize>, usize), usize> = HashMap::new();
        for (bi, blk) in blocks.iter().enumerate() {
            let ord = *group_order.entry(blk.group_key.clone()).or_insert(blk.start_idx);
            grouped_indices
                .entry((ord, blk.group_key.0.clone(), blk.group_key.1))
                .or_default()
                .push(bi);
        }

        let mut sec_groups = Vec::new();
        for (_, blk_indices) in grouped_indices {
            // Abort group conservatively if any line is claimed, pending, RabbitFX-shadowed, or missing on disk.
            let has_blocker = blk_indices.iter().any(|&bi| {
                let blk = &blocks[bi];
                (blk.start_idx..=blk.endif_idx).any(|li| fd_claimed.is_some_and(|s| s.contains(&li)))
                    || blk.branches.iter().any(|br| {
                        br.bindings.iter().any(|b| {
                            let res_low = b.res_name.to_ascii_lowercase();
                            pending_slots.contains(&(sec_low.clone(), format!("ps-t{}", b.slot_id)))
                                || rabbitfx_shadow.shadows_slot(sec_idx, &sec.lines, &scope, b.line_idx, b.slot_id)
                                || analysis.resources.missing_resources.contains(&res_low)
                        })
                    })
            });
            if has_blocker {
                continue;
            }

            let mut ranked_branches: Vec<(usize, usize, usize, &PsDispatchBranch)> = Vec::new();
            let mut max_slots = 0usize;
            for &bi in &blk_indices {
                for (bri, br) in blocks[bi].branches.iter().enumerate() {
                    let unique_slots: HashSet<u32> = br.bindings.iter().map(|b| b.slot_id).collect();
                    let slot_cnt = unique_slots.len();
                    max_slots = max_slots.max(slot_cnt);
                    let score = srgb_match_score(br, cid, index, analysis);
                    ranked_branches.push((slot_cnt, score, bi * 1024 + bri, br));
                }
            }
            ranked_branches.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));

            let mut resolved_by_res: HashSet<String> = HashSet::new();
            let mut filter_owner: HashMap<(String, String), String> = HashMap::new();
            let mut seen_emissions: HashSet<(String, String, String)> = HashSet::new();
            let mut emissions: Vec<StagedPsDispatchEmission> = Vec::new();
            let mut group_slots: HashSet<u32> = HashSet::new();
            let mut failed = false;

            for (slot_cnt, _, _, br) in ranked_branches {
                let is_primary = slot_cnt == max_slots;
                for b in &br.bindings {
                    let res_low = b.res_name.to_ascii_lowercase();
                    if !is_primary && resolved_by_res.contains(&res_low) {
                        continue;
                    }
                    let Some(entries) = resolve_binding_entries(
                        cid,
                        b,
                        is_primary,
                        index,
                        analysis,
                        &res_binds_non_r8,
                        &claimed_override_dhashes,
                    ) else {
                        failed = true;
                        break;
                    };
                    for item in entries {
                        let filter_key = (item.fmt_upper.clone(), item.dh_low.clone());
                        if let Some(prev_res) = filter_owner.get(&filter_key) {
                            if prev_res != &res_low {
                                failed = true;
                                break;
                            }
                        } else {
                            filter_owner.insert(filter_key, res_low.clone());
                        }
                        if seen_emissions.insert((res_low.clone(), item.fmt_upper.clone(), item.dh_low.clone())) {
                            let anchor_section = analysis.existing_sections.get(&res_low).cloned();
                            let comment_suffix = b.comment.as_deref().map(|c| format!(" {}", c)).unwrap_or_default();
                            emissions.push(StagedPsDispatchEmission {
                                res_name: b.res_name.clone(),
                                anchor_section,
                                comment_suffix,
                                entry: item,
                            });
                        }
                    }
                    if failed {
                        break;
                    }
                    resolved_by_res.insert(res_low);
                    group_slots.insert(b.slot_id);
                }
                if failed {
                    break;
                }
            }

            if failed || emissions.is_empty() {
                continue;
            }

            let first_blk = &blocks[blk_indices[0]];
            let replace_line_idx = first_blk.start_idx;
            let mut drop_lines = Vec::new();
            let claimed_set = plan.claimed_lines.entry(sec_idx).or_default();
            for &bi in &blk_indices {
                let blk = &blocks[bi];
                for li in blk.start_idx..=blk.endif_idx {
                    claimed_set.insert(li);
                    if li != replace_line_idx {
                        drop_lines.push(li);
                    }
                }
            }

            for slot_id in group_slots {
                plan.owned_slots.insert((cid, slot_id));
            }
            for em in &emissions {
                plan.owned_filters
                    .insert((cid, em.entry.fmt_upper.clone(), em.entry.dh_low.clone()));
                plan.converted_resources.insert(em.res_name.to_ascii_lowercase());
            }
            sec_groups.push(StagedPsDispatchGroup {
                replace_line_idx,
                indent: first_blk.indent.clone(),
                drop_lines,
                emissions,
                verbatim_lines: Vec::new(),
            });
        }

        if !sec_groups.is_empty() {
            plan.by_section.insert(sec_idx, sec_groups);
        }
    }

    stage_nested_shader_guard_blocks(
        ini,
        index,
        analysis,
        pending_slots,
        rabbitfx_shadow,
        format_dispatch_claimed_lines,
        &res_binds_non_r8,
        &claimed_override_dhashes,
        nested_by_sec,
        &mut plan,
    );

    plan
}

#[allow(clippy::too_many_arguments)]
fn stage_nested_shader_guard_blocks(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &RabbitFxShadowIndex,
    format_dispatch_claimed_lines: &HashMap<usize, HashSet<usize>>,
    res_binds_non_r8: &HashSet<String>,
    claimed_override_dhashes: &HashSet<String>,
    mut nested_by_sec: HashMap<usize, Vec<NestedShaderGuardBlock>>,
    plan: &mut StagedPsDispatchPlan,
) {
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(nested_blocks) = nested_by_sec.remove(&sec_idx) else {
            continue;
        };
        let cids = analysis.effective_component_ids(sec);
        if cids.is_empty() {
            continue;
        }
        let sec_low = sec.name.to_ascii_lowercase();
        let fd_claimed = format_dispatch_claimed_lines.get(&sec_idx);
        let scope = ScopeTree::parse(&sec.lines);

        for blk in nested_blocks {
            let already_claimed = plan
                .claimed_lines
                .get(&sec_idx)
                .is_some_and(|s| (blk.start_idx..=blk.endif_idx).any(|li| s.contains(&li)));
            if already_claimed || (blk.start_idx..=blk.endif_idx).any(|li| fd_claimed.is_some_and(|s| s.contains(&li)))
            {
                continue;
            }
            stage_single_nested_guard_block(
                sec_idx,
                sec,
                &sec_low,
                &cids,
                &scope,
                blk,
                index,
                analysis,
                pending_slots,
                rabbitfx_shadow,
                res_binds_non_r8,
                claimed_override_dhashes,
                plan,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn stage_single_nested_guard_block(
    sec_idx: usize,
    sec: &crate::domain::cst::IniCstSection,
    sec_low: &str,
    cids: &[u32],
    scope: &ScopeTree,
    blk: NestedShaderGuardBlock,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
    pending_slots: &HashSet<(String, String)>,
    rabbitfx_shadow: &RabbitFxShadowIndex,
    res_binds_non_r8: &HashSet<String>,
    claimed_override_dhashes: &HashSet<String>,
    plan: &mut StagedPsDispatchPlan,
) {
    let mut pending_groups: Vec<StagedPsDispatchGroup> = Vec::new();
    let mut verbatim_lines: Vec<(usize, String)> = Vec::new();
    let mut blk_owned_slots: Vec<(u32, u32)> = Vec::new();
    let mut blk_owned_filters: Vec<(u32, String, String)> = Vec::new();
    let mut blk_converted_res: Vec<String> = Vec::new();

    for item in &blk.lines {
        match item {
            NestedShaderLine::KeepDedented { line_idx, rendered } => {
                verbatim_lines.push((*line_idx, rendered.clone()));
            }
            NestedShaderLine::Binding {
                binding,
                dedented_indent,
            } => {
                let res_low = binding.res_name.to_ascii_lowercase();
                if pending_slots.contains(&(sec_low.to_string(), format!("ps-t{}", binding.slot_id)))
                    || rabbitfx_shadow.shadows_slot(sec_idx, &sec.lines, scope, binding.line_idx, binding.slot_id)
                    || analysis.resources.missing_resources.contains(&res_low)
                {
                    return;
                }
                let anchor_section = analysis.existing_sections.get(&res_low).cloned();
                let comment_suffix = binding
                    .comment
                    .as_deref()
                    .map(|c| format!(" {}", c))
                    .unwrap_or_default();
                let mut line_emissions = Vec::new();
                let mut seen = HashSet::new();
                for &cid in cids {
                    let Some(entries) = resolve_binding_entries(
                        cid,
                        binding,
                        true,
                        index,
                        analysis,
                        res_binds_non_r8,
                        claimed_override_dhashes,
                    ) else {
                        return;
                    };
                    blk_owned_slots.push((cid, binding.slot_id));
                    for entry in entries {
                        blk_owned_filters.push((cid, entry.fmt_upper.clone(), entry.dh_low.clone()));
                        if seen.insert((entry.fmt_upper.clone(), entry.dh_low.clone())) {
                            line_emissions.push(StagedPsDispatchEmission {
                                res_name: binding.res_name.clone(),
                                anchor_section: anchor_section.clone(),
                                comment_suffix: comment_suffix.clone(),
                                entry,
                            });
                        }
                    }
                }
                if line_emissions.is_empty() {
                    return;
                }
                blk_converted_res.push(res_low);
                pending_groups.push(StagedPsDispatchGroup {
                    replace_line_idx: binding.line_idx,
                    indent: dedented_indent.clone(),
                    drop_lines: Vec::new(),
                    emissions: line_emissions,
                    verbatim_lines: Vec::new(),
                });
            }
        }
    }
    if pending_groups.is_empty() {
        return;
    }

    pending_groups[0].drop_lines.push(blk.start_idx);
    pending_groups[0].drop_lines.push(blk.endif_idx);
    pending_groups[0].verbatim_lines = verbatim_lines;

    plan.claimed_lines
        .entry(sec_idx)
        .or_default()
        .extend(blk.start_idx..=blk.endif_idx);
    plan.owned_slots.extend(blk_owned_slots);
    plan.owned_filters.extend(blk_owned_filters);
    plan.converted_resources.extend(blk_converted_res);
    plan.by_section.entry(sec_idx).or_default().extend(pending_groups);
}

pub(super) fn materialize_ps_dispatch(
    by_section: HashMap<usize, Vec<StagedPsDispatchGroup>>,
    filter_reg: &mut FilterRegistry,
) -> HashMap<usize, PatternBSectionPlan> {
    let mut section_plans = HashMap::new();
    for (sec_idx, groups) in by_section {
        let mut line_replacements: HashMap<usize, Vec<String>> = HashMap::new();
        let mut drop_lines: HashSet<usize> = HashSet::new();

        for group in groups {
            let mut rendered = Vec::new();
            let mut emitted_pairs = HashSet::new();
            for em in &group.emissions {
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &em.entry.entry,
                    em.anchor_section.as_deref(),
                    Some(&em.res_name),
                    Some(&em.entry.semantic_name),
                );
                if emitted_pairs.insert((filter_name.to_ascii_lowercase(), em.res_name.to_ascii_lowercase())) {
                    rendered.push(format!(
                        "{}ps-t[{}] = ref {}{}",
                        group.indent, filter_name, em.res_name, em.comment_suffix
                    ));
                }
            }
            if rendered.is_empty() {
                drop_lines.insert(group.replace_line_idx);
            } else {
                line_replacements.insert(group.replace_line_idx, rendered);
            }
            for (li, text) in group.verbatim_lines {
                line_replacements.insert(li, vec![text]);
            }
            drop_lines.extend(group.drop_lines);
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

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use crate::{
    config::{CharacterConfig, CharacterDHashIndex},
    domain::{asset_inventory::collect_host_components, cst::IniCstDocument, package_workspace::PackageWorkspace},
    infra::ini_syntax::parse_line_ref,
};

use super::super::{
    analyze::analyze_mod_document_with_context,
    state_trigger::{collect_filter_meta, leading_whitespace, parse_filter_ref_line, target_for_filter_on_component},
};
use super::{collect_constants_vars, extract_raw_namespace};
#[derive(Debug, Clone, PartialEq, Eq)]
struct ImmediateHostWrite {
    ns_low: String,
    var_raw: String,
    value: i32,
    blocked_values: Vec<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ImmediateLocalWrite {
    var_raw: String,
    value: i32,
    guard_exprs: Vec<String>,
}

struct PresentTimeLatch {
    present_sec_idx: usize,
    if_header_idx: usize,
    seen_var_low: String,
    seen_var_raw: String,
    latched_vars: HashMap<String, i32>,
    forwarded_cross_ns: HashMap<String, String>,
    /// Maps `(guard_var_low, guard_val, local_var_low)` from sibling `if/elif` override branches
    /// to the override value assigned to `local_var_low` (e.g. `if $pressR == 2 { $activeD = 2 }`).
    override_branch_values: HashMap<(String, i32, String), i32>,
}

fn extract_time_latch_seen_var(expr: &str) -> Option<(String, String)> {
    if expr.contains("||") {
        return None;
    }
    for clause in expr.split("&&") {
        let trimmed = clause.trim();
        let (lhs, rhs) = if let Some(pair) = trimmed.split_once("<=") {
            pair
        } else if let Some(pair) = trimmed.split_once('<') {
            pair
        } else {
            continue;
        };
        let threshold: f64 = rhs.trim().parse().ok()?;
        if !threshold.is_finite() || threshold <= 0.0 {
            continue;
        }
        let mut lhs_inner = lhs.trim();
        while lhs_inner.starts_with('(') && lhs_inner.ends_with(')') && lhs_inner.len() >= 2 {
            lhs_inner = lhs_inner[1..lhs_inner.len() - 1].trim();
        }
        let Some((t_tok, var_tok)) = lhs_inner.split_once('-') else {
            continue;
        };
        if !t_tok.trim().eq_ignore_ascii_case("time") {
            continue;
        }
        let var_raw = var_tok.trim();
        if !var_raw.starts_with('$') || var_raw.len() < 2 || var_raw.contains('\\') || var_raw.contains('/') {
            continue;
        }
        if !var_raw[1..].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        return Some((var_raw.to_ascii_lowercase(), var_raw.to_string()));
    }
    None
}

fn parse_simple_eq_cmp(expr: &str) -> Option<(String, i32)> {
    let trimmed = expr.trim();
    if trimmed.contains("&&") || trimmed.contains("||") || trimmed.contains("!=") {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once("==")?;
    let var_low = lhs.trim().to_ascii_lowercase();
    if !var_low.starts_with('$') || var_low.contains('\\') {
        return None;
    }
    let val = rhs.trim().parse::<i32>().ok()?;
    Some((var_low, val))
}

fn parse_simple_ne_cmp(expr: &str) -> Option<(String, i32)> {
    let trimmed = expr.trim();
    if trimmed.contains("&&") || trimmed.contains("||") || trimmed.contains("==") {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once("!=")?;
    let var_low = lhs.trim().to_ascii_lowercase();
    if !var_low.starts_with('$') || var_low.contains('\\') {
        return None;
    }
    let val = rhs.trim().parse::<i32>().ok()?;
    Some((var_low, val))
}

fn parse_present_time_latches(ini: &IniCstDocument) -> Vec<PresentTimeLatch> {
    struct IfFrame {
        header_idx: usize,
        active_latch_idx: Option<usize>,
        active_override_cmp: Option<(String, i32)>,
        chain_overrides: Vec<(String, i32, String, i32)>,
        chain_latch_indices: Vec<usize>,
    }

    let mut latches: Vec<PresentTimeLatch> = Vec::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if !sec.name.eq_ignore_ascii_case("present") {
            continue;
        }
        let start_idx = latches.len();
        let mut stack: Vec<IfFrame> = Vec::new();
        let mut forwards: Vec<(usize, String, String)> = Vec::new();

        for (line_idx, line) in sec.lines.iter().enumerate() {
            let code = line.split(';').next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            let low = code.to_ascii_lowercase();
            if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
                .filter(|r| r.starts_with(char::is_whitespace))
            {
                let mut chain_latch_indices = Vec::new();
                let active_latch_idx = extract_time_latch_seen_var(rest).map(|(var_low, var_raw)| {
                    let idx = latches.len();
                    latches.push(PresentTimeLatch {
                        present_sec_idx: sec_idx,
                        if_header_idx: line_idx,
                        seen_var_low: var_low,
                        seen_var_raw: var_raw,
                        latched_vars: HashMap::new(),
                        forwarded_cross_ns: HashMap::new(),
                        override_branch_values: HashMap::new(),
                    });
                    chain_latch_indices.push(idx);
                    idx
                });
                let active_override_cmp = if active_latch_idx.is_none() {
                    parse_simple_eq_cmp(rest)
                } else {
                    None
                };
                stack.push(IfFrame {
                    header_idx: line_idx,
                    active_latch_idx,
                    active_override_cmp,
                    chain_overrides: Vec::new(),
                    chain_latch_indices,
                });
                continue;
            }
            if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
                .filter(|r| r.starts_with(char::is_whitespace))
            {
                if let Some(top) = stack.last_mut() {
                    let header_idx = top.header_idx;
                    let active_latch_idx = extract_time_latch_seen_var(rest).map(|(var_low, var_raw)| {
                        let idx = latches.len();
                        latches.push(PresentTimeLatch {
                            present_sec_idx: sec_idx,
                            if_header_idx: header_idx,
                            seen_var_low: var_low,
                            seen_var_raw: var_raw,
                            latched_vars: HashMap::new(),
                            forwarded_cross_ns: HashMap::new(),
                            override_branch_values: HashMap::new(),
                        });
                        top.chain_latch_indices.push(idx);
                        idx
                    });
                    top.active_latch_idx = active_latch_idx;
                    top.active_override_cmp = if active_latch_idx.is_none() {
                        parse_simple_eq_cmp(rest)
                    } else {
                        None
                    };
                }
                continue;
            }
            if low == "else" {
                if let Some(top) = stack.last_mut() {
                    top.active_latch_idx = None;
                    top.active_override_cmp = None;
                }
                continue;
            }
            if low == "endif" {
                if let Some(frame) = stack.pop() {
                    for l_idx in frame.chain_latch_indices {
                        for (g_var, g_val, local_var, ov_val) in &frame.chain_overrides {
                            latches[l_idx]
                                .override_branch_values
                                .insert((g_var.clone(), *g_val, local_var.clone()), *ov_val);
                        }
                    }
                }
                continue;
            }
            let (Some(k), Some(v), _) = parse_line_ref(code) else {
                continue;
            };
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if let Some(active_idx) = stack.last().and_then(|f| f.active_latch_idx) {
                if k_low.starts_with('$') && !k_low.contains('\\') {
                    if let Ok(val) = v_trim.parse::<i32>() {
                        latches[active_idx].latched_vars.insert(k_low, val);
                    }
                }
            } else if let Some((g_var, g_val)) = stack.last().and_then(|f| f.active_override_cmp.clone()) {
                if k_low.starts_with('$') && !k_low.contains('\\') {
                    if let Ok(ov_val) = v_trim.parse::<i32>() {
                        if let Some(top) = stack.last_mut() {
                            top.chain_overrides.push((g_var, g_val, k_low, ov_val));
                        }
                    }
                }
            } else if k_low.starts_with("$\\") {
                let v_low = v_trim.to_ascii_lowercase();
                if v_low.starts_with('$') && !v_low.contains('\\') {
                    forwards.push((stack.len(), k_low, v_low));
                }
            }
        }

        // Attach cross-namespace forwards declared at the same or outer scope of each latch chain.
        let latch_depths: Vec<usize> = latches[start_idx..]
            .iter()
            .map(|l| {
                sec.lines[..l.if_header_idx].iter().fold(0usize, |d, line| {
                    let low = line.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                    if low.starts_with("if") && low.get(2..3).is_some_and(|c| c.starts_with(char::is_whitespace)) {
                        d + 1
                    } else if low == "endif" {
                        d.saturating_sub(1)
                    } else {
                        d
                    }
                })
            })
            .collect();
        for (offset, latch) in latches[start_idx..].iter_mut().enumerate() {
            let depth = latch_depths[offset];
            for (fwd_depth, cross_low, local_low) in &forwards {
                if *fwd_depth <= depth && latch.latched_vars.contains_key(local_low) {
                    latch.forwarded_cross_ns.insert(cross_low.clone(), local_low.clone());
                }
            }
        }
    }
    latches
}

fn parse_cross_ns_var(var_raw: &str) -> Option<(String, String)> {
    let rest = var_raw.strip_prefix("$\\")?;
    let (ns, name) = rest.rsplit_once('\\')?;
    if ns.is_empty() || name.is_empty() {
        return None;
    }
    Some((ns.to_ascii_lowercase(), format!("${name}")))
}

fn parse_time_latch_trigger_body(
    lines: &[String],
    latch: &PresentTimeLatch,
) -> Option<(BTreeSet<String>, Vec<ImmediateHostWrite>, Vec<ImmediateLocalWrite>)> {
    let mut saw_time_assign = false;
    let mut guard_stack: Vec<(Option<(String, i32)>, Option<String>)> = Vec::new();
    let mut referenced_namespaces = BTreeSet::new();
    let mut immediate_writes: Vec<ImmediateHostWrite> = Vec::new();
    let mut local_writes: Vec<ImmediateLocalWrite> = Vec::new();

    for line in lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let expr_trim = rest.trim();
            let expr_low = expr_trim.to_ascii_lowercase();
            let simple_cmp = !expr_low.contains("&&")
                && !expr_low.contains("||")
                && ["!=", "=="].iter().any(|op| {
                    expr_low.split_once(op).is_some_and(|(lhs, rhs)| {
                        let l = lhs.trim();
                        l.starts_with('$') && !l.contains('\\') && rhs.trim().parse::<i32>().is_ok()
                    })
                });
            let is_boilerplate = crate::domain::scope_tree::is_boilerplate_component_guard(&expr_low);
            if !is_boilerplate && !simple_cmp {
                return None;
            }
            let raw_guard = (!is_boilerplate && simple_cmp).then(|| expr_trim.to_string());
            guard_stack.push((parse_simple_ne_cmp(rest), raw_guard));
            continue;
        }
        if low == "endif" {
            if guard_stack.is_empty() {
                return None;
            }
            guard_stack.pop();
            continue;
        }
        if low == "else" || low.starts_with("elif ") {
            return None;
        }
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            return None;
        };
        let k_trim = k.trim();
        let k_low = k_trim.to_ascii_lowercase();
        let v_trim = v.trim();
        if matches!(
            k_low.as_str(),
            "hash" | "match_priority" | "match_type" | "allow_duplicate_hash"
        ) {
            continue;
        }
        if k_low == latch.seen_var_low {
            if v_trim.eq_ignore_ascii_case("time") && !saw_time_assign {
                saw_time_assign = true;
                continue;
            }
            return None;
        }
        if k_low.starts_with("$\\") {
            let val: i32 = v_trim.parse().ok()?;
            let local_var = latch.forwarded_cross_ns.get(&k_low)?;
            if latch.latched_vars.get(local_var) != Some(&val) {
                return None;
            }
            let (ns_low, bare_var) = parse_cross_ns_var(k_trim)?;
            referenced_namespaces.insert(ns_low.clone());
            // Translate guarded same-frame cross-namespace writes (e.g. `if $pressR != 2`) into
            // host-side guarded writes so Component4 sees the updated state on the first frame.
            let mut blocked_values = Vec::new();
            let mut can_emit_immediate = true;
            for (guard, _) in &guard_stack {
                let Some((g_var, g_val)) = guard else {
                    continue;
                };
                if let Some(&ov_val) = latch
                    .override_branch_values
                    .get(&(g_var.clone(), *g_val, local_var.clone()))
                {
                    if !blocked_values.contains(&ov_val) {
                        blocked_values.push(ov_val);
                    }
                } else {
                    can_emit_immediate = false;
                    break;
                }
            }
            if can_emit_immediate {
                let iw = ImmediateHostWrite {
                    ns_low,
                    var_raw: bare_var,
                    value: val,
                    blocked_values,
                };
                if !immediate_writes.contains(&iw) {
                    immediate_writes.push(iw);
                }
            }
            continue;
        }
        if k_low.starts_with('$') && !k_low.contains('\\') {
            let val: i32 = v_trim.parse().ok()?;
            if latch.latched_vars.get(&k_low) != Some(&val) {
                return None;
            }
            let guard_exprs: Vec<String> = guard_stack.iter().filter_map(|(_, raw)| raw.clone()).collect();
            let lw = ImmediateLocalWrite {
                var_raw: k_trim.to_string(),
                value: val,
                guard_exprs,
            };
            if !local_writes.contains(&lw) {
                local_writes.push(lw);
            }
            continue;
        }
        return None;
    }

    (saw_time_assign && guard_stack.is_empty()).then_some((referenced_namespaces, immediate_writes, local_writes))
}

fn line_references_ini_var(code_low: &str, var_low: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = code_low[start..].find(var_low) {
        let idx = start + rel;
        let end = idx + var_low.len();
        let before_ok = idx == 0 || !code_low[..idx].ends_with('\\');
        let after_ok = code_low[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '\\');
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

/// Finds companion component sections where a removed trigger previously updated local latched
/// state synchronously before the component branched on it.
fn find_companion_same_frame_sync_sites(
    comp_doc: &IniCstDocument,
    target_cids: &[u32],
    latch: &PresentTimeLatch,
    probe_ref_low: &str,
) -> Vec<(usize, usize, String)> {
    let mut watched_vars: Vec<String> = latch.latched_vars.keys().cloned().collect();
    watched_vars.push(latch.seen_var_low.clone());

    let mut sites = Vec::new();
    for (sec_idx, sec) in comp_doc.sections.iter().enumerate() {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        if !target_cids.contains(&cid) {
            continue;
        }
        if sec.lines.iter().any(|l| {
            l.split(';')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains(probe_ref_low)
        }) {
            continue;
        }

        let mut stack: Vec<(usize, String, bool)> = Vec::new();
        let mut insert_pos: Option<(usize, String)> = None;
        for (line_idx, line) in sec.lines.iter().enumerate() {
            let code = line.split(';').next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            let low = code.to_ascii_lowercase();
            let is_if = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
                .filter(|r| r.starts_with(char::is_whitespace));
            let is_elif = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
                .filter(|r| r.starts_with(char::is_whitespace));
            let is_else = low == "else";
            let is_endif = low == "endif";

            if watched_vars.iter().any(|v| line_references_ini_var(&low, v)) {
                // Anchor at the outermost non-boilerplate `if` inside the component guard so the
                // sync executes before the branch even if the first reference is nested or in `elif`.
                let non_guard = stack.iter().find(|(_, _, is_guard)| !*is_guard);
                insert_pos = if let Some((h_idx, h_indent, _)) = non_guard {
                    Some((*h_idx, h_indent.clone()))
                } else if (is_elif.is_some() || is_else) && !stack.is_empty() {
                    let (h_idx, h_indent, _) = stack.last().unwrap();
                    Some((*h_idx, h_indent.clone()))
                } else {
                    Some((line_idx, leading_whitespace(line).to_string()))
                };
                break;
            }

            if let Some(rest) = is_if {
                let expr_low = rest.trim().to_ascii_lowercase();
                let is_guard = crate::domain::scope_tree::is_boilerplate_component_guard(&expr_low);
                stack.push((line_idx, leading_whitespace(line).to_string(), is_guard));
            } else if is_endif {
                stack.pop();
            }
        }
        if let Some((line_idx, indent)) = insert_pos {
            sites.push((sec_idx, line_idx, indent));
        }
    }
    sites
}

fn find_host_time_latch_probe_sites(
    host_doc: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &super::super::analyze::ModAnalysis,
    target: &crate::config::ResolvedDHashTarget,
) -> Option<Vec<(usize, usize, String, String, Vec<u32>)>> {
    let filter_meta = collect_filter_meta(host_doc);
    let mut sites = Vec::new();

    for (sec_idx, sec) in host_doc.sections.iter().enumerate() {
        let Some(cid) = analysis.active_component_id(sec) else {
            continue;
        };
        if !target.component_ids.contains(&cid) {
            continue;
        }
        let Some(slots) = analysis
            .texture_slots_by_hash
            .get(&target.canonical_hash)
            .and_then(|m| m.get(&cid))
        else {
            continue;
        };
        if slots.is_empty() {
            continue;
        }
        let mut sorted_slots = slots.clone();
        sorted_slots.sort_unstable();
        sorted_slots.dedup();

        let mut res_filters: HashMap<String, HashSet<String>> = HashMap::new();
        let mut matched_lines = Vec::new();
        for (line_idx, line) in sec.lines.iter().enumerate() {
            let Some((_, f_low, res_raw)) = parse_filter_ref_line(line) else {
                continue;
            };
            let res_low = res_raw.to_ascii_lowercase();
            res_filters.entry(res_low.clone()).or_default().insert(f_low.clone());
            let Some(meta) = filter_meta.get(&f_low) else {
                continue;
            };
            let Some(bound_target) = target_for_filter_on_component(index, cid, meta) else {
                continue;
            };
            if bound_target.canonical_hash == target.canonical_hash {
                let indent = leading_whitespace(line).to_string();
                matched_lines.push((line_idx, indent, res_raw, res_low));
            }
        }
        for (line_idx, indent, res_raw, res_low) in matched_lines {
            // Skip any resource pointer reused by another filter in the same section.
            if res_filters.get(&res_low).is_some_and(|fs| fs.len() > 1) {
                continue;
            }
            sites.push((sec_idx, line_idx, indent, res_raw, sorted_slots.clone()));
        }
    }

    (!sites.is_empty()).then_some(sites)
}

fn ensure_host_probe_constant(host_doc: &mut IniCstDocument, probe_var: &str) -> (bool, bool) {
    let Some(consts) = host_doc.get_section_mut("Constants") else {
        return (false, false);
    };
    let probe_low = probe_var.to_ascii_lowercase();
    for line in &consts.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut lhs = parse_line_ref(code).0.map(str::trim).unwrap_or(code);
        loop {
            let mut stripped = false;
            for prefix in ["global", "persist"] {
                if let Some(after) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(lhs, prefix) {
                    if after.starts_with(char::is_whitespace) {
                        lhs = after.trim_start();
                        stripped = true;
                        break;
                    }
                }
            }
            if !stripped {
                break;
            }
        }
        if lhs.eq_ignore_ascii_case(&probe_low) {
            return (parse_line_ref(code).1.is_some_and(|v| v.trim() == "-1"), false);
        }
    }
    consts.push_line_tight(format!("global {probe_var} = -1"));
    (true, true)
}

/// Migrates companion time-latch triggers (e.g. `$activeDSeen = time` keyed on texture CRC32
/// hashes) into namespaced pointer probes on the host mod's already-materialized dHash filters.
pub(crate) fn migrate_cross_file_time_latches_in_package(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    let mut host_entries: Vec<(usize, String)> = Vec::new();
    let mut comp_indices: Vec<usize> = Vec::new();
    for (doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        comp_indices.push(doc_idx);
        if !collect_host_components(&doc.ini).0.is_empty() {
            if let Some(ns) = extract_raw_namespace(&doc.ini) {
                host_entries.push((doc_idx, ns));
            }
        }
    }
    if host_entries.is_empty() || comp_indices.is_empty() {
        return false;
    }

    let mut any_modified = false;
    let mut dirty_docs: BTreeSet<usize> = BTreeSet::new();

    for comp_idx in comp_indices {
        let latches = parse_present_time_latches(&workspace.docs[comp_idx].ini);
        if latches.is_empty() {
            continue;
        }

        let mut comp_removals: HashSet<usize> = HashSet::new();
        let mut comp_inserts: Vec<(usize, usize, Vec<String>)> = Vec::new();

        for latch in &latches {
            // Skip latches already synced from a host probe variable.
            let already_synced = workspace.docs[comp_idx].ini.sections[latch.present_sec_idx]
                .lines
                .iter()
                .any(|l| {
                    let (Some(k), Some(v), _) = parse_line_ref(l) else {
                        return false;
                    };
                    k.trim().eq_ignore_ascii_case(&latch.seen_var_low)
                        && v.trim().to_ascii_lowercase().contains("\\wmf_seen_")
                });
            if already_synced {
                continue;
            }

            let mut writer_sec_indices = Vec::new();
            let mut polluted = false;
            for (sec_idx, sec) in workspace.docs[comp_idx].ini.sections.iter().enumerate() {
                if sec.name.eq_ignore_ascii_case("constants")
                    || sec.is_filter_section()
                    || sec.name.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("resource"))
                {
                    continue;
                }
                let writes_seen = sec.lines.iter().any(|l| {
                    let trimmed = l.trim();
                    let stripped = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "post ")
                        .map(str::trim)
                        .unwrap_or(trimmed);
                    parse_line_ref(stripped)
                        .0
                        .is_some_and(|k| k.trim().eq_ignore_ascii_case(&latch.seen_var_low))
                });
                if !writes_seen {
                    continue;
                }
                if sec.name.eq_ignore_ascii_case("present")
                    || !sec.is_texture_override()
                    || sec.component_id().is_some()
                {
                    polluted = true;
                    break;
                }
                writer_sec_indices.push(sec_idx);
            }
            if polluted || writer_sec_indices.is_empty() {
                continue;
            }

            let mut matched_migration = None;
            for char_name in &doc_chars[comp_idx] {
                let Some(config) = configs.get(char_name) else {
                    continue;
                };
                let index = workspace
                    .dhash_indices
                    .get(char_name)
                    .map(Arc::clone)
                    .unwrap_or_else(|| Arc::new(CharacterDHashIndex::build(config, &workspace.shared_textures)));
                if !index.has_character_dhashes() {
                    continue;
                }

                let mut canon_hash: Option<String> = None;
                let mut ref_namespaces: BTreeSet<String> = BTreeSet::new();
                let mut immediate_writes_opt: Option<Vec<ImmediateHostWrite>> = None;
                let mut local_writes_opt: Option<Vec<ImmediateLocalWrite>> = None;
                let mut all_writers_ok = true;
                for &sec_idx in &writer_sec_indices {
                    let sec = &workspace.docs[comp_idx].ini.sections[sec_idx];
                    let Some(hash_val) = sec.get_value_ref("hash") else {
                        all_writers_ok = false;
                        break;
                    };
                    let Some(target) = index.resolve_by_hash(&hash_val.trim().to_ascii_lowercase()) else {
                        all_writers_ok = false;
                        break;
                    };
                    if target.is_shared || target.no_dhash || target.dh.is_empty() {
                        all_writers_ok = false;
                        break;
                    }
                    if let Some(existing) = canon_hash.as_deref() {
                        if existing != target.canonical_hash {
                            all_writers_ok = false;
                            break;
                        }
                    } else {
                        canon_hash = Some(target.canonical_hash.clone());
                    }
                    let Some((ns_set, iw_list, lw_list)) = parse_time_latch_trigger_body(&sec.lines, latch) else {
                        all_writers_ok = false;
                        break;
                    };
                    ref_namespaces.extend(ns_set);
                    match &immediate_writes_opt {
                        None => immediate_writes_opt = Some(iw_list),
                        Some(prev) if prev != &iw_list => immediate_writes_opt = Some(Vec::new()),
                        Some(_) => {}
                    }
                    match &local_writes_opt {
                        None => local_writes_opt = Some(lw_list),
                        Some(prev) if prev != &lw_list => local_writes_opt = Some(Vec::new()),
                        Some(_) => {}
                    }
                }
                let Some(canon_hash) = canon_hash.filter(|_| all_writers_ok) else {
                    continue;
                };
                let Some(target) = index.resolve_by_hash(&canon_hash) else {
                    continue;
                };

                let candidate_hosts: Vec<(usize, String)> = host_entries
                    .iter()
                    .filter(|(h_idx, ns)| {
                        *h_idx != comp_idx
                            && doc_chars[*h_idx].iter().any(|c| c == char_name)
                            && (ref_namespaces.is_empty() || ref_namespaces.contains(&ns.to_ascii_lowercase()))
                    })
                    .cloned()
                    .collect();
                if candidate_hosts.len() != 1 {
                    continue;
                }
                let (host_idx, host_ns) = &candidate_hosts[0];
                let host_analysis = analyze_mod_document_with_context(
                    &workspace.docs[*host_idx].ini,
                    config,
                    Some(&workspace.docs[*host_idx].mod_dir),
                    Some(&workspace.docs[*host_idx].path),
                    Some(&workspace.assets),
                    Some(&workspace.graph),
                );
                let Some(probe_sites) =
                    find_host_time_latch_probe_sites(&workspace.docs[*host_idx].ini, &index, &host_analysis, target)
                else {
                    continue;
                };
                let host_ns_low = host_ns.to_ascii_lowercase();
                let host_consts = collect_constants_vars(&workspace.docs[*host_idx].ini);
                let immediate_writes: Vec<ImmediateHostWrite> = immediate_writes_opt
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|iw| iw.ns_low == host_ns_low && host_consts.contains(&iw.var_raw.to_ascii_lowercase()))
                    .collect();
                let local_writes = local_writes_opt.unwrap_or_default();
                matched_migration = Some((
                    *host_idx,
                    host_ns.clone(),
                    canon_hash,
                    probe_sites,
                    immediate_writes,
                    local_writes,
                    target.component_ids.clone(),
                ));
                break;
            }

            let Some((host_idx, host_ns, canon_hash, probe_sites, immediate_writes, local_writes, target_cids)) =
                matched_migration
            else {
                continue;
            };
            let probe_var = format!("$wmf_seen_{canon_hash}");
            let probe_var_low = probe_var.to_ascii_lowercase();
            let host_doc = &mut workspace.docs[host_idx].ini;
            let (const_ok, mut host_modified) = ensure_host_probe_constant(host_doc, &probe_var);
            if !const_ok {
                continue;
            }

            let mut sites_by_sec: BTreeMap<usize, Vec<(usize, String, String, Vec<u32>)>> = BTreeMap::new();
            for (sec_idx, line_idx, indent, res_raw, slot_ids) in probe_sites {
                sites_by_sec
                    .entry(sec_idx)
                    .or_default()
                    .push((line_idx, indent, res_raw, slot_ids));
            }
            for (sec_idx, mut sec_sites) in sites_by_sec {
                sec_sites.sort_by_key(|(line_idx, _, _, _)| Reverse(*line_idx));
                let sec = &mut host_doc.sections[sec_idx];
                for (line_idx, indent, res_raw, slot_ids) in sec_sites {
                    let already_probed = sec.lines[line_idx + 1..]
                        .iter()
                        .find(|l| {
                            let t = l.trim();
                            !t.is_empty() && !t.starts_with(';')
                        })
                        .is_some_and(|l| {
                            l.to_ascii_lowercase()
                                .contains(&format!("@{res_raw}").to_ascii_lowercase())
                        })
                        && sec.lines[line_idx + 1..]
                            .iter()
                            .take(3)
                            .any(|l| l.to_ascii_lowercase().contains(&probe_var_low));
                    if already_probed {
                        continue;
                    }
                    let slot_cond = if slot_ids.len() == 1 {
                        format!("@ps-t{} == @{res_raw}", slot_ids[0])
                    } else {
                        let joined = slot_ids
                            .iter()
                            .map(|s| format!("@ps-t{s} == @{res_raw}"))
                            .collect::<Vec<_>>()
                            .join(" || ");
                        format!("({joined})")
                    };
                    let mut probe_lines = vec![
                        format!("{indent}if @{res_raw} != 0 && {slot_cond}"),
                        format!("{indent}    {probe_var} = time"),
                    ];
                    for iw in &immediate_writes {
                        if iw.blocked_values.is_empty() {
                            probe_lines.push(format!("{indent}    {} = {}", iw.var_raw, iw.value));
                        } else {
                            let cond = iw
                                .blocked_values
                                .iter()
                                .map(|bv| format!("{} != {bv}", iw.var_raw))
                                .collect::<Vec<_>>()
                                .join(" && ");
                            probe_lines.push(format!("{indent}    if {cond}"));
                            probe_lines.push(format!("{indent}        {} = {}", iw.var_raw, iw.value));
                            probe_lines.push(format!("{indent}    endif"));
                        }
                    }
                    probe_lines.push(format!("{indent}endif"));
                    sec.lines.splice(line_idx + 1..line_idx + 1, probe_lines);
                    host_modified = true;
                }
            }
            if host_modified {
                workspace.docs[host_idx].mark_ini_modified();
                workspace.docs[host_idx].record_applied_fixer("DHashConvertFixer");
                dirty_docs.insert(host_idx);
                any_modified = true;
            }

            let probe_ref = format!("$\\{host_ns}\\wmf_seen_{canon_hash}");
            let probe_ref_low = probe_ref.to_ascii_lowercase();
            let if_indent = leading_whitespace(
                &workspace.docs[comp_idx].ini.sections[latch.present_sec_idx].lines[latch.if_header_idx],
            );
            let sync_line = format!("{if_indent}{} = {probe_ref}", latch.seen_var_raw);
            let entry = (latch.present_sec_idx, latch.if_header_idx, vec![sync_line]);
            if !comp_inserts.iter().any(|existing| {
                existing.0 == entry.0
                    && existing.1 == entry.1
                    && existing.2.len() == 1
                    && existing.2[0].eq_ignore_ascii_case(&entry.2[0])
            }) {
                comp_inserts.push(entry);
            }

            // Keep companion component overlays synchronous with the host probe on frame 1
            // (when host runs at higher match_priority before companion draws).
            for (sec_idx, line_idx, indent) in
                find_companion_same_frame_sync_sites(&workspace.docs[comp_idx].ini, &target_cids, latch, &probe_ref_low)
            {
                let mut sync_lines = vec![
                    format!("{indent}if {probe_ref} != -1 && {probe_ref} == time"),
                    format!("{indent}    {} = {probe_ref}", latch.seen_var_raw),
                ];
                for lw in &local_writes {
                    let mut inner_indent = format!("{indent}    ");
                    for g_expr in &lw.guard_exprs {
                        sync_lines.push(format!("{inner_indent}if {g_expr}"));
                        inner_indent.push_str("    ");
                    }
                    sync_lines.push(format!("{inner_indent}{} = {}", lw.var_raw, lw.value));
                    for _ in &lw.guard_exprs {
                        inner_indent.truncate(inner_indent.len() - 4);
                        sync_lines.push(format!("{inner_indent}endif"));
                    }
                }
                sync_lines.push(format!("{indent}endif"));
                if !comp_inserts
                    .iter()
                    .any(|existing| existing.0 == sec_idx && existing.1 == line_idx && existing.2 == sync_lines)
                {
                    comp_inserts.push((sec_idx, line_idx, sync_lines));
                }
            }
            comp_removals.extend(writer_sec_indices);
        }

        if !comp_inserts.is_empty() || !comp_removals.is_empty() {
            comp_inserts.sort_by_key(|(sec_idx, line_idx, _)| (*sec_idx, Reverse(*line_idx)));
            let comp_doc = &mut workspace.docs[comp_idx].ini;
            for (sec_idx, line_idx, lines) in comp_inserts {
                comp_doc.sections[sec_idx].lines.splice(line_idx..line_idx, lines);
            }
            if !comp_removals.is_empty() {
                comp_doc.retain_sections_by_index(|idx, _| !comp_removals.contains(&idx));
            }
            workspace.docs[comp_idx].mark_ini_modified();
            workspace.docs[comp_idx].record_applied_fixer("DHashConvertFixer");
            dirty_docs.insert(comp_idx);
            any_modified = true;
        }
    }

    for doc_idx in dirty_docs {
        workspace.refresh_graph_for_doc(doc_idx);
    }

    any_modified
}

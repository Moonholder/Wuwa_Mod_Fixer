use std::collections::HashMap;

use crate::{config::CharacterDHashIndex, domain::scope_tree::ScopeTree, infra::ini_syntax::parse_line_ref};

use super::super::native_format_guard::{
    EnclosingGuardMap, GuardScope, NativeFormatGuardBlock, collect_enclosing_guards, is_guard_scope_satisfiable,
};
use super::StagedPatternBLine;

/// Parses a non-`post` `ps-t<N> = null` / `none` direct slot unbind, returning `(slot, indent, comment)`.
pub(super) fn parse_direct_ps_slot_unbind_parts(line: &str) -> Option<(u32, String, Option<String>)> {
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
    let (Some(k), Some(v), comment) = parse_line_ref(line) else {
        return None;
    };
    let slot_num = k
        .trim()
        .to_ascii_lowercase()
        .strip_prefix("ps-t")?
        .parse::<u32>()
        .ok()?;
    let val_low = v.trim().to_ascii_lowercase();
    if val_low != "null" && val_low != "none" {
        return None;
    }
    let indent: String = line
        .chars()
        .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
        .collect();
    Some((slot_num, indent, comment.map(|s| s.to_string())))
}

/// Returns true if a later line in the same draw segment (before any slot restore) directly binds
/// `ps-t<slot_id> = [ref] Resource...`, indicating a clear-then-rebind pattern that must stay native.
pub(super) fn has_later_direct_slot_binding(lines: &[String], start_idx: usize, slot_id: u32) -> bool {
    for line in lines.iter().skip(start_idx + 1) {
        if is_slot_restoring_line(line) {
            break;
        }
        if let Some((bound_slot, _, _, _)) = parse_convertible_slot_line(line) {
            if bound_slot == slot_id {
                return true;
            }
        }
    }
    false
}

/// Returns true if `idx` appears before an `if $mod_enabled` guard in the same section.
pub(super) fn is_before_mod_enabled_guard(lines: &[String], idx: usize) -> bool {
    lines.iter().skip(idx + 1).any(|line| {
        let low = line.trim().to_ascii_lowercase();
        low.starts_with("if ") && low.contains("$mod_enabled")
    })
}

/// Parses a hardcoded `ps-t<N> = [ref] Resource...` statement line, ignoring `post` / `null` / `$var`.
pub(in super::super) fn parse_convertible_slot_line(line: &str) -> Option<(u32, String, String, Option<String>)> {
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

pub(super) fn is_slot_restoring_line(line: &str) -> bool {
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

pub(super) fn is_slot_nulled_before(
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

pub(super) struct SectionGuardContext {
    enclosing_map: EnclosingGuardMap,
    scope_satisfiable: Vec<bool>,
}

impl SectionGuardContext {
    pub(super) fn build(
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

    pub(super) fn is_line_unsatisfiable(&self, line_idx: usize) -> bool {
        self.enclosing_map
            .line_scopes
            .get(&line_idx)
            .is_some_and(|ids| ids.iter().any(|&id| !self.scope_satisfiable[id]))
    }

    pub(super) fn enclosing_scopes_for_line(&self, line_idx: usize) -> Vec<&GuardScope> {
        self.enclosing_map
            .line_scopes
            .get(&line_idx)
            .map(|ids| ids.iter().map(|&id| &self.enclosing_map.scopes[id]).collect())
            .unwrap_or_default()
    }
}

pub(super) fn index_guard_blocks_by_line(blocks: &[NativeFormatGuardBlock]) -> HashMap<usize, usize> {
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

fn is_draw_boundary_line(l: &str) -> bool {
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
}

pub(super) fn has_reachable_draw_before(lines: &[String], scope: &ScopeTree, idx: usize) -> bool {
    (0..idx).any(|i| is_draw_boundary_line(&lines[i]) && !scope.are_mutually_exclusive(i, idx))
}

pub(in super::super) fn has_draw_boundary_between(lines: &[String], a: usize, b: usize) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if hi <= lo + 1 {
        return false;
    }
    lines[(lo + 1)..hi].iter().any(|l| is_draw_boundary_line(l))
}

fn parse_slot_save_handle(line: &str, slot_id: u32) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return None;
    }
    let (Some(k), Some(v), _) = parse_line_ref(line) else {
        return None;
    };
    let lhs_low = k.trim().to_ascii_lowercase();
    if !lhs_low.starts_with("resource")
        || lhs_low.starts_with("resourcebypasspst")
        || lhs_low.starts_with("resourceinitial")
    {
        return None;
    }
    let rhs = v.trim();
    let target = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(rhs, "ref ")
        .map(str::trim)
        .unwrap_or(rhs);
    if target.eq_ignore_ascii_case(&format!("ps-t{slot_id}")) {
        Some(lhs_low)
    } else {
        None
    }
}

/// Returns true when `idx` sits inside a local `ResourceSaved = ref ps-tN` ... `ps-tN = [ref] ResourceSaved`
/// bracket that temporarily overrides an already-bound slot for a local sub-mesh draw and then restores it.
pub(super) fn is_in_local_slot_save_restore_bracket(
    lines: &[String],
    scope: &ScopeTree,
    idx: usize,
    slot_id: u32,
) -> bool {
    for save_idx in (0..idx).rev() {
        if !scope.dominates(save_idx, idx) {
            continue;
        }
        let Some(handle) = parse_slot_save_handle(&lines[save_idx], slot_id) else {
            continue;
        };
        for line in lines.iter().skip(idx + 1) {
            if let Some((bound_slot, _, res_name, _)) = parse_convertible_slot_line(line) {
                if bound_slot == slot_id && res_name.eq_ignore_ascii_case(&handle) {
                    return true;
                }
            }
            if parse_slot_save_handle(line, slot_id).is_some_and(|h| h == handle) {
                break;
            }
        }
    }
    false
}

pub(in super::super) fn collect_existing_filter_bindings(lines: &[String]) -> HashMap<String, Vec<(usize, String)>> {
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

pub(in super::super) fn has_same_branch_emitted_filter(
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

pub(super) fn guard_block_has_cross_branch_filter_conflict(
    block: &NativeFormatGuardBlock,
    block_lines: &[StagedPatternBLine],
) -> bool {
    let mut seen: HashMap<(String, String), (usize, String)> = HashMap::new();
    for line in block_lines {
        let Some(branch_idx) = block
            .branches
            .iter()
            .position(|b| b.active_body_lines.contains(&line.line_idx))
        else {
            continue;
        };
        let res_low = line.res_name.to_ascii_lowercase();
        for item in &line.entries {
            let key = (item.fmt_upper.clone(), item.dh_low.clone());
            if let Some((prev_branch, prev_res)) = seen.get(&key) {
                if *prev_branch != branch_idx && *prev_res != res_low {
                    return true;
                }
            } else {
                seen.insert(key, (branch_idx, res_low.clone()));
            }
        }
    }
    false
}

use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, expand_dxgi_format_code},
    domain::{
        asset_inventory::normalize_resource_ref,
        cst::IniCstDocument,
        scope_tree::{CfKeyword, is_active_code_line},
    },
    infra::ini_syntax::parse_line_ref,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum GuardExpr {
    True,
    SlotFormat { slot: u32, format: &'static str },
    And(Vec<GuardExpr>),
    Or(Vec<GuardExpr>),
}

impl GuardExpr {
    pub(super) fn is_satisfiable(&self, slot_can_have: &impl Fn(u32, &'static str) -> bool) -> bool {
        match self {
            Self::True => true,
            Self::SlotFormat { slot, format } => slot_can_have(*slot, format),
            Self::And(parts) => parts.iter().all(|p| p.is_satisfiable(slot_can_have)),
            Self::Or(parts) => parts.iter().any(|p| p.is_satisfiable(slot_can_have)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NativeFormatGuard {
    pub(super) expr: GuardExpr,
    pub(super) slot_formats: HashMap<u32, Vec<&'static str>>,
}

#[derive(Debug, Clone)]
pub(super) struct NativeFormatGuardBranch {
    pub(super) header_idx: usize,
    pub(super) body_start: usize,
    pub(super) body_end: usize,
    pub(super) active_body_lines: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct NativeFormatGuardBlock {
    pub(super) start_idx: usize,
    pub(super) endif_idx: usize,
    pub(super) indent: String,
    pub(super) endif_line: String,
    pub(super) branches: Vec<NativeFormatGuardBranch>,
    pub(super) has_nested_if: bool,
}

#[derive(Debug, Clone)]
pub(super) struct GuardScope {
    pub(super) guard: NativeFormatGuard,
    pub(super) body_start: usize,
    pub(super) body_end: usize,
}

#[derive(Debug, Clone, Default)]
pub(super) struct EnclosingGuardMap {
    pub(super) scopes: Vec<GuardScope>,
    pub(super) line_scopes: HashMap<usize, Vec<usize>>,
}

fn parse_dxgi_format_token(tok: &str) -> Option<&'static str> {
    let trimmed = tok.trim();
    if let Ok(code) = trimmed.parse::<u32>() {
        return match code {
            28 => Some("R8G8B8A8_UNORM"),
            29 => Some("R8G8B8A8_UNORM_SRGB"),
            49 => Some("R8G8_UNORM"),
            61 => Some("R8_UNORM"),
            71 => Some("BC1_UNORM"),
            72 => Some("BC1_UNORM_SRGB"),
            74 => Some("BC2_UNORM"),
            75 => Some("BC2_UNORM_SRGB"),
            77 => Some("BC3_UNORM"),
            78 => Some("BC3_UNORM_SRGB"),
            80 => Some("BC4_UNORM"),
            83 => Some("BC5_UNORM"),
            87 => Some("B8G8R8A8_UNORM"),
            91 => Some("B8G8R8A8_UNORM_SRGB"),
            95 => Some("BC6H_UF16"),
            96 => Some("BC6H_SF16"),
            98 => Some("BC7_UNORM"),
            99 => Some("BC7_UNORM_SRGB"),
            _ => None,
        };
    }

    let upper = trimmed.to_ascii_uppercase();
    let stripped = upper.strip_prefix("DXGI_FORMAT_").unwrap_or(&upper);
    match stripped {
        "R8G8B8A8_UNORM" => Some("R8G8B8A8_UNORM"),
        "R8G8B8A8_UNORM_SRGB" => Some("R8G8B8A8_UNORM_SRGB"),
        "R8G8_UNORM" => Some("R8G8_UNORM"),
        "R8_UNORM" => Some("R8_UNORM"),
        "BC1_UNORM" => Some("BC1_UNORM"),
        "BC1_UNORM_SRGB" => Some("BC1_UNORM_SRGB"),
        "BC2_UNORM" => Some("BC2_UNORM"),
        "BC2_UNORM_SRGB" => Some("BC2_UNORM_SRGB"),
        "BC3_UNORM" => Some("BC3_UNORM"),
        "BC3_UNORM_SRGB" => Some("BC3_UNORM_SRGB"),
        "BC4_UNORM" => Some("BC4_UNORM"),
        "BC5_UNORM" => Some("BC5_UNORM"),
        "B8G8R8A8_UNORM" => Some("B8G8R8A8_UNORM"),
        "B8G8R8A8_UNORM_SRGB" => Some("B8G8R8A8_UNORM_SRGB"),
        "BC6H_UF16" => Some("BC6H_UF16"),
        "BC6H_SF16" => Some("BC6H_SF16"),
        "BC7_UNORM" => Some("BC7_UNORM"),
        "BC7_UNORM_SRGB" => Some("BC7_UNORM_SRGB"),
        _ => None,
    }
}

fn parse_direct_slot_format_expr(raw: &str) -> Option<u32> {
    let (lhs, rhs) = raw.trim().split_once("->")?;
    if !rhs.trim().eq_ignore_ascii_case("format") {
        return None;
    }
    let slot_str = lhs.trim().to_ascii_lowercase();
    slot_str.strip_prefix("ps-t")?.parse::<u32>().ok()
}

fn normalize_capture_var_lhs(raw_key: &str) -> Option<String> {
    let mut s = raw_key.trim();
    loop {
        let low = s.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("local").filter(|r| r.starts_with(char::is_whitespace)) {
            s = s[(low.len() - rest.len())..].trim_start();
            continue;
        }
        if let Some(rest) = low
            .strip_prefix("global")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            s = s[(low.len() - rest.len())..].trim_start();
            continue;
        }
        break;
    }
    if !s.starts_with('$') || s.contains(char::is_whitespace) {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

/// Scans all INI sections for variables capturing `ps-t<slot>->Format`, omitting variables
/// whose assignments conflict across different slots.
pub(super) fn collect_format_capture_vars(ini: &IniCstDocument) -> HashMap<String, u32> {
    let mut resolved: HashMap<String, u32> = HashMap::new();
    let mut ambiguous: HashSet<String> = HashSet::new();

    for sec in &ini.sections {
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let Some(var_low) = normalize_capture_var_lhs(k) else {
                continue;
            };
            let Some(slot_id) = parse_direct_slot_format_expr(v) else {
                continue;
            };
            if ambiguous.contains(&var_low) {
                continue;
            }
            if let Some(&prev) = resolved.get(&var_low) {
                if prev != slot_id {
                    resolved.remove(&var_low);
                    ambiguous.insert(var_low);
                }
            } else {
                resolved.insert(var_low, slot_id);
            }
        }
    }

    resolved
}

fn strip_balanced_outer_parens(mut s: &str) -> Option<&str> {
    loop {
        let trimmed = s.trim();
        let Some(inner) = trimmed.strip_prefix('(').and_then(|t| t.strip_suffix(')')) else {
            return Some(trimmed);
        };
        let mut depth = 0i32;
        let mut wraps_entire_expr = true;
        for (byte_idx, ch) in inner.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth < 0 {
                        // Outer '(' closed before the trailing ')' -> e.g. `(a) && (b)`.
                        wraps_entire_expr = false;
                        break;
                    }
                }
                _ => {}
            }
            let _ = byte_idx;
        }
        if depth != 0 {
            if wraps_entire_expr {
                return None;
            }
            return Some(trimmed);
        }
        if !wraps_entire_expr {
            return Some(trimmed);
        }
        s = inner;
    }
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Option<Vec<&'a str>> {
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

fn resolve_slot_expr(raw: &str, format_vars: &HashMap<String, u32>) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(slot) = parse_direct_slot_format_expr(trimmed) {
        return Some(slot);
    }
    let low = trimmed.to_ascii_lowercase();
    if low.starts_with('$') {
        return format_vars.get(&low).copied();
    }
    None
}

fn parse_expr_into(
    expr: &str,
    format_vars: &HashMap<String, u32>,
    slot_formats: &mut HashMap<u32, Vec<&'static str>>,
    has_real_constraint: &mut bool,
) -> Option<GuardExpr> {
    let clean = strip_balanced_outer_parens(expr)?;
    if clean.is_empty() {
        return None;
    }

    let or_parts = split_top_level_op(clean, "||")?;
    if or_parts.len() > 1 {
        let mut nodes = Vec::with_capacity(or_parts.len());
        for part in or_parts {
            nodes.push(parse_expr_into(part, format_vars, slot_formats, has_real_constraint)?);
        }
        return Some(GuardExpr::Or(nodes));
    }

    let and_parts = split_top_level_op(clean, "&&")?;
    if and_parts.len() > 1 {
        let mut nodes = Vec::with_capacity(and_parts.len());
        for part in and_parts {
            nodes.push(parse_expr_into(part, format_vars, slot_formats, has_real_constraint)?);
        }
        return Some(GuardExpr::And(nodes));
    }

    if clean == "1" || clean.eq_ignore_ascii_case("true") {
        return Some(GuardExpr::True);
    }

    // Reject negated, inequality, or identity comparison operators before splitting on `==`.
    if clean.contains("!=") || clean.contains("===") || clean.contains("<=") || clean.contains(">=") {
        return None;
    }
    let (lhs, rhs) = clean.split_once("==")?;
    if lhs.contains('=') || rhs.contains('=') {
        return None;
    }

    let (slot, fmt) = if let (Some(s), Some(f)) = (resolve_slot_expr(lhs, format_vars), parse_dxgi_format_token(rhs)) {
        (s, f)
    } else if let (Some(s), Some(f)) = (resolve_slot_expr(rhs, format_vars), parse_dxgi_format_token(lhs)) {
        (s, f)
    } else {
        return None;
    };

    *has_real_constraint = true;
    let bucket = slot_formats.entry(slot).or_default();
    if !bucket.contains(&fmt) {
        bucket.push(fmt);
    }
    Some(GuardExpr::SlotFormat { slot, format: fmt })
}

/// Parses a pure native DXGI slot-format guard condition (`ps-tN->format == ...` or captured `$var == DXGI_FORMAT_*`).
pub(super) fn parse_native_format_guard(cond: &str, format_vars: &HashMap<String, u32>) -> Option<NativeFormatGuard> {
    let mut slot_formats: HashMap<u32, Vec<&'static str>> = HashMap::new();
    let mut has_real_constraint = false;
    let expr = parse_expr_into(cond, format_vars, &mut slot_formats, &mut has_real_constraint)?;
    has_real_constraint.then_some(NativeFormatGuard { expr, slot_formats })
}

pub(super) fn is_active_draw_command(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }
    let (Some(k), _, _) = parse_line_ref(line) else {
        return false;
    };
    matches!(
        k.trim().to_ascii_lowercase().as_str(),
        "drawindexed" | "draw" | "drawauto" | "drawindexedinstanced"
    )
}

/// Finds all leaf, non-nested `if <native_format_guard> [elif <native_format_guard> ...] endif` blocks without `else` or draws.
pub(super) fn find_native_format_guard_blocks(
    lines: &[String],
    format_vars: &HashMap<String, u32>,
) -> Vec<NativeFormatGuardBlock> {
    struct PendingBranch {
        header_idx: usize,
        guard: Option<NativeFormatGuard>,
    }

    struct OpenBlock {
        start_idx: usize,
        indent: String,
        branches: Vec<(usize, Option<NativeFormatGuard>, usize, usize)>,
        current: PendingBranch,
        has_else: bool,
        has_nested_if: bool,
        has_nested_format_guard: bool,
        has_draw: bool,
    }

    let mut stack: Vec<OpenBlock> = Vec::new();
    let mut blocks = Vec::new();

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
                let guard = parse_native_format_guard(cond, format_vars);
                stack.push(OpenBlock {
                    start_idx: idx,
                    indent,
                    branches: Vec::new(),
                    current: PendingBranch { header_idx: idx, guard },
                    has_else: false,
                    has_nested_if: false,
                    has_nested_format_guard: false,
                    has_draw: false,
                });
            }
            Some(CfKeyword::Elif(cond)) => {
                if let Some(top) = stack.last_mut() {
                    let body_start = top.current.header_idx + 1;
                    let prev_guard = top.current.guard.take();
                    top.branches.push((top.current.header_idx, prev_guard, body_start, idx));
                    top.current = PendingBranch {
                        header_idx: idx,
                        guard: parse_native_format_guard(cond, format_vars),
                    };
                }
            }
            Some(CfKeyword::Else) => {
                if let Some(top) = stack.last_mut() {
                    top.has_else = true;
                }
            }
            Some(CfKeyword::Endif) => {
                if let Some(mut top) = stack.pop() {
                    let body_start = top.current.header_idx + 1;
                    let last_guard = top.current.guard.take();
                    top.branches.push((top.current.header_idx, last_guard, body_start, idx));
                    let top_has_any_guard = top.branches.iter().any(|(_, g, _, _)| g.is_some());
                    if let Some(parent) = stack.last_mut() {
                        parent.has_draw |= top.has_draw;
                        parent.has_nested_format_guard |= top.has_nested_format_guard || top_has_any_guard;
                    }
                    let allow_block = !top.has_else
                        && !top.has_draw
                        && (!top.has_nested_if || (top.branches.len() == 1 && !top.has_nested_format_guard));
                    if allow_block {
                        let is_nested = top.has_nested_if;
                        let parsed_branches: Option<Vec<NativeFormatGuardBranch>> = top
                            .branches
                            .into_iter()
                            .map(|(header_idx, guard_opt, b_start, b_end)| {
                                guard_opt.map(|_guard| {
                                    let active_body_lines = (b_start..b_end)
                                        .filter(|&i| {
                                            is_active_code_line(&lines[i])
                                                && (!is_nested || CfKeyword::parse(&lines[i]).is_none())
                                        })
                                        .collect();
                                    NativeFormatGuardBranch {
                                        header_idx,
                                        body_start: b_start,
                                        body_end: b_end,
                                        active_body_lines,
                                    }
                                })
                            })
                            .collect();
                        if let Some(branches) = parsed_branches {
                            blocks.push(NativeFormatGuardBlock {
                                start_idx: top.start_idx,
                                endif_idx: idx,
                                indent: top.indent,
                                endif_line: line.clone(),
                                branches,
                                has_nested_if: is_nested,
                            });
                        }
                    }
                }
            }
            None => {
                if is_active_draw_command(line) {
                    if let Some(top) = stack.last_mut() {
                        top.has_draw = true;
                    }
                }
            }
        }
    }

    blocks
}

/// Collects all enclosing native DXGI format-guard branches per line, including blocks with nested `if`/`else`.
pub(super) fn collect_enclosing_guards(lines: &[String], format_vars: &HashMap<String, u32>) -> EnclosingGuardMap {
    let mut map = EnclosingGuardMap::default();
    let mut frame_stack: Vec<Option<usize>> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        match CfKeyword::parse(line) {
            Some(CfKeyword::If(cond)) => {
                if let Some(guard) = parse_native_format_guard(cond, format_vars) {
                    let scope_id = map.scopes.len();
                    map.scopes.push(GuardScope {
                        guard,
                        body_start: idx + 1,
                        body_end: lines.len(),
                    });
                    frame_stack.push(Some(scope_id));
                } else {
                    frame_stack.push(None);
                }
            }
            Some(CfKeyword::Elif(cond)) => {
                if let Some(top) = frame_stack.last_mut() {
                    if let Some(prev_id) = top.take() {
                        map.scopes[prev_id].body_end = idx;
                    }
                    if let Some(guard) = parse_native_format_guard(cond, format_vars) {
                        let scope_id = map.scopes.len();
                        map.scopes.push(GuardScope {
                            guard,
                            body_start: idx + 1,
                            body_end: lines.len(),
                        });
                        *top = Some(scope_id);
                    }
                }
            }
            Some(CfKeyword::Else) => {
                if let Some(top) = frame_stack.last_mut() {
                    if let Some(prev_id) = top.take() {
                        map.scopes[prev_id].body_end = idx;
                    }
                }
            }
            Some(CfKeyword::Endif) => {
                if let Some(Some(prev_id)) = frame_stack.pop() {
                    map.scopes[prev_id].body_end = idx;
                }
            }
            None => {
                let active: Vec<usize> = frame_stack.iter().filter_map(|&s| s).collect();
                if !active.is_empty() {
                    map.line_scopes.insert(idx, active);
                }
            }
        }
    }

    map
}

pub(super) fn collect_resource_filenames(ini: &IniCstDocument) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for sec in &ini.sections {
        if let Some(fname) = sec.get_value_ref("filename") {
            let trimmed = fname.trim().trim_matches('"').trim();
            if !trimmed.is_empty() {
                map.insert(sec.name.trim().to_ascii_lowercase(), trimmed.to_string());
            }
        }
    }
    map
}

fn find_8hex_after_marker(text: &str, marker: &str) -> Option<String> {
    let low = text.to_ascii_lowercase();
    let bytes = low.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = low[search_from..].find(marker) {
        let start = search_from + rel + marker.len();
        if start + 8 <= bytes.len() {
            let candidate = &low[start..start + 8];
            let boundary_ok = bytes.get(start + 8).is_none_or(|b| !b.is_ascii_hexdigit());
            if boundary_ok && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(candidate.to_string());
            }
        }
        search_from += rel + 1;
    }
    None
}

pub(super) fn extract_embedded_tex_hash(res_name: &str, filename: Option<&str>) -> Option<String> {
    for src in [filename, Some(res_name)].into_iter().flatten() {
        for marker in ["t=", "_t_", "-t_", "resourcetexture_"] {
            if let Some(h) = find_8hex_after_marker(src, marker) {
                return Some(h);
            }
        }
    }
    None
}

/// Conservatively determines whether a native format-guard branch can ever match at runtime.
pub(super) fn is_guard_scope_satisfiable(
    scope: &GuardScope,
    lines: &[String],
    cid: u32,
    index: &CharacterDHashIndex,
    res_filenames: &HashMap<String, String>,
) -> bool {
    let mut branch_slot_targets: HashMap<u32, Vec<String>> = HashMap::new();
    for line in &lines[scope.body_start.min(lines.len())..scope.body_end.min(lines.len())] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        let Some(slot_num) = k
            .trim()
            .to_ascii_lowercase()
            .strip_prefix("ps-t")
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Some((_, res_name)) = normalize_resource_ref(v) else {
            continue;
        };
        let res_low = res_name.to_ascii_lowercase();
        let fname = res_filenames.get(&res_low).map(String::as_str);
        if let Some(h) = extract_embedded_tex_hash(res_name, fname) {
            if index.resolve_by_hash(&h).is_some_and(|t| !t.dh.is_empty()) {
                branch_slot_targets.entry(slot_num).or_default().push(h);
            }
        }
    }

    let target_has_format = |target: &crate::config::ResolvedDHashTarget, fmt: &'static str| {
        target
            .dh
            .iter()
            .any(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt))
            || target.state_variants.iter().any(|(_, entries)| {
                entries
                    .iter()
                    .any(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt))
            })
    };

    scope.guard.expr.is_satisfiable(&|slot, fmt| {
        if let Some(hashes) = branch_slot_targets.get(&slot) {
            return hashes
                .iter()
                .filter_map(|h| index.resolve_by_hash(h))
                .any(|t| target_has_format(t, fmt));
        }
        let slot_targets = index.resolve_by_component_slot(cid, slot);
        if !slot_targets.is_empty() {
            if slot_targets.iter().any(|t| target_has_format(t, fmt)) {
                return true;
            }
            if slot == 0
                && fmt.eq_ignore_ascii_case("BC7_UNORM_SRGB")
                && index
                    .resolve_by_component_type(cid, "D")
                    .into_iter()
                    .any(|t| !t.is_shared && target_has_format(t, "BC7_UNORM_SRGB"))
            {
                return true;
            }
            return false;
        }
        index.has_any_dh_format(fmt)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numeric_native_format_guard_with_trailing_literal_one() {
        let vars = HashMap::new();
        let guard = parse_native_format_guard(
            "ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61 && ps-t3->format == 99 && 1",
            &vars,
        )
        .unwrap();
        assert_eq!(guard.slot_formats.get(&0).unwrap(), &vec!["BC7_UNORM"]);
        assert_eq!(guard.slot_formats.get(&1).unwrap(), &vec!["BC3_UNORM"]);
        assert_eq!(guard.slot_formats.get(&2).unwrap(), &vec!["R8_UNORM"]);
        assert_eq!(guard.slot_formats.get(&3).unwrap(), &vec!["BC7_UNORM_SRGB"]);
    }

    #[test]
    fn parses_compound_symbolic_captured_var_format_guard() {
        let doc = IniCstDocument::parse(
            "\
[TextureOverrideComponent3]
$slot_original_format_t0 = ps-t0->Format
$slot_original_format_t1 = ps-t1->Format
",
        );
        let vars = collect_format_capture_vars(&doc);
        assert_eq!(vars.get("$slot_original_format_t0"), Some(&0));
        assert_eq!(vars.get("$slot_original_format_t1"), Some(&1));

        let guard = parse_native_format_guard(
            "($slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM || $slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM_SRGB) && $slot_original_format_t1 == DXGI_FORMAT_BC3_UNORM",
            &vars,
        )
        .unwrap();
        assert_eq!(
            guard.slot_formats.get(&0).unwrap(),
            &vec!["BC7_UNORM", "BC7_UNORM_SRGB"]
        );
        assert_eq!(guard.slot_formats.get(&1).unwrap(), &vec!["BC3_UNORM"]);
    }

    #[test]
    fn rejects_mixed_user_toggles_and_conflicting_capture_vars() {
        let doc = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
$ambig = ps-t0->Format
[TextureOverrideComponent1]
$ambig = ps-t1->Format
",
        );
        let vars = collect_format_capture_vars(&doc);
        assert!(!vars.contains_key("$ambig"));
        assert!(parse_native_format_guard("$ambig == DXGI_FORMAT_BC7_UNORM", &vars).is_none());
        assert!(parse_native_format_guard("$key_1 == 1 && ps-t0->format == 98", &vars).is_none());
        assert!(parse_native_format_guard("ps-t0->format != 98", &vars).is_none());
        assert!(parse_native_format_guard("1", &vars).is_none());
    }

    #[test]
    fn guard_expr_evaluates_conjunction_and_disjunction_satisfiability() {
        let vars = HashMap::new();
        let sat_guard = parse_native_format_guard(
            "(ps-t0->format == 98 || ps-t0->format == 99) && ps-t2->format == 28 && 1",
            &vars,
        )
        .unwrap();
        assert!(
            !sat_guard
                .expr
                .is_satisfiable(&|slot, fmt| { matches!((slot, fmt), (0, "BC7_UNORM_SRGB") | (2, "B8G8R8A8_UNORM")) })
        );
        assert!(
            sat_guard
                .expr
                .is_satisfiable(&|slot, fmt| { matches!((slot, fmt), (0, "BC7_UNORM_SRGB") | (2, "R8G8B8A8_UNORM")) })
        );
    }

    #[test]
    fn finds_multi_branch_elif_native_format_guard_blocks_and_rejects_else() {
        let vars = HashMap::new();
        let lines: Vec<String> = "\
if ps-t0->format == 98 && ps-t3->format == 99 && 1
    ps-t0 = ref ResourceN
    ps-t3 = ref ResourceD
elif ps-t0->format == 99 && 1
    ps-t0 = ref ResourceD
endif
if ps-t0->format == 99 && 1
    ps-t0 = ref ResourceA
else
    ps-t0 = ref ResourceB
endif"
            .lines()
            .map(ToString::to_string)
            .collect();
        let blocks = find_native_format_guard_blocks(&lines, &vars);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].branches.len(), 2);
        assert_eq!(blocks[0].branches[0].active_body_lines, vec![1, 2]);
        assert_eq!(blocks[0].branches[1].active_body_lines, vec![4]);
    }
}

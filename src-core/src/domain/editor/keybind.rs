// src-core/src/domain/editor/keybind.rs

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::span_index::{SectionSpan, SymbolCategory, join_raw_lines, parse_section_header_name, split_raw_lines};
use crate::infra::ini_syntax::parse_line_ref;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAssignment {
    pub var_name: String,
    pub value_expr: String,
    pub cycle_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBindingEntry {
    pub ini_path: String,
    pub rel_ini_path: String,
    pub section_name: String,
    pub header_line: usize,
    pub key_line: Option<usize>,
    pub key: String,
    pub back: Option<String>,
    pub key_type: Option<String>,
    pub condition: Option<String>,
    pub assignments: Vec<KeyAssignment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistVarEntry {
    pub ini_path: String,
    pub rel_ini_path: String,
    pub var_name: String,
    pub is_persist: bool,
    pub current_value: String,
    pub line: usize,
    pub cycle_values: Vec<String>,
    pub linked_key_sections: Vec<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBindPatch {
    pub section_name: String,
    pub new_key: String,
    #[serde(default)]
    pub new_back: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistVarPatch {
    pub var_name: String,
    pub new_value: String,
}

fn is_internal_runtime_var(var_low: &str) -> bool {
    matches!(
        var_low,
        "$object_detected"
            | "$mod_enabled"
            | "$mod_id"
            | "$required_wwmi_version"
            | "$object_guid"
            | "$mesh_vertex_count"
            | "$state_id"
            | "$merge_status_id"
            | "$active"
            | "$costume_mods"
            | "$vg_offset"
            | "$vg_count"
            | "$custom_mesh_scale"
    ) || var_low.starts_with("$merge_status_id_")
        || var_low.starts_with("$shapekey_")
        || var_low.starts_with("$wwmi_")
        || var_low.starts_with("$\\")
}

fn parse_cycle_values(rhs: &str, key_type: Option<&str>) -> Vec<String> {
    let trimmed = rhs.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.contains(',') {
        return trimmed
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if key_type.is_some_and(|t| t.eq_ignore_ascii_case("toggle")) {
        return vec!["0".to_string(), "1".to_string()];
    }
    vec![trimmed.to_string()]
}

fn parse_constant_decl(line: &str) -> Option<(String, bool, String, Option<String>)> {
    let (k, v, comment) = parse_line_ref(line);
    let key = k?;
    let val = v?.trim().to_string();

    let mut tokens: Vec<&str> = key.split_whitespace().collect();
    let var_tok = tokens.pop()?;
    if !var_tok.starts_with('$') {
        return None;
    }
    let has_global = tokens.iter().any(|t| t.eq_ignore_ascii_case("global"));
    let has_persist = tokens.iter().any(|t| t.eq_ignore_ascii_case("persist"));
    if !has_global && !has_persist {
        return None;
    }

    let clean_comment = comment
        .map(|c| c.trim_start_matches(';').trim().to_string())
        .filter(|s| !s.is_empty());

    Some((var_tok.to_string(), has_persist, val, clean_comment))
}

fn extract_raw_key_rhs(line: &str) -> Option<(&str, String)> {
    let trimmed = line.trim_start();
    if trimmed.starts_with(';') {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    let key_trim = lhs.trim();
    if !key_trim.eq_ignore_ascii_case("key") && !key_trim.eq_ignore_ascii_case("back") {
        return None;
    }
    let rhs_trim = rhs.trim();
    if rhs_trim.is_empty() {
        return Some((key_trim, String::new()));
    }
    let mut tokens = Vec::new();
    let mut seen_non_modifier = false;
    for tok in rhs_trim.split_whitespace() {
        if tok.starts_with(';') {
            if !seen_non_modifier && tok == ";" {
                tokens.push(tok);
                seen_non_modifier = true;
                continue;
            }
            break;
        }
        let low = tok.to_ascii_lowercase();
        let is_mod = matches!(
            low.as_str(),
            "ctrl"
                | "alt"
                | "shift"
                | "no_ctrl"
                | "no_alt"
                | "no_shift"
                | "no_modifiers"
                | "no_windows"
                | "vk_control"
                | "vk_shift"
                | "vk_menu"
        );
        if !is_mod {
            seen_non_modifier = true;
        }
        tokens.push(tok);
    }
    Some((key_trim, tokens.join(" ")))
}

/// Extracts all `[Key*]` definitions and tweakable `[Constants]` variables with physical line numbers.
pub fn extract_keybinds_and_vars(
    ini_path: &str,
    rel_ini_path: &str,
    content: &str,
    spans: &[SectionSpan],
) -> (Vec<KeyBindingEntry>, Vec<PersistVarEntry>) {
    let (lines, _, _) = split_raw_lines(content);
    let mut keybinds = Vec::new();
    let mut var_cycles: HashMap<String, (Vec<String>, Vec<String>)> = HashMap::new();

    for span in spans {
        if span.category != SymbolCategory::Key {
            continue;
        }
        let mut key_val = None;
        let mut key_line = None;
        let mut back_val = None;
        let mut key_type = None;
        let mut condition = None;
        let mut raw_assignments: Vec<(String, String)> = Vec::new();

        let start = span.body_start_line;
        let end = span.end_line.min(lines.len());
        if start <= end {
            for line_no in start..=end {
                let Some(line) = lines.get(line_no - 1) else {
                    continue;
                };
                if let Some((raw_k, raw_v)) = extract_raw_key_rhs(line) {
                    if raw_k.eq_ignore_ascii_case("key") {
                        key_val = Some(raw_v);
                        key_line = Some(line_no);
                    } else if raw_k.eq_ignore_ascii_case("back") {
                        back_val = Some(raw_v);
                    }
                    continue;
                }
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                let key_trim = k.trim();
                let val_trim = v.trim();
                if key_trim.eq_ignore_ascii_case("type") {
                    key_type = Some(val_trim.to_string());
                } else if key_trim.eq_ignore_ascii_case("condition") {
                    condition = Some(val_trim.to_string());
                } else if key_trim.starts_with('$') {
                    raw_assignments.push((key_trim.to_string(), val_trim.to_string()));
                }
            }
        }

        let assignments: Vec<KeyAssignment> = raw_assignments
            .into_iter()
            .map(|(var_name, value_expr)| {
                let cycle_values = parse_cycle_values(&value_expr, key_type.as_deref());
                let entry = var_cycles
                    .entry(var_name.to_ascii_lowercase())
                    .or_insert_with(|| (Vec::new(), Vec::new()));
                for cv in &cycle_values {
                    if !entry.0.contains(cv) {
                        entry.0.push(cv.clone());
                    }
                }
                if !entry.1.contains(&span.name) {
                    entry.1.push(span.name.clone());
                }
                KeyAssignment {
                    var_name,
                    value_expr,
                    cycle_values,
                }
            })
            .collect();

        if key_val.is_some() || !assignments.is_empty() {
            keybinds.push(KeyBindingEntry {
                ini_path: ini_path.to_string(),
                rel_ini_path: rel_ini_path.to_string(),
                section_name: span.name.clone(),
                header_line: span.header_line,
                key_line,
                key: key_val.unwrap_or_default(),
                back: back_val,
                key_type,
                condition,
                assignments,
            });
        }
    }

    let mut persist_vars = Vec::new();
    let mut seen_vars = HashSet::new();
    for span in spans {
        if span.category != SymbolCategory::Constants {
            continue;
        }
        let start = span.body_start_line;
        let end = span.end_line.min(lines.len());
        if start > end {
            continue;
        }
        for line_no in start..=end {
            let Some(line) = lines.get(line_no - 1) else {
                continue;
            };
            let Some((var_name, is_persist, current_value, comment)) = parse_constant_decl(line) else {
                continue;
            };
            let var_low = var_name.to_ascii_lowercase();
            let linked = var_cycles.get(&var_low);
            let is_tweakable = is_persist || linked.is_some();
            if !is_tweakable || is_internal_runtime_var(&var_low) || !seen_vars.insert(var_low) {
                continue;
            }
            let (cycle_values, linked_key_sections) = linked.cloned().unwrap_or_default();
            persist_vars.push(PersistVarEntry {
                ini_path: ini_path.to_string(),
                rel_ini_path: rel_ini_path.to_string(),
                var_name,
                is_persist,
                current_value,
                line: line_no,
                cycle_values,
                linked_key_sections,
                comment,
            });
        }
    }

    (keybinds, persist_vars)
}

fn rewrite_assignment_rhs(line: &str, new_rhs: &str) -> String {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut comment_idx = None;
    let mut eq_idx = None;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes {
            if c == ';' {
                comment_idx = Some(idx);
                break;
            } else if c == '=' && eq_idx.is_none() {
                eq_idx = Some(idx);
            }
        }
    }

    let Some(eq) = eq_idx else {
        return line.to_string();
    };
    let lhs_with_eq = &line[..=eq];
    if let Some(c_idx) = comment_idx {
        let comment = &line[c_idx..];
        format!("{} {} {}", lhs_with_eq, new_rhs.trim(), comment)
    } else {
        format!("{} {}", lhs_with_eq, new_rhs.trim())
    }
}

/// Applies `[Key*]` shortcut and `[Constants]` variable patches directly onto matching lines
/// while keeping every unrelated line, comment, and newline ending byte-for-byte intact.
pub fn apply_structured_patches(
    content: &str,
    key_patches: &[KeyBindPatch],
    var_patches: &[PersistVarPatch],
) -> (String, bool) {
    if key_patches.is_empty() && var_patches.is_empty() {
        return (content.to_string(), false);
    }

    let (mut lines, eol, had_trailing_nl) = split_raw_lines(content);
    let mut modified = false;

    if !key_patches.is_empty() {
        let key_map: HashMap<String, &KeyBindPatch> = key_patches
            .iter()
            .map(|p| (p.section_name.trim().to_ascii_lowercase(), p))
            .collect();

        let mut cur_sec_low: Option<String> = None;
        let mut cur_has_key = false;
        let mut cur_header_idx = 0usize;
        let mut insertions: Vec<(usize, String)> = Vec::new();

        for (idx, line) in lines.iter_mut().enumerate() {
            if let Some(sec_name) = parse_section_header_name(line) {
                if let Some(prev_low) = cur_sec_low.take() {
                    if !cur_has_key {
                        if let Some(patch) = key_map.get(&prev_low) {
                            if !patch.new_key.trim().is_empty() {
                                insertions.push((cur_header_idx + 1, format!("key = {}", patch.new_key.trim())));
                            }
                        }
                    }
                }
                let sec_low = sec_name.to_ascii_lowercase();
                if key_map.contains_key(&sec_low) {
                    cur_sec_low = Some(sec_low);
                    cur_has_key = false;
                    cur_header_idx = idx;
                }
                continue;
            }

            let Some(ref sec_low) = cur_sec_low else {
                continue;
            };
            let Some(patch) = key_map.get(sec_low) else {
                continue;
            };
            let (Some(k), Some(_), _) = parse_line_ref(line) else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case("key") && !patch.new_key.trim().is_empty() {
                cur_has_key = true;
                let updated = rewrite_assignment_rhs(line, patch.new_key.trim());
                if updated != *line {
                    *line = updated;
                    modified = true;
                }
            } else if k.trim().eq_ignore_ascii_case("back") {
                if let Some(ref back_val) = patch.new_back {
                    let trimmed_back = back_val.trim();
                    if !trimmed_back.is_empty() {
                        let updated = rewrite_assignment_rhs(line, trimmed_back);
                        if updated != *line {
                            *line = updated;
                            modified = true;
                        }
                    }
                }
            }
        }

        if let Some(prev_low) = cur_sec_low {
            if !cur_has_key {
                if let Some(patch) = key_map.get(&prev_low) {
                    if !patch.new_key.trim().is_empty() {
                        insertions.push((cur_header_idx + 1, format!("key = {}", patch.new_key.trim())));
                    }
                }
            }
        }

        for (insert_idx, new_line) in insertions.into_iter().rev() {
            lines.insert(insert_idx.min(lines.len()), new_line);
            modified = true;
        }
    }

    if !var_patches.is_empty() {
        let var_map: HashMap<String, &str> = var_patches
            .iter()
            .map(|p| (p.var_name.trim().to_ascii_lowercase(), p.new_value.trim()))
            .collect();

        let mut in_constants = false;
        for line in &mut lines {
            if let Some(sec_name) = parse_section_header_name(line) {
                in_constants = sec_name.eq_ignore_ascii_case("constants");
                continue;
            }
            if !in_constants {
                continue;
            }
            if let Some((var_name, _, cur_val, _)) = parse_constant_decl(line) {
                if let Some(&new_val) = var_map.get(&var_name.to_ascii_lowercase()) {
                    if !new_val.is_empty() && cur_val != new_val {
                        let updated = rewrite_assignment_rhs(line, new_val);
                        if updated != *line {
                            *line = updated;
                            modified = true;
                        }
                    }
                }
            }
        }
    }

    if !modified {
        return (content.to_string(), false);
    }
    (join_raw_lines(&lines, eol, had_trailing_nl), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::editor::span_index::compute_section_spans;

    #[test]
    fn extract_and_losslessly_patch_keybinds_and_persist_vars() {
        let src = "; Header\r\n[Constants]\r\nglobal $object_detected = 0\r\nglobal persist $dress = 1 ; outfit\r\n\r\n[KeySwapDress]\r\ncondition = $object_detected == 1\r\nkey = no_ctrl up\r\ntype = cycle\r\n$dress = 0,1,2\r\n";
        let spans = compute_section_spans(src);
        let (keys, vars) = extract_keybinds_and_vars("C:/m/mod.ini", "mod.ini", src, &spans);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, "no_ctrl up");
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].var_name, "$dress");
        assert_eq!(vars[0].cycle_values, vec!["0", "1", "2"]);

        let (patched, changed) = apply_structured_patches(
            src,
            &[KeyBindPatch {
                section_name: "KeySwapDress".to_string(),
                new_key: "alt k".to_string(),
                new_back: None,
            }],
            &[PersistVarPatch {
                var_name: "$dress".to_string(),
                new_value: "2".to_string(),
            }],
        );
        assert!(changed);
        assert_eq!(
            patched,
            "; Header\r\n[Constants]\r\nglobal $object_detected = 0\r\nglobal persist $dress = 2 ; outfit\r\n\r\n[KeySwapDress]\r\ncondition = $object_detected == 1\r\nkey = alt k\r\ntype = cycle\r\n$dress = 0,1,2\r\n"
        );
    }
}

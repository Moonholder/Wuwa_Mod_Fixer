// src-core/src/domain/sections/filter.rs

use std::collections::HashSet;

use crate::{
    config::{DHashEntry, expand_dxgi_format_code},
    domain::{
        control_flow::{ControlFlowBlock, Statement},
        cst::{IniCstDocument, IniCstSection},
    },
    infra::ini_syntax::parse_line_ref,
};

pub struct FilterSectionView<'a> {
    pub section: &'a mut IniCstSection,
}

impl<'a> FilterSectionView<'a> {
    pub fn new(section: &'a mut IniCstSection) -> Self {
        Self { section }
    }

    pub fn match_format(&self) -> Option<String> {
        self.section.get_value("match_format")
    }

    pub fn match_dhash(&self) -> Option<String> {
        self.section.get_value("match_dhash")
    }

    pub fn matches(&self, format: &str, dhash: &str) -> bool {
        let Some(fmt) = self.section.get_value_ref("match_format") else {
            return false;
        };
        let Some(dh) = self.section.get_value_ref("match_dhash") else {
            return false;
        };
        fmt.trim().eq_ignore_ascii_case(format.trim()) && dh.trim().eq_ignore_ascii_case(dhash.trim())
    }

    /// Ensures `match_confidence` is at least `confidence_bps`, inserting or tightening if needed.
    pub fn ensure_confidence(&mut self, confidence_bps: u16, confidence_str: &str) -> bool {
        if let Some(existing) = self.section.get_value("match_confidence") {
            if let Ok(parsed) = existing.trim().parse::<f64>() {
                let existing_bps = (parsed * 10000.0).round() as u16;
                if existing_bps >= confidence_bps {
                    return false;
                }
            }
        }
        self.section.set_key_value("match_confidence", confidence_str, "");
        true
    }
}

/// Builds a canonical `[Filter*]` CST section matching XXMI-DLL v1.3.3 syntax.
pub fn build_filter_section(
    name: &str,
    match_format: &str,
    match_dhash: &str,
    match_confidence: Option<&str>,
) -> IniCstSection {
    let mut sec = IniCstSection::new(name);
    sec.lines.push(format!("match_format = {}", match_format));
    sec.lines.push(format!("match_dhash = {}", match_dhash));
    if let Some(conf) = match_confidence {
        sec.lines.push(format!("match_confidence = {}", conf));
    }
    sec
}

/// Converts `DHashEntry` items into normalized `(DXGI_FORMAT, dhash)` pairs for filter matching.
pub fn expand_dh_specs(entries: &[DHashEntry]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|e| {
            (
                expand_dxgi_format_code(&e.format).into_owned(),
                e.dhash.trim().to_ascii_lowercase(),
            )
        })
        .collect()
}

/// Returns all `[Filter*]` section names in `ini` matching any `(format, dhash)` pair.
pub fn find_matching_filter_names(ini: &IniCstDocument, specs: &[(String, String)]) -> Vec<String> {
    if specs.is_empty() {
        return Vec::new();
    }
    let mut matched = Vec::new();
    for sec in ini.iter_filters() {
        let mut sec_clone = sec.clone();
        let view = FilterSectionView::new(&mut sec_clone);
        if specs.iter().any(|(fmt, dh)| view.matches(fmt, dh)) {
            matched.push(sec.name.clone());
        }
    }
    matched
}

fn filter_key_set(filter_names: &[String]) -> HashSet<String> {
    filter_names
        .iter()
        .map(|name| format!("ps-t[{}]", name.trim().to_ascii_lowercase()))
        .collect()
}

/// Extracts `ps-t[<filter>] = ...` bindings from `sec` as a control-flow block normalized to `this`.
pub fn extract_filter_binding_ast(sec: &IniCstSection, filter_names: &[String]) -> Option<ControlFlowBlock> {
    let target_keys = filter_key_set(filter_names);
    if target_keys.is_empty() {
        return None;
    }

    let mut cf = sec.to_control_flow();
    retain_matching_keys_recursive(&mut cf.statements, &target_keys);
    if cf.statements.is_empty() {
        return None;
    }
    for key_lower in &target_keys {
        cf.rename_key(key_lower, "this");
    }
    Some(cf)
}

fn retain_matching_keys_recursive(stmts: &mut Vec<Statement>, target_keys: &HashSet<String>) {
    stmts.retain_mut(|stmt| match stmt {
        Statement::KeyValue { key, .. } => target_keys.contains(&key.trim().to_ascii_lowercase()),
        Statement::Raw { .. } => false,
        Statement::IfBlock { branches, else_branch } => {
            for b in branches.iter_mut() {
                retain_matching_keys_recursive(&mut b.body, target_keys);
            }
            if let Some(e) = else_branch.as_mut() {
                retain_matching_keys_recursive(e, target_keys);
            }
            branches.iter().any(|b| !b.body.is_empty()) || else_branch.as_ref().is_some_and(|e| !e.is_empty())
        }
    });
}

/// Collects all unique `Resource*` names bound to any `ps-t[<filter>]` across `sections`.
pub fn collect_filter_resources<'a>(
    sections: impl IntoIterator<Item = &'a IniCstSection>,
    filter_names: &[String],
) -> Vec<String> {
    let target_keys = filter_key_set(filter_names);
    let mut resources = Vec::new();
    if target_keys.is_empty() {
        return resources;
    }

    for sec in sections {
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !target_keys.contains(&k.trim().to_ascii_lowercase()) {
                continue;
            }
            let clean = v.trim().trim_matches('"');
            let res = clean
                .strip_prefix("ref ")
                .or_else(|| clean.strip_prefix("REF "))
                .unwrap_or(clean)
                .trim();
            let token = res.split_whitespace().next().unwrap_or(res);
            let lower = token.to_ascii_lowercase();
            if lower.starts_with("resource") && !resources.iter().any(|r: &String| r.eq_ignore_ascii_case(token)) {
                resources.push(token.to_string());
            }
        }
    }
    resources
}

/// Rewrites `ps-t[<filter>] = <old>` values inside component sections when `transform` returns `Some(new_val)`.
pub fn rewrite_component_filter_values<F>(ini: &mut IniCstDocument, filter_names: &[String], mut transform: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    let target_keys = filter_key_set(filter_names);
    if target_keys.is_empty() {
        return false;
    }

    let mut modified = false;
    for sec in &mut ini.sections {
        if !sec.is_component_section() {
            continue;
        }
        let mut cf = sec.to_control_flow();
        let mut sec_changed = false;
        cf.transform_resource_bindings(|key, val| {
            if target_keys.contains(&key.trim().to_ascii_lowercase()) {
                if let Some(new_val) = transform(val) {
                    sec_changed = true;
                    return Some(new_val);
                }
            }
            None
        });
        if sec_changed {
            sec.apply_control_flow(&cf);
            modified = true;
        }
    }
    modified
}

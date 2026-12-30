// src-core/src/domain/dhash_lifecycle.rs

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, try_config},
    domain::{
        asset_inventory::{ResourceInventory, collect_host_components, detect_companion_texture_ini},
        asset_store::AssetStore,
        control_flow::ControlFlowBlock,
        cst::{IniCstDocument, IniCstSection},
        filter_registry::FilterRegistry,
        scope_tree::ScopeTree,
        symbol_graph::SymbolGraph,
    },
    infra::ini_syntax::parse_line_ref,
};

pub enum OverridePlan<'a> {
    IgnoreNonPsSlot,
    IgnoreSharedOrMissing {
        resources: Vec<String>,
    },
    RemoveDeadMissingFile {
        host_cids: Vec<u32>,
        removed_obj_detected: bool,
        removed_active: bool,
        /// Equivalent `= null` filter conversion used when the package/document has active filters,
        /// preserving 3DMigoto null-SRV unbinding for deleted texture files (e.g., Augusta leg masks).
        null_fallback: Option<Box<OverridePlan<'a>>>,
    },
    RemoveDeadEmptyComponent,
    KeepLegacy {
        slots: Option<Vec<u32>>,
        resources: Vec<String>,
        is_pure_this: bool,
    },
    RemoveConvertedStub {
        host_cids: Vec<u32>,
        removed_obj_detected: bool,
        removed_active: bool,
    },
    ConvertPatternA {
        target: &'a ResolvedDHashTarget,
        host_cids: Vec<u32>,
        legacy_slots: Option<Vec<u32>>,
        binding_cf: ControlFlowBlock,
        residual_cf: ControlFlowBlock,
        resources: Vec<String>,
        removed_obj_detected: bool,
        removed_active: bool,
    },
}

pub fn strip_this_and_presence_flags(cf: &ControlFlowBlock) -> (ControlFlowBlock, Vec<String>, bool, bool, bool) {
    let mut residual = cf.clone();
    residual.remove_this_bindings();
    let removed_obj = residual.remove_object_detected_assignments();
    let removed_active = residual.remove_active_assignments();
    let is_pure_this = !residual.has_non_metadata_statements();
    let mut binding_cf = cf.clone();
    binding_cf.retain_this_bindings_only();
    binding_cf.strip_outer_object_detected();
    let resources = binding_cf.collect_referenced_resources();
    (residual, resources, is_pure_this, removed_obj, removed_active)
}

pub fn resolve_host_components(
    target: &ResolvedDHashTarget,
    all_components: &[u32],
    default_shared_components: &[u32],
) -> Vec<u32> {
    if !target.component_ids.is_empty() {
        target
            .component_ids
            .iter()
            .copied()
            .filter(|cid| all_components.contains(cid))
            .collect()
    } else {
        default_shared_components.to_vec()
    }
}

pub fn transform_this_for_filter(block: &mut ControlFlowBlock, filter_name: &str) {
    block.transform_resource_bindings(|key, val| {
        if key.eq_ignore_ascii_case("this") {
            Some(normalize_rhs_for_filter(val))
        } else {
            None
        }
    });
    let filter_key = format!("ps-t[{}]", filter_name);
    block.rename_key("this", &filter_key);
}

fn normalize_rhs_for_filter(val: &str) -> String {
    let trimmed = val.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower == "null" || lower == "none" {
        "null".to_string()
    } else if lower.starts_with("ref ") {
        trimmed.to_string()
    } else {
        format!("ref {}", trimmed)
    }
}

pub fn all_resources_missing(referenced_resources: &[String], missing_resources: &HashSet<String>) -> bool {
    !referenced_resources.is_empty()
        && referenced_resources
            .iter()
            .all(|r| missing_resources.contains(&r.to_ascii_lowercase()))
}

/// Returns true when a `[TextureOverride*]` section is a pure hashless format-tag rule
/// (`match_format` + `filter_index` without a `hash` or executable commands).
pub fn is_pure_format_tag_section(sec: &IniCstSection) -> bool {
    if !sec.name.to_ascii_lowercase().starts_with("textureoverride")
        || sec.get_value_ref("hash").is_some()
        || sec.get_value_ref("match_format").is_none()
        || sec.get_value_ref("filter_index").is_none()
    {
        return false;
    }
    sec.lines.iter().all(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            return true;
        }
        if crate::domain::scope_tree::CfKeyword::parse(line).is_some() {
            return false;
        }
        parse_line_ref(line).0.is_some_and(|k| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "match_format" | "match_first_index" | "match_index_count" | "match_priority" | "filter_index"
            )
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub fn classify_override_section<'a>(
    sec: &IniCstSection,
    config: &CharacterConfig,
    index: &'a CharacterDHashIndex,
    all_components: &[u32],
    active_components: &[u32],
    missing_resources: &HashSet<String>,
    missing_file_resources: &HashSet<String>,
    empty_stub_resources: &HashSet<String>,
) -> OverridePlan<'a> {
    let name_low = sec.name.to_ascii_lowercase();
    if name_low == "textureoverridemarkbonedatacb" || name_low.contains("bonedatacb") {
        return OverridePlan::IgnoreNonPsSlot;
    }
    if is_pure_format_tag_section(sec) {
        return OverridePlan::IgnoreNonPsSlot;
    }
    let cf = sec.to_control_flow();
    if !cf.has_non_metadata_statements() {
        return OverridePlan::IgnoreNonPsSlot;
    }
    let Some(hash_val) = sec.get_value_ref("hash") else {
        let (_, resources, is_pure_this, _, _) = strip_this_and_presence_flags(&cf);
        return OverridePlan::KeepLegacy {
            slots: None,
            resources,
            is_pure_this,
        };
    };
    if config.is_main_mesh_hash(hash_val) {
        return OverridePlan::IgnoreNonPsSlot;
    }

    let (residual_cf, resources, is_pure_this, removed_obj, removed_active) = strip_this_and_presence_flags(&cf);

    let legacy_slots = config
        .find_texture_by_hash(hash_val)
        .and_then(|(_, n)| n.meta.as_ref())
        .map(|m| m.legacy_check_slots())
        .filter(|v| !v.is_empty());

    let Some(target) = index.resolve_by_hash(hash_val) else {
        if !cf.has_ps_or_run_statements() && legacy_slots.is_none() {
            return OverridePlan::IgnoreNonPsSlot;
        }
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    };

    if target.is_shared {
        return if is_pure_this {
            OverridePlan::IgnoreSharedOrMissing { resources }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    if target.no_dhash {
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    }

    let all_host_cids = resolve_host_components(target, all_components, active_components);
    let host_cids = resolve_host_components(target, active_components, active_components);
    if host_cids.is_empty() {
        if !all_host_cids.is_empty() && is_pure_this {
            // Overrides targeting only empty (draw-skipped) components in this file are dead.
            return OverridePlan::RemoveDeadEmptyComponent;
        }
        return OverridePlan::KeepLegacy {
            slots: legacy_slots,
            resources,
            is_pure_this,
        };
    }

    if is_pure_this && all_resources_missing(&resources, missing_file_resources) {
        let mut null_binding_cf = cf.clone();
        null_binding_cf.retain_this_bindings_only();
        null_binding_cf.strip_outer_object_detected();
        null_binding_cf.transform_resource_bindings(|key, val| {
            if !key.eq_ignore_ascii_case("this") {
                return None;
            }
            let (_, res_name) = crate::domain::asset_inventory::normalize_resource_ref(val)?;
            missing_file_resources
                .contains(&res_name.replace('/', "\\").to_ascii_lowercase())
                .then(|| "null".to_string())
        });
        let null_fallback = if !null_binding_cf.statements.is_empty() {
            Some(Box::new(OverridePlan::ConvertPatternA {
                target,
                host_cids: host_cids.clone(),
                legacy_slots,
                binding_cf: null_binding_cf,
                residual_cf,
                resources,
                removed_obj_detected: removed_obj,
                removed_active,
            }))
        } else {
            None
        };
        return OverridePlan::RemoveDeadMissingFile {
            host_cids,
            removed_obj_detected: removed_obj,
            removed_active,
            null_fallback,
        };
    }

    let mut binding_cf = cf;
    binding_cf.retain_this_bindings_only();
    binding_cf.strip_outer_object_detected();
    if binding_cf.statements.is_empty() {
        return if (removed_obj || removed_active) && !residual_cf.has_non_metadata_statements() {
            OverridePlan::RemoveConvertedStub {
                host_cids,
                removed_obj_detected: removed_obj,
                removed_active,
            }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    let non_stub_resources: Vec<String> = resources
        .iter()
        .filter(|r| !empty_stub_resources.contains(&r.replace('/', "\\").to_ascii_lowercase()))
        .cloned()
        .collect();
    if !non_stub_resources.is_empty() && all_resources_missing(&non_stub_resources, missing_resources) {
        log::warn!(
            "Skipping dhash conversion for `[{}]`: referenced resource file(s) missing on disk ({})",
            sec.name,
            resources.join(", ")
        );
        return if is_pure_this {
            OverridePlan::IgnoreSharedOrMissing { resources }
        } else {
            OverridePlan::KeepLegacy {
                slots: legacy_slots,
                resources,
                is_pure_this: false,
            }
        };
    }

    let null_unbacked_resources: HashSet<String> = empty_stub_resources
        .iter()
        .chain(missing_file_resources.iter())
        .cloned()
        .collect();
    if !null_unbacked_resources.is_empty() {
        binding_cf.transform_resource_bindings(|key, val| {
            if !key.eq_ignore_ascii_case("this") {
                return None;
            }
            let (_, res_name) = crate::domain::asset_inventory::normalize_resource_ref(val)?;
            null_unbacked_resources
                .contains(&res_name.replace('/', "\\").to_ascii_lowercase())
                .then(|| "null".to_string())
        });
    }

    OverridePlan::ConvertPatternA {
        target,
        host_cids,
        legacy_slots,
        binding_cf,
        residual_cf,
        resources,
        removed_obj_detected: removed_obj,
        removed_active,
    }
}

/// Returns true if a texture override has only `this = ...` bindings and targets either a global
/// shared texture or missing on-disk resources (so it should not force legacy `CheckTextureOverride` slots).
pub fn is_ignored_pure_this_override(
    hash_val: &str,
    cf: &ControlFlowBlock,
    index: &CharacterDHashIndex,
    missing_resources: &HashSet<String>,
) -> bool {
    let (_, resources, is_pure_this, _, _) = strip_this_and_presence_flags(cf);
    if !is_pure_this {
        return false;
    }
    if index.resolve_by_hash(hash_val).is_some_and(|t| t.is_shared) {
        return true;
    }
    all_resources_missing(&resources, missing_resources)
}

fn collect_vars_from_code_line(line: &str, exclude_mod_enabled: bool, out: &mut HashSet<String>) {
    let code = line.split(';').next().unwrap_or("");
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'\\') {
                i += 1;
            }
            if i > start + 1 {
                let name = code[start..i].to_ascii_lowercase();
                if name != "$object_detected"
                    && !name.starts_with("$\\rabbitfx\\")
                    && (!exclude_mod_enabled || name != "$mod_enabled")
                {
                    out.insert(name);
                }
            }
        } else {
            i += 1;
        }
    }
}

pub fn collect_remaining_override_vars(ini: &IniCstDocument) -> HashSet<String> {
    let mut vars = HashSet::new();
    for sec in ini.iter_texture_overrides() {
        if sec.component_id().is_some() {
            continue;
        }
        for line in &sec.lines {
            collect_vars_from_code_line(line, false, &mut vars);
        }
    }
    vars
}

/// Collects `$var` names referenced in `if`/`elif` conditions enclosing `ps-t[Filter*]` bindings
/// inside component sections or local helper `CommandList*` sections, so single-trigger components
/// never hoist `CommandListTriggerResourceOverrides` above a variable assignment gating a filter.
pub fn collect_filter_guard_vars(ini: &IniCstDocument) -> HashSet<String> {
    let mut vars = HashSet::new();
    for sec in &ini.sections {
        if !sec.has_any_filter_binding() {
            continue;
        }
        let is_comp_or_cmd = sec.component_id().is_some()
            || sec
                .name
                .get(..11)
                .is_some_and(|p| p.eq_ignore_ascii_case("commandlist"));
        if !is_comp_or_cmd {
            continue;
        }
        let scope = crate::domain::scope_tree::ScopeTree::parse(&sec.lines);
        let mut guard_lines: HashSet<usize> = HashSet::new();
        for (idx, line) in sec.lines.iter().enumerate() {
            let (Some(k), _, _) = parse_line_ref(line) else {
                continue;
            };
            let kl = k.trim().to_ascii_lowercase();
            if kl.starts_with("ps-t[") && kl.ends_with(']') {
                for open_if in scope.open_ifs_before(idx) {
                    guard_lines.insert(open_if);
                }
                // Also capture `elif` headers in the enclosing chain above `idx`.
                for j in (0..idx).rev() {
                    let trimmed = sec.lines[j].trim();
                    let head = trimmed.split_whitespace().next().unwrap_or("");
                    if head.eq_ignore_ascii_case("elif") && scope.dominates(j, idx) {
                        guard_lines.insert(j);
                    }
                }
            }
        }
        for line_idx in guard_lines {
            collect_vars_from_code_line(&sec.lines[line_idx], true, &mut vars);
        }
    }
    vars
}

fn section_contains_normalized_block(lines: &[String], block: &ControlFlowBlock) -> bool {
    let needle = block.normalized_trimmed_lines();
    if needle.is_empty() {
        return false;
    }
    let haystack: Vec<&str> = lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    haystack
        .windows(needle.len())
        .any(|win| win.iter().zip(needle.iter()).all(|(a, b)| *a == b))
}

fn section_has_filter_binding(sec: &IniCstSection, filter_name: &str) -> bool {
    let target_key = format!("ps-t[{}]", filter_name);
    sec.lines.iter().any(|line| {
        let (k, _, _) = parse_line_ref(line);
        k.is_some_and(|key| key.eq_ignore_ascii_case(&target_key))
    })
}

/// Returns true if either `ini.sections[sec_idx]` or its per-component multi-trigger helper
/// `CommandList` already contains a `ps-t[<filter_name>]` binding.
pub fn component_or_helper_has_filter_binding(ini: &IniCstDocument, sec_idx: usize, filter_name: &str) -> bool {
    let Some(sec) = ini.sections.get(sec_idx) else {
        return false;
    };
    if section_has_filter_binding(sec, filter_name) {
        return true;
    }
    if let Some((prefix, cid)) = IniCstSection::parse_component_header(&sec.name) {
        let helper_name = IniCstSection::dhash_helper_commandlist_name(prefix, cid);
        if let Some(helper) = ini.sections.iter().find(|s| s.name.eq_ignore_ascii_case(&helper_name)) {
            return section_has_filter_binding(helper, filter_name);
        }
    }
    false
}

/// Injects converted `ps-t[Filter*] = ref ...` control flow blocks into `ini.sections[sec_idx]`.
/// When the component invokes `CommandListTriggerResourceOverrides` multiple times (multi-pass
/// `$texture_id` switching), extracts the blocks into a single per-component helper CommandList
/// (`[CommandListDHashComponent<cid>]` / `[CommandList_<prefix>_DHashComponent<cid>]`) and wires
/// `run = <helper>` right after each trigger site (inserting `run = RestoreInitialTextures` between
/// consecutive triggers if no texture restore occurs). Single-trigger and triggerless components
/// keep direct inline injection.
pub fn inject_dhash_blocks_for_component(
    ini: &mut IniCstDocument,
    sec_idx: usize,
    blocks: &[ControlFlowBlock],
) -> bool {
    if blocks.is_empty() {
        return false;
    }
    let Some(sec) = ini.sections.get(sec_idx) else {
        return false;
    };
    let Some((prefix_ref, cid)) = IniCstSection::parse_component_header(&sec.name) else {
        return false;
    };
    let prefix = prefix_ref.map(str::to_string);

    let (is_multi_trigger, common_trigger_guards) = {
        let comp_view = crate::domain::sections::ComponentSectionView {
            section: &mut ini.sections[sec_idx],
            component_id: cid,
            component_prefix: prefix.clone(),
        };
        let multi_indices = comp_view.multi_trigger_indices();
        if multi_indices.is_empty() {
            (false, HashSet::new())
        } else {
            let mut iter = multi_indices.into_iter();
            let mut common = iter
                .next()
                .map(|idx| comp_view.enclosing_if_conditions_at(idx))
                .unwrap_or_default();
            for idx in iter {
                let conds = comp_view.enclosing_if_conditions_at(idx);
                common.retain(|c| conds.contains(c));
                if common.is_empty() {
                    break;
                }
            }
            (true, common)
        }
    };

    if !is_multi_trigger {
        let mut comp_view = crate::domain::sections::ComponentSectionView {
            section: &mut ini.sections[sec_idx],
            component_id: cid,
            component_prefix: prefix,
        };
        return comp_view.inject_dhash_blocks(blocks);
    }

    let helper_name = IniCstSection::dhash_helper_commandlist_name(prefix.as_deref(), cid);
    let existing_helper_idx = ini
        .sections
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case(&helper_name));

    let mut blocks_to_append = Vec::new();
    let mut queued_blocks: HashSet<Vec<String>> = HashSet::new();
    for block in blocks {
        let mut effective = block.clone();
        effective.strip_redundant_outer_guards(&common_trigger_guards);
        let normalized = effective.normalized_trimmed_lines();
        if normalized.is_empty() || !queued_blocks.insert(normalized) {
            continue;
        }
        let in_comp = section_contains_normalized_block(&ini.sections[sec_idx].lines, &effective);
        let in_helper = existing_helper_idx
            .is_some_and(|hidx| section_contains_normalized_block(&ini.sections[hidx].lines, &effective));
        if !in_comp && !in_helper {
            blocks_to_append.push(effective);
        }
    }

    let mut modified = false;
    let mut target_sec_idx = sec_idx;
    if !blocks_to_append.is_empty() {
        let mut rendered = Vec::new();
        for block in &blocks_to_append {
            rendered.extend(block.to_lines_with_base_indent(""));
        }
        if !rendered.is_empty() {
            if let Some(hidx) = existing_helper_idx {
                let helper = &mut ini.sections[hidx];
                while helper.lines.last().is_some_and(|l| l.trim().is_empty()) {
                    helper.lines.pop();
                }
                helper.lines.extend(rendered);
                helper.lines.push(String::new());
            } else {
                let mut new_sec = IniCstSection::new(&helper_name);
                new_sec.lines = rendered;
                new_sec.lines.push(String::new());
                let insert_pos = ini
                    .sections
                    .iter()
                    .position(|s| s.is_filter_section())
                    .unwrap_or(ini.sections.len());
                ini.sections.insert(insert_pos, new_sec);
                if insert_pos <= target_sec_idx {
                    target_sec_idx += 1;
                }
            }
            modified = true;
        }
    }

    let mut comp_view = crate::domain::sections::ComponentSectionView {
        section: &mut ini.sections[target_sec_idx],
        component_id: cid,
        component_prefix: prefix,
    };
    if comp_view.wire_multi_trigger_helper(&helper_name) {
        modified = true;
    }
    modified
}

pub(crate) fn section_reaches_filter_binding_local(ini: &IniCstDocument, start_sec: &IniCstSection) -> bool {
    let by_name: HashMap<String, &IniCstSection> = ini
        .sections
        .iter()
        .map(|s| (s.name.trim().to_ascii_lowercase(), s))
        .collect();
    let start_low = start_sec.name.trim().to_ascii_lowercase();
    let mut visited = HashSet::from([start_low]);
    let mut queue = std::collections::VecDeque::from([start_sec]);

    while let Some(cur) = queue.pop_front() {
        if cur.has_any_filter_binding() {
            return true;
        }
        for line in &cur.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !k.trim().eq_ignore_ascii_case("run") {
                continue;
            }
            let target_low = v.trim().to_ascii_lowercase();
            if target_low.contains('\\') {
                continue;
            }
            if let Some(&next_sec) = by_name.get(&target_low) {
                if visited.insert(target_low) {
                    queue.push_back(next_sec);
                }
            }
        }
    }
    false
}

fn extract_ps_filter_name_low(line: &str) -> Option<String> {
    let (Some(k), _, _) = parse_line_ref(line) else {
        return None;
    };
    let key_low = k.trim().to_ascii_lowercase();
    let fname = key_low.strip_prefix("ps-t[")?.strip_suffix(']')?.trim();
    (!fname.is_empty()).then(|| fname.to_string())
}

fn is_draw_boundary_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }
    let (Some(k), v, _) = parse_line_ref(line) else {
        return false;
    };
    let key_low = k.trim().to_ascii_lowercase();
    matches!(
        key_low.as_str(),
        "drawindexed" | "draw" | "drawauto" | "drawindexedinstanced"
    ) || (key_low == "run" && v.is_some_and(|val| val.trim().to_ascii_lowercase().starts_with("customshader")))
}

fn collect_reachable_filter_names_local(
    by_name: &HashMap<String, &IniCstSection>,
    start_low: &str,
    skip_names: &HashSet<String>,
) -> HashSet<String> {
    let Some(&start_sec) = by_name.get(start_low) else {
        return HashSet::new();
    };
    let mut filters = HashSet::new();
    let mut visited = HashSet::from([start_low.to_string()]);
    let mut queue = std::collections::VecDeque::from([start_sec]);
    while let Some(cur) = queue.pop_front() {
        for line in &cur.lines {
            if let Some(fname) = extract_ps_filter_name_low(line) {
                filters.insert(fname);
                continue;
            }
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !k.trim().eq_ignore_ascii_case("run") {
                continue;
            }
            let target_low = v.trim().to_ascii_lowercase();
            if target_low.contains('\\') || skip_names.contains(&target_low) {
                continue;
            }
            if let Some(&next_sec) = by_name.get(&target_low) {
                if visited.insert(target_low) {
                    queue.push_back(next_sec);
                }
            }
        }
    }
    filters
}

/// Inserts `run = RestoreInitialTextures` before subsequent `run = <CommandList>` calls within
/// a component section whenever an earlier non-exclusive filter pass already mutated `ps-t*`
/// (and either a draw boundary occurred or the two passes bind overlapping filter names) with no
/// dominating texture restore in between.
fn ensure_restore_between_sequential_filter_passes(
    sec: &mut IniCstSection,
    reachable_by_sec: &HashMap<String, HashSet<String>>,
    skip_names: &HashSet<String>,
) -> bool {
    let skip_idx = {
        let (pref, cid) = match IniCstSection::parse_component_header(&sec.name) {
            Some((p, c)) => (p.map(str::to_string), c),
            None => return false,
        };
        let view = crate::domain::sections::ComponentSectionView {
            section: sec,
            component_id: cid,
            component_prefix: pref,
        };
        view.find_handling_skip_index()
    };
    let start_line = skip_idx.map_or(0, |i| i + 1);
    let scope = ScopeTree::parse(&sec.lines);
    let mut prior_filter_sites: Vec<(usize, HashSet<String>)> = Vec::new();
    let mut restore_sites: Vec<usize> = Vec::new();
    let mut insert_before: Vec<usize> = Vec::new();

    for (idx, line) in sec.lines.iter().enumerate().skip(start_line) {
        if crate::domain::sections::ComponentSectionView::is_texture_restore_line(line) {
            restore_sites.push(idx);
            continue;
        }
        if let Some(fname) = extract_ps_filter_name_low(line) {
            prior_filter_sites.push((idx, HashSet::from([fname])));
            continue;
        }
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("run") {
            continue;
        }
        let target_low = v.trim().to_ascii_lowercase();
        if target_low.contains('\\') || skip_names.contains(&target_low) || target_low.starts_with("customshader") {
            continue;
        }
        let Some(cur_filters) = reachable_by_sec.get(&target_low) else {
            continue;
        };
        if cur_filters.is_empty() {
            continue;
        }

        let needs_restore = prior_filter_sites.iter().any(|(prev_idx, prev_filters)| {
            if scope.are_mutually_exclusive(*prev_idx, idx) {
                return false;
            }
            let has_dominating_restore = restore_sites
                .iter()
                .any(|&r_idx| r_idx > *prev_idx && r_idx < idx && scope.dominates(r_idx, idx));
            if has_dominating_restore {
                return false;
            }
            let has_draw = sec.lines[(*prev_idx + 1)..idx].iter().any(|l| is_draw_boundary_line(l));
            has_draw || !prev_filters.is_disjoint(cur_filters)
        });

        if needs_restore {
            let prev_active_is_restore = (start_line..idx)
                .rev()
                .find(|&i| {
                    let t = sec.lines[i].trim();
                    !t.is_empty() && !t.starts_with(';')
                })
                .is_some_and(|p| {
                    scope.same_branch(p, idx)
                        && crate::domain::sections::ComponentSectionView::is_texture_restore_line(&sec.lines[p])
                });
            if !prev_active_is_restore {
                insert_before.push(idx);
                restore_sites.push(idx);
            }
        }
        prior_filter_sites.push((idx, cur_filters.clone()));
    }

    if insert_before.is_empty() {
        return false;
    }
    for idx in insert_before.into_iter().rev() {
        let indent: String = sec.lines[idx]
            .chars()
            .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
            .collect();
        sec.lines.insert(idx, format!("{indent}run = RestoreInitialTextures"));
    }
    true
}

fn collect_doc_component_groups(ini: &IniCstDocument) -> Vec<(Option<String>, Vec<u32>)> {
    let mut groups: Vec<(Option<String>, Vec<u32>)> = Vec::new();
    for sec in &ini.sections {
        let Some((pref, cid)) = IniCstSection::parse_component_header(&sec.name) else {
            continue;
        };
        if let Some((_, list)) = groups
            .iter_mut()
            .find(|(existing_pref, _)| match (existing_pref.as_deref(), pref) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            })
        {
            if !list.contains(&cid) {
                list.push(cid);
            }
        } else {
            groups.push((pref.map(str::to_string), vec![cid]));
        }
    }
    groups
}

fn component_reaches_filter_in_prefix(
    symbol_graph: Option<&SymbolGraph>,
    file_idx: Option<usize>,
    prefix: Option<&str>,
    cid: u32,
) -> bool {
    let (Some(graph), Some(f_idx)) = (symbol_graph, file_idx) else {
        return false;
    };
    let Some(file) = graph.files.get(f_idx) else {
        return false;
    };
    file.nodes.iter().enumerate().any(|(s_idx, node)| {
        node.component_id == Some(cid)
            && match (node.component_prefix.as_deref(), prefix) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            }
            && graph.section_reaches_filter_binding(f_idx, s_idx)
    })
}

pub fn sync_lifecycle_commands_with_plan(
    ini: &mut IniCstDocument,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    converted_any: bool,
) -> bool {
    sync_lifecycle_commands_with_package(
        ini,
        all_components,
        keep_slots,
        preserve_all_ps_t,
        converted_any,
        None,
        None,
    )
}

/// Synchronizes 3A `SnapshotInitialTextures` / `RestoreInitialTextures` / `CheckTextureOverride`
/// across components, accounting for transitive `ps-t[Filter*]` bindings reachable via `SymbolGraph`.
pub fn sync_lifecycle_commands_with_package(
    ini: &mut IniCstDocument,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    _converted_any: bool,
    symbol_graph: Option<&SymbolGraph>,
    current_file: Option<&Path>,
) -> bool {
    let groups = collect_doc_component_groups(ini);
    if groups.is_empty() || (groups.len() == 1 && groups[0].0.is_none()) {
        return sync_lifecycle_commands_for_prefix(
            ini,
            None,
            all_components,
            keep_slots,
            preserve_all_ps_t,
            symbol_graph,
            current_file,
        );
    }
    let mut modified = false;
    for (pref, group_cids) in groups {
        if sync_lifecycle_commands_for_prefix(
            ini,
            pref.as_deref(),
            &group_cids,
            keep_slots,
            preserve_all_ps_t,
            symbol_graph,
            current_file,
        ) {
            modified = true;
        }
    }
    modified
}

/// Prefix-scoped 3A lifecycle synchronization for a single `[TextureOverride_<Prefix>_Component*]` group
/// (or unprefixed `[TextureOverrideComponent*]` when `prefix` is `None`).
pub fn sync_lifecycle_commands_for_prefix(
    ini: &mut IniCstDocument,
    prefix: Option<&str>,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    symbol_graph: Option<&SymbolGraph>,
    current_file: Option<&Path>,
) -> bool {
    sync_lifecycle_commands_for_owned_prefix(
        ini,
        prefix,
        all_components,
        keep_slots,
        preserve_all_ps_t,
        symbol_graph,
        current_file,
        None,
    )
}

/// Prefix-scoped 3A lifecycle synchronization optionally restricted to `owned_sections`
/// (lowercased section headers), preventing non-owned `_LOD1+` blocks from inheriting filters.
#[allow(clippy::too_many_arguments)]
pub fn sync_lifecycle_commands_for_owned_prefix(
    ini: &mut IniCstDocument,
    prefix: Option<&str>,
    all_components: &[u32],
    keep_slots: &HashSet<u32>,
    preserve_all_ps_t: bool,
    symbol_graph: Option<&SymbolGraph>,
    current_file: Option<&Path>,
    owned_sections: Option<&HashSet<String>>,
) -> bool {
    let file_idx = symbol_graph.and_then(|g| current_file.and_then(|p| g.file_index(p)));
    let local_filter_sections: HashSet<String> = ini
        .sections
        .iter()
        .filter_map(|sec| {
            let (sec_pref, _) = IniCstSection::parse_component_header(&sec.name)?;
            let pref_match = match (sec_pref, prefix) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            };
            let sec_low = sec.name.to_ascii_lowercase();
            let allowed = owned_sections.is_none_or(|s| s.contains(&sec_low));
            (pref_match && allowed && section_reaches_filter_binding_local(ini, sec)).then_some(sec_low)
        })
        .collect();
    let any_comp_has_dhash = !local_filter_sections.is_empty()
        || all_components.iter().any(|&cid| {
            let has_owned_sec = owned_sections.is_none_or(|owned| {
                ini.sections
                    .iter()
                    .any(|sec| sec.component_id() == Some(cid) && owned.contains(&sec.name.to_ascii_lowercase()))
            });
            has_owned_sec && component_reaches_filter_in_prefix(symbol_graph, file_idx, prefix, cid)
        });

    if !any_comp_has_dhash {
        return false;
    }

    let trigger_name = IniCstSection::trigger_commandlist_name(prefix);
    let cleanup_name = IniCstSection::cleanup_commandlist_name(prefix);
    let mut modified = false;
    let doc_has_trigger = ini.has_section(&trigger_name);
    let doc_has_cleanup = ini.has_section(&cleanup_name);
    let doc_has_drawindexed = ini.sections.iter().any(|sec| {
        let Some((sec_pref, _)) = IniCstSection::parse_component_header(&sec.name) else {
            return false;
        };
        let pref_match = match (sec_pref, prefix) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        pref_match
            && sec.lines.iter().any(|line| {
                parse_line_ref(line)
                    .0
                    .is_some_and(|k| k.trim().eq_ignore_ascii_case("drawindexed"))
            })
    });

    if doc_has_trigger {
        if let Some(mut trigger_view) = ini.as_command_list_mut(&trigger_name) {
            if trigger_view.prune_check_texture_override_slots(keep_slots, preserve_all_ps_t) {
                modified = true;
            }
        }
    }

    let trigger_checks_ps_t = doc_has_trigger
        && ini
            .sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&trigger_name))
            .is_some_and(|s| {
                s.lines.iter().any(|line| {
                    let (k, v, _) = parse_line_ref(line);
                    matches!((k, v), (Some(key), Some(val))
                        if key.eq_ignore_ascii_case("CheckTextureOverride")
                            && val.trim().to_ascii_lowercase().starts_with("ps-t"))
                })
            });
    let mut protected_vars = if trigger_checks_ps_t {
        collect_remaining_override_vars(ini)
    } else {
        HashSet::new()
    };
    protected_vars.extend(collect_filter_guard_vars(ini));

    if doc_has_cleanup {
        if let Some(mut cleanup_view) = ini.as_command_list_mut(&cleanup_name) {
            let changed = if doc_has_drawindexed {
                cleanup_view.ensure_run_at_end("RestoreInitialTextures")
            } else {
                cleanup_view.ensure_post_run_at_end("RestoreInitialTextures")
            };
            if changed {
                modified = true;
            }
        }
    }

    if doc_has_trigger {
        for &cid in all_components {
            let cross_file_filter = component_reaches_filter_in_prefix(symbol_graph, file_idx, prefix, cid);
            ini.for_each_component_in_prefix_mut(prefix, cid, |mut comp_view| {
                if is_pure_format_tag_section(comp_view.section) {
                    return;
                }
                let sec_low = comp_view.section.name.to_ascii_lowercase();
                if owned_sections.is_some_and(|s| !s.contains(&sec_low)) {
                    return;
                }
                let has_filters =
                    comp_view.has_any_filter_binding() || local_filter_sections.contains(&sec_low) || cross_file_filter;
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target(&cleanup_name);
                if (trigger_checks_ps_t || has_filters || calls_cleanup)
                    && comp_view.ensure_trigger_before_texture_mutations(&protected_vars)
                {
                    modified = true;
                }
            });
        }
    }

    // Adaptive Snapshot placement (3A): place `SnapshotInitialTextures` inside
    // `[CommandListTriggerResourceOverrides]` (official WWMI-Tools convention) iff every
    // component needing snapshot invokes Trigger once strictly before any mutation and
    // non-snapshot components never invoke Trigger; otherwise place per-component.
    let mut any_needs_snapshot = false;
    let can_place_snapshot_in_trigger = doc_has_trigger
        && all_components.iter().all(|&cid| {
            let cross_file_filter = component_reaches_filter_in_prefix(symbol_graph, file_idx, prefix, cid);
            let Some(comp_view) = ini.as_component_in_prefix_mut(prefix, cid) else {
                return true;
            };
            if is_pure_format_tag_section(comp_view.section) {
                return true;
            }
            let sec_low = comp_view.section.name.to_ascii_lowercase();
            if owned_sections.is_some_and(|s| !s.contains(&sec_low)) {
                return true;
            }
            let has_filters =
                comp_view.has_any_filter_binding() || local_filter_sections.contains(&sec_low) || cross_file_filter;
            let calls_cleanup = doc_has_cleanup && comp_view.has_run_target(&cleanup_name);
            if has_filters || calls_cleanup {
                any_needs_snapshot = true;
                comp_view.has_single_pre_mutation_trigger(calls_cleanup)
            } else {
                comp_view.count_run_target(&trigger_name) == 0
            }
        })
        && any_needs_snapshot;

    if can_place_snapshot_in_trigger {
        if let Some(mut trigger_view) = ini.as_command_list_mut(&trigger_name) {
            if trigger_view.ensure_run_at_top("SnapshotInitialTextures") {
                modified = true;
            }
        }
        for &cid in all_components {
            let cross_file_filter = component_reaches_filter_in_prefix(symbol_graph, file_idx, prefix, cid);
            ini.for_each_component_in_prefix_mut(prefix, cid, |mut comp_view| {
                if is_pure_format_tag_section(comp_view.section) {
                    return;
                }
                let sec_low = comp_view.section.name.to_ascii_lowercase();
                let calls_trigger = doc_has_trigger && comp_view.has_run_target(&trigger_name);
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target(&cleanup_name);
                if owned_sections.is_some_and(|s| !s.contains(&sec_low)) {
                    if calls_cleanup && !calls_trigger && comp_view.ensure_unmanaged_dhash_lifecycle(true, false) {
                        modified = true;
                    }
                    return;
                }
                if calls_trigger && comp_view.remove_run_target("SnapshotInitialTextures") {
                    modified = true;
                }
                let has_filters =
                    comp_view.has_any_filter_binding() || local_filter_sections.contains(&sec_low) || cross_file_filter;
                if has_filters || calls_cleanup {
                    let needs_snapshot = !calls_trigger;
                    let needs_restore = has_filters && !calls_cleanup;
                    if (needs_snapshot || needs_restore)
                        && comp_view.ensure_unmanaged_dhash_lifecycle(needs_snapshot, needs_restore)
                    {
                        modified = true;
                    }
                }
            });
        }
    } else {
        if doc_has_trigger {
            if let Some(mut trigger_view) = ini.as_command_list_mut(&trigger_name) {
                if trigger_view.remove_run_target("SnapshotInitialTextures") {
                    modified = true;
                }
            }
        }
        for &cid in all_components {
            let cross_file_filter = component_reaches_filter_in_prefix(symbol_graph, file_idx, prefix, cid);
            ini.for_each_component_in_prefix_mut(prefix, cid, |mut comp_view| {
                if is_pure_format_tag_section(comp_view.section) {
                    return;
                }
                let sec_low = comp_view.section.name.to_ascii_lowercase();
                let calls_cleanup = doc_has_cleanup && comp_view.has_run_target(&cleanup_name);
                if owned_sections.is_some_and(|s| !s.contains(&sec_low)) {
                    if calls_cleanup && comp_view.ensure_unmanaged_dhash_lifecycle(true, false) {
                        modified = true;
                    }
                    return;
                }
                let has_filters =
                    comp_view.has_any_filter_binding() || local_filter_sections.contains(&sec_low) || cross_file_filter;
                if (has_filters || calls_cleanup)
                    && comp_view.ensure_unmanaged_dhash_lifecycle(true, has_filters && !calls_cleanup)
                {
                    modified = true;
                }
            });
        }
    }

    let skip_names: HashSet<String> = HashSet::from([
        trigger_name.to_ascii_lowercase(),
        cleanup_name.to_ascii_lowercase(),
        "restoreinitialtextures".to_string(),
        "snapshotinitialtextures".to_string(),
    ]);
    let reachable_by_sec: HashMap<String, HashSet<String>> = {
        let by_name: HashMap<String, &IniCstSection> = ini
            .sections
            .iter()
            .map(|s| (s.name.trim().to_ascii_lowercase(), s))
            .collect();
        by_name
            .keys()
            .filter(|k| !skip_names.contains(*k))
            .map(|k| {
                (
                    k.clone(),
                    collect_reachable_filter_names_local(&by_name, k, &skip_names),
                )
            })
            .filter(|(_, f)| !f.is_empty())
            .collect()
    };
    if !reachable_by_sec.is_empty() {
        for &cid in all_components {
            ini.for_each_component_in_prefix_mut(prefix, cid, |comp_view| {
                if is_pure_format_tag_section(comp_view.section) {
                    return;
                }
                let sec_low = comp_view.section.name.to_ascii_lowercase();
                if owned_sections.is_some_and(|s| !s.contains(&sec_low)) {
                    return;
                }
                if ensure_restore_between_sequential_filter_passes(comp_view.section, &reachable_by_sec, &skip_names) {
                    modified = true;
                }
            });
        }
    }

    modified
}

pub fn compute_needed_legacy_slots(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    all_components: &[u32],
    missing_resources: &HashSet<String>,
) -> (HashSet<u32>, bool) {
    compute_needed_legacy_slots_in_prefix(
        ini,
        config,
        index,
        None,
        &HashSet::new(),
        all_components,
        missing_resources,
    )
}

fn compute_needed_legacy_slots_in_prefix(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    index: &CharacterDHashIndex,
    host_prefix: Option<&str>,
    doc_prefixes: &HashSet<String>,
    all_components: &[u32],
    missing_resources: &HashSet<String>,
) -> (HashSet<u32>, bool) {
    let mut keep_slots = HashSet::new();
    let mut preserve_all_ps_t = false;

    for sec in ini.iter_texture_overrides() {
        if !sec.belongs_to_component_prefix(host_prefix, doc_prefixes) {
            continue;
        }
        match classify_override_section(
            sec,
            config,
            index,
            all_components,
            all_components,
            missing_resources,
            &HashSet::new(),
            &HashSet::new(),
        ) {
            OverridePlan::IgnoreNonPsSlot
            | OverridePlan::IgnoreSharedOrMissing { .. }
            | OverridePlan::RemoveDeadMissingFile { .. }
            | OverridePlan::RemoveDeadEmptyComponent
            | OverridePlan::RemoveConvertedStub { .. } => {}
            OverridePlan::KeepLegacy { slots: Some(s), .. } => {
                keep_slots.extend(s);
            }
            OverridePlan::KeepLegacy {
                slots: None,
                is_pure_this: false,
                ..
            }
            | OverridePlan::ConvertPatternA { .. } => {
                preserve_all_ps_t = true;
            }
            OverridePlan::KeepLegacy {
                slots: None,
                resources,
                is_pure_this: true,
            } => {
                if resources.iter().any(|r| ini.has_section(r)) {
                    preserve_all_ps_t = true;
                }
            }
        }
    }

    // Preserve `CheckTextureOverride = ps-t<N>` for any surviving hashless format-tag guards
    // (e.g. RabbitFX-gated `if ps-t1 == 83.666755 && ps == 1718.1` blocks).
    let format_tag_fis: Vec<f64> = ini
        .sections
        .iter()
        .filter(|sec| is_pure_format_tag_section(sec))
        .filter_map(|sec| sec.get_value_ref("filter_index")?.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .collect();
    if !format_tag_fis.is_empty() {
        for sec in &ini.sections {
            for line in &sec.lines {
                let cond = match crate::domain::scope_tree::CfKeyword::parse(line) {
                    Some(
                        crate::domain::scope_tree::CfKeyword::If(c) | crate::domain::scope_tree::CfKeyword::Elif(c),
                    ) => c,
                    _ => continue,
                };
                for part in cond.split("||").flat_map(|p| p.split("&&")) {
                    let trimmed = part.trim().trim_start_matches('(').trim_end_matches(')').trim();
                    let Some((lhs, rhs)) = trimmed.split_once("==") else {
                        continue;
                    };
                    let Ok(val) = rhs.trim().parse::<f64>() else {
                        continue;
                    };
                    if !format_tag_fis.iter().any(|&fi| (fi - val).abs() < 1e-6) {
                        continue;
                    }
                    if let Some(slot_id) = lhs
                        .trim()
                        .to_ascii_lowercase()
                        .strip_prefix("ps-t")
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        keep_slots.insert(slot_id);
                    }
                }
            }
        }
    }

    (keep_slots, preserve_all_ps_t)
}

/// Ensures `[Filter*]` sections exist for `dh_entries`, binds `template_cf` (`this = ...` AST) into
/// `target_cids`, and synchronizes dHash Snapshot/Restore lifecycle commands.
pub fn ensure_filters_and_bind_to_components(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    dh_entries: &[DHashEntry],
    target_cids: &[u32],
    template_cf: &ControlFlowBlock,
    anchor_section: Option<&str>,
) -> bool {
    ensure_filters_and_bind_to_components_with_index(
        ini,
        config,
        dh_entries,
        target_cids,
        template_cf,
        anchor_section,
        None,
    )
}

/// Same as [`ensure_filters_and_bind_to_components`], reusing a prebuilt [`CharacterDHashIndex`] when provided.
pub fn ensure_filters_and_bind_to_components_with_index(
    ini: &mut IniCstDocument,
    config: &CharacterConfig,
    dh_entries: &[DHashEntry],
    target_cids: &[u32],
    template_cf: &ControlFlowBlock,
    anchor_section: Option<&str>,
    cached_index: Option<&CharacterDHashIndex>,
) -> bool {
    if dh_entries.is_empty() || target_cids.is_empty() || template_cf.statements.is_empty() {
        return false;
    }

    let (all_components, _) = collect_host_components(ini);
    if all_components.is_empty() {
        return false;
    }

    let mut clean_cf = template_cf.clone();
    clean_cf.strip_outer_object_detected();
    if clean_cf.statements.is_empty() {
        return false;
    }

    let mut filter_reg = FilterRegistry::from_document(ini);
    let mut modified = false;

    for entry in dh_entries {
        let filter_name = filter_reg.ensure_filter(entry, anchor_section);
        let mut block = clean_cf.clone();
        transform_this_for_filter(&mut block, &filter_name);

        for &cid in target_cids {
            if let Some(sec_idx) = ini
                .sections
                .iter()
                .position(|s| IniCstSection::parse_component_header(&s.name) == Some((None, cid)))
            {
                if !component_or_helper_has_filter_binding(ini, sec_idx, &filter_name)
                    && inject_dhash_blocks_for_component(ini, sec_idx, std::slice::from_ref(&block))
                {
                    modified = true;
                }
            }
        }
    }

    if filter_reg.flush_into(ini) {
        modified = true;
    }

    let built_index;
    let index: &CharacterDHashIndex = if let Some(existing) = cached_index {
        existing
    } else {
        let shared_textures = try_config()
            .map(|c| c.settings_ref().shared_textures.clone())
            .unwrap_or_default();
        built_index = CharacterDHashIndex::build(config, &shared_textures);
        &built_index
    };
    let empty_missing = HashSet::new();
    let (keep_slots, _preserve_all_ps_t) =
        compute_needed_legacy_slots(ini, config, index, &all_components, &empty_missing);

    // Preserve legacy ps-t checks until PostProcess finalize_pipeline_dhash_lifecycle resolves sibling/multi-char scope.
    if sync_lifecycle_commands_with_plan(ini, &all_components, &keep_slots, true, modified) {
        modified = true;
    }

    modified
}

/// Converges final pipeline-level dHash lifecycle invariants after all fixers (including
/// component splits, materialmap/cutout/aero bindings, derive redirects, and resource overrides) finish.
pub fn finalize_pipeline_dhash_lifecycle(
    ini: &mut IniCstDocument,
    configs: &[(&str, &CharacterConfig)],
    dhash_indices: &HashMap<String, Arc<CharacterDHashIndex>>,
    original_hashes: &HashSet<String>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
) -> bool {
    finalize_pipeline_dhash_lifecycle_with_context(
        ini,
        configs,
        dhash_indices,
        original_hashes,
        mod_dir,
        current_ini_path,
        None,
        None,
    )
}

/// Converges final pipeline-level dHash lifecycle invariants while accounting for staged assets
/// in [`AssetStore`] and cross-file metadata in [`SymbolGraph`].
pub fn finalize_pipeline_dhash_lifecycle_with_context(
    ini: &mut IniCstDocument,
    configs: &[(&str, &CharacterConfig)],
    dhash_indices: &HashMap<String, Arc<CharacterDHashIndex>>,
    original_hashes: &HashSet<String>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    store: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> bool {
    let file_idx = symbol_graph.and_then(|g| current_ini_path.and_then(|p| g.file_index(p)));
    let any_comp_has_dhash = ini
        .sections
        .iter()
        .any(|sec| sec.component_id().is_some() && section_reaches_filter_binding_local(ini, sec))
        || symbol_graph
            .zip(file_idx)
            .is_some_and(|(g, f_idx)| g.file_has_effective_filter_binding(f_idx));
    if !any_comp_has_dhash {
        return false;
    }

    let groups = collect_doc_component_groups(ini);
    if groups.is_empty() {
        return false;
    }

    let missing_resources =
        ResourceInventory::inspect_with_package(ini, mod_dir, store, symbol_graph, current_ini_path, false)
            .missing_resources;
    let base_preserve_all_ps_t = symbol_graph
        .map(|g| g.has_companion_texture_ini(current_ini_path))
        .unwrap_or_else(|| detect_companion_texture_ini(mod_dir, current_ini_path));
    let doc_prefixes: HashSet<String> = groups
        .iter()
        .filter_map(|(p, _)| p.as_ref().map(|s| s.to_ascii_lowercase()))
        .collect();
    let mut fallback_shared = None;
    let mut any_modified = false;

    for (pref_opt, group_cids) in groups {
        let mut keep_slots = HashSet::new();
        let mut preserve_all_ps_t = base_preserve_all_ps_t;

        // Scope character configs to those whose components appear in this prefix group
        // (falling back to all configs when components omit explicit mesh hashes).
        let allow_early_by_char: HashMap<&str, bool> = configs
            .iter()
            .map(|&(name, cfg)| {
                (
                    name,
                    crate::domain::asset_inventory::ini_uses_early_bone_cb_components(ini, cfg),
                )
            })
            .collect();
        let matching_configs: Vec<(&str, &CharacterConfig)> = configs
            .iter()
            .copied()
            .filter(|(_, cfg)| {
                !crate::domain::asset_inventory::collect_host_components_for_config_in_prefix(
                    ini,
                    cfg,
                    pref_opt.as_deref(),
                )
                .0
                .is_empty()
            })
            .collect();
        let active_cfgs = if matching_configs.is_empty() {
            configs
        } else {
            &matching_configs[..]
        };
        let owned_sections: Option<HashSet<String>> = if matching_configs.is_empty() {
            None
        } else {
            let mut owned = HashSet::new();
            for sec in &ini.sections {
                if sec.component_id().is_none() {
                    continue;
                }
                let pref_match = match (sec.component_prefix(), pref_opt.as_deref()) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => false,
                };
                if !pref_match {
                    continue;
                }
                if matching_configs.iter().any(|(name, cfg)| {
                    let allow_early = allow_early_by_char.get(name).copied().unwrap_or(false);
                    crate::domain::asset_inventory::component_section_belongs_to_config_with_early(
                        sec,
                        cfg,
                        allow_early,
                    )
                }) {
                    owned.insert(sec.name.to_ascii_lowercase());
                }
            }
            Some(owned)
        };

        for &(char_name, cfg) in active_cfgs {
            let local_idx;
            let idx_ref: &CharacterDHashIndex = if let Some(cached) = dhash_indices.get(char_name) {
                cached.as_ref()
            } else {
                let shared = fallback_shared.get_or_insert_with(|| {
                    try_config()
                        .map(|c| c.settings_ref().shared_textures.clone())
                        .unwrap_or_default()
                });
                local_idx = CharacterDHashIndex::build(cfg, shared);
                &local_idx
            };

            let (slots, preserve) = compute_needed_legacy_slots_in_prefix(
                ini,
                cfg,
                idx_ref,
                pref_opt.as_deref(),
                &doc_prefixes,
                &group_cids,
                &missing_resources,
            );
            keep_slots.extend(slots);
            preserve_all_ps_t |= preserve;

            // Preserve any non-dh legacy slot kept by ResourceOverrideFixer due to original_hashes
            // or still active in a sibling INI of the same package.
            for (hash_key, node) in &cfg.textures {
                let in_orig = node.dh.is_empty()
                    && (original_hashes.contains(&hash_key.to_ascii_lowercase())
                        || node
                            .replace
                            .iter()
                            .any(|r| original_hashes.contains(&r.to_ascii_lowercase())));
                let in_sibling = symbol_graph.is_some_and(|g| {
                    let mut hashes = HashSet::new();
                    hashes.insert(hash_key.trim().to_ascii_lowercase());
                    for r in &node.replace {
                        hashes.insert(r.trim().to_ascii_lowercase());
                    }
                    for d in node.derive.values().flatten() {
                        hashes.insert(d.trim().to_ascii_lowercase());
                    }
                    g.has_package_override_for_hashes(&hashes, current_ini_path)
                });
                if in_orig || in_sibling {
                    if let Some(meta) = &node.meta {
                        keep_slots.extend(meta.legacy_check_slots());
                    }
                }
            }
        }

        if sync_lifecycle_commands_for_owned_prefix(
            ini,
            pref_opt.as_deref(),
            &group_cids,
            &keep_slots,
            preserve_all_ps_t,
            symbol_graph,
            current_ini_path,
            owned_sections.as_ref(),
        ) {
            any_modified = true;
        }
    }

    any_modified
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TextureMeta, TextureNode};

    #[test]
    fn finalize_pipeline_dhash_lifecycle_converges_after_component_split() {
        // Simulate HairFixer splitting Component0 (with Filter binding and Cleanup) into a new Component6
        // whose `SnapshotInitialTextures` / Trigger state must converge across all components.
        let mut ini = IniCstDocument::parse(
            "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0
run = RestoreInitialTextures

[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
ps-t[FilterHair] = ref ResourceHairDiff
drawindexed = 500, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent6]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
ps-t[FilterHair] = ref ResourceHairDiff
drawindexed = 300, 500, 0
run = CommandListCleanupSharedResources

[FilterHair]
match_format = BC7_UNORM_SRGB
match_dhash = eeee111122223333

[ResourceHairDiff]
filename = Textures/HairDiff.dds
",
        );

        let mut cfg = CharacterConfig::default();
        cfg.textures.insert(
            "e8349ade".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("eeee111122223333:7s").unwrap()],
                ..Default::default()
            },
        );
        let indices = HashMap::from([(
            "TestChar".to_string(),
            Arc::new(CharacterDHashIndex::build(&cfg, &HashMap::new())),
        )]);

        assert!(finalize_pipeline_dhash_lifecycle(
            &mut ini,
            &[("TestChar", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
        let out = ini.to_string();
        assert!(out.contains("run = SnapshotInitialTextures"));
        // 3A places SnapshotInitialTextures cleanly at top of Trigger since both C0 and C6 trigger cleanly.
        let trig_pos = out.find("[CommandListTriggerResourceOverrides]").unwrap();
        let cleanup_pos = out.find("[CommandListCleanupSharedResources]").unwrap();
        assert!(out[trig_pos..cleanup_pos].contains("run = SnapshotInitialTextures"));
        // Idempotent second call.
        assert!(!finalize_pipeline_dhash_lifecycle(
            &mut ini,
            &[("TestChar", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
    }

    #[test]
    fn sync_lifecycle_ignores_private_rabbitfx_slots_and_uses_post_restore_in_drawless_companion() {
        // 1. Pre-skip `ps-t17` (private RabbitFX glowmap slot) must not pull Snapshot before `handling = skip`.
        let mut ini_lupa_like = IniCstDocument::parse(
            "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 5b33088a
ps-t17 = ResourceFX
run = CommandList\\RabbitFX\\Run
if ResourceMergedSkeleton !== null
    handling = skip
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    ps-t[FilterA] = ref ResourceA
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[FilterA]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let cfg = CharacterConfig::default();
        let indices = HashMap::new();
        assert!(finalize_pipeline_dhash_lifecycle(
            &mut ini_lupa_like,
            &[("Lupa", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
        let report_lupa = crate::domain::invariant_verifier::InvariantVerifier::verify(&ini_lupa_like);
        assert!(
            report_lupa.is_clean(),
            "unexpected violations: {:?}",
            report_lupa.violations
        );

        // 2. Drawless companion INI must get `post run = RestoreInitialTextures` in cleanup command list.
        let mut drawless = IniCstDocument::parse(
            "\
[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 34c0d81d
if ResourceMergedSkeleton !== null
    handling = skip
    run = SnapshotInitialTextures
    ps-t[FilterA] = ref ResourceA
    run = CommandListCleanupSharedResources
endif

[FilterA]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        assert!(finalize_pipeline_dhash_lifecycle(
            &mut drawless,
            &[("Lynae", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
        let out_drawless = drawless.to_string();
        assert!(out_drawless.contains("post run = RestoreInitialTextures"));
        assert!(!out_drawless.contains("\nrun = RestoreInitialTextures"));
        let report_drawless = crate::domain::invariant_verifier::InvariantVerifier::verify(&drawless);
        assert!(
            report_drawless.is_clean(),
            "unexpected violations: {:?}",
            report_drawless.violations
        );
    }

    #[test]
    fn sync_lifecycle_skips_pure_format_tag_component_sections() {
        let mut ini = IniCstDocument::parse(
            "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
ps-t[FilterA] = ref ResourceA
drawindexed = 500, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent0BC7_TYPELESS]
match_first_index = 0
match_index_count = 31245
match_priority = 100
match_format = BC7_TYPELESS
filter_index = 83.666755

[FilterA]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let cfg = CharacterConfig::default();
        let indices = HashMap::new();
        assert!(finalize_pipeline_dhash_lifecycle(
            &mut ini,
            &[("Hiyuki", &cfg)],
            &indices,
            &HashSet::new(),
            None,
            None,
        ));
        let tag_sec = ini
            .get_section("TextureOverrideComponent0BC7_TYPELESS")
            .expect("format tag section must remain");
        assert!(
            !tag_sec
                .lines
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("restoreinitialtextures")
                    || l.to_ascii_lowercase().contains("snapshotinitialtextures")),
            "pure format-tag section must not receive lifecycle commands: {:?}",
            tag_sec.lines
        );
        let report = crate::domain::invariant_verifier::InvariantVerifier::verify(&ini);
        assert!(report.is_clean(), "unexpected violations: {:?}", report.violations);
    }
}

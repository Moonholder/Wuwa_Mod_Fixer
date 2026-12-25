use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::{
    config::CharacterConfig,
    domain::{
        asset_inventory::{
            ResourceInventory, collect_host_components_for_config_in_prefix,
            component_section_belongs_to_config_with_early, detect_companion_texture_ini,
            ini_uses_early_bone_cb_components,
        },
        asset_store::AssetStore,
        cst::{IniCstDocument, IniCstSection},
        symbol_graph::SymbolGraph,
    },
    infra::ini_syntax::parse_line_ref,
};

pub(super) struct ModAnalysis {
    pub(super) host_prefix: Option<String>,
    pub(super) doc_component_prefixes: HashSet<String>,
    pub(super) all_components: Vec<u32>,
    pub(super) active_components: Vec<u32>,
    pub(super) owned_component_sections: HashSet<String>,
    pub(super) owned_helper_components: HashMap<String, u32>,
    pub(super) shared_helper_components: HashMap<String, Vec<u32>>,
    pub(super) resources: ResourceInventory,
    pub(super) has_companion_texture_ini: bool,
    pub(super) existing_sections: HashMap<String, String>,
    pub(super) existing_filter_bound_resources: HashSet<String>,
    pub(super) existing_component_filters: HashSet<(u32, String, String)>,
    pub(super) texture_slots_by_hash: HashMap<String, HashMap<u32, Vec<u32>>>,
}

impl ModAnalysis {
    pub(super) fn section_matches_host_prefix(&self, sec: &IniCstSection) -> bool {
        let sec_pref = sec.component_prefix();
        match (self.host_prefix.as_deref(), sec_pref) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    pub(super) fn override_matches_host_prefix(&self, sec: &IniCstSection) -> bool {
        sec.belongs_to_component_prefix(self.host_prefix.as_deref(), &self.doc_component_prefixes)
    }

    pub(super) fn active_component_id(&self, sec: &IniCstSection) -> Option<u32> {
        let cid = sec.component_id()?;
        (self.section_matches_host_prefix(sec)
            && self.active_components.contains(&cid)
            && self.owned_component_sections.contains(&sec.name.to_ascii_lowercase()))
        .then_some(cid)
    }

    /// Returns the component ID for either an active component section or a local helper
    /// `[CommandList*]` exclusively called by a single active component.
    pub(super) fn effective_component_id(&self, sec: &IniCstSection) -> Option<u32> {
        self.active_component_id(sec).or_else(|| {
            self.owned_helper_components
                .get(&sec.name.to_ascii_lowercase())
                .copied()
        })
    }

    /// Returns all active caller component IDs for either an active component section, a
    /// single-caller helper `[CommandList*]`, or a multi-caller shared helper `[CommandList*]`.
    pub(super) fn effective_component_ids(&self, sec: &IniCstSection) -> Vec<u32> {
        if let Some(cid) = self.effective_component_id(sec) {
            return vec![cid];
        }
        self.shared_helper_components
            .get(&sec.name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}

pub(super) fn analyze_mod_document_with_context(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    assets: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> ModAnalysis {
    analyze_mod_document_in_prefix(ini, config, None, mod_dir, current_ini_path, assets, symbol_graph)
}

pub(super) fn analyze_mod_document_in_prefix(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    host_prefix: Option<&str>,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    assets: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> ModAnalysis {
    let doc_component_prefixes: HashSet<String> = ini
        .sections
        .iter()
        .filter_map(|s| s.component_prefix().map(|p| p.to_ascii_lowercase()))
        .collect();
    let (all_components, drawn_components) = collect_host_components_for_config_in_prefix(ini, config, host_prefix);
    // When at least one component renders geometry, skip empty (draw-skipped) components
    // while preserving draw-less companion INIs where no component owns `drawindexed`.
    let active_components = if !drawn_components.is_empty() {
        drawn_components
    } else {
        all_components.clone()
    };
    let allow_early_bone_cb = ini_uses_early_bone_cb_components(ini, config);
    let owned_component_sections: HashSet<String> = ini
        .sections
        .iter()
        .filter(|sec| {
            sec.component_id().is_some()
                && match (host_prefix, sec.component_prefix()) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    _ => false,
                }
                && component_section_belongs_to_config_with_early(sec, config, allow_early_bone_cb)
        })
        .map(|sec| sec.name.to_ascii_lowercase())
        .collect();
    let (owned_helper_components, shared_helper_components) =
        collect_owned_helper_components(ini, &owned_component_sections, &active_components);
    let resources = ResourceInventory::inspect_with_package(ini, mod_dir, assets, symbol_graph, current_ini_path, true);
    let has_companion_texture_ini = symbol_graph
        .map(|g| g.has_companion_texture_ini(current_ini_path))
        .unwrap_or_else(|| detect_companion_texture_ini(mod_dir, current_ini_path));
    let existing_sections = ini
        .sections
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s.name.clone()))
        .collect();
    let existing_filter_bound_resources =
        collect_component_filter_bound_resources(ini, &owned_component_sections, &owned_helper_components);
    let existing_component_filters =
        collect_existing_component_filters(ini, &owned_component_sections, &owned_helper_components);

    let mut texture_slots_by_hash: HashMap<String, HashMap<u32, Vec<u32>>> = HashMap::new();
    for (canon, node) in &config.textures {
        if let Some(meta) = &node.meta {
            let mut per_comp = HashMap::new();
            for cid in meta.component_ids() {
                if let Some(slots) = meta.slots_for_component(cid) {
                    per_comp.insert(cid, slots);
                }
            }
            texture_slots_by_hash.insert(canon.to_ascii_lowercase(), per_comp);
        }
    }

    ModAnalysis {
        host_prefix: host_prefix.map(str::to_string),
        doc_component_prefixes,
        all_components,
        active_components,
        owned_component_sections,
        owned_helper_components,
        shared_helper_components,
        resources,
        has_companion_texture_ini,
        existing_sections,
        existing_filter_bound_resources,
        existing_component_filters,
        texture_slots_by_hash,
    }
}

fn is_standard_shared_command_list(name_low: &str) -> bool {
    let is_prefixed_lifecycle = name_low.starts_with("commandlist_")
        && (name_low.ends_with("_triggerresourceoverrides")
            || name_low.ends_with("_overridesharedresources")
            || name_low.ends_with("_cleanupsharedresources")
            || name_low.ends_with("_mergeskeleton"));
    matches!(
        name_low,
        "commandlistmergeskeleton"
            | "commandlisttriggerresourceoverrides"
            | "commandlistoverridesharedresources"
            | "commandlistcleanupsharedresources"
            | "commandlistbackuptexture"
            | "commandlistrestoretexture"
            | "snapshotinitialtextures"
            | "restoreinitialtextures"
    ) || is_prefixed_lifecycle
}

fn is_custom_shader_or_pipeline_helper(sec: &IniCstSection) -> bool {
    for line in &sec.lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        let key_low = k.trim().to_ascii_lowercase();
        if key_low == "run" && v.trim().to_ascii_lowercase().starts_with("customshader") {
            return true;
        }
        if matches!(
            key_low.as_str(),
            "ps" | "vs" | "gs" | "hs" | "ds" | "cs" | "ib" | "vb0" | "vb1" | "vb2" | "vb3" | "vb4" | "vb5" | "vb6"
        ) || key_low.starts_with("ps-cb")
            || key_low.starts_with("vs-cb")
            || key_low.starts_with("cs-cb")
            || key_low.starts_with("cs-u")
        {
            return true;
        }
    }
    false
}

fn collect_owned_helper_components(
    ini: &IniCstDocument,
    owned_component_sections: &HashSet<String>,
    active_components: &[u32],
) -> (HashMap<String, u32>, HashMap<String, Vec<u32>>) {
    let existing_sections: HashSet<String> = ini
        .sections
        .iter()
        .map(|s| s.name.trim().to_ascii_lowercase())
        .collect();
    let excluded_helpers: HashSet<String> = ini
        .sections
        .iter()
        .filter(|s| s.component_id().is_none() && is_custom_shader_or_pipeline_helper(s))
        .map(|s| s.name.trim().to_ascii_lowercase())
        .collect();

    let mut run_edges: HashMap<String, Vec<String>> = HashMap::new();
    for sec in &ini.sections {
        let src_low = sec.name.trim().to_ascii_lowercase();
        if excluded_helpers.contains(&src_low) {
            continue;
        }
        let targets = run_edges.entry(src_low).or_default();
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !k.trim().eq_ignore_ascii_case("run") {
                continue;
            }
            let target_low = v.trim().to_ascii_lowercase();
            if target_low.starts_with("commandlist")
                && !target_low.contains('\\')
                && !is_standard_shared_command_list(&target_low)
                && !excluded_helpers.contains(&target_low)
                && existing_sections.contains(&target_low)
            {
                targets.push(target_low);
            }
        }
    }

    let mut callers_by_helper: HashMap<String, HashSet<u32>> = HashMap::new();
    for sec in &ini.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        let sec_low = sec.name.trim().to_ascii_lowercase();
        if !active_components.contains(&cid) || !owned_component_sections.contains(&sec_low) {
            continue;
        }
        let mut visited = HashSet::new();
        let mut queue = std::collections::VecDeque::new();
        if let Some(children) = run_edges.get(&sec_low) {
            for child in children {
                if visited.insert(child.clone()) {
                    queue.push_back(child.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            callers_by_helper.entry(cur.clone()).or_default().insert(cid);
            if let Some(children) = run_edges.get(&cur) {
                for next in children {
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }

    let mut single = HashMap::new();
    let mut shared = HashMap::new();
    for (helper_low, callers) in callers_by_helper {
        if callers.len() == 1 {
            if let Some(cid) = callers.into_iter().next() {
                single.insert(helper_low, cid);
            }
        } else if callers.len() > 1 {
            let mut cids: Vec<u32> = callers.into_iter().collect();
            cids.sort_unstable();
            shared.insert(helper_low, cids);
        }
    }
    (single, shared)
}

fn collect_component_filter_bound_resources(
    ini: &IniCstDocument,
    owned_component_sections: &HashSet<String>,
    owned_helper_components: &HashMap<String, u32>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    for sec in &ini.sections {
        let sec_low = sec.name.to_ascii_lowercase();
        let is_owned = (sec.component_id().is_some() && owned_component_sections.contains(&sec_low))
            || owned_helper_components.contains_key(&sec_low);
        if !is_owned {
            continue;
        }
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !k.trim().to_ascii_lowercase().starts_with("ps-t[") {
                continue;
            }
            let clean = v.trim().replace('"', "");
            let res_name = clean.strip_prefix("ref ").unwrap_or(&clean).trim();
            if let Some(first_tok) = res_name.split_whitespace().next() {
                let low = first_tok.to_ascii_lowercase();
                if !low.is_empty() && low != "null" && low != "none" {
                    out.insert(low);
                }
            }
        }
    }
    out
}

fn collect_existing_component_filters(
    ini: &IniCstDocument,
    owned_component_sections: &HashSet<String>,
    owned_helper_components: &HashMap<String, u32>,
) -> HashSet<(u32, String, String)> {
    let mut filter_specs: HashMap<String, (String, String)> = HashMap::new();
    for sec in ini.iter_filters() {
        if let (Some(fmt), Some(dh)) = (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) {
            filter_specs.insert(
                sec.name.trim().to_ascii_lowercase(),
                (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()),
            );
        }
    }

    let mut out = HashSet::new();
    for sec in &ini.sections {
        let sec_low = sec.name.to_ascii_lowercase();
        let Some(cid) = sec
            .component_id()
            .filter(|_| owned_component_sections.contains(&sec_low))
            .or_else(|| owned_helper_components.get(&sec_low).copied())
        else {
            continue;
        };
        for line in &sec.lines {
            let (Some(k), _, _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                if let Some((fmt_upper, dh_low)) = filter_specs.get(filter_name.trim()) {
                    out.insert((cid, fmt_upper.clone(), dh_low.clone()));
                }
            }
        }
    }
    out
}

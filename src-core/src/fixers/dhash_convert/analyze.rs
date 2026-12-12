use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::{
    config::CharacterConfig,
    domain::{
        asset_inventory::{ResourceInventory, collect_host_components, detect_companion_texture_ini},
        asset_store::AssetStore,
        cst::IniCstDocument,
        symbol_graph::SymbolGraph,
    },
    infra::ini_syntax::parse_line_ref,
};

pub(super) struct ModAnalysis {
    pub(super) all_components: Vec<u32>,
    pub(super) active_components: Vec<u32>,
    pub(super) resources: ResourceInventory,
    pub(super) has_companion_texture_ini: bool,
    pub(super) existing_sections: HashMap<String, String>,
    pub(super) existing_filter_bound_resources: HashSet<String>,
    pub(super) existing_component_filters: HashSet<(u32, String, String)>,
    pub(super) texture_slots_by_hash: HashMap<String, HashMap<u32, Vec<u32>>>,
}

pub(super) fn analyze_mod_document_with_context(
    ini: &IniCstDocument,
    config: &CharacterConfig,
    mod_dir: Option<&Path>,
    current_ini_path: Option<&Path>,
    assets: Option<&AssetStore>,
    symbol_graph: Option<&SymbolGraph>,
) -> ModAnalysis {
    let (all_components, drawn_components) = collect_host_components(ini);
    // When at least one component renders geometry, skip empty (draw-skipped) components
    // while preserving draw-less companion INIs where no component owns `drawindexed`.
    let active_components = if !drawn_components.is_empty() {
        drawn_components
    } else {
        all_components.clone()
    };
    let resources = ResourceInventory::inspect_with_package(ini, mod_dir, assets, symbol_graph, current_ini_path, true);
    let has_companion_texture_ini = symbol_graph
        .map(|g| g.has_companion_texture_ini(current_ini_path))
        .unwrap_or_else(|| detect_companion_texture_ini(mod_dir, current_ini_path));
    let existing_sections = ini
        .sections
        .iter()
        .map(|s| (s.name.to_ascii_lowercase(), s.name.clone()))
        .collect();
    let existing_filter_bound_resources = collect_component_filter_bound_resources(ini);
    let existing_component_filters = collect_existing_component_filters(ini);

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
        all_components,
        active_components,
        resources,
        has_companion_texture_ini,
        existing_sections,
        existing_filter_bound_resources,
        existing_component_filters,
        texture_slots_by_hash,
    }
}

fn collect_component_filter_bound_resources(ini: &IniCstDocument) -> HashSet<String> {
    let mut out = HashSet::new();
    for sec in &ini.sections {
        if sec.component_id().is_none() {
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

fn collect_existing_component_filters(ini: &IniCstDocument) -> HashSet<(u32, String, String)> {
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
        let Some(cid) = sec.component_id() else {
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

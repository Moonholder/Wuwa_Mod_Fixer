// src-core/src/domain/texture_binding/query.rs

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

use crate::{
    domain::{
        asset_inventory::{ResourceInventory, normalize_resource_ref},
        control_flow::ControlFlowBlock,
        cst::{IniCstDocument, IniCstSection},
        sections::{expand_dh_specs, extract_filter_binding_ast, find_matching_filter_names},
        symbol_graph::SymbolGraph,
    },
    infra::{fs as fs_utils, ini_syntax::parse_line_ref},
};

use super::{rabbitfx_channel_for_role, target::TextureTarget};

/// Read-only query facade across Pattern A overrides, Pattern B slots, dHash Filters, and RabbitFX.
pub struct TextureBindingQuery<'a> {
    pub ini: &'a IniCstDocument,
    pub symbol_graph: Option<&'a SymbolGraph>,
    pub current_file: Option<&'a Path>,
}

impl<'a> TextureBindingQuery<'a> {
    pub fn new(ini: &'a IniCstDocument) -> Self {
        Self {
            ini,
            symbol_graph: None,
            current_file: None,
        }
    }

    pub fn with_symbol_graph(mut self, symbol_graph: Option<&'a SymbolGraph>, current_file: Option<&'a Path>) -> Self {
        self.symbol_graph = symbol_graph;
        self.current_file = current_file;
        self
    }

    pub fn matching_filter_names(&self, target: &TextureTarget) -> Vec<String> {
        find_matching_filter_names(self.ini, &target.dh_specs)
    }

    pub fn matching_legacy_override_indices(&self, target: &TextureTarget) -> Vec<usize> {
        self.ini
            .find_section_indices(|sec| sec.matches_any_texture_hash(&target.all_hashes))
    }

    pub fn section_has_filter_binding(sec: &IniCstSection, filter_names: &[String]) -> bool {
        filter_names.iter().any(|fname| {
            let key = format!("ps-t[{}]", fname);
            sec.lines
                .iter()
                .any(|l| parse_line_ref(l).0.is_some_and(|k| k.trim().eq_ignore_ascii_case(&key)))
        })
    }

    /// Returns true if any target component (or any component when `comp_id` is `None`) binds a matching filter.
    pub fn has_component_filter_binding(&self, target: &TextureTarget, comp_id: Option<u32>) -> bool {
        let filter_names = self.matching_filter_names(target);
        if filter_names.is_empty() {
            return false;
        }
        if let Some(cid) = comp_id {
            let comp_name = format!("TextureOverrideComponent{}", cid);
            return self
                .ini
                .get_section(&comp_name)
                .is_some_and(|sec| Self::section_has_filter_binding(sec, &filter_names));
        }
        self.ini
            .sections
            .iter()
            .any(|sec| sec.is_component_section() && Self::section_has_filter_binding(sec, &filter_names))
    }

    /// Extracts the resource-binding control-flow block (preserving toggle conditions) for `target`
    /// from either a legacy `[TextureOverride*]` section or a component's `ps-t[Filter*]` bindings.
    /// Returns `(control_flow_block, optional_legacy_section_name)`.
    pub fn extract_binding_ast(
        &self,
        target: &TextureTarget,
        preferred_comp_id: Option<u32>,
    ) -> Option<(ControlFlowBlock, Option<String>)> {
        if let Some(sec) = self
            .ini
            .iter_texture_overrides()
            .find(|sec| sec.matches_any_texture_hash(&target.all_hashes))
        {
            let mut cf = sec.to_control_flow();
            cf.retain_resource_bindings_only();
            return Some((cf, Some(sec.name.clone())));
        }

        let filter_names = self.matching_filter_names(target);
        if filter_names.is_empty() {
            return None;
        }
        if let Some(cid) = preferred_comp_id {
            let comp_name = format!("TextureOverrideComponent{}", cid);
            if let Some(cf) = self
                .ini
                .get_section(&comp_name)
                .and_then(|s| extract_filter_binding_ast(s, &filter_names))
            {
                return Some((cf, None));
            }
        }
        self.ini
            .sections
            .iter()
            .filter(|s| s.is_component_section())
            .find_map(|s| extract_filter_binding_ast(s, &filter_names))
            .map(|cf| (cf, None))
    }

    /// Collects lowercase `Resource*` section names bound to `target` across component sections
    /// (`this`, configured `ps-tN`, matching `ps-t[Filter*]`, and RabbitFX channels) as well as matching overrides.
    pub fn collect_bound_resource_names(
        &self,
        target: &TextureTarget,
        preferred_comp_id: Option<u32>,
        extra_override_matcher: Option<&dyn Fn(&IniCstSection) -> bool>,
    ) -> HashSet<String> {
        let mut resource_names = HashSet::new();
        let filter_keys: HashSet<String> = self
            .matching_filter_names(target)
            .into_iter()
            .map(|name| format!("ps-t[{}]", name.trim().to_ascii_lowercase()))
            .collect();
        let rabbitfx_key = target.role_type.as_deref().and_then(rabbitfx_channel_for_role);

        let comp_ids: Vec<u32> = if let Some(cid) = preferred_comp_id {
            vec![cid]
        } else {
            target.component_ids.clone()
        };

        for cid in comp_ids {
            let comp_name = format!("TextureOverrideComponent{}", cid);
            if self.ini.get_section(&comp_name).is_none() {
                continue;
            }
            let mut slot_keys: HashSet<String> = target
                .slots_by_component
                .get(&cid)
                .into_iter()
                .flatten()
                .map(|s| format!("ps-t{}", s))
                .collect();
            if slot_keys.is_empty() && target.role_type.as_deref() == Some("D") {
                slot_keys.insert("ps-t1".to_string());
            }

            let dh_specs: HashSet<(String, String)> = expand_dh_specs(&target.dh).into_iter().collect();
            let matches_cross_file_filter = |graph: &SymbolGraph, rf: usize, key_low: &str| -> bool {
                let Some(fname) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) else {
                    return false;
                };
                graph
                    .resolve_filter(rf, fname.trim())
                    .and_then(|(ff, fs)| graph.files.get(ff).and_then(|f| f.nodes.get(fs)))
                    .and_then(|n| n.filter_spec.as_ref())
                    .is_some_and(|spec| dh_specs.contains(spec))
            };

            let is_matching_comp_key = |key_low: &str| {
                key_low == "this"
                    || slot_keys.contains(key_low)
                    || filter_keys.contains(key_low)
                    || rabbitfx_key.is_some_and(|rk| key_low == rk)
            };

            self.collect_reachable_resources(
                &comp_name,
                is_matching_comp_key,
                Some(&matches_cross_file_filter),
                &mut resource_names,
            );
        }

        for sec in self.ini.iter_texture_overrides() {
            if sec.component_id().is_some() {
                continue;
            }
            let matches_hash = sec.matches_any_texture_hash(&target.all_hashes);
            let matches_extra = extra_override_matcher.is_some_and(|pred| pred(sec));
            if !matches_hash && !matches_extra {
                continue;
            }
            let is_matching_ovr_key = |key_low: &str| {
                key_low == "this"
                    || key_low == "ps-t1"
                    || key_low.starts_with("resource")
                    || rabbitfx_key.is_some_and(|rk| key_low == rk)
            };

            self.collect_reachable_resources(&sec.name, is_matching_ovr_key, None, &mut resource_names);
        }

        resource_names
    }

    fn collect_reachable_resources<F>(
        &self,
        root_section: &str,
        is_matching_key: F,
        cross_file_filter_matcher: Option<&dyn Fn(&SymbolGraph, usize, &str) -> bool>,
        out: &mut HashSet<String>,
    ) where
        F: Fn(&str) -> bool,
    {
        let push_matching_value = |key_low: &str, val: &str, dst: &mut HashSet<String>, extra_match: bool| {
            if extra_match || is_matching_key(key_low) {
                if let Some((_, res_name)) = normalize_resource_ref(val) {
                    let res_low = res_name.replace('/', "\\").to_ascii_lowercase();
                    if res_low.starts_with("resource") || res_low.contains("\\resource") {
                        dst.insert(res_low);
                    }
                }
            }
        };

        let mut visited_local = HashSet::new();
        for sec_name in SymbolGraph::reachable_local_section_names(self.ini, root_section) {
            visited_local.insert(sec_name.to_ascii_lowercase());
            let Some(sub_sec) = self.ini.get_section(&sec_name) else {
                continue;
            };
            for line in &sub_sec.lines {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                push_matching_value(&k.trim().to_ascii_lowercase(), v, out, false);
            }
        }

        if let (Some(graph), Some(cur_file)) = (self.symbol_graph, self.current_file) {
            if let Some(f_idx) = graph.file_index(cur_file) {
                if let Some(&start_s_idx) = graph.files[f_idx].node_by_lower.get(&root_section.to_ascii_lowercase()) {
                    for (rf, rs) in graph.reachable_sections(f_idx, start_s_idx) {
                        if rf == f_idx && visited_local.contains(&graph.files[rf].nodes[rs].name_lower) {
                            continue;
                        }
                        for (key_low, val) in &graph.files[rf].nodes[rs].bindings {
                            let extra = cross_file_filter_matcher.is_some_and(|m| m(graph, rf, key_low));
                            if !(extra || is_matching_key(key_low)) {
                                continue;
                            }
                            if let Some((_, res_name)) = normalize_resource_ref(val) {
                                let mut res_low = res_name.replace('/', "\\").to_ascii_lowercase();
                                if res_low.starts_with("resource") || res_low.contains("\\resource") {
                                    if rf != f_idx && !res_low.contains('\\') {
                                        if let Some(ref ns) = graph.files[rf].namespace {
                                            if graph.files[rf].node_by_lower.contains_key(&res_low) {
                                                let rest = res_low.strip_prefix("resource").unwrap_or(&res_low);
                                                res_low = format!("resource\\{}\\{}", ns, rest);
                                            }
                                        }
                                    }
                                    out.insert(res_low);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Maps lowercase resource section names to unique `filename` entries in document section order,
    /// falling back to `symbol_graph` for cross-file namespaced `[Resource*]` definitions.
    pub fn resolve_resource_filenames(&self, resource_names: &HashSet<String>) -> Vec<String> {
        let mut files = Vec::new();
        let mut resolved_names = HashSet::new();
        for sec in &self.ini.sections {
            let low = sec.name.to_ascii_lowercase();
            if resource_names.contains(&low) {
                resolved_names.insert(low);
                if let Some(fname) = sec.get_unquoted_value("filename") {
                    if !files.contains(&fname) {
                        files.push(fname);
                    }
                }
            }
        }
        if let Some(graph) = self.symbol_graph {
            let mut unresolved: Vec<&String> = resource_names
                .iter()
                .filter(|name| !resolved_names.contains(name.as_str()))
                .collect();
            unresolved.sort();
            for res_name in unresolved {
                if let Some(fname) = graph.resolve_resource_filename(self.current_file, res_name) {
                    if !files.contains(&fname) {
                        files.push(fname);
                    }
                }
            }
        }
        files
    }

    /// Maps lowercase resource section names to unique resolved disk paths, resolving local resources
    /// against `local_base_dir` and cross-file resources against their declaring INI's directory.
    pub fn resolve_resource_paths(&self, resource_names: &HashSet<String>, local_base_dir: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let mut resolved_names = HashSet::new();
        for sec in &self.ini.sections {
            let low = sec.name.to_ascii_lowercase();
            if resource_names.contains(&low) {
                resolved_names.insert(low);
                if let Some(fname) = sec.get_unquoted_value("filename") {
                    if let Some(full) = fs_utils::resolve_relative_path(local_base_dir, &fname) {
                        if !paths.contains(&full) {
                            paths.push(full);
                        }
                    }
                }
            }
        }
        if let Some(graph) = self.symbol_graph {
            let mut unresolved: Vec<&String> = resource_names
                .iter()
                .filter(|name| !resolved_names.contains(name.as_str()))
                .collect();
            unresolved.sort();
            for res_name in unresolved {
                if let Some(info) = graph.resolve_resource_info(self.current_file, res_name) {
                    if let Some(full) = info.resolved_disk_path() {
                        if !paths.contains(&full) {
                            paths.push(full);
                        }
                    }
                }
            }
        }
        paths
    }

    /// Returns true if `target` already has a non-null legacy override or matching dHash filter
    /// binding anywhere in the current INI or sibling INIs of the same [`SymbolGraph`] package.
    pub fn has_any_override_or_filter_in_package(&self, target: &TextureTarget) -> bool {
        if !self.matching_legacy_override_indices(target).is_empty() || self.has_component_filter_binding(target, None)
        {
            return true;
        }
        let Some(graph) = self.symbol_graph else {
            return false;
        };
        if graph.has_package_override_for_hashes(&target.all_hashes, self.current_file) {
            return true;
        }
        let dh_specs = expand_dh_specs(&target.dh);
        graph.has_package_filter_for_specs(&dh_specs, self.current_file)
    }

    /// Returns true if any matching legacy override (`this = ...`) or component filter binding
    /// (`ps-t[Filter*] = ...`) has missing/null/empty resource references according to `inventory`.
    pub fn needs_invalid_reference_repair(&self, target: &TextureTarget, inventory: &ResourceInventory) -> bool {
        let legacy_indices = self.matching_legacy_override_indices(target);
        for &sec_idx in &legacy_indices {
            let all_this = self.ini.sections[sec_idx].get_all_values("this");
            if all_this.is_empty() || all_this.iter().any(|v| !inventory.is_resource_ref_valid(v)) {
                return true;
            }
        }

        let filter_names = self.matching_filter_names(target);
        if filter_names.is_empty() {
            return false;
        }
        self.ini.sections.iter().any(|sec| {
            sec.is_component_section()
                && filter_names.iter().any(|fname| {
                    sec.get_all_values(&format!("ps-t[{}]", fname))
                        .iter()
                        .any(|v| !inventory.is_resource_ref_valid(v))
                })
        })
    }
}

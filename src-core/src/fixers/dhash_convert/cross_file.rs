// src-core/src/fixers/dhash_convert/cross_file.rs

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use log::warn;

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, expand_dxgi_format_code},
    domain::{
        asset_inventory::{
            ResourceInventory, collect_host_components, collect_host_components_for_config, normalize_resource_ref,
        },
        control_flow::ControlFlowBlock,
        cst::IniCstDocument,
        dhash_lifecycle::{OverridePlan, classify_override_section, transform_this_for_filter},
        filter_registry::FilterRegistry,
        package_workspace::PackageWorkspace,
        scope_tree::{ScopeTree, apply_section_patch},
    },
    infra::{
        fs as fs_utils,
        ini_syntax::parse_line_ref,
        path::{canonical_match_key, relative_forward_path},
    },
};

use super::{
    analyze::analyze_mod_document_with_context,
    collect_pending_slots_for_path,
    pattern_a::{collect_override_owned_dhashes, select_target_entries},
    pattern_b::{
        collect_existing_filter_bindings, has_same_branch_emitted_filter, is_resource_compatible_with_r8,
        parse_convertible_slot_line, select_form_b_candidates, select_form_b_entry_matches,
    },
};

fn extract_raw_namespace(doc: &IniCstDocument) -> Option<String> {
    for line in &doc.pre_lines {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if k.eq_ignore_ascii_case("namespace") {
            let ns = v.trim().trim_matches('"').replace('/', "\\");
            if !ns.is_empty() {
                return Some(ns);
            }
        }
    }
    None
}

fn collect_constants_vars(doc: &IniCstDocument) -> HashSet<String> {
    let mut vars = HashSet::new();
    let Some(consts) = doc.get_section("Constants") else {
        return vars;
    };
    for line in &consts.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut lhs = parse_line_ref(code).0.map(str::trim).unwrap_or(code);
        loop {
            let mut stripped_any = false;
            for prefix in ["global", "persist"] {
                if let Some(after) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(lhs, prefix) {
                    if after.starts_with(char::is_whitespace) {
                        lhs = after.trim_start();
                        stripped_any = true;
                        break;
                    }
                }
            }
            if !stripped_any {
                break;
            }
        }
        if lhs.starts_with('$') {
            if let Some(tok) = lhs.split_whitespace().next() {
                vars.insert(tok.to_ascii_lowercase());
            }
        }
    }
    vars
}

fn qualify_namespaced_resource_name(ns: &str, local_res: &str) -> String {
    let stripped = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(local_res, "Resource")
        .filter(|rest| !rest.is_empty())
        .unwrap_or(local_res);
    let clean_rest = stripped.trim_start_matches(['\\', '/']);
    format!("Resource\\{}\\{}", ns, clean_rest)
}

fn ensure_mirrored_resource_in_host(
    host_doc: &mut IniCstDocument,
    host_dir: &Path,
    comp_doc: &IniCstDocument,
    comp_dir: &Path,
    local_res_name: &str,
) -> Option<String> {
    let comp_sec = comp_doc.get_section(local_res_name)?;
    let comp_fname = comp_sec.get_unquoted_value("filename")?;
    let comp_disk = fs_utils::resolve_relative_path(comp_dir, &comp_fname);
    let rebased = comp_disk
        .as_deref()
        .map(|disk| relative_forward_path(host_dir, disk))
        .unwrap_or_else(|| comp_fname.replace('\\', "/"));

    let mut candidate_name = comp_sec.name.clone();
    let mut suffix_idx = 0usize;
    loop {
        if let Some(existing) = host_doc.get_section(&candidate_name) {
            let existing_fname = existing.get_unquoted_value("filename");
            let same_target = match (&comp_disk, existing_fname.as_deref()) {
                (Some(cd), Some(ef)) => fs_utils::resolve_relative_path(host_dir, ef)
                    .is_some_and(|ed| canonical_match_key(&ed) == canonical_match_key(cd)),
                (None, Some(ef)) => ef.replace('\\', "/").eq_ignore_ascii_case(&rebased),
                _ => false,
            };
            if same_target {
                return Some(existing.name.clone());
            }
            suffix_idx += 1;
            let stem = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(local_res_name, "Resource")
                .filter(|rest| !rest.is_empty())
                .unwrap_or(local_res_name);
            candidate_name = if suffix_idx == 1 {
                format!("ResourceCompanion_{}", stem)
            } else {
                format!("ResourceCompanion_{}_{}", stem, suffix_idx)
            };
        } else {
            let mut new_sec = comp_sec.clone();
            new_sec.name = candidate_name.clone();
            new_sec.as_resource_view_mut().set_filename(&rebased);
            host_doc.sections.push(new_sec);
            return Some(candidate_name);
        }
    }
}

fn collect_component_filter_keys_in_doc(doc: &IniCstDocument) -> HashSet<(u32, String, String)> {
    let mut filter_specs: HashMap<String, (String, String)> = HashMap::new();
    for sec in doc.iter_filters() {
        if let (Some(fmt), Some(dh)) = (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) {
            filter_specs.insert(
                sec.name.trim().to_ascii_lowercase(),
                (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()),
            );
        }
    }
    let mut out = HashSet::new();
    for sec in &doc.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        for line in &sec.lines {
            let (Some(k), _, _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            if let Some(fname) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                if let Some((fmt_upper, dh_low)) = filter_specs.get(fname.trim()) {
                    out.insert((cid, fmt_upper.clone(), dh_low.clone()));
                }
            }
        }
    }
    out
}

/// Hoists convertible Pattern A texture overrides from component-less companion INIs into
/// matching active host components in sibling INIs of the same [`PackageWorkspace`].
pub(crate) fn hoist_companion_overrides_in_package(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    struct HostDocMeta {
        doc_idx: usize,
        all_cids: Vec<u32>,
        active_cids: Vec<u32>,
    }

    struct CompanionSnapshot {
        doc_idx: usize,
        ini: IniCstDocument,
        comp_dir: std::path::PathBuf,
        comp_ns: Option<String>,
        comp_consts: HashSet<String>,
        inv: ResourceInventory,
    }

    let mut hosts_by_char: BTreeMap<String, Vec<HostDocMeta>> = BTreeMap::new();
    let mut companion_indices: Vec<usize> = Vec::new();

    for (doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        if collect_host_components(&doc.ini).0.is_empty() {
            companion_indices.push(doc_idx);
            continue;
        }
        for char_name in &doc_chars[doc_idx] {
            let Some(config) = configs.get(char_name) else {
                continue;
            };
            let (all_cids, drawn_cids) = collect_host_components_for_config(&doc.ini, config);
            if all_cids.is_empty() {
                continue;
            }
            let active_cids = if !drawn_cids.is_empty() {
                drawn_cids
            } else {
                all_cids.clone()
            };
            hosts_by_char.entry(char_name.clone()).or_default().push(HostDocMeta {
                doc_idx,
                all_cids,
                active_cids,
            });
        }
    }

    if hosts_by_char.is_empty() || companion_indices.is_empty() {
        return false;
    }

    // Snapshot companion INIs before iterating hosts so sibling characters sharing a companion INI
    // all observe the complete override set without nondeterministic cross-character starvation.
    let mut comp_snapshots: Vec<CompanionSnapshot> = Vec::with_capacity(companion_indices.len());
    for comp_idx in companion_indices {
        let comp_path = workspace.docs[comp_idx].path.clone();
        let comp_dir = workspace.docs[comp_idx].mod_dir.clone();
        let ini = workspace.docs[comp_idx].ini.clone();
        let comp_ns = extract_raw_namespace(&ini);
        let comp_consts = collect_constants_vars(&ini);
        let inv = ResourceInventory::inspect_with_package(
            &ini,
            Some(&comp_dir),
            Some(&workspace.assets),
            Some(&workspace.graph),
            Some(&comp_path),
            true,
        );
        comp_snapshots.push(CompanionSnapshot {
            doc_idx: comp_idx,
            ini,
            comp_dir,
            comp_ns,
            comp_consts,
            inv,
        });
    }

    let mut any_modified = false;
    let mut dirty_docs: BTreeSet<usize> = BTreeSet::new();
    let mut comp_residuals: BTreeMap<usize, HashMap<String, ControlFlowBlock>> = BTreeMap::new();
    let mut comp_removals: BTreeMap<usize, HashSet<String>> = BTreeMap::new();

    for (char_name, host_metas) in &hosts_by_char {
        let Some(config) = configs.get(char_name) else {
            continue;
        };
        let Some(index) = workspace
            .dhash_indices
            .get(char_name)
            .map(Arc::clone)
            .or_else(|| Some(Arc::new(CharacterDHashIndex::build(config, &workspace.shared_textures))))
        else {
            continue;
        };
        if !index.has_character_dhashes() {
            continue;
        }

        let mut union_all_cids: Vec<u32> = Vec::new();
        let mut union_active_cids: Vec<u32> = Vec::new();
        for hm in host_metas {
            for &cid in &hm.all_cids {
                if !union_all_cids.contains(&cid) {
                    union_all_cids.push(cid);
                }
            }
            for &cid in &hm.active_cids {
                if !union_active_cids.contains(&cid) {
                    union_active_cids.push(cid);
                }
            }
        }
        if union_active_cids.is_empty() {
            continue;
        }

        for snap in &comp_snapshots {
            let comp_idx = snap.doc_idx;
            if !doc_chars[comp_idx].iter().any(|c| c == char_name) {
                continue;
            }

            let comp_ini_snapshot = &snap.ini;
            let comp_dir = &snap.comp_dir;
            let comp_ns = &snap.comp_ns;
            let comp_consts = &snap.comp_consts;
            let comp_inv = &snap.inv;
            let override_owned_dhashes = collect_override_owned_dhashes(comp_ini_snapshot, &index);

            struct StagedCompanionOverride<'a> {
                sec_idx: usize,
                sec_low: String,
                is_lod_override: bool,
                match_priority: i32,
                target: &'a crate::config::ResolvedDHashTarget,
                host_cids: Vec<u32>,
                guarded_cf: ControlFlowBlock,
                residual_cf: ControlFlowBlock,
                resources: Vec<String>,
                removed_obj_detected: bool,
                removed_active: bool,
                entries: Vec<&'a DHashEntry>,
            }

            let mut staged_overrides: Vec<StagedCompanionOverride<'_>> = Vec::new();
            for (sec_idx, sec) in comp_ini_snapshot.iter_texture_overrides().enumerate() {
                let sec_low = sec.name.to_ascii_lowercase();
                let OverridePlan::ConvertPatternA {
                    target,
                    host_cids,
                    binding_cf,
                    residual_cf,
                    resources,
                    removed_obj_detected,
                    removed_active,
                    ..
                } = classify_override_section(
                    sec,
                    config,
                    &index,
                    &union_all_cids,
                    &union_active_cids,
                    &comp_inv.missing_resources,
                    &comp_inv.missing_file_resources,
                    &comp_inv.empty_stub_resources,
                )
                else {
                    continue;
                };

                // Safety guard: never hoist overrides referencing un-namespaced variables unless declared
                // inside a namespaced companion's `[Constants]` where we can qualify them deterministically.
                let mut guarded_cf = binding_cf.clone();
                let vars = guarded_cf.collect_referenced_variables();
                let mut can_hoist_vars = true;
                for var_low in &vars {
                    if var_low == "$object_detected" || var_low == "$active" || var_low.starts_with("$\\") {
                        continue;
                    }
                    if comp_ns.is_none() || !comp_consts.contains(var_low) {
                        can_hoist_vars = false;
                        break;
                    }
                }
                if !can_hoist_vars {
                    continue;
                }
                if let Some(ns) = comp_ns {
                    guarded_cf.qualify_unscoped_variables(ns, comp_consts);
                }

                let entries = select_target_entries(target, &sec_low, &override_owned_dhashes);
                if entries.is_empty() {
                    continue;
                }

                let is_lod_override = sec.get_value_ref("hash").is_some_and(|h| {
                    let hl = h.trim().to_ascii_lowercase();
                    hl != target.canonical_hash
                        && !target.state_variant_hashes.iter().any(|sh| sh == &hl)
                        && !config
                            .textures
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(&target.canonical_hash))
                            .is_some_and(|(_, node)| node.replace.iter().any(|r| r.trim().eq_ignore_ascii_case(&hl)))
                });

                let match_priority = sec.match_priority();
                staged_overrides.push(StagedCompanionOverride {
                    sec_idx,
                    sec_low,
                    is_lod_override,
                    match_priority,
                    target,
                    host_cids,
                    guarded_cf,
                    residual_cf,
                    resources,
                    removed_obj_detected,
                    removed_active,
                    entries,
                });
            }

            // Emit canonical overrides before LOD overrides, honoring higher priority and later section order.
            staged_overrides.sort_by_key(|o| (o.is_lod_override, Reverse(o.match_priority), Reverse(o.sec_idx)));

            for ov in staged_overrides {
                let mut hoisted_anywhere = false;

                for hm in host_metas {
                    let target_cids: Vec<u32> = ov
                        .host_cids
                        .iter()
                        .copied()
                        .filter(|cid| hm.active_cids.contains(cid))
                        .collect();
                    if target_cids.is_empty() {
                        continue;
                    }

                    let host_dir = workspace.docs[hm.doc_idx].mod_dir.clone();
                    let host_doc = &mut workspace.docs[hm.doc_idx].ini;
                    let existing_filters = collect_component_filter_keys_in_doc(host_doc);
                    let any_eligible = ov.entries.iter().any(|entry| {
                        let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                        let dh_low = entry.dhash.trim().to_ascii_lowercase();
                        target_cids
                            .iter()
                            .any(|&cid| !existing_filters.contains(&(cid, fmt_upper.clone(), dh_low.clone())))
                    });
                    if !any_eligible {
                        hoisted_anywhere = true;
                        continue;
                    }

                    let mut res_remap: HashMap<String, String> = HashMap::new();
                    let mut all_res_ready = true;
                    for raw_res in &ov.resources {
                        let res_low = raw_res.replace('/', "\\").to_ascii_lowercase();
                        if comp_inv.empty_stub_resources.contains(&res_low) {
                            continue;
                        }
                        if raw_res.contains('\\') || raw_res.contains('/') {
                            res_remap.insert(res_low, raw_res.clone());
                            continue;
                        }
                        if comp_ini_snapshot.get_section(raw_res).is_some() {
                            if let Some(ns) = comp_ns {
                                res_remap.insert(res_low, qualify_namespaced_resource_name(ns, raw_res));
                            } else if let Some(mirrored) = ensure_mirrored_resource_in_host(
                                host_doc,
                                &host_dir,
                                comp_ini_snapshot,
                                comp_dir,
                                raw_res,
                            ) {
                                res_remap.insert(res_low, mirrored);
                            } else {
                                all_res_ready = false;
                                break;
                            }
                        } else if host_doc.get_section(raw_res).is_some() {
                            res_remap.insert(res_low, raw_res.clone());
                        } else {
                            all_res_ready = false;
                            break;
                        }
                    }
                    if !all_res_ready {
                        continue;
                    }

                    let mut host_cf = ov.guarded_cf.clone();
                    host_cf.transform_resource_bindings(|key, val| {
                        if !key.eq_ignore_ascii_case("this") {
                            return None;
                        }
                        let (_, raw_ref) = normalize_resource_ref(val)?;
                        let mapped = res_remap.get(&raw_ref.replace('/', "\\").to_ascii_lowercase())?;
                        Some(mapped.clone())
                    });

                    let mut filter_reg = FilterRegistry::from_document(host_doc);
                    let mut anchor_res = ov
                        .resources
                        .iter()
                        .find_map(|r| res_remap.get(&r.replace('/', "\\").to_ascii_lowercase()).cloned());
                    if anchor_res
                        .as_deref()
                        .is_some_and(|name| host_doc.get_section(name).is_none())
                    {
                        anchor_res = None;
                    }
                    let mut host_modified = false;

                    for entry in &ov.entries {
                        let fmt_upper = expand_dxgi_format_code(&entry.format).trim().to_ascii_uppercase();
                        let dh_low = entry.dhash.trim().to_ascii_lowercase();
                        let eligible_cids: Vec<u32> = target_cids
                            .iter()
                            .copied()
                            .filter(|&cid| !existing_filters.contains(&(cid, fmt_upper.clone(), dh_low.clone())))
                            .collect();
                        if eligible_cids.is_empty() {
                            continue;
                        }

                        let semantic_name = FilterRegistry::semantic_target_name(ov.target, &dh_low);
                        let filter_name = filter_reg.ensure_filter_with_hint(
                            entry,
                            anchor_res.as_deref(),
                            anchor_res
                                .as_deref()
                                .or_else(|| ov.resources.first().map(String::as_str)),
                            Some(&semantic_name),
                        );

                        let mut block = host_cf.clone();
                        transform_this_for_filter(&mut block, &filter_name);
                        let allow_early_bone_cb =
                            crate::domain::asset_inventory::ini_uses_early_bone_cb_components(host_doc, config);
                        for &cid in &eligible_cids {
                            host_doc.for_each_component_in_prefix_mut(None, cid, |mut comp_view| {
                                if !crate::domain::asset_inventory::component_section_belongs_to_config_with_early(
                                    comp_view.section,
                                    config,
                                    allow_early_bone_cb,
                                ) {
                                    return;
                                }
                                if !comp_view.has_filter_binding(&filter_name)
                                    && comp_view.inject_dhash_blocks(std::slice::from_ref(&block))
                                {
                                    host_modified = true;
                                }
                                if ov.removed_obj_detected && comp_view.ensure_object_detected_flag() {
                                    host_modified = true;
                                }
                                if ov.removed_active && comp_view.ensure_active_flag() {
                                    host_modified = true;
                                }
                            });
                        }
                    }

                    if filter_reg.flush_into(host_doc) {
                        host_modified = true;
                    }

                    if host_modified {
                        workspace.docs[hm.doc_idx].mark_ini_modified();
                        workspace.docs[hm.doc_idx].record_applied_fixer("DHashConvertFixer");
                        dirty_docs.insert(hm.doc_idx);
                        any_modified = true;
                        hoisted_anywhere = true;
                    } else {
                        // Even when host already holds equivalent bindings, the companion override is superseded.
                        hoisted_anywhere = true;
                    }
                }

                if hoisted_anywhere {
                    if ov.residual_cf.has_non_metadata_statements() {
                        comp_residuals
                            .entry(comp_idx)
                            .or_default()
                            .insert(ov.sec_low, ov.residual_cf);
                    } else {
                        comp_removals.entry(comp_idx).or_default().insert(ov.sec_low);
                    }
                }
            }
        }
    }

    for snap in comp_snapshots {
        let comp_idx = snap.doc_idx;
        let residuals = comp_residuals.remove(&comp_idx).unwrap_or_default();
        let removals = comp_removals.remove(&comp_idx).unwrap_or_default();
        if !residuals.is_empty() || !removals.is_empty() {
            let comp_doc = &mut workspace.docs[comp_idx].ini;
            if !residuals.is_empty() {
                for sec in comp_doc.iter_texture_overrides_mut() {
                    if let Some(residual) = residuals.get(&sec.name.to_ascii_lowercase()) {
                        sec.apply_control_flow(residual);
                    }
                }
            }
            if !removals.is_empty() {
                comp_doc.retain_sections(|s| !removals.contains(&s.name.to_ascii_lowercase()));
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

/// Converts valid `ps-tN = [ref] Resource*` bindings inside cross-file `[CommandList*]` sections
/// that are exclusively owned by a single component ID (and not polluted by non-component roots).
pub(crate) fn convert_cross_file_commandlists_in_package(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    let ownership_map = workspace.graph.commandlist_component_owners();
    if ownership_map.is_empty() {
        return false;
    }

    // Group eligible `(graph_file_idx, sec_idx)` tasks by target `doc_idx` + `(cid, char_name)`.
    struct CmdListTask {
        sec_name_lower: String,
        cid: u32,
        char_name: String,
    }

    let mut tasks_by_doc: BTreeMap<usize, Vec<CmdListTask>> = BTreeMap::new();
    for ((f_idx, s_idx), ownership) in ownership_map {
        if ownership.polluted_by_non_component || ownership.component_ids.len() != 1 {
            continue;
        }
        let cid = *ownership.component_ids.iter().next().unwrap();
        let target_raw_path = &workspace.graph.files[f_idx].raw_path;
        let Some(doc_idx) = workspace.doc_index(target_raw_path) else {
            continue;
        };
        if workspace.docs[doc_idx].read_error.is_some() {
            continue;
        }

        // Only consider cross-file CommandLists (invoked by at least one sibling document) or any
        // un-converted CommandList owned exclusively by one component in a sibling host file.
        let called_by_sibling = ownership.owner_file_indices.iter().any(|&caller_f| {
            workspace
                .doc_index(&workspace.graph.files[caller_f].raw_path)
                .is_some_and(|caller_doc_idx| caller_doc_idx != doc_idx)
        });
        if !called_by_sibling {
            continue;
        }

        let mut owner_chars: HashSet<String> = HashSet::new();
        for &caller_f in &ownership.owner_file_indices {
            if let Some(caller_doc_idx) = workspace.doc_index(&workspace.graph.files[caller_f].raw_path) {
                let caller_doc = &workspace.docs[caller_doc_idx];
                // Restrict owner characters to those whose host components actually match `cid`,
                // preventing shared texture hashes in `doc_chars` from blocking conversion until Pass 2.
                let component_owners: Vec<&String> = doc_chars[caller_doc_idx]
                    .iter()
                    .filter(|ch| {
                        configs.get(ch.as_str()).is_some_and(|cfg| {
                            collect_host_components_for_config(&caller_doc.ini, cfg)
                                .0
                                .contains(&cid)
                        })
                    })
                    .collect();
                if !component_owners.is_empty() {
                    for ch in component_owners {
                        owner_chars.insert(ch.clone());
                    }
                } else {
                    for ch in &doc_chars[caller_doc_idx] {
                        owner_chars.insert(ch.clone());
                    }
                }
            }
        }
        if owner_chars.len() != 1 {
            continue;
        }
        let char_name = owner_chars.into_iter().next().unwrap();
        let sec_name_lower = workspace.graph.files[f_idx].nodes[s_idx].name_lower.clone();

        tasks_by_doc.entry(doc_idx).or_default().push(CmdListTask {
            sec_name_lower,
            cid,
            char_name,
        });
    }

    if tasks_by_doc.is_empty() {
        return false;
    }

    let mut any_modified = false;
    let mut dirty_docs = Vec::new();

    for (doc_idx, mut tasks) in tasks_by_doc {
        tasks.sort_by(|a, b| {
            a.sec_name_lower
                .cmp(&b.sec_name_lower)
                .then_with(|| a.cid.cmp(&b.cid))
                .then_with(|| a.char_name.cmp(&b.char_name))
        });
        let doc_path = workspace.docs[doc_idx].path.clone();
        let doc_dir = workspace.docs[doc_idx].mod_dir.clone();
        let pending_slots = collect_pending_slots_for_path(&workspace.slot_session, &doc_path);

        let mut res_binds_non_r8: HashSet<String> = HashSet::new();
        let mut doc_modified = false;

        // Precompute non-R8 resource bindings across this CommandList's own document.
        let mut filter_formats: HashMap<String, String> = HashMap::new();
        for sec in workspace.docs[doc_idx].ini.iter_filters() {
            if let (Some(fmt), Some(_)) = (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) {
                filter_formats.insert(sec.name.trim().to_ascii_lowercase(), fmt.trim().to_ascii_uppercase());
            }
        }
        for sec in &workspace.docs[doc_idx].ini.sections {
            for line in &sec.lines {
                if let (Some(k), Some(v), _) = parse_line_ref(line) {
                    let key_low = k.trim().to_ascii_lowercase();
                    if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                        if filter_formats
                            .get(filter_name.trim())
                            .is_some_and(|fmt| fmt != "R8_UNORM")
                        {
                            if let Some((_, raw_res)) = normalize_resource_ref(v) {
                                res_binds_non_r8.insert(raw_res.replace('/', "\\").to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }

        for task in tasks {
            let Some(config) = configs.get(&task.char_name) else {
                continue;
            };
            let index = workspace
                .dhash_indices
                .get(&task.char_name)
                .map(Arc::clone)
                .unwrap_or_else(|| Arc::new(CharacterDHashIndex::build(config, &workspace.shared_textures)));
            if !index.has_character_dhashes() {
                continue;
            }

            let analysis = analyze_mod_document_with_context(
                &workspace.docs[doc_idx].ini,
                config,
                Some(&doc_dir),
                Some(&doc_path),
                Some(&workspace.assets),
                Some(&workspace.graph),
            );

            let Some(sec_idx) = workspace.docs[doc_idx]
                .ini
                .sections
                .iter()
                .position(|s| s.name.to_ascii_lowercase() == task.sec_name_lower)
            else {
                continue;
            };

            let sec = &workspace.docs[doc_idx].ini.sections[sec_idx];
            let scope = ScopeTree::parse(&sec.lines);

            struct LineEdit {
                line_idx: usize,
                drop_prev_wmf: bool,
                replacements: Vec<String>,
            }

            let claimed_override_dhashes: HashSet<String> =
                super::pattern_a::collect_override_owned_dhashes(&workspace.docs[doc_idx].ini, &index)
                    .into_values()
                    .flatten()
                    .collect();

            let mut filter_reg = FilterRegistry::from_document(&workspace.docs[doc_idx].ini);
            let mut emitted_in_section = collect_existing_filter_bindings(&sec.lines);
            let mut edits: Vec<LineEdit> = Vec::new();

            for (idx, line) in sec.lines.iter().enumerate() {
                let Some((slot_id, indent, res_name, comment)) = parse_convertible_slot_line(line) else {
                    continue;
                };
                let slot_key = format!("ps-t{}", slot_id);
                if pending_slots.contains(&(task.sec_name_lower.clone(), slot_key)) {
                    continue;
                }
                let res_low = res_name.replace('/', "\\").to_ascii_lowercase();
                if !analysis.resources.valid_resources.contains(&res_low) {
                    if analysis.resources.missing_resources.contains(&res_low) {
                        warn!(
                            "Skipping cross-file dhash conversion for `{}` in `[{}]`: referenced resource missing ({})",
                            line.trim(),
                            sec.name,
                            res_name
                        );
                    }
                    continue;
                }

                let raw_candidates = index.resolve_by_component_slot(task.cid, slot_id);
                let fmt_hint = analysis.resources.format_hints.get(&res_low).copied();
                let srgb_hint = analysis.resources.srgb_hints.get(&res_low).copied();
                let candidates = select_form_b_candidates(raw_candidates, fmt_hint, srgb_hint);
                let is_unconditional = scope.is_unconditional_at(idx);
                if candidates.is_empty() || (!is_unconditional && candidates.len() > 1) {
                    continue;
                }

                let anchor_section = analysis.existing_sections.get(&res_low).cloned();
                let comment_suffix = comment.as_deref().map(|c| format!(" {}", c)).unwrap_or_default();
                let sibling_hashes: HashSet<&str> = if candidates.len() > 1 {
                    candidates.iter().map(|t| t.canonical_hash.as_str()).collect()
                } else {
                    HashSet::new()
                };

                let mut replacement_lines = Vec::new();
                let mut emitted_filters = HashSet::new();
                let mut seen_entry_keys: HashSet<(String, String)> = HashSet::new();
                let mut had_any_candidate = false;
                for target in &candidates {
                    let mut target_entries: Vec<DHashEntry> =
                        select_form_b_entry_matches(&target.dh, fmt_hint, srgb_hint)
                            .into_iter()
                            .enumerate()
                            .map(|(_, entry)| {
                                if candidates.len() > 1 {
                                    if let Some(entry_idx) = target.dh.iter().position(|e| std::ptr::eq(e, entry)) {
                                        let mut cloned = entry.clone();
                                        cloned.confidence_bps = index.effective_confidence_bps_excluding(
                                            target,
                                            entry_idx,
                                            &sibling_hashes,
                                        );
                                        return cloned;
                                    }
                                }
                                entry.clone()
                            })
                            .collect();

                    let base_dhashes: HashSet<&str> = target.dh.iter().map(|e| e.dhash.as_str()).collect();
                    for (_state_name, state_entries) in &target.state_variants {
                        for se in select_form_b_entry_matches(state_entries, fmt_hint, srgb_hint) {
                            if !base_dhashes.contains(se.dhash.as_str())
                                && !claimed_override_dhashes.contains(&se.dhash)
                            {
                                target_entries.push(se.clone());
                            }
                        }
                    }

                    for adjusted_entry in target_entries {
                        let fmt_upper = expand_dxgi_format_code(&adjusted_entry.format)
                            .trim()
                            .to_ascii_uppercase();
                        if fmt_upper == "R8_UNORM"
                            && !is_resource_compatible_with_r8(&res_low, &analysis, &res_binds_non_r8)
                        {
                            continue;
                        }
                        let dh_low = adjusted_entry.dhash.trim().to_ascii_lowercase();
                        if !seen_entry_keys.insert((fmt_upper.clone(), dh_low.clone())) {
                            continue;
                        }
                        let semantic_name = FilterRegistry::semantic_target_name(target, &dh_low);
                        let filter_name = filter_reg.ensure_filter_with_hint(
                            &adjusted_entry,
                            anchor_section.as_deref(),
                            Some(&res_name),
                            Some(&semantic_name),
                        );
                        had_any_candidate = true;
                        let fname_low = filter_name.to_ascii_lowercase();
                        if emitted_filters.insert(fname_low.clone())
                            && !has_same_branch_emitted_filter(
                                &emitted_in_section,
                                &sec.lines,
                                &scope,
                                &fname_low,
                                idx,
                                &res_low,
                            )
                        {
                            emitted_in_section
                                .entry(fname_low)
                                .or_default()
                                .push((idx, res_low.clone()));
                            replacement_lines.push(format!(
                                "{}ps-t[{}] = ref {}{}",
                                indent, filter_name, res_name, comment_suffix
                            ));
                        }
                    }
                }

                if had_any_candidate {
                    let drop_prev_wmf = idx > 0
                        && sec.lines[idx - 1]
                            .trim_start()
                            .to_ascii_lowercase()
                            .starts_with("; @wmf(");
                    edits.push(LineEdit {
                        line_idx: idx,
                        drop_prev_wmf,
                        replacements: replacement_lines,
                    });
                }
            }

            if !edits.is_empty() {
                let mut drop_set = HashSet::new();
                let mut replacements = HashMap::new();
                for edit in edits {
                    if edit.drop_prev_wmf {
                        drop_set.insert(edit.line_idx - 1);
                    }
                    if edit.replacements.is_empty() {
                        drop_set.insert(edit.line_idx);
                    } else {
                        replacements.insert(edit.line_idx, edit.replacements);
                    }
                }
                let sec_mut = &mut workspace.docs[doc_idx].ini.sections[sec_idx];
                let (new_lines, sec_changed) = apply_section_patch(&sec_mut.lines, &drop_set, &replacements);
                if sec_changed {
                    sec_mut.lines = new_lines;
                    doc_modified = true;
                }
                if filter_reg.flush_into(&mut workspace.docs[doc_idx].ini) {
                    doc_modified = true;
                }
            }
        }

        if doc_modified {
            workspace.docs[doc_idx].mark_ini_modified();
            workspace.docs[doc_idx].record_applied_fixer("DHashConvertFixer");
            dirty_docs.push(doc_idx);
            any_modified = true;
        }
    }

    for doc_idx in dirty_docs {
        workspace.refresh_graph_for_doc(doc_idx);
    }

    any_modified
}

/// Runs both package-wide cross-file dHash conversion passes in sequence.
pub(crate) fn run_package_cross_file_dhash_passes(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    let hoisted = hoist_companion_overrides_in_package(workspace, configs, doc_chars);
    let converted_cls = convert_cross_file_commandlists_in_package(workspace, configs, doc_chars);
    hoisted || converted_cls
}

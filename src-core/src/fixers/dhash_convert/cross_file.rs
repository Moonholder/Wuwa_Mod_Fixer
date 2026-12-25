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
    state_trigger::{collect_filter_meta, leading_whitespace, parse_filter_ref_line, target_for_filter_on_component},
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
        ini: IniCstDocument,
        comp_dir: std::path::PathBuf,
        comp_ns: Option<String>,
        comp_consts: HashSet<String>,
        inv: ResourceInventory,
    }

    let mut hosts_by_char: BTreeMap<String, Vec<HostDocMeta>> = BTreeMap::new();
    let mut companions_by_char: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut companion_doc_set: BTreeSet<usize> = BTreeSet::new();

    for (doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        for char_name in &doc_chars[doc_idx] {
            let Some(config) = configs.get(char_name) else {
                continue;
            };
            let (all_cids, drawn_cids) = collect_host_components_for_config(&doc.ini, config);
            if all_cids.is_empty() {
                // A doc with no host components belonging to `char_name` (even if it contains
                // unrelated/skip-only component headers for foreign hashes) acts as a companion
                // override file for `char_name`.
                companions_by_char.entry(char_name.clone()).or_default().push(doc_idx);
                companion_doc_set.insert(doc_idx);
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

    if hosts_by_char.is_empty() || companion_doc_set.is_empty() {
        return false;
    }

    // Snapshot companion INIs before iterating hosts so sibling characters sharing a companion INI
    // all observe the complete override set without nondeterministic cross-character starvation.
    let mut comp_snapshots: BTreeMap<usize, CompanionSnapshot> = BTreeMap::new();
    for comp_idx in companion_doc_set {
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
        comp_snapshots.insert(
            comp_idx,
            CompanionSnapshot {
                ini,
                comp_dir,
                comp_ns,
                comp_consts,
                inv,
            },
        );
    }

    let mut any_modified = false;
    let mut dirty_docs: BTreeSet<usize> = BTreeSet::new();
    let mut comp_residuals: BTreeMap<usize, HashMap<usize, ControlFlowBlock>> = BTreeMap::new();
    let mut comp_removals: BTreeMap<usize, HashSet<usize>> = BTreeMap::new();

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

        let Some(char_comp_indices) = companions_by_char.get(char_name) else {
            continue;
        };
        for &comp_idx in char_comp_indices {
            let Some(snap) = comp_snapshots.get(&comp_idx) else {
                continue;
            };

            let comp_ini_snapshot = &snap.ini;
            let comp_dir = &snap.comp_dir;
            let comp_ns = &snap.comp_ns;
            let comp_consts = &snap.comp_consts;
            let comp_inv = &snap.inv;
            let override_owned_dhashes = collect_override_owned_dhashes(comp_ini_snapshot, &index);

            struct StagedCompanionOverride<'a> {
                sec_idx: usize,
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
            for (sec_idx, sec) in comp_ini_snapshot
                .sections
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_texture_override())
            {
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
                            let target_names: Vec<String> = host_doc
                                .sections
                                .iter()
                                .filter(|sec| {
                                    crate::domain::cst::IniCstSection::parse_component_header(&sec.name)
                                        == Some((None, cid))
                                        && crate::domain::asset_inventory::component_section_belongs_to_config_with_early(
                                            sec,
                                            config,
                                            allow_early_bone_cb,
                                        )
                                })
                                .map(|sec| sec.name.clone())
                                .collect();
                            for sec_name in target_names {
                                if let Some(sec_idx) = host_doc
                                    .sections
                                    .iter()
                                    .position(|s| s.name.eq_ignore_ascii_case(&sec_name))
                                {
                                    if !crate::domain::dhash_lifecycle::component_or_helper_has_filter_binding(
                                        host_doc,
                                        sec_idx,
                                        &filter_name,
                                    ) && crate::domain::dhash_lifecycle::inject_dhash_blocks_for_component(
                                        host_doc,
                                        sec_idx,
                                        std::slice::from_ref(&block),
                                    ) {
                                        host_modified = true;
                                    }
                                    if let Some(updated_idx) = host_doc
                                        .sections
                                        .iter()
                                        .position(|s| s.name.eq_ignore_ascii_case(&sec_name))
                                    {
                                        let mut comp_view = crate::domain::sections::ComponentSectionView {
                                            section: &mut host_doc.sections[updated_idx],
                                            component_id: cid,
                                            component_prefix: None,
                                        };
                                        if ov.removed_obj_detected && comp_view.ensure_object_detected_flag() {
                                            host_modified = true;
                                        }
                                        if ov.removed_active && comp_view.ensure_active_flag() {
                                            host_modified = true;
                                        }
                                    }
                                }
                            }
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
                            .insert(ov.sec_idx, ov.residual_cf);
                    } else {
                        comp_removals.entry(comp_idx).or_default().insert(ov.sec_idx);
                    }
                }
            }
        }
    }

    for (comp_idx, _snap) in comp_snapshots {
        let residuals = comp_residuals.remove(&comp_idx).unwrap_or_default();
        let removals = comp_removals.remove(&comp_idx).unwrap_or_default();
        if !residuals.is_empty() || !removals.is_empty() {
            let comp_doc = &mut workspace.docs[comp_idx].ini;
            for (sec_idx, residual) in &residuals {
                if let Some(sec) = comp_doc.sections.get_mut(*sec_idx) {
                    sec.apply_control_flow(residual);
                }
            }
            if !removals.is_empty() {
                comp_doc.retain_sections_by_index(|idx, _| !removals.contains(&idx));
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
                            .map(|entry| {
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
    analysis: &super::analyze::ModAnalysis,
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

/// Collects all non-framework namespaces referenced by `$\ns\var` or `Resource\ns\name` tokens.
fn collect_referenced_namespaces(doc: &IniCstDocument) -> HashSet<String> {
    let mut out = HashSet::new();
    for sec in &doc.sections {
        for line in &sec.lines {
            let code = line.split(';').next().unwrap_or("");
            let bytes = code.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    let start = i + 2;
                    let mut end = start;
                    while end < bytes.len()
                        && !bytes[end].is_ascii_whitespace()
                        && !matches!(bytes[end], b'=' | b')' | b'(' | b',' | b'&' | b'|' | b'!' | b'<' | b'>')
                    {
                        end += 1;
                    }
                    if let Some((ns, _)) = code[start..end].rsplit_once('\\') {
                        let ns_low = ns.to_ascii_lowercase();
                        if !ns_low.is_empty() && !matches!(ns_low.as_str(), "wwmiv1" | "rabbitfx" | "orfix") {
                            out.insert(ns_low);
                        }
                    }
                    i = end;
                    continue;
                }
                i += 1;
            }
            let low = code.to_ascii_lowercase();
            let marker = "resource\\";
            let mut pos = 0usize;
            while let Some(rel) = low[pos..].find(marker) {
                let start = pos + rel + marker.len();
                let mut end = start;
                while end < low.len()
                    && !low.as_bytes()[end].is_ascii_whitespace()
                    && !matches!(low.as_bytes()[end], b'=' | b')' | b'(' | b',' | b'&' | b'|')
                {
                    end += 1;
                }
                if let Some((ns, _)) = low[start..end].rsplit_once('\\') {
                    if !ns.is_empty() && !matches!(ns, "wwmiv1" | "rabbitfx" | "orfix") {
                        out.insert(ns.to_string());
                    }
                }
                pos = end;
            }
        }
    }
    out
}

fn qualify_host_vars_in_expr(expr: &str, host_ns: &str, host_consts: &HashSet<String>) -> Option<String> {
    if expr.contains('@') {
        return None;
    }
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                let start = i;
                i += 2;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'\\')) {
                    i += 1;
                }
                out.push_str(&expr[start..i]);
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end == start {
                return None;
            }
            let bare = &expr[start..end];
            let key_low = format!("${}", bare.to_ascii_lowercase());
            if !host_consts.contains(&key_low) {
                return None;
            }
            out.push_str(&format!("$\\{host_ns}\\{bare}"));
            i = end;
            continue;
        }
        let ch = expr[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

enum HostFilterNode {
    Bind {
        filter_name: String,
        res_name: String,
    },
    IfChain {
        branches: Vec<(&'static str, Option<String>, Vec<HostFilterNode>)>,
    },
}

fn extract_host_filter_nodes(
    lines: &[String],
    host_ns: &str,
    host_consts: &HashSet<String>,
    host_doc: &IniCstDocument,
) -> Vec<HostFilterNode> {
    enum Frame {
        Root(Vec<HostFilterNode>),
        Chain {
            branches: Vec<(&'static str, Option<String>, Vec<HostFilterNode>)>,
            cur_kw: &'static str,
            cur_cond: Option<String>,
            cur_body: Vec<HostFilterNode>,
        },
    }

    fn push_node(stack: &mut [Frame], node: HostFilterNode) {
        match stack.last_mut().unwrap() {
            Frame::Root(v) => v.push(node),
            Frame::Chain { cur_body, .. } => cur_body.push(node),
        }
    }

    let mut stack = vec![Frame::Root(Vec::new())];
    for line in lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let cond = qualify_host_vars_in_expr(rest.trim(), host_ns, host_consts);
            stack.push(Frame::Chain {
                branches: Vec::new(),
                cur_kw: "if",
                cur_cond: cond,
                cur_body: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            if let Some(Frame::Chain {
                branches,
                cur_kw,
                cur_cond,
                cur_body,
            }) = stack.last_mut()
            {
                let finished_body = std::mem::take(cur_body);
                branches.push((*cur_kw, cur_cond.take(), finished_body));
                *cur_kw = "elif";
                *cur_cond = qualify_host_vars_in_expr(rest.trim(), host_ns, host_consts);
            }
            continue;
        }
        if low == "else" {
            if let Some(Frame::Chain {
                branches,
                cur_kw,
                cur_cond,
                cur_body,
            }) = stack.last_mut()
            {
                let finished_body = std::mem::take(cur_body);
                branches.push((*cur_kw, cur_cond.take(), finished_body));
                *cur_kw = "else";
                *cur_cond = None;
            }
            continue;
        }
        if low == "endif" {
            if stack.len() > 1 {
                if let Some(Frame::Chain {
                    mut branches,
                    cur_kw,
                    cur_cond,
                    cur_body,
                }) = stack.pop()
                {
                    branches.push((cur_kw, cur_cond, cur_body));
                    let all_valid = branches.iter().all(|(kw, cond, _)| *kw == "else" || cond.is_some());
                    let any_non_empty = branches.iter().any(|(_, _, body)| !body.is_empty());
                    if all_valid && any_non_empty {
                        // Drop trailing empty branches; preserve empty earlier branches so elif semantics hold.
                        while branches.last().is_some_and(|(_, _, body)| body.is_empty()) {
                            branches.pop();
                        }
                        if !branches.is_empty() {
                            push_node(&mut stack, HostFilterNode::IfChain { branches });
                        }
                    }
                }
            }
            continue;
        }
        if let Some((filter_raw, _, res_raw)) = parse_filter_ref_line(line) {
            if host_doc.get_section(&res_raw).is_some() && host_doc.get_section(&filter_raw).is_some() {
                push_node(
                    &mut stack,
                    HostFilterNode::Bind {
                        filter_name: filter_raw,
                        res_name: res_raw,
                    },
                );
            }
        }
    }

    match stack.into_iter().next() {
        Some(Frame::Root(v)) => v,
        _ => Vec::new(),
    }
}

fn filter_section_specs(sec: &crate::domain::cst::IniCstSection) -> (String, String, String) {
    (
        sec.get_value_ref("match_format")
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase(),
        sec.get_value_ref("match_dhash")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        sec.get_value_ref("match_confidence").unwrap_or("").trim().to_string(),
    )
}

fn ensure_host_filter_in_companion(
    comp_doc: &mut IniCstDocument,
    host_filter: &crate::domain::cst::IniCstSection,
    pending_filters: &mut Vec<crate::domain::cst::IniCstSection>,
) -> String {
    let want_specs = filter_section_specs(host_filter);
    let mut candidate = host_filter.name.clone();
    let mut idx = 0usize;
    loop {
        if let Some(existing) = comp_doc
            .get_section(&candidate)
            .or_else(|| pending_filters.iter().find(|s| s.name.eq_ignore_ascii_case(&candidate)))
        {
            if filter_section_specs(existing) == want_specs {
                return existing.name.clone();
            }
            idx += 1;
            candidate = if idx == 1 {
                format!("{}_Host", host_filter.name)
            } else {
                format!("{}_Host{idx}", host_filter.name)
            };
        } else {
            let mut copy = host_filter.clone();
            copy.name = candidate.clone();
            copy.lines.retain(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with(';')
            });
            pending_filters.push(copy);
            return candidate;
        }
    }
}

fn render_host_filter_nodes(
    nodes: &[HostFilterNode],
    indent: &str,
    host_ns: &str,
    host_doc: &IniCstDocument,
    comp_doc: &mut IniCstDocument,
    pending_filters: &mut Vec<crate::domain::cst::IniCstSection>,
    out: &mut Vec<String>,
) {
    for node in nodes {
        match node {
            HostFilterNode::Bind { filter_name, res_name } => {
                let Some(host_filter) = host_doc.get_section(filter_name) else {
                    continue;
                };
                let local_filter = ensure_host_filter_in_companion(comp_doc, host_filter, pending_filters);
                let qualified_res = qualify_namespaced_resource_name(host_ns, res_name);
                out.push(format!("{indent}ps-t[{local_filter}] = ref {qualified_res}"));
            }
            HostFilterNode::IfChain { branches } => {
                for (kw, cond, body) in branches {
                    if *kw == "else" {
                        out.push(format!("{indent}else"));
                    } else if let Some(expr) = cond {
                        out.push(format!("{indent}{kw} {expr}"));
                    }
                    let inner = format!("{indent}    ");
                    render_host_filter_nodes(body, &inner, host_ns, host_doc, comp_doc, pending_filters, out);
                }
                out.push(format!("{indent}endif"));
            }
        }
    }
}

fn section_has_active_draw(
    doc: &IniCstDocument,
    sec: &crate::domain::cst::IniCstSection,
    visited: &mut HashSet<String>,
) -> bool {
    let sec_low = sec.name.to_ascii_lowercase();
    if !visited.insert(sec_low) {
        return false;
    }
    for line in &sec.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        if k.eq_ignore_ascii_case("drawindexed") {
            return true;
        }
        if k.eq_ignore_ascii_case("run") {
            let target = v.trim();
            let t_low = target.to_ascii_lowercase();
            if t_low.contains('\\')
                || matches!(
                    t_low.as_str(),
                    "snapshotinitialtextures"
                        | "restoreinitialtextures"
                        | "commandlisttriggerresourceoverrides"
                        | "commandlistoverridesharedresources"
                        | "commandlistcleanupsharedresources"
                )
            {
                continue;
            }
            if let Some(sub) = doc.get_section(target) {
                if section_has_active_draw(doc, sub, visited) {
                    return true;
                }
            }
        }
    }
    false
}

fn component_uses_texture_override_triggers(doc: &IniCstDocument, sec: &crate::domain::cst::IniCstSection) -> bool {
    let Some((prefix, _)) = crate::domain::cst::IniCstSection::parse_component_header(&sec.name) else {
        return false;
    };
    let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(prefix);
    let trigger_checks = doc.get_section(&trigger_name).is_some_and(|tsec| {
        tsec.lines.iter().any(|l| {
            let code = l.split(';').next().unwrap_or("").trim();
            matches!(
                parse_line_ref(code),
                (Some(k), Some(v), _)
                    if k.eq_ignore_ascii_case("checktextureoverride")
                        && v.trim().to_ascii_lowercase().starts_with("ps-t")
            )
        })
    });
    sec.lines.iter().any(|l| {
        let code = l.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            return false;
        };
        (k.eq_ignore_ascii_case("checktextureoverride") && v.trim().to_ascii_lowercase().starts_with("ps-t"))
            || (trigger_checks && k.eq_ignore_ascii_case("run") && v.trim().eq_ignore_ascii_case(&trigger_name))
    })
}

fn find_companion_filter_insert_pos(sec: &crate::domain::cst::IniCstSection) -> Option<(usize, String)> {
    let mut override_shared = None;
    let mut trigger_call = None;
    let mut handling_skip = None;
    for (idx, line) in sec.lines.iter().enumerate() {
        let code = line.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        if k.eq_ignore_ascii_case("run") && v.trim().eq_ignore_ascii_case("CommandListOverrideSharedResources") {
            override_shared = Some((idx + 1, leading_whitespace(line).to_string()));
            break;
        }
        if trigger_call.is_none()
            && k.eq_ignore_ascii_case("run")
            && v.trim().eq_ignore_ascii_case("CommandListTriggerResourceOverrides")
        {
            trigger_call = Some((idx + 1, leading_whitespace(line).to_string()));
        }
        if handling_skip.is_none() && k.eq_ignore_ascii_case("handling") && v.trim().eq_ignore_ascii_case("skip") {
            handling_skip = Some((idx + 1, leading_whitespace(line).to_string()));
        }
    }
    override_shared.or(trigger_call).or(handling_skip)
}

/// Propagates host component `ps-t[Filter_*]` bindings into companion component overlays that
/// still draw geometry through `CommandListTriggerResourceOverrides` (e.g. fallback branches
/// like `$activeD == 2` after pressing R or when an overlay toggle is off), because the host's
/// converted filters no longer fire via global `CheckTextureOverride` callbacks.
pub(crate) fn propagate_host_filters_to_companion_components_in_package(
    workspace: &mut PackageWorkspace,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    let mut host_entries: Vec<(usize, String)> = Vec::new();
    for (doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        if !collect_host_components(&doc.ini).0.is_empty() {
            if let Some(ns) = extract_raw_namespace(&doc.ini) {
                host_entries.push((doc_idx, ns));
            }
        }
    }
    if host_entries.is_empty() {
        return false;
    }

    let mut any_modified = false;
    let mut dirty_docs = Vec::new();

    for comp_idx in 0..workspace.docs.len() {
        if workspace.docs[comp_idx].read_error.is_some() {
            continue;
        }
        let ref_namespaces = collect_referenced_namespaces(&workspace.docs[comp_idx].ini);
        if ref_namespaces.is_empty() {
            continue;
        }
        let candidate_hosts: Vec<(usize, String)> = host_entries
            .iter()
            .filter(|(h_idx, ns)| {
                *h_idx != comp_idx
                    && ref_namespaces.contains(&ns.to_ascii_lowercase())
                    && doc_chars[*h_idx]
                        .iter()
                        .any(|c| doc_chars[comp_idx].iter().any(|cc| cc == c))
            })
            .cloned()
            .collect();
        if candidate_hosts.len() != 1 {
            continue;
        }
        let (host_idx, host_ns) = &candidate_hosts[0];
        let host_snapshot = workspace.docs[*host_idx].ini.clone();
        let host_consts = collect_constants_vars(&host_snapshot);

        struct InjectionPlan {
            comp_sec_idx: usize,
            insert_idx: usize,
            lines: Vec<String>,
            prefix: Option<String>,
        }

        let mut plans = Vec::new();
        let mut pending_filters = Vec::new();
        let mut comp_doc = workspace.docs[comp_idx].ini.clone();

        for (comp_sec_idx, comp_sec) in workspace.docs[comp_idx].ini.sections.iter().enumerate() {
            let Some((prefix, cid)) = crate::domain::cst::IniCstSection::parse_component_header(&comp_sec.name) else {
                continue;
            };
            let has_filters_already = comp_sec.lines.iter().any(|l| parse_filter_ref_line(l).is_some());
            if has_filters_already {
                continue;
            }
            if !component_uses_texture_override_triggers(&workspace.docs[comp_idx].ini, comp_sec) {
                continue;
            }
            let mut visited = HashSet::new();
            if !section_has_active_draw(&workspace.docs[comp_idx].ini, comp_sec, &mut visited) {
                continue;
            }
            let Some((insert_idx, indent)) = find_companion_filter_insert_pos(comp_sec) else {
                continue;
            };
            let comp_hash = comp_sec.get_value_ref("hash").map(|h| h.trim().to_ascii_lowercase());
            let Some(host_sec) = host_snapshot.sections.iter().find(|hs| {
                hs.component_id() == Some(cid)
                    && hs.lines.iter().any(|l| parse_filter_ref_line(l).is_some())
                    && match (&comp_hash, hs.get_value_ref("hash")) {
                        (Some(ch), Some(hh)) => ch == &hh.trim().to_ascii_lowercase(),
                        _ => false,
                    }
            }) else {
                continue;
            };

            let nodes = extract_host_filter_nodes(&host_sec.lines, host_ns, &host_consts, &host_snapshot);
            if nodes.is_empty() {
                continue;
            }
            let mut rendered = Vec::new();
            render_host_filter_nodes(
                &nodes,
                &indent,
                host_ns,
                &host_snapshot,
                &mut comp_doc,
                &mut pending_filters,
                &mut rendered,
            );
            if rendered.is_empty() {
                continue;
            }
            plans.push(InjectionPlan {
                comp_sec_idx,
                insert_idx,
                lines: rendered,
                prefix: prefix.map(str::to_string),
            });
        }

        if plans.is_empty() {
            continue;
        }

        let mut modified = false;
        let mut lifecycle_prefixes = BTreeSet::new();
        for plan in plans {
            comp_doc.sections[plan.comp_sec_idx]
                .lines
                .splice(plan.insert_idx..plan.insert_idx, plan.lines);
            lifecycle_prefixes.insert(plan.prefix);
            modified = true;
        }

        // Pair snapshot/restore around the companion's injected filters using the canonical 3A
        // Trigger/Cleanup placement so the host component running afterward sees clean vanilla slots.
        for prefix in lifecycle_prefixes {
            let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(prefix.as_deref());
            let cleanup_name = crate::domain::cst::IniCstSection::cleanup_commandlist_name(prefix.as_deref());
            if let Some(mut trigger_view) = comp_doc.as_command_list_mut(&trigger_name) {
                if trigger_view.ensure_run_at_top("SnapshotInitialTextures") {
                    modified = true;
                }
            }
            if let Some(mut cleanup_view) = comp_doc.as_command_list_mut(&cleanup_name) {
                if cleanup_view.ensure_run_at_end("RestoreInitialTextures") {
                    modified = true;
                }
            }
        }

        if !pending_filters.is_empty() {
            // Insert before trailing Resource sections so EOF autogenerated WWMI comments stay intact.
            let insert_at = comp_doc
                .sections
                .iter()
                .rposition(|s| s.component_id().is_some())
                .map(|i| i + 1)
                .unwrap_or(comp_doc.sections.len());
            comp_doc.sections.splice(insert_at..insert_at, pending_filters);
            modified = true;
        }

        if modified {
            workspace.docs[comp_idx].ini = comp_doc;
            workspace.docs[comp_idx].mark_ini_modified();
            workspace.docs[comp_idx].record_applied_fixer("DHashConvertFixer");
            dirty_docs.push(comp_idx);
            any_modified = true;
        }
    }

    for doc_idx in dirty_docs {
        workspace.refresh_graph_for_doc(doc_idx);
    }

    any_modified
}

fn collect_constants_initial_values(doc: &IniCstDocument) -> HashMap<String, f64> {
    let mut out = HashMap::new();
    let Some(consts) = doc.get_section("Constants") else {
        return out;
    };
    for line in &consts.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        let mut lhs = k.trim();
        loop {
            let mut stripped = false;
            for prefix in ["global", "persist", "local"] {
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
        if lhs.starts_with('$') {
            if let Ok(val) = v.trim().parse::<f64>() {
                out.insert(lhs.to_ascii_lowercase(), val);
            }
        }
    }
    out
}

const MAX_INI_COND_DEPTH: usize = 64;

fn eval_simple_ini_atom(expr: &str, vars: &HashMap<String, f64>, depth: usize) -> Option<bool> {
    if depth >= MAX_INI_COND_DEPTH {
        return None;
    }
    let mut s = expr.trim();
    let original_len = s.len();
    while s.starts_with('(') && s.ends_with(')') {
        let inner = &s[1..s.len() - 1];
        let mut paren_depth = 0i32;
        let mut wraps_all = true;
        for ch in inner.chars() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && paren_depth == 0 {
            s = inner.trim();
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('!') {
        let rest = rest.trim_start();
        if !rest.starts_with('=') && !rest.is_empty() {
            return eval_simple_ini_cond_inner(rest, vars, depth + 1).map(|v| !v);
        }
    }
    if s.contains("||") || s.contains("&&") {
        // Only recurse if stripping outer parentheses strictly shrank `s`; otherwise
        // `eval_simple_ini_cond_inner` would hand the exact same slice right back here
        // (e.g. unbalanced parens like `($a && $b` or `($a && $b) == 1`) and overflow the stack.
        if s.len() < original_len {
            return eval_simple_ini_cond_inner(s, vars, depth + 1);
        }
        return None;
    }
    let resolve_val = |tok: &str| -> Option<f64> {
        let t = tok.trim();
        if t.starts_with('$') {
            vars.get(&t.to_ascii_lowercase()).copied()
        } else {
            t.parse::<f64>().ok()
        }
    };
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((lhs, rhs)) = s.split_once(op) {
            let l = resolve_val(lhs)?;
            let r = resolve_val(rhs)?;
            return Some(match op {
                "==" => (l - r).abs() < 1e-6,
                "!=" => (l - r).abs() >= 1e-6,
                "<=" => l <= r,
                ">=" => l >= r,
                "<" => l < r,
                ">" => l > r,
                _ => return None,
            });
        }
    }
    resolve_val(s).map(|v| v.abs() >= 1e-6)
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Vec<&'a str> {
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
                if depth > 0 {
                    depth -= 1;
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
    parts.push(&expr[start..]);
    parts
}

fn eval_simple_ini_cond(expr: &str, vars: &HashMap<String, f64>) -> Option<bool> {
    eval_simple_ini_cond_inner(expr, vars, 0)
}

fn eval_simple_ini_cond_inner(expr: &str, vars: &HashMap<String, f64>, depth: usize) -> Option<bool> {
    if depth >= MAX_INI_COND_DEPTH {
        return None;
    }
    let s = expr.trim();
    if s.is_empty() {
        return None;
    }
    let or_parts = split_top_level_op(s, "||");
    if or_parts.len() > 1 {
        let mut any_true = false;
        let mut all_known = true;
        for part in or_parts {
            match eval_simple_ini_cond_inner(part, vars, depth + 1) {
                Some(true) => any_true = true,
                Some(false) => {}
                None => all_known = false,
            }
        }
        return if any_true {
            Some(true)
        } else if all_known {
            Some(false)
        } else {
            None
        };
    }
    let and_parts = split_top_level_op(s, "&&");
    if and_parts.len() > 1 {
        let mut any_false = false;
        let mut all_known = true;
        for part in and_parts {
            match eval_simple_ini_cond_inner(part, vars, depth + 1) {
                Some(false) => any_false = true,
                Some(true) => {}
                None => all_known = false,
            }
        }
        return if any_false {
            Some(false)
        } else if all_known {
            Some(true)
        } else {
            None
        };
    }
    eval_simple_ini_atom(s, vars, depth + 1)
}

/// Propagates sibling-package dHash texture filters (e.g. `UP/mod.ini`, `down/mod.ini` for
/// `Zani_Upper` / `Zani_Lower`) into textureless split-skeleton documents in the same package
/// (e.g. `ALL/mod.ini` for `Zani_Interface`) whose active-draw components previously relied on
/// the siblings' global `[TextureOverrideTexture*]` hash overrides.
fn strip_elif_condition(code: &str) -> Option<&str> {
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        return Some(rest);
    }
    if let Some(after_else) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "else")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        let trimmed = after_else.trim_start();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            return Some(rest);
        }
    }
    None
}

fn parse_sibling_dhash_run_target(line: &str) -> Option<&str> {
    let (Some(k), Some(v), _) = parse_line_ref(line) else {
        return None;
    };
    if !k.trim().eq_ignore_ascii_case("run") {
        return None;
    }
    let target = v.trim();
    let low = target.replace('/', "\\").to_ascii_lowercase();
    if low.starts_with("commandlist\\")
        && low
            .rsplit('\\')
            .next()
            .is_some_and(|leaf| leaf.starts_with("siblingdhash_"))
    {
        Some(target)
    } else {
        None
    }
}

fn extract_doc_namespace_raw(doc: &IniCstDocument) -> Option<String> {
    for line in &doc.pre_lines {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("namespace") {
            let ns = v.trim().trim_matches('"').replace('/', "\\");
            if !ns.is_empty() {
                return Some(ns);
            }
        }
    }
    None
}

fn build_deterministic_sibling_namespace(
    package_root: &Path,
    src_file: &Path,
    comp_hashes: &HashSet<String>,
) -> String {
    // 64-bit FNV-1a over package root name + relative path + sorted component hashes
    // to stay deterministic across re-runs while avoiding collisions between distinct mods.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    };
    if let Some(root_name) = package_root.file_name().and_then(|s| s.to_str()) {
        feed(root_name.to_ascii_lowercase().as_bytes());
    }
    let rel = src_file.strip_prefix(package_root).unwrap_or(src_file);
    feed(rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase().as_bytes());
    let mut sorted_hashes: Vec<&str> = comp_hashes.iter().map(String::as_str).collect();
    sorted_hashes.sort_unstable();
    for h in sorted_hashes {
        feed(h.as_bytes());
    }

    let raw_dir = src_file
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("Mod");
    let mut dir_tag: String = raw_dir
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    dir_tag = dir_tag.trim_matches('_').to_string();
    if dir_tag.is_empty() {
        dir_tag = "Mod".to_string();
    }
    if dir_tag.len() > 24 {
        dir_tag.truncate(24);
    }
    format!("SiblingDHash\\{dir_tag}_{:012x}", hash & 0xffff_ffff_ffff)
}

fn insert_namespace_pre_line(doc: &mut IniCstDocument, ns: &str) {
    let insert_at = doc
        .pre_lines
        .iter()
        .take_while(|l| {
            let t = l.trim();
            t.is_empty() || t.starts_with(';')
        })
        .count();
    doc.pre_lines.insert(insert_at, format!("namespace = {ns}"));
}

enum SliceStmt {
    FilterBind {
        line: String,
        fmt_u: String,
        dh_l: String,
    },
    IfChain {
        branches: Vec<SliceBranch>,
        is_boilerplate: bool,
    },
}

struct SliceBranch {
    header: String,
    body: Vec<SliceStmt>,
}

fn slice_section_for_dhash(doc: &IniCstDocument, sec_idx: usize, target_fmt_u: &str, target_dh_l: &str) -> Vec<String> {
    let Some(sec) = doc.sections.get(sec_idx) else {
        return Vec::new();
    };
    let mut root: Vec<SliceStmt> = Vec::new();
    let mut stack: Vec<(Vec<SliceBranch>, bool)> = Vec::new();

    let push_stmt = |stmt: SliceStmt, root: &mut Vec<SliceStmt>, stack: &mut [(Vec<SliceBranch>, bool)]| {
        if let Some((branches, _)) = stack.last_mut() {
            if let Some(br) = branches.last_mut() {
                br.body.push(stmt);
                return;
            }
        }
        root.push(stmt);
    };

    for raw_line in &sec.lines {
        let code = raw_line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let expr_low = rest.trim().to_ascii_lowercase();
            let is_boilerplate = crate::domain::scope_tree::is_boilerplate_component_guard(&expr_low)
                || expr_low.contains("resourcemergedskeleton");
            stack.push((
                vec![SliceBranch {
                    header: code.to_string(),
                    body: Vec::new(),
                }],
                is_boilerplate,
            ));
            continue;
        }
        if strip_elif_condition(code).is_some() {
            if let Some((branches, is_bp)) = stack.last_mut() {
                *is_bp = false;
                branches.push(SliceBranch {
                    header: code.to_string(),
                    body: Vec::new(),
                });
            }
            continue;
        }
        if low == "else" {
            if let Some((branches, is_bp)) = stack.last_mut() {
                *is_bp = false;
                branches.push(SliceBranch {
                    header: "else".to_string(),
                    body: Vec::new(),
                });
            }
            continue;
        }
        if low == "endif" {
            if let Some((branches, is_boilerplate)) = stack.pop() {
                push_stmt(
                    SliceStmt::IfChain {
                        branches,
                        is_boilerplate,
                    },
                    &mut root,
                    &mut stack,
                );
            }
            continue;
        }

        if let Some((filter_name, f_low, res_ref)) = parse_filter_ref_line(raw_line) {
            if f_low.starts_with("filtersibling_")
                || res_ref.eq_ignore_ascii_case("null")
                || res_ref.contains('\\')
                || res_ref.contains('/')
            {
                continue;
            }
            if let Some(f_sec) = doc.get_section(&filter_name) {
                if let (Some(fmt), Some(dh)) = (f_sec.get_value_ref("match_format"), f_sec.get_value_ref("match_dhash"))
                {
                    push_stmt(
                        SliceStmt::FilterBind {
                            line: code.to_string(),
                            fmt_u: fmt.trim().to_ascii_uppercase(),
                            dh_l: dh.trim().to_ascii_lowercase(),
                        },
                        &mut root,
                        &mut stack,
                    );
                }
            }
        }
    }
    while let Some((branches, is_boilerplate)) = stack.pop() {
        push_stmt(
            SliceStmt::IfChain {
                branches,
                is_boilerplate,
            },
            &mut root,
            &mut stack,
        );
    }

    fn emit_sliced(
        stmts: &[SliceStmt],
        target_fmt_u: &str,
        target_dh_l: &str,
        indent_level: usize,
        out: &mut Vec<String>,
    ) {
        let indent = "    ".repeat(indent_level);
        for stmt in stmts {
            match stmt {
                SliceStmt::FilterBind { line, fmt_u, dh_l } => {
                    if fmt_u == target_fmt_u && dh_l == target_dh_l {
                        out.push(format!("{indent}{line}"));
                    }
                }
                SliceStmt::IfChain {
                    branches,
                    is_boilerplate,
                } => {
                    if *is_boilerplate && branches.len() == 1 {
                        emit_sliced(&branches[0].body, target_fmt_u, target_dh_l, indent_level, out);
                        continue;
                    }
                    let rendered: Vec<Vec<String>> = branches
                        .iter()
                        .map(|br| {
                            let mut buf = Vec::new();
                            emit_sliced(&br.body, target_fmt_u, target_dh_l, indent_level + 1, &mut buf);
                            buf
                        })
                        .collect();
                    let Some(last_non_empty) = rendered.iter().rposition(|b| !b.is_empty()) else {
                        continue;
                    };
                    for idx in 0..=last_non_empty {
                        out.push(format!("{indent}{}", branches[idx].header));
                        out.extend(rendered[idx].iter().cloned());
                    }
                    out.push(format!("{indent}endif"));
                }
            }
        }
    }

    let mut out = Vec::new();
    emit_sliced(&root, target_fmt_u, target_dh_l, 0, &mut out);
    out
}

pub(crate) fn propagate_sibling_dhash_filters_to_textureless_components_in_package(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    #[derive(Clone)]
    struct SiblingDHashSource {
        src_doc_idx: usize,
        src_sec_idx: usize,
        abs_file: std::path::PathBuf,
        canonical_file: std::path::PathBuf,
        match_confidence: Option<String>,
        default_active: bool,
        is_conditional: bool,
    }

    struct SourceDocEdits {
        namespace: String,
        injected_namespace: bool,
        used_names: HashSet<String>,
        cl_by_key: HashMap<(String, String), String>,
        added_commandlists: Vec<crate::domain::cst::IniCstSection>,
    }

    // 1. Build a package-wide catalog of (FORMAT_UPPER, dhash_lower) -> sibling texture files
    //    from all converted `ps-t[Filter*] = ref Resource*` bindings in component sections,
    //    tracking whether each binding is gated by any non-boilerplate `if/else if/elif/else`
    //    condition as well as its active status under `[Constants]` initial values.
    let mut catalog: HashMap<(String, String), Vec<SiblingDHashSource>> = HashMap::new();
    let mut doc_comp_hashes: Vec<HashSet<String>> = vec![HashSet::new(); workspace.docs.len()];
    for (src_doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        let const_vals = collect_constants_initial_values(&doc.ini);
        let mut seen_in_doc: HashMap<(String, String, std::path::PathBuf), usize> = HashMap::new();
        for (src_sec_idx, sec) in doc.ini.sections.iter().enumerate() {
            if sec.component_id().is_none() {
                continue;
            }
            if let Some(h) = sec.get_value_ref("hash") {
                let hl = h.trim().to_ascii_lowercase();
                if !hl.is_empty() {
                    doc_comp_hashes[src_doc_idx].insert(hl);
                }
            }
            // Stack entries: (branch_active, any_branch_taken_so_far, parent_active, is_boilerplate).
            // Boilerplate runtime guards (`$mod_enabled`, `ResourceMergedSkeleton !== null`) are
            // treated as active and non-conditional so we evaluate user toggle conditions nested inside them.
            let mut cond_stack: Vec<(bool, bool, bool, bool)> = Vec::new();
            for line in &sec.lines {
                let code = line.split(';').next().unwrap_or("").trim();
                let low = code.to_ascii_lowercase();
                if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
                    .filter(|r| r.starts_with(char::is_whitespace))
                {
                    let parent_active = cond_stack.last().is_none_or(|(act, _, _, _)| *act);
                    let expr_low = rest.trim().to_ascii_lowercase();
                    let is_boilerplate = crate::domain::scope_tree::is_boilerplate_component_guard(&expr_low)
                        || expr_low.contains("resourcemergedskeleton");
                    let cond_true = if is_boilerplate {
                        true
                    } else {
                        eval_simple_ini_cond(rest, &const_vals).unwrap_or(false)
                    };
                    let active = parent_active && cond_true;
                    cond_stack.push((active, cond_true, parent_active, is_boilerplate));
                    continue;
                }
                if let Some(rest) = strip_elif_condition(code) {
                    if let Some((active, any_taken, parent_active, is_boilerplate)) = cond_stack.last_mut() {
                        *is_boilerplate = false;
                        if *any_taken {
                            *active = false;
                        } else {
                            let cond_true = eval_simple_ini_cond(rest, &const_vals).unwrap_or(false);
                            *active = *parent_active && cond_true;
                            if cond_true {
                                *any_taken = true;
                            }
                        }
                    }
                    continue;
                }
                if low == "else" {
                    if let Some((active, any_taken, parent_active, is_boilerplate)) = cond_stack.last_mut() {
                        *is_boilerplate = false;
                        *active = *parent_active && !*any_taken;
                        *any_taken = true;
                    }
                    continue;
                }
                if low == "endif" {
                    cond_stack.pop();
                    continue;
                }

                let Some((filter_name, _, res_ref)) = parse_filter_ref_line(line) else {
                    continue;
                };
                if filter_name.to_ascii_lowercase().starts_with("filtersibling_")
                    || res_ref.eq_ignore_ascii_case("null")
                    || res_ref.contains('\\')
                    || res_ref.contains('/')
                {
                    continue;
                }
                let Some(filter_sec) = doc.ini.get_section(&filter_name) else {
                    continue;
                };
                let (Some(fmt), Some(dh)) = (
                    filter_sec.get_value_ref("match_format"),
                    filter_sec.get_value_ref("match_dhash"),
                ) else {
                    continue;
                };
                let Some(res_sec) = doc.ini.get_section(&res_ref) else {
                    continue;
                };
                let Some(raw_filename) = res_sec.get_value_ref("filename") else {
                    continue;
                };
                let cleaned = raw_filename.trim().trim_matches('"').replace('\\', "/");
                if cleaned.is_empty() {
                    continue;
                }
                let abs_file = doc.mod_dir.join(&cleaned);
                if !abs_file.is_file() {
                    continue;
                }
                let canonical_file = canonical_match_key(&abs_file);
                let fmt_upper = fmt.trim().to_ascii_uppercase();
                let dh_lower = dh.trim().to_ascii_lowercase();
                let default_active = cond_stack.last().is_none_or(|(act, _, _, _)| *act);
                let is_conditional = cond_stack.iter().any(|(_, _, _, is_bp)| !*is_bp);
                let dedup_key = (fmt_upper.clone(), dh_lower.clone(), canonical_file.clone());
                let entry_vec = catalog.entry((fmt_upper, dh_lower)).or_default();
                if let Some(&existing_idx) = seen_in_doc.get(&dedup_key) {
                    if default_active {
                        entry_vec[existing_idx].default_active = true;
                    }
                    if is_conditional {
                        entry_vec[existing_idx].is_conditional = true;
                    }
                    continue;
                }
                let match_confidence = filter_sec
                    .get_value_ref("match_confidence")
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                let new_idx = entry_vec.len();
                entry_vec.push(SiblingDHashSource {
                    src_doc_idx,
                    src_sec_idx,
                    abs_file,
                    canonical_file,
                    match_confidence,
                    default_active,
                    is_conditional,
                });
                seen_in_doc.insert(dedup_key, new_idx);
            }
        }
    }

    if catalog.is_empty() {
        return false;
    }

    let mut any_modified = false;
    let mut dirty_docs: BTreeSet<usize> = BTreeSet::new();
    let mut source_edits: HashMap<usize, SourceDocEdits> = HashMap::new();
    let package_root = workspace.root_dir.clone();

    // 2. For each document in the package (whether completely textureless like Zani `ALL/mod.ini`
    //    or `Denia Body_C/mod.ini`, or partially textured like `Denia Interface/mod.ini`), bind
    //    missing sibling filters into each active-draw component according to that document's
    //    own CharacterDHashIndex:
    //    - Mode A (static single texture, unconditional): emit `ResourceSiblingTexture*` +
    //      `FilterSibling_*` in the target INI only (zero mutation on source INI).
    //    - Mode B (dynamic/conditional toggle binding from a single authoritative source INI):
    //      extract `[CommandListSiblingDHash_<dh8>]` in the source INI, ensure deterministic
    //      `namespace`, and invoke `run = CommandList\<ns>\CommandListSiblingDHash_<dh8>` from
    //      the target component (preserving 100% of live key toggles with zero VRAM duplication).
    for (target_idx, target_chars) in doc_chars.iter().enumerate().take(workspace.docs.len()) {
        if workspace.docs[target_idx].read_error.is_some() || target_chars.is_empty() {
            continue;
        }

        struct InjectionPlan {
            comp_sec_idx: usize,
            insert_idx: usize,
            lines: Vec<String>,
            prefix: Option<String>,
        }

        let target_mod_dir = workspace.docs[target_idx].mod_dir.clone();
        let mut comp_doc = workspace.docs[target_idx].ini.clone();
        let mut plans = Vec::new();
        let mut pending_sections = Vec::new();
        let mut res_by_file: HashMap<std::path::PathBuf, String> = HashMap::new();
        for sec in &comp_doc.sections {
            if sec.name.to_ascii_lowercase().starts_with("resourcesiblingtexture") {
                if let Some(raw_fn) = sec.get_value_ref("filename") {
                    let cleaned = raw_fn.trim().trim_matches('"').replace('\\', "/");
                    if !cleaned.is_empty() {
                        let abs = target_mod_dir.join(&cleaned);
                        res_by_file.insert(canonical_match_key(&abs), sec.name.clone());
                    }
                }
            }
        }
        let mut used_names: HashSet<String> = comp_doc.sections.iter().map(|s| s.name.to_ascii_lowercase()).collect();
        let mut next_res_id = 0usize;

        for (comp_sec_idx, comp_sec) in workspace.docs[target_idx].ini.sections.iter().enumerate() {
            let Some((prefix, cid)) = crate::domain::cst::IniCstSection::parse_component_header(&comp_sec.name) else {
                continue;
            };
            let has_existing_sibling_filter = comp_sec.lines.iter().any(|l| {
                parse_filter_ref_line(l).is_some_and(|(_, f_low, _)| f_low.starts_with("filtersibling_"))
                    || parse_sibling_dhash_run_target(l).is_some()
            });
            if !has_existing_sibling_filter
                && !component_uses_texture_override_triggers(&workspace.docs[target_idx].ini, comp_sec)
            {
                continue;
            }
            let mut visited = HashSet::new();
            if !section_has_active_draw(&workspace.docs[target_idx].ini, comp_sec, &mut visited) {
                continue;
            }
            let Some((mut insert_idx, mut indent)) = find_companion_filter_insert_pos(comp_sec) else {
                continue;
            };

            // Track already-bound (FORMAT_UPPER, dhash_lower) in this component for strict idempotency,
            // covering both local `ps-t[Filter*]` and cross-namespace `run = CommandList\...\CommandListSiblingDHash_*`.
            let mut already_bound: HashSet<(String, String)> = HashSet::new();
            for (line_idx, line) in comp_sec.lines.iter().enumerate() {
                if let Some((f_raw, f_low, _)) = parse_filter_ref_line(line) {
                    if f_low.starts_with("filtersibling_") {
                        insert_idx = line_idx + 1;
                        indent = leading_whitespace(line).to_string();
                    }
                    if let Some(f_sec) = comp_doc.get_section(&f_raw) {
                        if let (Some(fmt), Some(dh)) =
                            (f_sec.get_value_ref("match_format"), f_sec.get_value_ref("match_dhash"))
                        {
                            already_bound.insert((fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()));
                        }
                    }
                } else if let Some(run_target) = parse_sibling_dhash_run_target(line) {
                    insert_idx = line_idx + 1;
                    indent = leading_whitespace(line).to_string();
                    if let Some((dest_f, dest_s)) = workspace.graph.resolve_run(target_idx, run_target) {
                        if let Some(dest_doc) = workspace.docs.get(dest_f) {
                            if let Some(dest_sec) = dest_doc.ini.sections.get(dest_s) {
                                for cl_line in &dest_sec.lines {
                                    if let Some((f_raw, _, _)) = parse_filter_ref_line(cl_line) {
                                        if let Some(f_sec) = dest_doc.ini.get_section(&f_raw) {
                                            if let (Some(fmt), Some(dh)) = (
                                                f_sec.get_value_ref("match_format"),
                                                f_sec.get_value_ref("match_dhash"),
                                            ) {
                                                already_bound.insert((
                                                    fmt.trim().to_ascii_uppercase(),
                                                    dh.trim().to_ascii_lowercase(),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Collect expected (FORMAT_UPPER, dhash_lower, confidence_bps) for this component.
            // Restrict owner characters to those whose host components actually match `comp_sec`,
            // preventing sibling form configs linked by shared texture hashes in `doc_chars`
            // (e.g. `DeniaLiberBody` on `Denia`'s `8287b2f2` interface) from polluting wrong component ids.
            let comp_hash_low = comp_sec
                .get_value_ref("hash")
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty());
            let component_owners: Vec<&String> = if let Some(ref ch_hash) = comp_hash_low {
                let matched: Vec<&String> = doc_chars[target_idx]
                    .iter()
                    .filter(|ch| {
                        configs.get(ch.as_str()).is_some_and(|cfg| {
                            cfg.main_hashes.iter().any(|mh| {
                                mh.new.eq_ignore_ascii_case(ch_hash)
                                    || mh.old.iter().any(|o| o.eq_ignore_ascii_case(ch_hash))
                            })
                        })
                    })
                    .collect();
                if !matched.is_empty() {
                    matched
                } else {
                    doc_chars[target_idx].iter().collect()
                }
            } else {
                doc_chars[target_idx].iter().collect()
            };
            let mut expected: Vec<(String, String, Option<u16>)> = Vec::new();
            let mut seen_keys: HashSet<(String, String)> = HashSet::new();
            for char_name in component_owners {
                let Some(dh_idx) = workspace.dhash_indices.get(char_name) else {
                    continue;
                };
                for target in dh_idx.targets_for_component(cid) {
                    for e in &target.dh {
                        let fmt_u = expand_dxgi_format_code(&e.format).to_ascii_uppercase();
                        let dh_l = e.dhash.to_ascii_lowercase();
                        if seen_keys.insert((fmt_u.clone(), dh_l.clone())) {
                            expected.push((fmt_u, dh_l, e.confidence_bps));
                        }
                    }
                    for (_, variants) in &target.state_variants {
                        for e in variants {
                            let fmt_u = expand_dxgi_format_code(&e.format).to_ascii_uppercase();
                            let dh_l = e.dhash.to_ascii_lowercase();
                            if seen_keys.insert((fmt_u.clone(), dh_l.clone())) {
                                expected.push((fmt_u, dh_l, e.confidence_bps));
                            }
                        }
                    }
                }
            }
            if expected.is_empty() {
                continue;
            }

            let mut bind_lines = Vec::new();
            for (fmt_u, dh_l, target_conf_bps) in expected {
                if already_bound.contains(&(fmt_u.clone(), dh_l.clone())) {
                    continue;
                }
                let Some(sources) = catalog.get(&(fmt_u.clone(), dh_l.clone())) else {
                    continue;
                };
                let external: Vec<&SiblingDHashSource> = sources
                    .iter()
                    .filter(|s| {
                        s.src_doc_idx != target_idx
                            && comp_hash_low
                                .as_ref()
                                .is_none_or(|h| !doc_comp_hashes[s.src_doc_idx].contains(h))
                    })
                    .collect();
                if external.is_empty() {
                    continue;
                }

                let unique_files: HashSet<&std::path::PathBuf> = external.iter().map(|s| &s.canonical_file).collect();
                let unique_docs: HashSet<usize> = external.iter().map(|s| s.src_doc_idx).collect();
                let any_conditional = external.iter().any(|s| s.is_conditional);

                if !any_conditional {
                    // Mode A: unconditional binding (single texture, or per-submesh rebinding within
                    // a single source doc where there is no runtime toggle). Multi-source conflicts
                    // across distinct docs with different files are skipped.
                    if unique_files.len() > 1 && unique_docs.len() != 1 {
                        warn!(
                            "Skipping ambiguous sibling dHash ({}, {}) with {} distinct source docs",
                            fmt_u,
                            dh_l,
                            unique_docs.len()
                        );
                        continue;
                    }
                    let src = external
                        .iter()
                        .copied()
                        .find(|s| s.default_active)
                        .unwrap_or(external[0]);
                    let res_name = if let Some(existing) = res_by_file.get(&src.canonical_file) {
                        existing.clone()
                    } else {
                        let mut candidate = format!("ResourceSiblingTexture{next_res_id}");
                        while !used_names.insert(candidate.to_ascii_lowercase()) {
                            next_res_id += 1;
                            candidate = format!("ResourceSiblingTexture{next_res_id}");
                        }
                        next_res_id += 1;
                        let rel_path = relative_forward_path(&target_mod_dir, &src.abs_file);
                        let mut res_sec = crate::domain::cst::IniCstSection::new(&candidate);
                        res_sec.lines = vec![format!("filename = {rel_path}")];
                        pending_sections.push(res_sec);
                        res_by_file.insert(src.canonical_file.clone(), candidate.clone());
                        candidate
                    };

                    let base_filter = format!("FilterSibling_{}", &dh_l[..dh_l.len().min(8)]);
                    let mut filter_name = base_filter.clone();
                    let mut suffix = 2usize;
                    while !used_names.insert(filter_name.to_ascii_lowercase()) {
                        filter_name = format!("{base_filter}_{suffix}");
                        suffix += 1;
                    }

                    let mut filter_lines = vec![format!("match_format = {fmt_u}"), format!("match_dhash = {dh_l}")];
                    let src_bps = src
                        .match_confidence
                        .as_deref()
                        .and_then(|s| s.parse::<f64>().ok())
                        .map(|v| (v * 10000.0).round() as u16);
                    let final_bps = match (target_conf_bps, src_bps) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    if let Some(bps) = final_bps {
                        filter_lines.push(format!("match_confidence = {:.2}", bps as f64 / 10000.0));
                    }
                    let mut filter_sec = crate::domain::cst::IniCstSection::new(&filter_name);
                    filter_sec.lines = filter_lines;
                    pending_sections.push(filter_sec);
                    bind_lines.push(format!("{indent}ps-t[{filter_name}] = ref {res_name}"));
                    already_bound.insert((fmt_u, dh_l));
                } else {
                    // Mode B: dynamic/conditional toggle binding — delegate via source-side CommandList.
                    if unique_docs.len() != 1 {
                        warn!(
                            "Skipping ambiguous sibling dHash ({}, {}) with {} distinct source docs",
                            fmt_u,
                            dh_l,
                            unique_docs.len()
                        );
                        continue;
                    }
                    let src_doc_idx = external[0].src_doc_idx;
                    let src_doc = &workspace.docs[src_doc_idx];

                    let mut seen_secs = HashSet::new();
                    let mut sliced_lines = Vec::new();
                    for s in &external {
                        if seen_secs.insert(s.src_sec_idx) {
                            let part = slice_section_for_dhash(&src_doc.ini, s.src_sec_idx, &fmt_u, &dh_l);
                            if !part.is_empty() {
                                sliced_lines = part;
                                break;
                            }
                        }
                    }
                    // Deduplicate any same-branch filter rebindings (originally separated by submesh
                    // `drawindexed` calls) so `[CommandListSiblingDHash_*]` never violates the
                    // single-binding-per-active-branch invariant.
                    if !sliced_lines.is_empty() {
                        let scope = ScopeTree::parse(&sliced_lines);
                        let mut seen_by_filter: HashMap<String, Vec<usize>> = HashMap::new();
                        let mut keep = vec![true; sliced_lines.len()];
                        for (idx, line) in sliced_lines.iter().enumerate() {
                            if let Some((_, f_low, _)) = parse_filter_ref_line(line) {
                                let bucket = seen_by_filter.entry(f_low).or_default();
                                if bucket.iter().any(|&prev_idx| scope.same_branch(prev_idx, idx)) {
                                    keep[idx] = false;
                                } else {
                                    bucket.push(idx);
                                }
                            }
                        }
                        let mut kept_lines = Vec::with_capacity(sliced_lines.len());
                        for (idx, line) in sliced_lines.into_iter().enumerate() {
                            if keep[idx] {
                                kept_lines.push(line);
                            }
                        }
                        sliced_lines = kept_lines;
                    }
                    if sliced_lines.is_empty() {
                        continue;
                    }

                    let edits = source_edits.entry(src_doc_idx).or_insert_with(|| {
                        let existing_ns = extract_doc_namespace_raw(&src_doc.ini);
                        let (namespace, injected_namespace) = match existing_ns {
                            Some(ns) => (ns, false),
                            None => (
                                build_deterministic_sibling_namespace(
                                    &package_root,
                                    &src_doc.path,
                                    &doc_comp_hashes[src_doc_idx],
                                ),
                                true,
                            ),
                        };
                        let mut cl_by_key = HashMap::new();
                        for sec in &src_doc.ini.sections {
                            if sec.name.to_ascii_lowercase().starts_with("commandlistsiblingdhash_") {
                                for cl_line in &sec.lines {
                                    if let Some((f_raw, _, _)) = parse_filter_ref_line(cl_line) {
                                        if let Some(f_sec) = src_doc.ini.get_section(&f_raw) {
                                            if let (Some(f), Some(d)) = (
                                                f_sec.get_value_ref("match_format"),
                                                f_sec.get_value_ref("match_dhash"),
                                            ) {
                                                cl_by_key
                                                    .entry((
                                                        f.trim().to_ascii_uppercase(),
                                                        d.trim().to_ascii_lowercase(),
                                                    ))
                                                    .or_insert_with(|| sec.name.clone());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        SourceDocEdits {
                            namespace,
                            injected_namespace,
                            used_names: src_doc
                                .ini
                                .sections
                                .iter()
                                .map(|s| s.name.to_ascii_lowercase())
                                .collect(),
                            cl_by_key,
                            added_commandlists: Vec::new(),
                        }
                    });

                    let cl_name = if let Some(existing_cl) = edits.cl_by_key.get(&(fmt_u.clone(), dh_l.clone())) {
                        existing_cl.clone()
                    } else {
                        let base_cl = format!("CommandListSiblingDHash_{}", &dh_l[..dh_l.len().min(8)]);
                        let mut candidate = base_cl.clone();
                        let mut suffix = 2usize;
                        while !edits.used_names.insert(candidate.to_ascii_lowercase()) {
                            candidate = format!("{base_cl}_{suffix}");
                            suffix += 1;
                        }
                        let mut cl_sec = crate::domain::cst::IniCstSection::new(&candidate);
                        cl_sec.lines = sliced_lines;
                        edits.added_commandlists.push(cl_sec);
                        edits.cl_by_key.insert((fmt_u.clone(), dh_l.clone()), candidate.clone());
                        candidate
                    };

                    let cl_leaf = cl_name
                        .strip_prefix("CommandList")
                        .or_else(|| cl_name.strip_prefix("commandlist"))
                        .unwrap_or(&cl_name);
                    bind_lines.push(format!("{indent}run = CommandList\\{}\\{cl_leaf}", edits.namespace));
                    already_bound.insert((fmt_u, dh_l));
                }
            }

            if !bind_lines.is_empty() {
                plans.push(InjectionPlan {
                    comp_sec_idx,
                    insert_idx,
                    lines: bind_lines,
                    prefix: prefix.map(str::to_string),
                });
            }
        }

        if plans.is_empty() {
            continue;
        }

        let mut modified = false;
        let mut lifecycle_prefixes = BTreeSet::new();
        for plan in plans {
            comp_doc.sections[plan.comp_sec_idx]
                .lines
                .splice(plan.insert_idx..plan.insert_idx, plan.lines);
            lifecycle_prefixes.insert(plan.prefix);
            modified = true;
        }

        for prefix in lifecycle_prefixes {
            let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(prefix.as_deref());
            let cleanup_name = crate::domain::cst::IniCstSection::cleanup_commandlist_name(prefix.as_deref());
            if let Some(mut trigger_view) = comp_doc.as_command_list_mut(&trigger_name) {
                if trigger_view.ensure_run_at_top("SnapshotInitialTextures") {
                    modified = true;
                }
            }
            if let Some(mut cleanup_view) = comp_doc.as_command_list_mut(&cleanup_name) {
                if cleanup_view.ensure_run_at_end("RestoreInitialTextures") {
                    modified = true;
                }
            }
        }

        if !pending_sections.is_empty() {
            let insert_at = comp_doc
                .sections
                .iter()
                .rposition(|s| {
                    let low = s.name.to_ascii_lowercase();
                    s.component_id().is_some()
                        || low.starts_with("filtersibling_")
                        || low.starts_with("resourcesiblingtexture")
                })
                .map(|i| i + 1)
                .unwrap_or(comp_doc.sections.len());
            comp_doc.sections.splice(insert_at..insert_at, pending_sections);
            modified = true;
        }

        if modified {
            workspace.docs[target_idx].ini = comp_doc;
            workspace.docs[target_idx].mark_ini_modified();
            workspace.docs[target_idx].record_applied_fixer("DHashConvertFixer");
            dirty_docs.insert(target_idx);
            any_modified = true;
        }
    }

    // 3. Apply accumulated source-side namespace & `[CommandListSiblingDHash_*]` additions.
    for (src_doc_idx, edits) in source_edits {
        if !edits.injected_namespace && edits.added_commandlists.is_empty() {
            continue;
        }
        let doc = &mut workspace.docs[src_doc_idx];
        if edits.injected_namespace {
            insert_namespace_pre_line(&mut doc.ini, &edits.namespace);
        }
        if !edits.added_commandlists.is_empty() {
            let insert_at = doc
                .ini
                .sections
                .iter()
                .rposition(|s| {
                    let low = s.name.to_ascii_lowercase();
                    s.component_id().is_some() || low.starts_with("commandlist")
                })
                .map(|i| i + 1)
                .unwrap_or(doc.ini.sections.len());
            doc.ini.sections.splice(insert_at..insert_at, edits.added_commandlists);
        }
        doc.mark_ini_modified();
        doc.record_applied_fixer("DHashConvertFixer");
        dirty_docs.insert(src_doc_idx);
        any_modified = true;
    }

    for doc_idx in dirty_docs {
        workspace.refresh_graph_for_doc(doc_idx);
    }

    any_modified
}

/// Runs all package-wide cross-file dHash conversion passes in sequence.
pub(crate) fn run_package_cross_file_dhash_passes(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    let hoisted = hoist_companion_overrides_in_package(workspace, configs, doc_chars);
    let converted_cls = convert_cross_file_commandlists_in_package(workspace, configs, doc_chars);
    let migrated_latches = migrate_cross_file_time_latches_in_package(workspace, configs, doc_chars);
    let propagated = propagate_host_filters_to_companion_components_in_package(workspace, doc_chars);
    let sibling_propagated =
        propagate_sibling_dhash_filters_to_textureless_components_in_package(workspace, configs, doc_chars);
    hoisted || converted_cls || migrated_latches || propagated || sibling_propagated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_simple_ini_cond_handles_negation_and_malformed_parens_without_stack_overflow() {
        let vars = HashMap::from([("$a".to_string(), 1.0), ("$b".to_string(), 2.0)]);

        assert_eq!(eval_simple_ini_cond("!($a == 1 && $b == 2)", &vars), Some(false));
        assert_eq!(eval_simple_ini_cond("!($a == 1 && $b == 3)", &vars), Some(true));
        assert_eq!(eval_simple_ini_cond("($a == 1 && $b == 2", &vars), None);
        assert_eq!(eval_simple_ini_cond("$a == 1) && $b == 2", &vars), None);
        assert_eq!(eval_simple_ini_cond("($a == 1 && $b == 2) == 1", &vars), None);
        assert_eq!(
            eval_simple_ini_cond("($a == 1 || $b == 9) && ($b == 2)", &vars),
            Some(true)
        );
    }

    #[test]
    fn slice_section_for_dhash_preserves_else_if_and_unwraps_boilerplate() {
        let ini_text = "\
[TextureOverrideComponent2]
hash = 89d30421
if $mod_enabled
    handling = skip
    if $H == 0
        ps-t[Filter_H] = ref ResH0
    endif
    if $H == -1
        ps-t[Filter_H] = ref ResH1
    endif
    if $swapvar_A == 0
        ps-t[Filter_Other] = ref ResOther
    else if $swapvar_A == 1
        ps-t[Filter_Body] = ref ResBody1
    else
        ps-t[Filter_Body] = ref ResBody2
    endif
    drawindexed = 100, 0, 0
endif

[Filter_H]
match_format = BC7_TYPELESS
match_dhash = 57eaedb200000001

[Filter_Body]
match_format = BC7_TYPELESS
match_dhash = 11e425eeb56874ec

[Filter_Other]
match_format = BC3_TYPELESS
match_dhash = c18440000dc0c048
";
        let doc = IniCstDocument::parse(ini_text);

        let sliced_h = slice_section_for_dhash(&doc, 0, "BC7_TYPELESS", "57eaedb200000001");
        assert_eq!(
            sliced_h,
            vec![
                "if $H == 0",
                "    ps-t[Filter_H] = ref ResH0",
                "endif",
                "if $H == -1",
                "    ps-t[Filter_H] = ref ResH1",
                "endif",
            ]
        );

        let sliced_body = slice_section_for_dhash(&doc, 0, "BC7_TYPELESS", "11e425eeb56874ec");
        assert_eq!(
            sliced_body,
            vec![
                "if $swapvar_A == 0",
                "else if $swapvar_A == 1",
                "    ps-t[Filter_Body] = ref ResBody1",
                "else",
                "    ps-t[Filter_Body] = ref ResBody2",
                "endif",
            ]
        );
    }

    #[test]
    fn propagate_sibling_dhash_hybrid_static_dynamic_conflict_and_idempotency() {
        use crate::config::{Replacement, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::domain::package_workspace::PackageWorkspace;
        use crate::fixers::slot_fix::SlotFixSession;

        let base = std::env::temp_dir().join(format!(
            "wuwa_hybrid_sibling_dhash_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let body_c_dir = base.join("Body_C");
        let body_1_dir = base.join("Body_1");
        let body_2_dir = base.join("Body_2");
        std::fs::create_dir_all(body_1_dir.join("Textures")).unwrap();
        std::fs::create_dir_all(body_2_dir.join("Textures")).unwrap();
        std::fs::create_dir_all(&body_c_dir).unwrap();

        // Create real dummy DDS files so `abs_file.is_file()` succeeds.
        std::fs::write(body_1_dir.join("Textures/static.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/dyn0.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/dyn1.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/conflict_a.dds"), b"DDS ").unwrap();
        std::fs::write(body_2_dir.join("Textures/conflict_b.dds"), b"DDS ").unwrap();

        let body_c_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0

[CommandListCleanupSharedResources]
post ps-t0 = null

[TextureOverrideComponent0]
hash = 8287b2f2
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif
";
        let body_1_ini = "\
; WWMI BETA-8 INI
[Constants]
global persist $swapvar_A = 0

[TextureOverrideComponent0]
hash = 89d30421
if $mod_enabled
    handling = skip
    ps-t[FilterStatic] = ref ResStatic
    if $swapvar_A == 0
        ps-t[FilterDyn] = ref ResDyn0
    else if $swapvar_A == 1
        ps-t[FilterDyn] = ref ResDyn1
    endif
    ps-t[FilterConflict] = ref ResConflictA
    drawindexed = 100, 0, 0
endif

[FilterStatic]
match_format = BC7_UNORM_SRGB
match_dhash = aaaa1111bbbb2222

[FilterDyn]
match_format = BC7_UNORM_SRGB
match_dhash = 11e425eeb56874ec

[FilterConflict]
match_format = BC3_UNORM
match_dhash = cccc3333dddd4444

[ResStatic]
filename = Textures/static.dds

[ResDyn0]
filename = Textures/dyn0.dds

[ResDyn1]
filename = Textures/dyn1.dds

[ResConflictA]
filename = Textures/conflict_a.dds
";
        let body_2_ini = "\
[TextureOverrideComponent0]
hash = 6b2be47e
if $mod_enabled
    handling = skip
    ps-t[FilterConflictB] = ref ResConflictB
    drawindexed = 100, 0, 0
endif

[FilterConflictB]
match_format = BC3_UNORM
match_dhash = cccc3333dddd4444

[ResConflictB]
filename = Textures/conflict_b.dds
";
        let p_c = body_c_dir.join("mod.ini");
        let p_1 = body_1_dir.join("mod.ini");
        let p_2 = body_2_dir.join("mod.ini");
        std::fs::write(&p_c, body_c_ini).unwrap();
        std::fs::write(&p_1, body_1_ini).unwrap();
        std::fs::write(&p_2, body_2_ini).unwrap();

        let configs = HashMap::from([(
            "Denia".to_string(),
            CharacterConfig {
                main_hashes: vec![Replacement {
                    old: vec!["8287b2f2".to_string()],
                    new: "8287b2f2".to_string(),
                }],
                textures: HashMap::from([
                    (
                        "11111111".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("aaaa1111bbbb2222:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "22222222".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("11e425eeb56874ec:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "33333333".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("cccc3333dddd4444:3u").unwrap()],
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        )]);

        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_c.clone(), p_1.clone(), p_2.clone()],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([(
            "Denia".to_string(),
            Arc::new(CharacterDHashIndex::build(configs.get("Denia").unwrap(), &shared)),
        )]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![
            vec!["Denia".to_string()],
            vec!["Denia".to_string()],
            vec!["Denia".to_string()],
        ];

        // First pass: Mode A (static), Mode B (dynamic), and conflict skip.
        let modified =
            propagate_sibling_dhash_filters_to_textureless_components_in_package(&mut ws, &configs, &doc_chars);
        assert!(
            modified,
            "first pass must propagate static and dynamic sibling bindings"
        );

        let target_text = ws.docs[0].ini.to_string();
        let src1_text = ws.docs[1].ini.to_string();
        let src2_text = ws.docs[2].ini.to_string();

        // Mode A: static texture emitted directly on target via FilterSibling_ / ResourceSiblingTexture0.
        assert!(target_text.contains("[FilterSibling_aaaa1111]"));
        assert!(target_text.contains("ps-t[FilterSibling_aaaa1111] = ref ResourceSiblingTexture0"));
        assert!(!src1_text.contains("CommandListSiblingDHash_aaaa1111"));

        // Mode B: dynamic toggle delegated via source-side CommandListSiblingDHash_11e425ee + namespace.
        assert!(src1_text.contains("namespace = SiblingDHash\\Body_1_"));
        assert!(src1_text.contains("[CommandListSiblingDHash_11e425ee]"));
        assert!(src1_text.contains("else if $swapvar_A == 1"));
        assert!(target_text.contains("run = CommandList\\SiblingDHash\\Body_1_"));
        assert!(target_text.contains("\\SiblingDHash_11e425ee"));
        assert!(
            !target_text.contains("dyn0.dds"),
            "Mode B must not duplicate dynamic textures"
        );

        // Multi-source conflict (`cccc3333dddd4444` in both Body_1 and Body_2): skipped cleanly.
        assert!(!target_text.contains("cccc3333"));
        assert!(!src1_text.contains("CommandListSiblingDHash_cccc3333"));
        assert_eq!(src2_text, body_2_ini, "untouched sibling doc must not be modified");

        // Second pass: strict idempotency (no-op).
        let modified_again =
            propagate_sibling_dhash_filters_to_textureless_components_in_package(&mut ws, &configs, &doc_chars);
        assert!(!modified_again, "second pass must be strictly idempotent");
        assert_eq!(ws.docs[0].ini.to_string(), target_text);
        assert_eq!(ws.docs[1].ini.to_string(), src1_text);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hoist_companion_with_foreign_skip_components_and_duplicate_override_names() {
        use crate::config::{Replacement, TextureMeta, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::fixers::slot_fix::SlotFixSession;

        let base = std::env::temp_dir().join(format!("wmf_hoist_foreign_skip_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("Textures")).unwrap();
        std::fs::write(base.join("Textures/Diffuse.dds"), b"DDS ").unwrap();
        std::fs::write(base.join("Textures/Normal.dds"), b"DDS ").unwrap();

        let host_ini = r#"[Constants]
global $object_detected = 0

[TextureOverrideComponent3]
hash = 7e400733
match_first_index = 75930
match_index_count = 97926
$object_detected = 1
drawindexed = 100, 0, 0

[TextureOverrideComponent6]
hash = 7e400733
match_first_index = 301470
match_index_count = 7344
$object_detected = 1
drawindexed = 200, 0, 0
"#;

        let comp_ini = r#"[TextureOverrideComponent0.A]
hash = 34c0d81d
handling = skip

[ResourceDiffuse]
filename = Textures/Diffuse.dds

[ResourceNormal]
filename = Textures/Normal.dds

[TextureOverrideTexture1]
hash = 179ec8b9
if $object_detected
    this = ResourceDiffuse
endif

[TextureOverrideTexture1]
hash = deadbeef
if $object_detected
    this = ResourceNormal
endif

[TextureOverrideTexture17]
hash = cecc13eb
if $object_detected
    this = ResourceNormal
endif
"#;

        let p_host = base.join("mod.ini");
        let p_comp = base.join("1.ini");
        std::fs::write(&p_host, host_ini).unwrap();
        std::fs::write(&p_comp, comp_ini).unwrap();

        let configs = HashMap::from([(
            "Lynae".to_string(),
            CharacterConfig {
                main_hashes: vec![Replacement {
                    old: vec!["0c33d628".to_string()],
                    new: "7e400733".to_string(),
                }],
                textures: HashMap::from([
                    (
                        "179ec8b9".to_string(),
                        TextureNode {
                            meta: Some(TextureMeta {
                                id: vec![3],
                                slot: Some(vec![3]),
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("6dd796f6ac4a4e6a:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "cecc13eb".to_string(),
                        TextureNode {
                            meta: Some(TextureMeta {
                                id: vec![6],
                                slot: Some(vec![0, 4]),
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("d4a6c2d672dbc84a:7u").unwrap()],
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        )]);

        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_host.clone(), p_comp.clone()],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([(
            "Lynae".to_string(),
            Arc::new(CharacterDHashIndex::build(configs.get("Lynae").unwrap(), &shared)),
        )]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![vec!["Lynae".to_string()], vec!["Lynae".to_string()]];

        assert!(
            hoist_companion_overrides_in_package(&mut ws, &configs, &doc_chars),
            "companion INI with foreign skip-only component headers must still hoist character overrides"
        );

        let host_out = ws.docs[0].ini.to_string();
        let comp_out = ws.docs[1].ini.to_string();
        assert!(host_out.contains("6dd796f6ac4a4e6a"));
        assert!(host_out.contains("d4a6c2d672dbc84a"));
        assert!(host_out.contains("Textures/Diffuse.dds"));
        assert!(host_out.contains("Textures/Normal.dds"));

        // Foreign skip component and unconvertible duplicate [TextureOverrideTexture1] must stay intact.
        assert!(comp_out.contains("[TextureOverrideComponent0.A]"));
        assert!(comp_out.contains("hash = deadbeef"));
        assert!(!comp_out.contains("hash = 179ec8b9"));
        assert!(!comp_out.contains("hash = cecc13eb"));

        // Pass 2 must be strictly idempotent.
        assert!(!hoist_companion_overrides_in_package(&mut ws, &configs, &doc_chars));
        assert_eq!(ws.docs[0].ini.to_string(), host_out);
        assert_eq!(ws.docs[1].ini.to_string(), comp_out);

        let _ = std::fs::remove_dir_all(&base);
    }
}

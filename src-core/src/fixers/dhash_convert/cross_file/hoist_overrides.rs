use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
};

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, expand_dxgi_format_code},
    domain::{
        asset_inventory::{ResourceInventory, collect_host_components_for_config, normalize_resource_ref},
        control_flow::ControlFlowBlock,
        cst::IniCstDocument,
        dhash_lifecycle::{OverridePlan, classify_override_section, transform_this_for_filter},
        filter_registry::FilterRegistry,
        package_workspace::PackageWorkspace,
    },
};

use super::super::pattern_a::{collect_override_owned_dhashes, select_target_entries};
use super::{
    collect_component_filter_keys_in_doc, collect_constants_vars, ensure_mirrored_resource_in_host,
    extract_raw_namespace, qualify_namespaced_resource_name,
};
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

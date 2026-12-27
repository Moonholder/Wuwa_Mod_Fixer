use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use log::warn;

use crate::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, expand_dxgi_format_code},
    domain::{
        asset_inventory::{collect_host_components_for_config, normalize_resource_ref},
        filter_registry::FilterRegistry,
        package_workspace::PackageWorkspace,
        scope_tree::{ScopeTree, apply_section_patch},
    },
    infra::ini_syntax::parse_line_ref,
};

use super::super::{
    analyze::analyze_mod_document_with_context,
    collect_pending_slots_for_path,
    pattern_b::{
        collect_existing_filter_bindings, has_same_branch_emitted_filter, is_resource_compatible_with_r8,
        parse_convertible_slot_line, select_form_b_candidates, select_form_b_entry_matches,
    },
};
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
                super::super::pattern_a::collect_override_owned_dhashes(&workspace.docs[doc_idx].ini, &index)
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

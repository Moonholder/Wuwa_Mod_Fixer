use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

use log::warn;

use crate::{
    config::{CharacterConfig, expand_dxgi_format_code},
    domain::{cst::IniCstDocument, package_workspace::PackageWorkspace, scope_tree::ScopeTree},
    infra::{
        ini_syntax::parse_line_ref,
        path::{canonical_match_key, relative_forward_path},
    },
};

use super::super::state_trigger::{leading_whitespace, parse_filter_ref_line};
use super::host_propagation::{
    component_uses_texture_override_triggers, find_companion_filter_insert_pos, section_has_active_draw,
};
use super::ini_eval::{collect_constants_initial_values, eval_simple_ini_cond, strip_elif_condition};
use super::section_slice::slice_section_for_dhash;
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
            // Also track sibling-propagated `(fmt, dh)` pairs separately so missing `state_variants`
            // (e.g. `Charged` variants absent from a sibling INI) can safely inherit the parent sibling
            // texture without hijacking local non-sibling bindings.
            let mut already_bound: HashSet<(String, String)> = HashSet::new();
            let mut already_bound_sibling: HashSet<(String, String)> = HashSet::new();
            for (line_idx, line) in comp_sec.lines.iter().enumerate() {
                if let Some((f_raw, f_low, _)) = parse_filter_ref_line(line) {
                    let is_sibling = f_low.starts_with("filtersibling_");
                    if is_sibling {
                        insert_idx = line_idx + 1;
                        indent = leading_whitespace(line).to_string();
                    }
                    if let Some(f_sec) = comp_doc.get_section(&f_raw) {
                        if let (Some(fmt), Some(dh)) =
                            (f_sec.get_value_ref("match_format"), f_sec.get_value_ref("match_dhash"))
                        {
                            let key = (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase());
                            if is_sibling {
                                already_bound_sibling.insert(key.clone());
                            }
                            already_bound.insert(key);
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
            let mut parent_keys_by_variant: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
            for char_name in component_owners {
                let Some(dh_idx) = workspace.dhash_indices.get(char_name) else {
                    continue;
                };
                for target in dh_idx.targets_for_component(cid) {
                    let mut base_keys: Vec<(String, String)> = Vec::new();
                    for e in &target.dh {
                        let fmt_u = expand_dxgi_format_code(&e.format).to_ascii_uppercase();
                        let dh_l = e.dhash.to_ascii_lowercase();
                        base_keys.push((fmt_u.clone(), dh_l.clone()));
                        if seen_keys.insert((fmt_u.clone(), dh_l.clone())) {
                            expected.push((fmt_u, dh_l, e.confidence_bps));
                        }
                    }
                    for (_, variants) in &target.state_variants {
                        for e in variants {
                            let fmt_u = expand_dxgi_format_code(&e.format).to_ascii_uppercase();
                            let dh_l = e.dhash.to_ascii_lowercase();
                            let var_key = (fmt_u.clone(), dh_l.clone());
                            let parents = parent_keys_by_variant.entry(var_key.clone()).or_default();
                            for bk in &base_keys {
                                if bk != &var_key && !parents.contains(bk) {
                                    parents.push(bk.clone());
                                }
                            }
                            if seen_keys.insert(var_key) {
                                expected.push((fmt_u, dh_l, e.confidence_bps));
                            }
                        }
                    }
                }
            }
            if expected.is_empty() {
                continue;
            }
            // Process base entries before derived state-variant entries so Mode A fallback can
            // inherit a parent propagated in the same pass regardless of alphabetical hash order.
            expected
                .sort_by_key(|(fmt_u, dh_l, _)| parent_keys_by_variant.contains_key(&(fmt_u.clone(), dh_l.clone())));

            let lookup_external = |key: &(String, String)| -> Vec<&SiblingDHashSource> {
                catalog
                    .get(key)
                    .map(|sources| {
                        sources
                            .iter()
                            .filter(|s| {
                                s.src_doc_idx != target_idx
                                    && comp_hash_low
                                        .as_ref()
                                        .is_none_or(|h| !doc_comp_hashes[s.src_doc_idx].contains(h))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };

            let mut bind_lines = Vec::new();
            let mut propagated_mode_a: HashSet<(String, String)> = HashSet::new();
            for (fmt_u, dh_l, target_conf_bps) in expected {
                let key = (fmt_u.clone(), dh_l.clone());
                if already_bound.contains(&key) {
                    continue;
                }
                let direct_external = lookup_external(&key);
                let (external, is_variant_fallback) = if !direct_external.is_empty() {
                    (direct_external, false)
                } else if let Some(parent_keys) = parent_keys_by_variant.get(&key) {
                    // When a sibling INI only carries the base state (e.g. `SuisuiHairpin` carrying
                    // Normal `bf997bb0` without Charged `0c9de429`), inherit the parent's Mode A
                    // sibling texture if the parent itself was propagated via `FilterSibling_*`.
                    let mut fallback = Vec::new();
                    for pk in parent_keys {
                        if !propagated_mode_a.contains(pk) && !already_bound_sibling.contains(pk) {
                            continue;
                        }
                        let parent_ext = lookup_external(pk);
                        if !parent_ext.is_empty() && !parent_ext.iter().any(|s| s.is_conditional) {
                            fallback = parent_ext;
                            break;
                        }
                    }
                    if fallback.is_empty() {
                        continue;
                    }
                    (fallback, true)
                } else {
                    continue;
                };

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
                    let src_bps = if is_variant_fallback {
                        None
                    } else {
                        src.match_confidence
                            .as_deref()
                            .and_then(|s| s.parse::<f64>().ok())
                            .map(|v| (v * 10000.0).round() as u16)
                    };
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
                    already_bound.insert((fmt_u.clone(), dh_l.clone()));
                    already_bound_sibling.insert((fmt_u.clone(), dh_l.clone()));
                    propagated_mode_a.insert((fmt_u, dh_l));
                } else {
                    // Mode B: dynamic/conditional toggle binding 閳?delegate via source-side CommandList.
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

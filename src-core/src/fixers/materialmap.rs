// src-core/src/fixers/materialmap.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use log::{info, warn};

use crate::{
    config::{CharacterConfig, MaterialmapAdaptRule},
    domain::{
        asset_inventory::normalize_resource_ref,
        asset_store::AssetStore,
        control_flow::ControlFlowBlock,
        cst::{IniCstDocument, IniCstSection},
        package_workspace::PackageWorkspace,
        symbol_graph::SymbolGraph,
        texture_binding::{BindOutcome, BindTargetRequest, TextureBindingQuery, TextureBindingService, TextureTarget},
    },
    errors::FixerError,
    fixers::traits::FixerContext,
    infra::{dds::MaterialmapMode, path::relative_forward_path},
};

pub struct MaterialmapFixer;

impl MaterialmapFixer {
    /// Resolve source Lightmap hash for the target component.
    fn resolve_source_lightmap(config: &crate::config::CharacterConfig, rule: &MaterialmapAdaptRule) -> Option<String> {
        rule.source_lightmap_hash
            .clone()
            .or_else(|| TextureTarget::find_hash_by_role(config, rule.component_id as u32, "L"))
    }

    /// Check whether the mod, document, or sibling package INIs already have an override for the target material hash.
    fn is_already_adapted(
        ini: &IniCstDocument,
        original_hashes: &HashSet<String>,
        target_mat_hash: &str,
        mat_target: &TextureTarget,
        target_comp_id: u32,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
    ) -> bool {
        let target_lower = target_mat_hash.to_lowercase();
        let target_ovr_name = format!("TextureOverride_Replace_{}", target_mat_hash).to_lowercase();

        // 1. If original mod already targeted this material hash, do not touch it
        if original_hashes.contains(&target_lower) {
            return true;
        }

        // 2. If modern replacement override or resource section exists
        if ini.has_section(&target_ovr_name) || ini.has_section(&format!("ResourceTexture_Replace_{}", target_mat_hash))
        {
            return true;
        }

        // 3. If an equivalent dHash Filter is already bound in the target component or anywhere in the package
        let query = TextureBindingQuery::new(ini).with_symbol_graph(symbol_graph, current_file);
        if query.has_component_filter_binding(mat_target, Some(target_comp_id))
            || query.has_any_override_or_filter_in_package(mat_target)
        {
            return true;
        }

        // 4. If any existing override section matches target material hash
        ini.iter_texture_overrides()
            .any(|sec| sec.name.to_lowercase() == target_ovr_name || sec.matches_texture_hash(target_mat_hash))
    }

    fn remap_this_ast(cf: &mut ControlFlowBlock, old_to_new_res: &HashMap<String, String>) {
        cf.transform_resource_bindings(|key, val| {
            if key.eq_ignore_ascii_case("this") {
                let (has_ref, res_name) = normalize_resource_ref(val)?;
                let target_res = if let Some(target_res) = old_to_new_res.get(&res_name.to_lowercase()) {
                    target_res.as_str()
                } else if let Some(single_res) = (old_to_new_res.len() == 1)
                    .then(|| old_to_new_res.values().next())
                    .flatten()
                {
                    single_res.as_str()
                } else {
                    return None;
                };
                if has_ref {
                    Some(format!("ref {}", target_res))
                } else {
                    Some(target_res.to_string())
                }
            } else {
                None
            }
        });
    }

    /// Export Discrete Partitioned Material Index Maps (L8 PNG) via staged [`AssetStore`]
    /// and generate corresponding CST Resource sections.
    #[allow(clippy::too_many_arguments)]
    fn export_materialmap_resources(
        base_dir: &Path,
        host_dir: &Path,
        comp_id: u8,
        mode: MaterialmapMode,
        target_mat_hash: &str,
        referenced_resources: &[String],
        ini: &IniCstDocument,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
        assets: &mut AssetStore,
    ) -> Result<(HashMap<String, String>, Vec<IniCstSection>, bool), FixerError> {
        // Phase 1: Collect export tasks (metadata only, no IO)
        struct ExportTask {
            old_res_name_lower: String,
            new_res_name: String,
            new_filename: String,
            input_path: PathBuf,
            output_path: PathBuf,
        }

        let mut tasks = Vec::new();

        for (idx, old_res_name) in referenced_resources.iter().enumerate() {
            let (old_filename, input_opt, output_dir) = if let Some(f) = ini
                .get_section(old_res_name)
                .and_then(|s| s.get_unquoted_value("filename"))
            {
                let input = crate::infra::fs::resolve_relative_path(base_dir, &f);
                (f, input, base_dir.to_path_buf())
            } else if let Some(info) = symbol_graph.and_then(|g| g.resolve_resource_info(current_file, old_res_name)) {
                let Some(f) = info.filename.clone() else {
                    continue;
                };
                let input = info.resolved_disk_path();
                (f, input, info.declaring_dir)
            } else {
                continue;
            };

            let lower_fname = old_filename.to_lowercase();
            if lower_fname.ends_with("_r8.jpg") || lower_fname.ends_with("_r8.png") {
                continue;
            }

            let file_stem = Path::new(&old_filename)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(old_res_name);

            let last_token = file_stem.split_whitespace().last().unwrap_or(file_stem);
            let sub_id = last_token.strip_prefix("t=").unwrap_or(last_token);

            let clean_sub_id: String = sub_id
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();

            let new_res_name = if idx == 0 {
                format!("ResourceTexture_Replace_{}", target_mat_hash)
            } else {
                format!("ResourceTexture_Replace_{}_{}", target_mat_hash, clean_sub_id)
            };

            if let Some(input_path) = input_opt {
                if assets.exists(&input_path) {
                    let output_rel = format!("Textures/{}_c{}_r8.png", file_stem, comp_id);
                    let output_path = output_dir.join(&output_rel);
                    let new_filename = if output_dir == host_dir {
                        output_rel
                    } else {
                        relative_forward_path(host_dir, &output_path)
                    };

                    tasks.push(ExportTask {
                        old_res_name_lower: old_res_name.to_lowercase(),
                        new_res_name,
                        new_filename,
                        input_path,
                        output_path,
                    });
                } else {
                    warn!("Source Lightmap texture file does not exist: {}", input_path.display());
                }
            }
        }

        if tasks.is_empty() {
            return Ok((HashMap::new(), Vec::new(), false));
        }

        // Phase 2: Export with package-shared AssetStore caching and deduplication
        let mut old_to_new_res = HashMap::new();
        let mut new_res_sections = Vec::new();
        let mut any_file_created = false;

        for task in &tasks {
            if let Some((existing_output, cached_bytes)) = assets.get_cached_materialmap(&task.input_path, mode) {
                let existing_output = existing_output.to_path_buf();
                let cached_clone = Arc::clone(cached_bytes);
                if existing_output != task.output_path {
                    assets.stage_create_or_overwrite(&task.output_path, cached_clone.as_ref().clone());
                    info!(
                        "Reused identical Component {} Materialmap: {} -> {}",
                        comp_id,
                        existing_output.display(),
                        task.output_path.display()
                    );
                    any_file_created = true;
                }
            } else {
                let t_read = std::time::Instant::now();
                let decoded_img = match assets.get_or_decode_dds_rgba(&task.input_path) {
                    Ok(img) => img,
                    Err(e) => {
                        warn!(
                            "Failed to read/decode source DDS ({}): {:?}",
                            task.input_path.display(),
                            e
                        );
                        continue;
                    }
                };
                crate::domain::pipeline::record_prof("materialmap::read_dds", t_read.elapsed().as_micros() as u64);

                let t_export = std::time::Instant::now();
                if matches!(mode, MaterialmapMode::DiscretePartition { .. })
                    && crate::infra::dds::is_blank_lightmap(&decoded_img)
                {
                    info!(
                        "Skipping Component {} Materialmap synthesis for blank/dummy Lightmap: {}",
                        comp_id,
                        task.input_path.display()
                    );
                    continue;
                }
                info!(
                    "Exporting Component {} Materialmap (PNG): {} -> {}",
                    comp_id,
                    task.input_path.display(),
                    task.output_path.display()
                );
                let png_bytes = match crate::infra::dds::encode_materialmap_png_bytes(&decoded_img, mode) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        warn!(
                            "Failed to encode Component {} Materialmap ({}): {:?}",
                            comp_id,
                            task.input_path.display(),
                            e
                        );
                        continue;
                    }
                };
                let arc_bytes = Arc::new(png_bytes.clone());
                assets.stage_create_or_overwrite(&task.output_path, png_bytes);
                any_file_created = true;
                crate::domain::pipeline::record_prof("materialmap::export_png", t_export.elapsed().as_micros() as u64);
                assets.cache_materialmap(&task.input_path, mode, task.output_path.clone(), arc_bytes);
            }

            let mut new_res_sec = IniCstSection::new(&task.new_res_name);
            new_res_sec.as_resource_view_mut().set_filename(&task.new_filename);
            new_res_sections.push(new_res_sec);

            old_to_new_res.insert(task.old_res_name_lower.clone(), task.new_res_name.clone());
        }

        Ok((old_to_new_res, new_res_sections, any_file_created))
    }

    /// Resolves cross-file Lightmap overrides in sibling INIs when a host document lacks a local Lightmap binding.
    pub(crate) fn run_package_cross_file(
        workspace: &mut PackageWorkspace,
        configs: &HashMap<String, CharacterConfig>,
        doc_chars: &[Vec<String>],
    ) -> Result<bool, FixerError> {
        if workspace.docs.len() < 2 {
            return Ok(false);
        }

        let mut any_work_done = false;
        let shared_textures = Arc::clone(&workspace.shared_textures);

        for host_idx in 0..workspace.docs.len() {
            if workspace.docs[host_idx].read_error.is_some() {
                continue;
            }
            let chars_for_host = doc_chars[host_idx].clone();
            if chars_for_host.is_empty() {
                continue;
            }

            for char_name in chars_for_host {
                let Some(config) = configs.get(&char_name) else {
                    continue;
                };
                let Some(adapt_rules) = config.materialmap_adapt.as_ref().filter(|r| !r.is_empty()) else {
                    continue;
                };

                for rule in adapt_rules {
                    let target_comp_id = rule.component_id;
                    let comp_section_name = format!("TextureOverrideComponent{}", target_comp_id);
                    if !workspace.docs[host_idx].ini.has_section(&comp_section_name) {
                        continue;
                    }

                    let target_mat_hash = &rule.material_hash;
                    let Some(source_lightmap_hash) = Self::resolve_source_lightmap(config, rule) else {
                        continue;
                    };

                    let mat_target = TextureTarget::from_hash(config, &shared_textures, target_mat_hash);
                    let light_target = TextureTarget::from_hash(config, &shared_textures, &source_lightmap_hash);

                    if Self::is_already_adapted(
                        &workspace.docs[host_idx].ini,
                        &workspace.docs[host_idx].original_hashes,
                        target_mat_hash,
                        &mat_target,
                        target_comp_id as u32,
                        Some(&workspace.graph),
                        Some(&workspace.docs[host_idx].path),
                    ) {
                        continue;
                    }

                    // Skip if local document already owns a Lightmap binding (handled by local pass).
                    if TextureBindingQuery::new(&workspace.docs[host_idx].ini)
                        .with_symbol_graph(Some(&workspace.graph), Some(&workspace.docs[host_idx].path))
                        .extract_binding_ast(&light_target, Some(target_comp_id as u32))
                        .is_some()
                    {
                        continue;
                    }

                    let mut found_source: Option<(usize, ControlFlowBlock)> = None;
                    for (src_idx, src_chars) in doc_chars.iter().enumerate().take(workspace.docs.len()) {
                        if src_idx == host_idx || workspace.docs[src_idx].read_error.is_some() {
                            continue;
                        }
                        if !src_chars.iter().any(|c| c == &char_name) {
                            continue;
                        }
                        let src_doc = &workspace.docs[src_idx];
                        let src_involves = light_target
                            .all_hashes
                            .iter()
                            .any(|h| src_doc.original_hashes.contains(h))
                            || !TextureBindingQuery::new(&src_doc.ini)
                                .matching_filter_names(&light_target)
                                .is_empty();
                        if !src_involves {
                            continue;
                        }
                        let src_query = TextureBindingQuery::new(&src_doc.ini)
                            .with_symbol_graph(Some(&workspace.graph), Some(&src_doc.path));
                        if let Some((src_cf, _)) =
                            src_query.extract_binding_ast(&light_target, Some(target_comp_id as u32))
                        {
                            found_source = Some((src_idx, src_cf));
                            break;
                        }
                    }

                    let Some((src_idx, mut src_light_cf)) = found_source else {
                        continue;
                    };

                    let mask_mode = match (rule.skin_value, rule.clothing_value) {
                        (Some(skin_val), Some(clothing_val)) => MaterialmapMode::DiscretePartition {
                            skin_value: skin_val,
                            clothing_value: clothing_val,
                        },
                        (Some(skin_val), None) => MaterialmapMode::SkinOverrideWithG { skin_value: skin_val },
                        (None, _) => MaterialmapMode::PassThroughG,
                    };

                    let referenced_resources = src_light_cf.collect_referenced_resources();
                    if referenced_resources.is_empty() {
                        continue;
                    }

                    let src_dir = workspace.docs[src_idx].mod_dir.clone();
                    let src_path = workspace.docs[src_idx].path.clone();
                    let host_dir = workspace.docs[host_idx].mod_dir.clone();
                    let (old_to_new_res, new_res_sections, file_created) = Self::export_materialmap_resources(
                        &src_dir,
                        &host_dir,
                        target_comp_id,
                        mask_mode,
                        target_mat_hash,
                        &referenced_resources,
                        &workspace.docs[src_idx].ini,
                        Some(&workspace.graph),
                        Some(&src_path),
                        &mut workspace.assets,
                    )?;

                    if file_created {
                        any_work_done = true;
                    }
                    if old_to_new_res.is_empty() {
                        continue;
                    }

                    Self::remap_this_ast(&mut src_light_cf, &old_to_new_res);
                    let anchor_res = new_res_sections.last().map(|s| s.name.clone());
                    let host_ini = &mut workspace.docs[host_idx].ini;
                    let res_anchor = host_ini
                        .sections
                        .iter()
                        .rfind(|s| s.name.to_ascii_lowercase().starts_with("resource"))
                        .map(|s| s.name.clone());

                    let res_inserted = if let Some(ref anchor) = res_anchor {
                        if !host_ini.insert_sections_after(anchor, new_res_sections.clone()) {
                            host_ini.push_sections_if_missing(new_res_sections)
                        } else {
                            true
                        }
                    } else {
                        host_ini.push_sections_if_missing(new_res_sections)
                    };

                    let cached_idx = workspace.dhash_indices.get(&char_name).map(|a| a.as_ref());
                    let target_ovr_name = format!("TextureOverride_Replace_{}", target_mat_hash);
                    let outcome = TextureBindingService::new(host_ini, config, &workspace.options)
                        .with_dhash_index(cached_idx)
                        .bind_target(
                            &mat_target,
                            BindTargetRequest {
                                template_cf: src_light_cf,
                                target_cids: vec![target_comp_id as u32],
                                anchor_res,
                                legacy_section_name: target_ovr_name,
                                legacy_anchor_section: res_anchor,
                                wrap_object_detected_in_legacy: false,
                                ensure_object_detected_global_in_legacy: false,
                            },
                        );

                    let mut host_ini_modified = res_inserted;
                    match outcome {
                        BindOutcome::BoundDHash | BindOutcome::BoundLegacy => {
                            host_ini_modified = true;
                        }
                        BindOutcome::Unchanged => {}
                    }

                    if host_ini_modified {
                        workspace.docs[host_idx].mark_ini_modified();
                        workspace.docs[host_idx].record_applied_fixer("MaterialmapFixer");
                        workspace.refresh_graph_for_doc(host_idx);
                        any_work_done = true;
                    }
                }
            }
        }

        Ok(any_work_done)
    }
}

impl crate::domain::pipeline::PipelineFixer for MaterialmapFixer {
    fn name(&self) -> &'static str {
        "MaterialmapFixer"
    }

    fn stage(&self) -> crate::domain::pipeline::PipelineStage {
        crate::domain::pipeline::PipelineStage::FeatureAdapt
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let adapt_rules = match &ctx.config.materialmap_adapt {
            Some(rules) if !rules.is_empty() => rules,
            _ => return Ok(false),
        };

        let mut ini_modified = false;
        let mut any_work_done = false;
        let base_dir = ctx.file_path().parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        let current_file = ctx.file_path().to_path_buf();

        let shared_textures = ctx.shared_textures();

        for rule in adapt_rules {
            let target_mat_hash = &rule.material_hash;
            let target_comp_id = rule.component_id;

            let source_lightmap_hash = match Self::resolve_source_lightmap(ctx.config, rule) {
                Some(h) => h,
                None => continue,
            };

            let mat_target = TextureTarget::from_hash(ctx.config, &shared_textures, target_mat_hash);
            let light_target = TextureTarget::from_hash(ctx.config, &shared_textures, &source_lightmap_hash);

            let (involves_mat, involves_light) = {
                let query = ctx.texture_query();
                let mat = mat_target.all_hashes.iter().any(|h| ctx.original_hashes().contains(h))
                    || !query.matching_filter_names(&mat_target).is_empty();
                let light = light_target
                    .all_hashes
                    .iter()
                    .any(|h| ctx.original_hashes().contains(h))
                    || !query.matching_filter_names(&light_target).is_empty();
                (mat, light)
            };

            if !involves_mat && !involves_light {
                continue;
            }

            // If already adapted or if mod/package already includes target material override, skip
            if Self::is_already_adapted(
                ctx.ini(),
                ctx.original_hashes(),
                target_mat_hash,
                &mat_target,
                target_comp_id as u32,
                ctx.symbol_graph().map(|g| g.as_ref()),
                Some(&current_file),
            ) {
                continue;
            }

            let Some((mut src_light_cf, src_anchor_name)) = ctx
                .texture_query()
                .extract_binding_ast(&light_target, Some(target_comp_id as u32))
            else {
                continue;
            };

            let mask_mode = match (rule.skin_value, rule.clothing_value) {
                (Some(skin_val), Some(clothing_val)) => MaterialmapMode::DiscretePartition {
                    skin_value: skin_val,
                    clothing_value: clothing_val,
                },
                (Some(skin_val), None) => MaterialmapMode::SkinOverrideWithG { skin_value: skin_val },
                (None, _) => MaterialmapMode::PassThroughG,
            };

            let referenced_resources = src_light_cf.collect_referenced_resources();
            if referenced_resources.is_empty() {
                continue;
            }

            let (ini, symbol_graph, assets) = (
                &ctx.mod_ctx.ini,
                ctx.mod_ctx.symbol_graph.as_deref(),
                &mut ctx.mod_ctx.assets,
            );

            let (old_to_new_res, new_res_sections, file_created) = Self::export_materialmap_resources(
                &base_dir,
                &base_dir,
                target_comp_id,
                mask_mode,
                target_mat_hash,
                &referenced_resources,
                ini,
                symbol_graph,
                Some(&current_file),
                assets,
            )?;

            if file_created {
                any_work_done = true;
            }

            if old_to_new_res.is_empty() {
                continue;
            }

            let matching_mat_indices = ctx.texture_query().matching_legacy_override_indices(&mat_target);

            if !matching_mat_indices.is_empty() {
                let mut any_sec_changed = false;
                for &mat_idx in &matching_mat_indices {
                    let sec = &mut ctx.ini_mut().sections[mat_idx];
                    let old_lines = sec.lines.clone();
                    let mut cf = sec.to_control_flow();
                    Self::remap_this_ast(&mut cf, &old_to_new_res);
                    sec.apply_control_flow(&cf);
                    if sec.lines != old_lines {
                        any_sec_changed = true;
                    }
                }

                let inserted = ctx
                    .ini_mut()
                    .insert_sections_if_missing(matching_mat_indices[0], new_res_sections);
                if any_sec_changed || inserted {
                    info!(
                        "Updated existing materialmap override and LODs for Component {}",
                        target_comp_id
                    );
                    ini_modified = true;
                    any_work_done = true;
                }
            } else {
                let target_ovr_name = format!("TextureOverride_Replace_{}", target_mat_hash);
                let use_dhash_preview = ctx.options().enable_dhash_convert
                    && !mat_target.dh.is_empty()
                    && ctx
                        .ini()
                        .has_section(&format!("TextureOverrideComponent{}", target_comp_id));
                if !use_dhash_preview && ctx.ini().has_section(&target_ovr_name) {
                    continue;
                }

                Self::remap_this_ast(&mut src_light_cf, &old_to_new_res);
                let anchor_res = new_res_sections.last().map(|s| s.name.clone());
                let res_anchor = src_anchor_name.clone().or_else(|| {
                    ctx.ini()
                        .sections
                        .iter()
                        .rfind(|s| s.name.to_ascii_lowercase().starts_with("resource"))
                        .map(|s| s.name.clone())
                });

                let res_inserted = if let Some(ref anchor) = res_anchor {
                    if !ctx.ini_mut().insert_sections_after(anchor, new_res_sections.clone()) {
                        ctx.ini_mut().push_sections_if_missing(new_res_sections)
                    } else {
                        true
                    }
                } else {
                    ctx.ini_mut().push_sections_if_missing(new_res_sections)
                };

                let legacy_anchor = src_anchor_name.or(anchor_res.clone());
                let outcome = ctx.texture_service().bind_target(
                    &mat_target,
                    BindTargetRequest {
                        template_cf: src_light_cf,
                        target_cids: vec![target_comp_id as u32],
                        anchor_res,
                        legacy_section_name: target_ovr_name.clone(),
                        legacy_anchor_section: legacy_anchor,
                        wrap_object_detected_in_legacy: false,
                        ensure_object_detected_global_in_legacy: false,
                    },
                );
                match outcome {
                    BindOutcome::BoundDHash => {
                        info!("Generated dhash materialmap Filter for Component {}", target_comp_id);
                        ini_modified = true;
                        any_work_done = true;
                    }
                    BindOutcome::BoundLegacy => {
                        info!(
                            "Generated adjacent materialmap override section {} for Component {}",
                            target_ovr_name, target_comp_id
                        );
                        ini_modified = true;
                        any_work_done = true;
                    }
                    BindOutcome::Unchanged if res_inserted => {
                        ini_modified = true;
                        any_work_done = true;
                    }
                    BindOutcome::Unchanged => {}
                }
            }
        }

        if ini_modified {
            ctx.mark_ini_modified();
        }

        Ok(any_work_done)
    }
}

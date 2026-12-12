// src-core/src/fixers/hair_fix.rs

use std::{
    borrow::Cow,
    collections::HashSet,
    path::{Path, PathBuf},
};

use log::{info, warn};

use crate::{
    config::{FallbackTextureAssetRule, HairFixConfig},
    domain::{
        asset_inventory::normalize_resource_ref, cst::IniCstSection, embedded_assets::resolve_embedded_asset,
        texture_binding::TextureTarget,
    },
    errors::FixerError,
    fixers::traits::FixerContext,
    infra::dds::make_bc7_opaque_bytes,
};

pub struct HairFixer;

fn resolve_fallback_rule<'a>(
    char_name: &str,
    hair_fix_cfg: &'a HairFixConfig,
) -> Option<Cow<'a, FallbackTextureAssetRule>> {
    if let Some(ref fb) = hair_fix_cfg.fallback_texture {
        return Some(Cow::Borrowed(fb));
    }
    // Backward compatibility when synthetic test configs omit `fallback_texture` for RoverMale.
    if char_name == "RoverMale" {
        return Some(Cow::Owned(FallbackTextureAssetRule {
            asset_id: "mrover_hair_c6d".to_string(),
            filename: "Textures/RoverMaleHair_D.dds".to_string(),
            resource_name: "ResourceTextureRoverMaleHair".to_string(),
            override_name: "TextureOverrideTextureRoverMaleHair".to_string(),
            base_hash: "e8349ade".to_string(),
        }));
    }
    None
}

fn is_hair_override_section(sec: &IniCstSection) -> bool {
    let lower = sec.name.to_ascii_lowercase();
    lower.contains("hairdiffuse") || (lower.contains("hair") && !lower.contains("hm") && !lower.contains("lightmap"))
}

impl HairFixer {
    /// Extracts referenced hair texture disk paths via unified `TextureBindingQuery`,
    /// resolving cross-file resources against their declaring INI directory.
    fn collect_hair_texture_paths(
        &self,
        ctx: &FixerContext,
        source_component: u32,
        hair_target: &TextureTarget,
    ) -> Vec<PathBuf> {
        let base_dir = ctx.file_path().parent().unwrap_or_else(|| Path::new("."));
        let query = ctx.texture_query();
        let resource_names =
            query.collect_bound_resource_names(hair_target, Some(source_component), Some(&is_hair_override_section));
        query.resolve_resource_paths(&resource_names, base_dir)
    }

    /// Sets hair diffuse textures to opaque via `make_bc7_opaque_bytes` staged in `AssetStore`.
    fn fix_hair_textures_opaque(&self, ctx: &mut FixerContext, files: &[PathBuf]) -> Result<bool, FixerError> {
        if files.is_empty() {
            return Ok(false);
        }

        let mut modified_count = 0usize;

        for full_tex_path in files {
            if ctx.asset_exists(full_tex_path) {
                info!(
                    "Setting hair texture Alpha channel to opaque (255): {}",
                    full_tex_path.display()
                );
                let updated = match ctx.read_asset(full_tex_path) {
                    Ok(raw) => make_bc7_opaque_bytes(raw),
                    Err(e) => {
                        warn!("Failed to read hair texture ({}): {:?}", full_tex_path.display(), e);
                        continue;
                    }
                };
                match updated {
                    Ok(Some(new_bytes)) => {
                        ctx.stage_modify_asset(full_tex_path, new_bytes);
                        modified_count += 1;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(
                            "Failed to make hair texture opaque ({}): {:?}",
                            full_tex_path.display(),
                            e
                        );
                    }
                }
            } else {
                warn!("Texture file does not exist: {}", full_tex_path.display());
            }
        }

        Ok(modified_count > 0)
    }

    /// Applies fallback hair texture when no custom texture is found.
    fn apply_fallback_hair(
        &self,
        ctx: &mut FixerContext,
        fb: &FallbackTextureAssetRule,
    ) -> Result<(bool, bool), FixerError> {
        let base_dir = ctx.file_path().parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
        let rel_path = fb
            .filename
            .trim()
            .trim_start_matches(|c| c == '/' || c == '\\')
            .replace('\\', "/");
        let full_path =
            crate::infra::fs::resolve_relative_path(&base_dir, &rel_path).unwrap_or_else(|| base_dir.join(&rel_path));

        let texture_data = resolve_embedded_asset(&fb.asset_id)
            .ok_or_else(|| anyhow::anyhow!("Embedded fallback hair asset '{}' not found", fb.asset_id))?;

        let file_created = ctx.stage_create_asset_if_missing(&full_path, texture_data.to_vec());
        if file_created {
            info!(
                "Staging fallback default hair texture for {}: {}",
                ctx.char_name,
                full_path.display()
            );
        }

        let mut ini_changed = false;

        let mut res_view = ctx.ini_mut().ensure_resource(&fb.resource_name);
        if res_view.filename().as_deref() != Some(&rel_path) {
            res_view.set_filename(&rel_path);
            ini_changed = true;
        }

        let mut ovr_view = ctx.ini_mut().ensure_texture_override(&fb.override_name);
        if ovr_view.hash().is_none() {
            ovr_view.set_hash(&fb.base_hash);
            ovr_view.set_match_priority("0");
            ovr_view.set_this(&fb.resource_name);
            ini_changed = true;
        }

        Ok((ini_changed, file_created))
    }

    /// Splits hair component geometry into the configured target component (e.g. Component0 -> Component6).
    fn split_hair_component(
        &self,
        ctx: &mut FixerContext,
        hair_fix_cfg: &HairFixConfig,
        hair_hashes: &HashSet<String>,
        hair_filter_names: &[String],
        hair_files: &[PathBuf],
    ) -> Result<bool, FixerError> {
        let src_comp_name = format!("TextureOverrideComponent{}", hair_fix_cfg.source_component);
        let src_comp_sec = match ctx.ini().get_section(&src_comp_name) {
            Some(sec) => sec.clone(),
            None => return Ok(false),
        };

        let target_comp_name = format!("TextureOverrideComponent{}", hair_fix_cfg.target_component);
        if ctx.ini().has_section(&target_comp_name) {
            return Ok(false);
        }

        let match_first = hair_fix_cfg.match_first_index.as_str();
        let match_count = hair_fix_cfg.match_index_count.as_str();
        let vg_off = hair_fix_cfg.vg_offset;
        let vg_cnt = hair_fix_cfg.vg_count;

        let src_merge_var = format!("$merge_status_id_{}", hair_fix_cfg.source_component);
        let dst_merge_var = format!("$merge_status_id_{}", hair_fix_cfg.target_component);
        let uses_src_merge_status = src_comp_sec.lines.iter().any(|l| l.contains(&src_merge_var));

        let mut target_comp_sec = IniCstSection::new(&target_comp_name);
        target_comp_sec.lines = if uses_src_merge_status {
            src_comp_sec
                .lines
                .iter()
                .map(|l| l.replace(&src_merge_var, &dst_merge_var))
                .collect()
        } else {
            src_comp_sec.lines.clone()
        };

        {
            let mut target_view = target_comp_sec.as_component_view_mut();
            target_view.set_match_first_index(match_first);
            target_view.set_match_index_count(match_count);
            target_view.set_vg_offset_and_count(vg_off, vg_cnt);
        }

        let has_rabbit_fx = src_comp_sec
            .lines
            .iter()
            .any(|l| l.contains("Resource\\RabbitFX\\Diffuse"));
        let has_dhash_hair = {
            let view_target = target_comp_sec.as_component_view_mut();
            hair_filter_names
                .iter()
                .any(|name| view_target.has_filter_binding(name))
        };

        let insert_idx = target_comp_sec
            .lines
            .iter()
            .position(|l| crate::domain::sections::component::is_handling_skip_line(l))
            .map(|idx| idx + 1)
            .unwrap_or(target_comp_sec.lines.len());

        let base_indent = if insert_idx > 0 && insert_idx <= target_comp_sec.lines.len() {
            let ref_line = &target_comp_sec.lines[insert_idx - 1];
            ref_line
                .chars()
                .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                .collect::<String>()
        } else {
            "        ".to_string()
        };

        if !has_rabbit_fx && !has_dhash_hair {
            let source_hair_sec = hair_hashes
                .iter()
                .find_map(|h| ctx.ini().find_texture_override_by_hash(h).cloned())
                .or_else(|| {
                    ctx.ini()
                        .iter_texture_overrides()
                        .find(|sec| {
                            let l = sec.name.to_lowercase();
                            l.contains("hairdiffuse")
                                || (l.contains("hair") && !l.contains("hm") && !l.contains("lightmap"))
                        })
                        .cloned()
                });

            if let Some(src_sec) = source_hair_sec {
                let mut cf = src_sec.to_control_flow();
                cf.retain_resource_bindings_only();
                cf.strip_outer_object_detected();
                cf.transform_resource_bindings(|key, val| {
                    if key.eq_ignore_ascii_case("this") || key.eq_ignore_ascii_case("ps-t1") {
                        normalize_resource_ref(val).map(|(_, res_name)| res_name.to_string())
                    } else {
                        None
                    }
                });
                cf.rename_key("this", "ps-t1");

                let formatted_lines = cf.to_lines_with_base_indent(&base_indent);
                for (offset, line) in formatted_lines.into_iter().enumerate() {
                    target_comp_sec.lines.insert(insert_idx + offset, line);
                }
            } else if hair_files.is_empty() {
                if let Some(fb) = resolve_fallback_rule(ctx.char_name, hair_fix_cfg) {
                    info!(
                        "No custom hair texture found for {}, applying fallback hair texture.",
                        ctx.char_name
                    );
                    let fb_res = fb.resource_name.clone();
                    let _ = self.apply_fallback_hair(ctx, fb.as_ref())?;
                    target_comp_sec
                        .lines
                        .insert(insert_idx, format!("{}ps-t1 = {}", base_indent, fb_res));
                }
            }
        }

        let mut last_comp_idx = None;
        let mut max_comp_id = 0;
        for (i, sec) in ctx.ini().sections.iter().enumerate() {
            if let Some(comp_id) = sec.component_id() {
                if comp_id >= max_comp_id {
                    max_comp_id = comp_id;
                    last_comp_idx = Some(i);
                }
            }
        }

        if let Some(idx) = last_comp_idx {
            info!(
                "Inserting new {} section after the last component section (Component{})",
                target_comp_name, max_comp_id
            );
            ctx.ini_mut().sections.insert(idx + 1, target_comp_sec);
        } else {
            info!("Appending new {} section to the end of the INI", target_comp_name);
            ctx.ini_mut().sections.push(target_comp_sec);
        }

        if uses_src_merge_status {
            let mut consts = ctx.ini_mut().ensure_constants();
            if !consts.has_global(&dst_merge_var) {
                consts.set_global(&dst_merge_var, "0");
            }

            if let Some(skeleton_sec) = ctx.ini_mut().get_section_mut("CommandListUpdateMergedSkeleton") {
                if !skeleton_sec.has_key(&dst_merge_var) {
                    skeleton_sec.prepend_key_value(&dst_merge_var, "0", "    ");
                }
            }
        }

        ctx.mark_ini_modified();
        Ok(true)
    }

    /// Checks whether the mod references hair diffuse trigger hashes.
    /// Strictly requires matching trigger_hash (diffuse texture hashes) and excludes body main_hashes.
    fn should_fix_hair_textures(
        &self,
        ctx: &FixerContext,
        hair_fix_cfg: &HairFixConfig,
        hair_filter_names: &[String],
    ) -> bool {
        if hair_fix_cfg.trigger_hash.is_empty() {
            return false;
        }

        let trigger_hashes: HashSet<String> = hair_fix_cfg
            .trigger_hash
            .iter()
            .map(|h| h.trim().to_lowercase())
            .collect();

        let trigger_dh_specs: Vec<(String, String)> = {
            let shared = ctx.shared_textures();
            hair_fix_cfg
                .trigger_hash
                .iter()
                .flat_map(|h| {
                    let t = TextureTarget::from_hash(ctx.config, &shared, h);
                    crate::domain::texture_binding::expand_dh_specs(&t.dh)
                })
                .collect()
        };

        ctx.original_hashes()
            .iter()
            .any(|h| trigger_hashes.contains(&h.to_lowercase()))
            || ctx.ini().iter_texture_overrides().any(|sec| {
                sec.get_value("hash")
                    .map_or(false, |h| trigger_hashes.contains(&h.trim().to_lowercase()))
            })
            || ctx.symbol_graph().is_some_and(|g| {
                g.has_package_override_for_hashes(&trigger_hashes, Some(ctx.file_path()))
                    || g.has_package_filter_for_specs(&trigger_dh_specs, None)
            })
            || !hair_filter_names.is_empty()
    }

    /// Checks whether the mod requires hair component splitting (e.g. RoverMale Component6).
    /// Triggers when component splitting is configured and the mod is an older mesh needing topology split.
    fn should_split_component(
        &self,
        ctx: &FixerContext,
        hair_fix_cfg: &HairFixConfig,
        hair_filter_names: &[String],
    ) -> bool {
        let needs_split = !hair_fix_cfg.match_first_index.is_empty() && !hair_fix_cfg.match_index_count.is_empty();
        if !needs_split {
            return false;
        }

        let src_comp_name = format!("TextureOverrideComponent{}", hair_fix_cfg.source_component);
        let dst_comp_name = format!("TextureOverrideComponent{}", hair_fix_cfg.target_component);
        let has_src = ctx.ini().has_section(&src_comp_name);
        let has_dst = ctx.ini().has_section(&dst_comp_name);
        if !has_src || has_dst {
            return false;
        }

        let mut target_hashes: HashSet<String> = hair_fix_cfg
            .trigger_hash
            .iter()
            .map(|h| h.trim().to_lowercase())
            .collect();
        for rep in &ctx.config.main_hashes {
            for old_h in &rep.old {
                target_hashes.insert(old_h.to_lowercase());
            }
        }

        ctx.original_hashes()
            .iter()
            .any(|h| target_hashes.contains(&h.to_lowercase()))
            || ctx.ini().iter_texture_overrides().any(|sec| {
                sec.get_value("hash")
                    .map_or(false, |h| target_hashes.contains(&h.trim().to_lowercase()))
            })
            || ctx.ini().get_section(&src_comp_name).map_or(false, |sec| {
                sec.get_value("hash")
                    .map_or(false, |h| target_hashes.contains(&h.trim().to_lowercase()))
            })
            || ctx
                .symbol_graph()
                .is_some_and(|g| g.has_package_override_for_hashes(&target_hashes, Some(ctx.file_path())))
            || !hair_filter_names.is_empty()
    }
}

impl crate::domain::pipeline::PipelineFixer for HairFixer {
    fn name(&self) -> &'static str {
        "HairFixer"
    }

    fn stage(&self) -> crate::domain::pipeline::PipelineStage {
        crate::domain::pipeline::PipelineStage::MeshGated
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let hair_fix_cfg = match &ctx.config.hair_fix {
            Some(cfg) => cfg,
            None => return Ok(false),
        };

        let source_comp = hair_fix_cfg.source_component as u32;
        let hair_target = TextureTarget::from_role(ctx.config, source_comp, "D")
            .with_extra_hashes(ctx.config, &hair_fix_cfg.trigger_hash);
        let hair_filter_names = ctx.texture_query().matching_filter_names(&hair_target);

        let fix_textures = self.should_fix_hair_textures(ctx, hair_fix_cfg, &hair_filter_names);
        let split_component = self.should_split_component(ctx, hair_fix_cfg, &hair_filter_names);

        if !fix_textures && !split_component {
            return Ok(false);
        }

        let mut any_work_done = false;

        let hair_files = self.collect_hair_texture_paths(ctx, source_comp, &hair_target);

        // 1. Universal hair diffuse alpha channel fix (only when mod references target hair trigger hashes)
        if fix_textures && self.fix_hair_textures_opaque(ctx, &hair_files)? {
            any_work_done = true;
        }

        // 2. Component split (when match_first_index & match_index_count are configured, e.g. RoverMale)
        if split_component
            && self.split_hair_component(
                ctx,
                hair_fix_cfg,
                &hair_target.all_hashes,
                &hair_filter_names,
                &hair_files,
            )?
        {
            any_work_done = true;
        }

        Ok(any_work_done)
    }
}

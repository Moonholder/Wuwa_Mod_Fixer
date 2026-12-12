// src-core/src/fixers/aero_fix.rs

use std::{borrow::Cow, path::Path};

use anyhow::anyhow;
use log::{debug, info, warn};

use crate::{
    config::AeroFixConfig,
    domain::{
        control_flow::ControlFlowBlock,
        embedded_assets::resolve_embedded_asset,
        mesh_buffer::{BufferType, combine_buf_path, get_byte_range_in_buffer},
        pipeline::{PipelineFixer, PipelineStage},
        texture_binding::{BindOutcome, BindTargetRequest, TextureTarget},
    },
    errors::FixerError,
    fixers::traits::FixerContext,
    t,
};

pub struct AeroFixer;

impl PipelineFixer for AeroFixer {
    fn name(&self) -> &'static str {
        "AeroFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::MeshGated
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let aero_cfg: Cow<'_, AeroFixConfig> = if let Some(ref cfg) = ctx.config.aero_fix {
            Cow::Borrowed(cfg)
        } else if ctx.char_name == "RoverFemale" {
            // Backward compatibility when synthetic test configs omit `aero_fix` for RoverFemale.
            Cow::Owned(AeroFixConfig::default())
        } else {
            return Ok(false);
        };

        let aero_mode = ctx.options().aero_fix_mode;

        match aero_mode {
            1 => {
                // TexCoord override (Buffer cache accelerated)
                let texcoord_mod = self.fix_aero_eyes_with_texcoord(ctx, &aero_cfg)?;
                if texcoord_mod {
                    info!("{}", t!(aero_rover_female_eyes_fixed));
                }
                Ok(texcoord_mod)
            }
            2 => {
                // Texture mirror flip (Domain section views)
                let texture_mod = self.fix_aero_eyes_with_texture(ctx, &aero_cfg)?;
                if texture_mod {
                    info!("{}", t!(aero_rover_female_eyes_fixed));
                }
                Ok(texture_mod)
            }
            _ => Ok(false),
        }
    }
}

impl AeroFixer {
    fn fix_aero_eyes_with_texcoord(&self, ctx: &mut FixerContext, cfg: &AeroFixConfig) -> Result<bool, FixerError> {
        let &(index_count, index_offset) = match ctx.component_indices().get(&cfg.component_id) {
            Some(indices) => indices,
            None => {
                debug!(
                    "Component {} not found in component indices - skipping TexCoord aero fix",
                    cfg.component_id
                );
                return Ok(false);
            }
        };

        let fixed_texcoord_bytes = resolve_embedded_asset(&cfg.texcoord_asset_id)
            .ok_or_else(|| anyhow!("Embedded Aero texcoord asset '{}' not found", cfg.texcoord_asset_id))?;

        let texcoord_buf_matches = ctx.collect_resource_buffers(BufferType::TexCoord);
        if texcoord_buf_matches.is_empty() {
            debug!("No TexCoord buffers found - skipping TexCoord aero fix");
            return Ok(false);
        }

        let mut ret = false;

        for (tex_coord_path, stride) in texcoord_buf_matches {
            let stride = match stride {
                Some(s) => s,
                None => continue,
            };
            if !tex_coord_path.exists() {
                continue;
            }

            let index_path = combine_buf_path(&tex_coord_path, &BufferType::Index);
            if !index_path.exists() {
                warn!(
                    "Index buffer path {} does not exist for TexCoord buffer {}",
                    index_path.display(),
                    tex_coord_path.display()
                );
                continue;
            }

            let index_data = ctx.read_buffer(&index_path)?;
            let (start, end) = get_byte_range_in_buffer(index_count, index_offset, index_data, stride)
                .map_err(|e| anyhow!("Failed to get byte range in buffer: {}", e))?;

            debug!(
                "start: {}, end: {}, range_len: {}, fixed_len: {}, stride: {}",
                start,
                end,
                end - start,
                fixed_texcoord_bytes.len(),
                stride
            );

            let range_len = end - start;
            if range_len % stride != 0 {
                warn!(
                    "texcoord range length {} is not divisible by stride {} - skip",
                    range_len, stride
                );
                continue;
            }

            let vertex_count = range_len / stride;
            if vertex_count == 0 {
                continue;
            }

            if fixed_texcoord_bytes.len() % vertex_count != 0 {
                warn!(
                    "fixed data length {} is not divisible by vertex count {} - skip",
                    fixed_texcoord_bytes.len(),
                    vertex_count
                );
                continue;
            }

            let src_stride = fixed_texcoord_bytes.len() / vertex_count;
            let texcoord1_offset_in_src = 8usize;
            let texcoord1_size = 4usize;
            let dst_texcoord1_offset = 8usize;

            if texcoord1_offset_in_src + texcoord1_size > src_stride {
                warn!(
                    "src texcoord1 (offset {} + size {}) out of src stride {} - skip",
                    texcoord1_offset_in_src, texcoord1_size, src_stride
                );
                continue;
            }

            if dst_texcoord1_offset + texcoord1_size > stride {
                warn!(
                    "dst texcoord1 (offset {} + size {}) out of dst stride {} - skip",
                    dst_texcoord1_offset, texcoord1_size, stride
                );
                continue;
            }

            let read_tc = ctx.read_buffer(&tex_coord_path)?;
            let mut needs_fix = false;

            for i in 0..vertex_count {
                let src_start = i * src_stride + texcoord1_offset_in_src;
                let src_end = src_start + texcoord1_size;
                let dst_start = start + i * stride + dst_texcoord1_offset;
                let dst_end = dst_start + texcoord1_size;

                if src_end > fixed_texcoord_bytes.len() || dst_end > read_tc.len() {
                    break;
                }

                if read_tc[dst_start..dst_end] != fixed_texcoord_bytes[src_start..src_end] {
                    needs_fix = true;
                    break;
                }
            }

            if !needs_fix {
                continue;
            }

            let tex_coord_data = ctx.get_buffer_mut(&tex_coord_path)?;
            for i in 0..vertex_count {
                let src_start = i * src_stride + texcoord1_offset_in_src;
                let src_end = src_start + texcoord1_size;
                let dst_start = start + i * stride + dst_texcoord1_offset;
                let dst_end = dst_start + texcoord1_size;

                if src_end > fixed_texcoord_bytes.len() || dst_end > tex_coord_data.len() {
                    warn!(
                        "index out of bounds while copying texcoord1 for vertex {} - skip remaining",
                        i
                    );
                    break;
                }

                tex_coord_data[dst_start..dst_end].copy_from_slice(&fixed_texcoord_bytes[src_start..src_end]);
            }

            ret = true;
        }

        Ok(ret)
    }

    fn fix_aero_eyes_with_texture(&self, ctx: &mut FixerContext, cfg: &AeroFixConfig) -> Result<bool, FixerError> {
        let comp_name = format!("TextureOverrideComponent{}", cfg.component_id);
        let has_comp_section = ctx.ini().has_section(&comp_name);
        let has_comp_index = ctx.component_indices().contains_key(&cfg.component_id);

        if !has_comp_section && !has_comp_index {
            debug!(
                "Component {} not detected in INI, skipping Aero texture injection to avoid dead code",
                cfg.component_id
            );
            return Ok(false);
        }

        let texture_bytes = resolve_embedded_asset(&cfg.texture_asset_id)
            .ok_or_else(|| anyhow!("Embedded Aero texture asset '{}' not found", cfg.texture_asset_id))?;

        let mut modified = false;
        let ini_path = ctx.file_path().to_path_buf();
        let base_dir = ini_path.parent().unwrap_or_else(|| Path::new("."));
        let expected_filename = cfg
            .texture_filename
            .trim()
            .trim_start_matches(|c| c == '/' || c == '\\')
            .replace('\\', "/");
        let dds_file_path = crate::infra::fs::resolve_relative_path(base_dir, &expected_filename)
            .unwrap_or_else(|| base_dir.join(&expected_filename));
        if ctx.stage_create_asset_if_missing(&dds_file_path, texture_bytes.to_vec()) {
            modified = true;
        }

        let shared_textures = ctx.shared_textures();
        let target = TextureTarget::from_hash(ctx.config, &shared_textures, &cfg.target_hash);

        let use_dhash = ctx.options().enable_dhash_convert && !target.dh.is_empty() && has_comp_section;
        if use_dhash
            && ctx
                .texture_query()
                .has_component_filter_binding(&target, Some(cfg.component_id as u32))
        {
            if ctx
                .texture_service()
                .ensure_resource_section(&cfg.resource_name, &expected_filename, Some(&comp_name))
            {
                modified = true;
            }
            if modified {
                ctx.mark_ini_modified();
            }
            return Ok(modified);
        }

        if ctx
            .texture_service()
            .ensure_resource_section(&cfg.resource_name, &expected_filename, Some(&comp_name))
        {
            modified = true;
        }

        let outcome = ctx.texture_service().bind_target(
            &target,
            BindTargetRequest {
                template_cf: ControlFlowBlock::parse(&[format!("this = {}", cfg.resource_name)]),
                target_cids: vec![cfg.component_id as u32],
                anchor_res: Some(cfg.resource_name.clone()),
                legacy_section_name: cfg.override_name.clone(),
                legacy_anchor_section: Some(comp_name),
                wrap_object_detected_in_legacy: true,
                ensure_object_detected_global_in_legacy: true,
            },
        );
        if matches!(outcome, BindOutcome::BoundDHash | BindOutcome::BoundLegacy) {
            modified = true;
        }

        if modified {
            ctx.mark_ini_modified();
        }

        Ok(modified)
    }
}

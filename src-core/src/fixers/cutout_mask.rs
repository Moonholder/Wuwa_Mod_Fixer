// src-core/src/fixers/cutout_mask.rs

use std::path::Path;

use log::info;

use crate::{
    domain::{
        control_flow::ControlFlowBlock,
        embedded_assets::resolve_embedded_asset,
        texture_binding::{BindOutcome, BindTargetRequest, TextureTarget},
    },
    errors::FixerError,
    fixers::traits::FixerContext,
};

pub struct CutoutMaskFixer;

impl CutoutMaskFixer {
    /// Ensures fallback mask texture asset and corresponding [Resource] section exist.
    /// Returns (resource_name, ini_modified, file_created).
    fn ensure_white_mask_resource(
        &self,
        ctx: &mut FixerContext,
        res_name: &str,
        filename: &str,
        asset_id: &str,
    ) -> Result<(String, bool, bool), FixerError> {
        let mod_dir = ctx.file_path().parent().unwrap_or_else(|| Path::new("."));
        let file_path = crate::infra::fs::resolve_relative_path(mod_dir, filename)
            .unwrap_or_else(|| mod_dir.join("Textures/White.png"));

        let mask_bytes = resolve_embedded_asset(asset_id)
            .or_else(|| resolve_embedded_asset("mask_white"))
            .ok_or_else(|| anyhow::anyhow!("Embedded fallback mask asset '{}' not found", asset_id))?;
        let file_created = ctx.stage_create_asset_if_missing(&file_path, mask_bytes.to_vec());
        let ini_changed = ctx.texture_service().ensure_resource_section(res_name, filename, None);

        Ok((res_name.to_string(), ini_changed, file_created))
    }
}

impl crate::domain::pipeline::PipelineFixer for CutoutMaskFixer {
    fn name(&self) -> &'static str {
        "CutoutMaskFixer"
    }

    fn stage(&self) -> crate::domain::pipeline::PipelineStage {
        crate::domain::pipeline::PipelineStage::MeshGated
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let mask_rules = match &ctx.config.fallback_masks {
            Some(rules) if !rules.is_empty() => rules,
            _ => return Ok(false),
        };

        let mut inventory = ctx.inspect_resource_inventory(false);
        let shared_textures = ctx.shared_textures();
        let mut ini_modified = false;
        let mut any_work_done = false;

        for rule in mask_rules {
            let hash_key = &rule.hash;
            let target = TextureTarget::from_hash(ctx.config, &shared_textures, hash_key);

            let (has_legacy, has_filter, has_package_override) = {
                let query = ctx.texture_query();
                (
                    !query.matching_legacy_override_indices(&target).is_empty(),
                    query.has_component_filter_binding(&target, None),
                    query.has_any_override_or_filter_in_package(&target),
                )
            };

            if !has_legacy && !has_filter && !has_package_override {
                let (white_res, res_ini_changed, file_created) =
                    self.ensure_white_mask_resource(ctx, &rule.resource_name, &rule.filename, &rule.asset_id)?;
                if res_ini_changed {
                    ini_modified = true;
                }
                if file_created || res_ini_changed {
                    any_work_done = true;
                }
                inventory.mark_valid(&white_res);

                let outcome = ctx.texture_service().bind_target(
                    &target,
                    BindTargetRequest {
                        template_cf: ControlFlowBlock::parse(&[format!("this = {}", white_res)]),
                        target_cids: target.component_ids.clone(),
                        anchor_res: Some(white_res),
                        legacy_section_name: format!("TextureOverride_Replace_{}", hash_key),
                        legacy_anchor_section: None,
                        wrap_object_detected_in_legacy: true,
                        ensure_object_detected_global_in_legacy: false,
                    },
                );
                match outcome {
                    BindOutcome::BoundDHash => {
                        ini_modified = true;
                        any_work_done = true;
                        info!("Auto-injected dhash fallback mask filter for hash {}", hash_key);
                    }
                    BindOutcome::BoundLegacy => {
                        ini_modified = true;
                        any_work_done = true;
                        info!("Auto-injected adjacent fallback mask override for hash {}", hash_key);
                    }
                    BindOutcome::Unchanged => {}
                }
            } else if ctx.texture_query().needs_invalid_reference_repair(&target, &inventory) {
                let (white_res, res_changed, file_created) =
                    self.ensure_white_mask_resource(ctx, &rule.resource_name, &rule.filename, &rule.asset_id)?;
                inventory.mark_valid(&white_res);
                if res_changed {
                    ini_modified = true;
                }
                if res_changed || file_created {
                    any_work_done = true;
                }
                if ctx
                    .texture_service()
                    .repair_invalid_references(&target, &inventory, &white_res)
                {
                    ini_modified = true;
                    any_work_done = true;
                    info!("Corrected invalid cutout mask references for hash {}", hash_key);
                }
            }
        }

        if ini_modified {
            ctx.mark_ini_modified();
        }

        Ok(any_work_done)
    }
}

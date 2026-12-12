// src-core/src/fixers/resource_override.rs

use std::collections::HashSet;

use log::info;

use crate::{
    domain::pipeline::{PipelineFixer, PipelineStage},
    errors::FixerError,
    fixers::traits::FixerContext,
};

pub struct ResourceOverrideFixer;

impl PipelineFixer for ResourceOverrideFixer {
    fn name(&self) -> &'static str {
        "ResourceOverrideFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::PostProcess
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let has_trigger_section = ctx.ini().has_section("CommandListTriggerResourceOverrides");
        let calls_trigger_section = ctx.ini().sections.iter().any(|sec| {
            sec.lines.iter().any(|line| {
                let (k, v, _) = crate::infra::ini_syntax::parse_line_ref(line);
                matches!(
                    (k, v),
                    (Some(key), Some(val))
                        if key.eq_ignore_ascii_case("run")
                            && val.trim().eq_ignore_ascii_case("CommandListTriggerResourceOverrides")
                )
            })
        });
        if !has_trigger_section && !calls_trigger_section {
            return Ok(false);
        }

        let dhash_guard = if ctx.options().enable_dhash_convert {
            let index = ctx.dhash_index();
            let missing = ctx.inspect_resource_inventory(false).missing_resources;
            Some((index, missing))
        } else {
            None
        };

        let mut active_override_hashes = HashSet::new();
        for sec in ctx.ini().iter_texture_overrides() {
            let Some(h) = sec.get_value_ref("hash") else {
                continue;
            };
            let cf = sec.to_control_flow();
            if !cf.has_non_metadata_statements() {
                continue;
            }
            if let Some((index, missing)) = &dhash_guard {
                if crate::domain::dhash_lifecycle::is_ignored_pure_this_override(h, &cf, index.as_ref(), missing) {
                    continue;
                }
            }
            active_override_hashes.insert(h.trim().to_ascii_lowercase());
        }

        let mut required_slots = HashSet::new();
        let enable_dhash_convert = ctx.options().enable_dhash_convert;
        let symbol_graph = ctx.symbol_graph();
        let current_file = Some(ctx.file_path());

        for (hash_key, node) in &ctx.config.textures {
            let allow_original = !enable_dhash_convert || node.dh.is_empty();
            let in_original = allow_original
                && (ctx.original_hashes().contains(&hash_key.to_lowercase())
                    || node
                        .replace
                        .iter()
                        .any(|h| ctx.original_hashes().contains(&h.to_lowercase())));

            let in_ini = active_override_hashes.contains(&hash_key.to_ascii_lowercase())
                || node
                    .replace
                    .iter()
                    .any(|r| active_override_hashes.contains(&r.trim().to_ascii_lowercase()))
                || (enable_dhash_convert
                    && node
                        .derive
                        .values()
                        .flatten()
                        .any(|d| active_override_hashes.contains(&d.trim().to_ascii_lowercase())));

            let in_sibling_ini = if !in_original && !in_ini {
                if let Some(graph) = symbol_graph {
                    let mut node_hashes = HashSet::new();
                    node_hashes.insert(hash_key.trim().to_ascii_lowercase());
                    for r in &node.replace {
                        node_hashes.insert(r.trim().to_ascii_lowercase());
                    }
                    if enable_dhash_convert {
                        for d in node.derive.values().flatten() {
                            node_hashes.insert(d.trim().to_ascii_lowercase());
                        }
                    }
                    graph.has_package_override_for_hashes(&node_hashes, current_file)
                } else {
                    false
                }
            } else {
                false
            };

            if in_original || in_ini || in_sibling_ini {
                if let Some(meta) = &node.meta {
                    required_slots.extend(meta.legacy_check_slots());
                }
            }
        }

        if required_slots.is_empty() {
            return Ok(false);
        }

        let mut sorted_slots: Vec<u32> = required_slots.into_iter().collect();
        sorted_slots.sort_unstable();

        let mut modified = false;
        let mut cmd_view = ctx.ini_mut().ensure_command_list("CommandListTriggerResourceOverrides");

        for slot in sorted_slots {
            let val = format!("ps-t{}", slot);
            if cmd_view.ensure_check_texture_override(&val) {
                modified = true;
                info!("{}", crate::t!(resource_override_added, val = val));
            }
        }

        if modified {
            ctx.mark_ini_modified();
        }

        Ok(modified)
    }
}

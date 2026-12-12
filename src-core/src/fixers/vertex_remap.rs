// Vertex group index remapping fixer and composite region mapping logic.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use log::info;

use crate::{
    config::{ComponentRemapRegion, VertexRemapConfig},
    domain::{
        mesh_buffer::{BufferType, combine_buf_path, get_buf_path_index, get_byte_range_in_buffer},
        pipeline::{PipelineFixer, PipelineStage},
    },
    errors::FixerError,
    fixers::traits::FixerContext,
    t,
};

pub struct VertexRemapFixer;

pub fn remap_vertex_groups(
    blend_data: &mut [u8],
    remap_indices: &HashMap<u16, u16>,
    start: usize,
    end: usize,
    stride: usize,
) -> bool {
    let mut changed = false;
    let indices_len = stride / 2;
    for chunk in blend_data[start..end].chunks_exact_mut(stride) {
        let indices = &mut chunk[0..indices_len];
        indices.iter_mut().for_each(|idx| {
            let old_val = *idx;
            let new_val = *remap_indices.get(&(*idx as u16)).unwrap_or(&(*idx as u16)) as u8;
            if old_val != new_val {
                *idx = new_val;
                changed = true;
            }
        });
    }
    changed
}

pub fn effective_vertex_groups<'a>(
    config: &'a VertexRemapConfig,
    vg_offsets: &HashMap<u8, u16>,
) -> Option<Cow<'a, HashMap<u16, u16>>> {
    if let Some(regions) = &config.component_remap {
        let mut derived = HashMap::new();
        for region in regions {
            let ci = region.component_index;
            if let Some(&vg_offset) = vg_offsets.get(&ci) {
                for (&old_local, &new_local) in &region.indices {
                    derived.insert(old_local + vg_offset, new_local + vg_offset);
                }
            }
        }
        if !derived.is_empty() {
            log::debug!("derived global vg_map from component_remap: {:?}", derived);
            return Some(Cow::Owned(derived));
        }
    }

    if let Some(vg) = &config.vertex_groups {
        return Some(Cow::Borrowed(vg));
    }

    None
}

pub fn remap_blend_remap_forward(forward_data: &mut [u8], vertex_groups: &HashMap<u16, u16>) -> bool {
    const BLOCK_ENTRIES: usize = 512;
    let num_blocks = forward_data.len() / (BLOCK_ENTRIES * 2);
    let mut changed = false;
    for b in 0..num_blocks {
        let off = b * BLOCK_ENTRIES * 2;
        let mut new_forward = vec![0u16; BLOCK_ENTRIES];
        for i in 0..BLOCK_ENTRIES {
            let base_global = u16::from_le_bytes([forward_data[off + i * 2], forward_data[off + i * 2 + 1]]);
            let new_val = vertex_groups.get(&base_global).copied().unwrap_or(base_global);
            if new_val != base_global {
                changed = true;
            }
            new_forward[i] = new_val;
        }
        for (i, &val) in new_forward.iter().enumerate() {
            forward_data[off + i * 2..off + i * 2 + 2].copy_from_slice(&val.to_le_bytes());
        }
    }
    changed
}

pub fn build_composite_remap<'a>(
    remaps: impl Iterator<Item = &'a VertexRemapConfig>,
    vg_offsets: &HashMap<u8, u16>,
) -> VertexRemapConfig {
    let mut composite_vg_map: HashMap<u16, u16> = HashMap::new();
    let mut composite_comp_map: HashMap<u8, HashMap<u16, u16>> = HashMap::new();

    for config in remaps {
        if let Some(step_vg) = effective_vertex_groups(config, vg_offsets) {
            for (_, current_target) in composite_vg_map.iter_mut() {
                if let Some(&new_target) = step_vg.get(current_target) {
                    *current_target = new_target;
                }
            }
            for (&src, &tgt) in step_vg.as_ref() {
                composite_vg_map.entry(src).or_insert(tgt);
            }
        }
        if let Some(comp_remap) = &config.component_remap {
            for region in comp_remap {
                let map = composite_comp_map.entry(region.component_index).or_default();
                for (_, ct) in map.iter_mut() {
                    if let Some(&nt) = region.indices.get(ct) {
                        *ct = nt;
                    }
                }
                for (&src, &tgt) in &region.indices {
                    map.entry(src).or_insert(tgt);
                }
            }
        }
    }

    let comp_regions: Vec<ComponentRemapRegion> = composite_comp_map
        .into_iter()
        .map(|(ci, indices)| ComponentRemapRegion {
            component_index: ci,
            indices,
        })
        .collect();

    VertexRemapConfig {
        trigger_hash: vec![],
        vertex_groups: if composite_vg_map.is_empty() {
            None
        } else {
            Some(composite_vg_map)
        },
        component_remap: if comp_regions.is_empty() {
            None
        } else {
            Some(comp_regions)
        },
    }
}

impl PipelineFixer for VertexRemapFixer {
    fn name(&self) -> &'static str {
        "VertexRemapFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::MeshGated
    }

    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        if ctx.char_name == "AemeathMecha" && !ctx.options().enable_fix_aemeath_mech {
            return Ok(false);
        }

        let vg_remaps = match &ctx.config.vg_remaps {
            Some(v) => v,
            None => return Ok(false),
        };

        let blend_matches = ctx.collect_resource_buffers(BufferType::Blend);
        if blend_matches.is_empty() {
            return Ok(false);
        }

        let start_idx = vg_remaps.iter().position(|vg| {
            vg.trigger_hash
                .iter()
                .any(|h| ctx.original_hashes().contains(&h.to_lowercase()))
        });
        let start_idx = match start_idx {
            Some(idx) => idx,
            None => return Ok(false),
        };

        let composite = build_composite_remap(vg_remaps[start_idx..].iter(), ctx.vg_offsets());
        if composite.vertex_groups.is_none() && composite.component_remap.is_none() {
            return Ok(false);
        }

        let use_merged = ctx.ini().has_section("ResourceMergedSkeleton");
        let multiple = blend_matches.len() > 1;
        let fwd_remap_matches = ctx.collect_resource_buffers(BufferType::BlendRemapForward);
        let global_vg_map = composite.vertex_groups.as_ref();

        let mut seen = HashSet::new();
        let mut any_modified = false;

        for (b_path, stride) in blend_matches {
            let stride = match stride {
                Some(s) => s,
                None => continue,
            };
            let canon = b_path.canonicalize().unwrap_or_else(|_| b_path.clone());
            if !seen.insert(canon) || !b_path.exists() {
                continue;
            }

            let b_index = get_buf_path_index(&b_path);
            let fwd_entry = fwd_remap_matches.iter().find(|(p, _)| get_buf_path_index(p) == b_index);

            if let Some((fwd_path, _)) = fwd_entry {
                if fwd_path.exists() {
                    if let Some(vg_map) = &global_vg_map {
                        let fwd_path_clone = fwd_path.clone();
                        let mut fwd_data = ctx.read_buffer(&fwd_path_clone)?.to_vec();

                        let changed = remap_blend_remap_forward(&mut fwd_data, vg_map);
                        if changed {
                            ctx.write_buffer_bytes(&fwd_path_clone, fwd_data);
                            any_modified = true;
                            info!(
                                "[BlendRemapForward] {}: {}",
                                t!(remapped_successfully),
                                fwd_path_clone.display()
                            );
                        }
                    }
                }
            }

            if use_merged {
                if let Some(vg_map) = &global_vg_map {
                    let b_path_clone = b_path.clone();
                    let mut b_data = ctx.read_buffer(&b_path_clone)?.to_vec();
                    let len = b_data.len();
                    let changed = remap_vertex_groups(&mut b_data, vg_map, 0, len, stride);
                    if changed {
                        ctx.write_buffer_bytes(&b_path_clone, b_data);
                        any_modified = true;
                        info!(
                            "[MergedRemap] {}: {}",
                            t!(remapped_successfully),
                            b_path_clone.display()
                        );
                    }
                }
            } else if let Some(regions) = &composite.component_remap {
                let index_path = combine_buf_path(&b_path, &BufferType::Index);
                let buf_index_opt = get_buf_path_index(&b_path);
                let comp_indices = if multiple || buf_index_opt.is_some() {
                    let parsed = ctx
                        .ini()
                        .collect_component_indices_for_swapvar(buf_index_opt.unwrap_or("0"));
                    if parsed.is_empty() {
                        ctx.component_indices().clone()
                    } else {
                        parsed
                    }
                } else {
                    ctx.component_indices().clone()
                };

                let index_data = ctx.read_buffer(&index_path)?.to_vec();
                let b_path_clone = b_path.clone();
                let mut b_data = ctx.read_buffer(&b_path_clone)?.to_vec();
                let mut applied = false;

                for region in regions {
                    let ci = region.component_index;
                    if let Some(&(idx_count, idx_offset)) = comp_indices.get(&ci) {
                        let range = get_byte_range_in_buffer(idx_count, idx_offset, &index_data, stride);
                        if let Ok((start, end)) = range {
                            if start < end
                                && end <= b_data.len()
                                && remap_vertex_groups(&mut b_data, &region.indices, start, end, stride)
                            {
                                applied = true;
                            }
                        }
                    } else {
                        log::warn!("Component {} not found in parsed indices", ci);
                    }
                }

                if applied {
                    ctx.write_buffer_bytes(&b_path_clone, b_data);
                    any_modified = true;
                    info!(
                        "[ComponentRemap] {}: {}",
                        t!(remapped_successfully),
                        b_path_clone.display()
                    );
                }
            }
        }

        Ok(any_modified)
    }
}

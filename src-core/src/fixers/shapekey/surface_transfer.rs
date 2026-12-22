// src-core/src/fixers/shapekey/surface_transfer.rs
// Surface correspondence alignment and expression transfer across neutral UV and 3D proximity.

use super::{
    math::f16_to_f32,
    reference_asset::ReferenceAsset,
    transplant::{ComponentPartition, Transplanted},
};

/// Spatial uniform grid for fast 3D proximity lookups.
pub(super) struct SpatialGrid<'a> {
    inv_cell_size: f32,
    positions: &'a [[f32; 3]],
    grid: std::collections::HashMap<(i32, i32, i32), Vec<usize>>,
}

impl<'a> SpatialGrid<'a> {
    pub(super) fn new(positions: &'a [[f32; 3]], cell_size: f32) -> Self {
        let inv_cell_size = 1.0 / cell_size;
        let mut grid: std::collections::HashMap<(i32, i32, i32), Vec<usize>> =
            std::collections::HashMap::with_capacity(positions.len().min(16384));
        for (i, p) in positions.iter().enumerate() {
            let cx = (p[0] * inv_cell_size).floor() as i32;
            let cy = (p[1] * inv_cell_size).floor() as i32;
            let cz = (p[2] * inv_cell_size).floor() as i32;
            grid.entry((cx, cy, cz)).or_default().push(i);
        }
        Self {
            inv_cell_size,
            positions,
            grid,
        }
    }

    pub(super) fn for_each_within<F>(&self, rp: [f32; 3], max_radius: f32, mut f: F)
    where
        F: FnMut(usize, f32),
    {
        let max_r2 = max_radius * max_radius;
        let cx = (rp[0] * self.inv_cell_size).floor() as i32;
        let cy = (rp[1] * self.inv_cell_size).floor() as i32;
        let cz = (rp[2] * self.inv_cell_size).floor() as i32;

        let delta = (max_radius * self.inv_cell_size).ceil() as i32;

        for dx in -delta..=delta {
            for dy in -delta..=delta {
                for dz in -delta..=delta {
                    if let Some(indices) = self.grid.get(&(cx + dx, cy + dy, cz + dz)) {
                        for &j in indices {
                            let mp = &self.positions[j];
                            let d2 = (mp[0] - rp[0]).powi(2) + (mp[1] - rp[1]).powi(2) + (mp[2] - rp[2]).powi(2);
                            if d2 <= max_r2 {
                                f(j, d2.sqrt());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Default)]
pub struct SurfaceTransfer {
    pub correspondence: Vec<(u32, usize)>,
    /// Includes static vertices, so the caller can remove stale author motion.
    pub vertices: Vec<u32>,
    pub channels: Vec<Transplanted>,
    /// Rigid translation from mod space to reference space estimated on the face component.
    pub head_shift: [f32; 3],
    /// Fraction of face candidates matching an official UV at aligned coordinates.
    pub uv_coverage: f32,
    /// True when the face component uses a custom UV layout that diverges from the reference.
    pub uv_untrusted: bool,
    /// Mod vertices that matched an official reference vertex with an exact UV nearby.
    pub uv_matched: std::collections::HashSet<u32>,
}

fn median_f32(vals: &mut [f32]) -> f32 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    vals[vals.len() / 2]
}

/// Build correspondence once against the *whole* neutral surface, then sample
/// every expression through it. Searching only active vertices per expression
/// incorrectly moves static neighbours and collapses split/seam vertices.
pub fn transfer_legacy_surface(
    asset: &ReferenceAsset,
    positions: &[u8],
    partition: &ComponentPartition,
    face_component: u32,
    eyes_component: u32,
) -> Option<SurfaceTransfer> {
    transfer_legacy_surface_with_aa(asset, positions, partition, face_component, eyes_component, 44)
}

pub fn transfer_legacy_surface_with_aa(
    asset: &ReferenceAsset,
    positions: &[u8],
    partition: &ComponentPartition,
    face_component: u32,
    eyes_component: u32,
    aa_channel: usize,
) -> Option<SurfaceTransfer> {
    if asset.surface.len() != asset.positions.len() || partition.texcoords.is_empty() {
        return None;
    }
    let mut mapping = Vec::new();
    let mut face_head_shift = [0.0f32; 3];
    let mut face_uv_coverage = 1.0f32;
    let mut face_uv_untrusted = false;
    let mut uv_matched = std::collections::HashSet::new();
    let mut mouth = vec![[0f32; 3]; asset.positions.len()];
    if let Some((_, ids, vals)) = asset.channel(aa_channel) {
        for (&id, value) in ids.iter().zip(vals.chunks_exact(6)) {
            if let Some(dst) = mouth.get_mut(id as usize) {
                *dst = std::array::from_fn(|i| f16_to_f32(value[i]));
            }
        }
    }
    let is_tooth_uv = |uv: [f32; 2]| (0.35..=0.65).contains(&uv[0]) && (0.93..=1.05).contains(&uv[1]);
    let face_all_refs: Vec<usize> = asset
        .surface
        .iter()
        .enumerate()
        .filter_map(|(i, (_, c))| (*c == face_component).then_some(i))
        .collect();
    let face_skin_refs: Vec<usize> = face_all_refs
        .iter()
        .copied()
        .filter(|&i| !is_tooth_uv(asset.surface[i].0))
        .collect();
    let teeth_refs: Vec<usize> = face_all_refs
        .iter()
        .copied()
        .filter(|&i| is_tooth_uv(asset.surface[i].0))
        .collect();
    let eyes_refs: Vec<usize> = asset
        .surface
        .iter()
        .enumerate()
        .filter_map(|(i, (_, c))| (*c == eyes_component).then_some(i))
        .collect();

    let total_candidates =
        partition.face_candidates.len() + partition.teeth_candidates.len() + partition.eyes_candidates.len();
    for (is_face_skin, candidates, refs) in [
        (
            true,
            partition.face_candidates.as_slice(),
            if face_skin_refs.is_empty() {
                face_all_refs.as_slice()
            } else {
                face_skin_refs.as_slice()
            },
        ),
        (
            false,
            partition.teeth_candidates.as_slice(),
            if teeth_refs.is_empty() {
                face_all_refs.as_slice()
            } else {
                teeth_refs.as_slice()
            },
        ),
        (false, partition.eyes_candidates.as_slice(), eyes_refs.as_slice()),
    ] {
        if candidates.is_empty() || refs.is_empty() {
            continue;
        }
        let ref_positions: Vec<_> = refs.iter().map(|&i| asset.positions[i]).collect();
        let ref_uvs: Vec<_> = refs
            .iter()
            .map(|&i| [asset.surface[i].0[0], asset.surface[i].0[1], 0.0])
            .collect();
        let position_grid = SpatialGrid::new(&ref_positions, 0.35);
        let uv_grid = SpatialGrid::new(&ref_uvs, 0.001);

        let mut parsed = Vec::with_capacity(candidates.len());
        let mut spatial_deltas: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut uv_deltas: [Vec<f32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        let mut uv_hits = 0usize;

        for &vid in candidates {
            let p = positions.get(vid as usize * 12..vid as usize * 12 + 12)?;
            let uv = partition.texcoords.get(vid as usize * 16..vid as usize * 16 + 4)?;
            let p: [f32; 3] = std::array::from_fn(|i| f32::from_le_bytes(p[i * 4..i * 4 + 4].try_into().unwrap()));
            let uv: [f32; 2] =
                std::array::from_fn(|i| f16_to_f32(u16::from_le_bytes(uv[i * 2..i * 2 + 2].try_into().unwrap())));
            if !p.iter().chain(&uv).all(|x| x.is_finite()) {
                continue;
            }
            parsed.push((vid, p, uv));

            let mut best_spatial: Option<(usize, f32)> = None;
            position_grid.for_each_within(p, 0.35, |i, dist| {
                if best_spatial.is_none_or(|(_, bd)| dist < bd) {
                    best_spatial = Some((refs[i], dist));
                }
            });
            if let Some((ri, _)) = best_spatial {
                let rp = asset.positions[ri];
                for a in 0..3 {
                    spatial_deltas[a].push(rp[a] - p[a]);
                }
            }

            let mut best_uv: Option<(usize, f32)> = None;
            uv_grid.for_each_within([uv[0], uv[1], 0.0], 0.001, |i, _| {
                let ri = refs[i];
                let rp = asset.positions[ri];
                let ruv = asset.surface[ri].0;
                let u: f32 = (0..2).map(|k| (ruv[k] - uv[k]).powi(2)).sum();
                let d: f32 = (0..3).map(|k| (rp[k] - p[k]).powi(2)).sum();
                if u < 1e-8 && d < 4.0 && best_uv.is_none_or(|(_, bd)| d < bd) {
                    best_uv = Some((ri, d));
                }
            });
            if let Some((ri, _)) = best_uv {
                uv_hits += 1;
                let rp = asset.positions[ri];
                for a in 0..3 {
                    uv_deltas[a].push(rp[a] - p[a]);
                }
            }
        }

        let min_samples = (parsed.len() / 4).max(1);
        let mut shift = if spatial_deltas[0].len() >= min_samples {
            std::array::from_fn(|a| median_f32(&mut spatial_deltas[a]))
        } else if uv_deltas[0].len() >= min_samples {
            std::array::from_fn(|a| median_f32(&mut uv_deltas[a]))
        } else {
            [0.0f32; 3]
        };
        if shift.iter().map(|v| v * v).sum::<f32>() <= 0.01f32.powi(2) {
            shift = [0.0; 3];
        }
        let uv_coverage = uv_hits as f32 / parsed.len().max(1) as f32;
        let uv_trustworthy = uv_coverage >= 0.90;
        if is_face_skin {
            face_head_shift = shift;
            face_uv_coverage = uv_coverage;
            face_uv_untrusted = !uv_trustworthy;
        }

        for (vid, p, uv) in parsed {
            let p_aligned = [p[0] + shift[0], p[1] + shift[1], p[2] + shift[2]];
            let mut exact: Option<(usize, f32, f32)> = None;
            let mut anatomical: Option<(usize, f32, f32)> = None;
            let mut tight_uv_match: Option<(usize, f32)> = None;
            let mut tight_nearest: Option<(usize, f32)> = None;
            let mut uv_match: Option<(usize, f32)> = None;
            let mut nearest: Option<(usize, f32)> = None;
            // Every accepted match is either within 0.35 in aligned position or
            // within 0.001 in UV. Query their union instead of scanning the
            // entire reference surface for every mod vertex. Sort to preserve
            // deterministic reference-id tie breaking across hash seeds.
            let mut nearby = Vec::new();
            position_grid.for_each_within(p_aligned, 0.35, |i, _| nearby.push(i));
            uv_grid.for_each_within([uv[0], uv[1], 0.0], 0.001, |i, _| nearby.push(i));
            nearby.sort_unstable();
            nearby.dedup();
            for i in nearby {
                let ri = refs[i];
                let rp = asset.positions[ri];
                let ruv = asset.surface[ri].0;
                let d: f32 = (0..3).map(|k| (rp[k] - p_aligned[k]).powi(2)).sum();
                let u: f32 = (0..2).map(|k| (ruv[k] - uv[k]).powi(2)).sum();
                // Closed inner lips can share position AND UV but move in
                // opposite directions when opened. Their authored AA motion is
                // independent evidence of which side of the cut they belong to.
                if d < 0.35f32.powi(2) && u < 1e-6 {
                    if let Some(hint) = partition.mouth_motion.get(&vid) {
                        let motion_error: f32 = (0..3).map(|k| (hint[k] - mouth[ri][k]).powi(2)).sum();
                        if anatomical.is_none_or(|(_, best_motion, best_d)| (motion_error, d) < (best_motion, best_d)) {
                            anatomical = Some((ri, motion_error, d));
                        }
                    }
                }
                if d < 1e-6 && exact.is_none_or(|(_, best_uv, best_d)| (u, d) < (best_uv, best_d)) {
                    exact = Some((ri, u, d));
                }
                if u < 1e-8 && d < 0.06f32.powi(2) && tight_uv_match.is_none_or(|(_, best)| d < best) {
                    tight_uv_match = Some((ri, d));
                }
                if d < 0.05f32.powi(2) && tight_nearest.is_none_or(|(_, best)| d < best) {
                    tight_nearest = Some((ri, d));
                }
                if u < 1e-8 && d < 4.0 && uv_match.is_none_or(|(_, best)| d < best) {
                    uv_match = Some((ri, d));
                }
                if d < 0.35f32.powi(2) && nearest.is_none_or(|(_, best)| d < best) {
                    nearest = Some((ri, d));
                }
            }
            if anatomical.is_some()
                || exact.is_some_and(|(_, u, _)| u < 1e-6)
                || tight_uv_match.is_some()
                || (!is_face_skin && uv_match.is_some())
            {
                uv_matched.insert(vid);
            }
            let picked = if uv_trustworthy {
                anatomical
                    .map(|(ri, _, d)| (ri, d))
                    .or(exact.map(|(ri, _, d)| (ri, d)))
                    .or(uv_match)
                    .or(nearest)
            } else {
                // On custom-UV heads, preserve exact official-UV pairs within tight aligned
                // proximity (critical for coincident inner-lip seams), then fall back to
                // tight aligned spatial proximity for custom-UV vertices before broad UV matches.
                anatomical
                    .map(|(ri, _, d)| (ri, d))
                    .or(exact.map(|(ri, _, d)| (ri, d)))
                    .or(tight_uv_match)
                    .or(tight_nearest)
                    .or(uv_match)
                    .or(nearest)
            };
            if let Some((ri, _)) = picked {
                mapping.push((vid, ri));
            }
        }
    }
    mapping.sort_unstable_by_key(|m| m.0);
    mapping.dedup_by_key(|m| m.0);
    if mapping.is_empty() {
        return None;
    }
    let vertices: Vec<u32> = mapping.iter().map(|m| m.0).collect();
    let mut channels = Vec::new();
    let max_ch = asset.channels.iter().map(|c| c.0).max().unwrap_or(146);
    for ch in 0..=max_ch {
        let mut dense = vec![[0u16; 6]; asset.positions.len()];
        if let Some((_, ids, vals)) = asset.channel(ch) {
            for (&id, value) in ids.iter().zip(vals.chunks_exact(6)) {
                if let Some(dst) = dense.get_mut(id as usize) {
                    dst.copy_from_slice(value);
                }
            }
        }
        let mut ids = Vec::new();
        let mut vals = Vec::new();
        for &(vid, ri) in &mapping {
            if dense[ri].iter().any(|v| v & 0x7fff != 0) {
                ids.push(vid);
                vals.extend_from_slice(&dense[ri]);
            }
        }
        channels.push(Transplanted {
            channel: ch,
            matched: ids.len(),
            reference_len: ids.len(),
            ids,
            vals,
        });
    }
    log::info!(
        "Legacy surface correspondence: {}/{} face/eye vertices; static vertices included",
        vertices.len(),
        total_candidates
    );
    Some(SurfaceTransfer {
        vertices,
        channels,
        correspondence: mapping,
        head_shift: face_head_shift,
        uv_coverage: face_uv_coverage,
        uv_untrusted: face_uv_untrusted,
        uv_matched,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixers::shapekey::{math::f32_to_f16, reference_asset::MAGIC_V1};

    fn sample() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(MAGIC_V1);
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        for p in [[0.0f32, 0.0, 0.0], [1.0, 0.0, 0.0]] {
            for c in p {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b.extend_from_slice(&7u32.to_le_bytes());
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        for v in [1u16, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn mod_positions() -> Vec<u8> {
        let mut b = Vec::new();
        for p in [[0.0f32, 0.0, 0.0], [0.99, 0.0, 0.0], [50.0, 0.0, 0.0]] {
            for c in p {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b
    }

    #[test]
    fn legacy_surface_keeps_static_vertices_static_and_copies_split_vertices() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        asset.channels = vec![(7, vec![0], vec![0x3c00, 0, 0, 0, 0, 0])];
        asset.surface = vec![([0.1, 0.1], 2), ([0.2, 0.1], 2)];
        let mut uv = Vec::new();
        for pair in [[0x2e66u16, 0x2e66u16], [0x3266, 0x2e66], [0x2e66, 0x2e66]] {
            for value in pair {
                uv.extend_from_slice(&value.to_le_bytes());
            }
            uv.extend_from_slice(&[0; 12]);
        }
        let mut positions = mod_positions();
        let first = positions[0..12].to_vec();
        positions[24..36].copy_from_slice(&first);
        let part = ComponentPartition {
            face_candidates: vec![0, 1, 2],
            texcoords: uv,
            ..Default::default()
        };
        let result = transfer_legacy_surface(&asset, &positions, &part, 2, 5).unwrap();
        let channel = result.channels.iter().find(|c| c.channel == 7).unwrap();
        assert_eq!(
            channel.ids,
            vec![0, 2],
            "static neighbour must not acquire motion; both seam copies must move"
        );
        assert_eq!(channel.vals, [0x3c00, 0, 0, 0, 0, 0].repeat(2));
        assert_eq!(result.vertices, vec![0, 1, 2]);
    }

    #[test]
    fn coincident_uv_uses_closest_neutral_position() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        asset.positions[1] = [0.0008, 0.0, 0.0];
        asset.surface = vec![([0.0, 0.0], 2); 2];
        asset.channels = vec![(7, vec![0], vec![0x3c00, 0, 0, 0, 0, 0])];
        let positions: Vec<u8> = [0.00079f32, 0.0, 0.0].iter().flat_map(|x| x.to_le_bytes()).collect();
        let part = ComponentPartition {
            face_candidates: vec![0],
            texcoords: vec![0; 16],
            ..Default::default()
        };
        let result = transfer_legacy_surface(&asset, &positions, &part, 2, 5).unwrap();
        assert!(result.channels.iter().find(|c| c.channel == 7).unwrap().ids.is_empty());
    }

    #[test]
    fn touching_inner_lips_use_authored_motion_to_choose_the_correct_surface() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        asset.positions[1] = [0.0008, 0.0, 0.0];
        asset.surface = vec![([0.5, 0.915], 2); 2];
        asset.channels = vec![(44, vec![0, 1], vec![0, 0, 0x3c00, 0, 0, 0, 0, 0, 0xbc00, 0, 0, 0])];
        let positions = vec![0u8; 12];
        let mut uv = Vec::new();
        for value in [0x3800u16, 0x3b52u16] {
            uv.extend(value.to_le_bytes());
        }
        uv.resize(16, 0);
        let mut part = ComponentPartition {
            face_candidates: vec![0],
            texcoords: uv,
            ..Default::default()
        };
        let wrong = transfer_legacy_surface(&asset, &positions, &part, 2, 5).unwrap();
        assert_eq!(wrong.channels[44].vals[2], 0x3c00);
        part.mouth_motion.insert(0, [0.0, 0.0, -1.0]);
        let fixed = transfer_legacy_surface(&asset, &positions, &part, 2, 5).unwrap();
        assert_eq!(
            fixed.channels[44].vals[2], 0xbc00,
            "lower inner lip must move down even when the upper surface is closer"
        );
    }

    #[test]
    fn touching_male_rover_lips_use_authored_motion_to_choose_the_correct_surface() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        asset.positions[1] = [0.0008, 0.0, 0.0];
        asset.surface = vec![([0.5, 0.6992], 1); 2];
        asset.channels = vec![(44, vec![0, 1], vec![0, 0, 0x3c00, 0, 0, 0, 0, 0, 0xbc00, 0, 0, 0])];
        let positions = vec![0u8; 12];
        let mut uv = Vec::new();
        for value in [0x3800u16, 0x3998u16] {
            uv.extend(value.to_le_bytes());
        }
        uv.resize(16, 0);
        let part = ComponentPartition {
            face_candidates: vec![0],
            texcoords: uv,
            ..Default::default()
        };
        let wrong = transfer_legacy_surface(&asset, &positions, &part, 1, 4).unwrap();
        assert_eq!(wrong.channels[44].vals[2], 0x3c00);

        let ids = 0u32.to_le_bytes();
        let mut vals = [0u8; 12];
        vals[4..6].copy_from_slice(&0xbc00u16.to_le_bytes());
        let part_with_motion = part.with_mouth_motion(&ids, &vals);
        assert!(part_with_motion.mouth_motion.contains_key(&0));

        let fixed = transfer_legacy_surface(&asset, &positions, &part_with_motion, 1, 4).unwrap();
        assert_eq!(
            fixed.channels[44].vals[2], 0xbc00,
            "male rover lower inner lip must move down when authored aa motion is present"
        );
    }

    #[test]
    fn shifted_custom_uv_head_prefers_aligned_spatial_match_over_uv_collision() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        asset.positions = vec![[0.0, 0.0, 0.0], [-0.08, 0.0, 0.0]];
        asset.surface = vec![([0.1, 0.1], 2), ([0.5, 0.5], 2)];
        asset.channels = vec![(44, vec![0, 1], vec![0x3c00, 0, 0, 0, 0, 0, 0xbc00, 0, 0, 0, 0, 0])];

        asset.positions.push([0.0, 0.0, 0.09]);
        asset.surface.push(([0.5, 0.95], 2));
        let mod_pos: Vec<u8> = [-0.10f32, 0.0, 0.0, -0.18, 0.0, 0.0, -0.10, 0.0, 0.0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let mut uv = Vec::new();
        for pair in [[0x3800u16, 0x3800u16], [0x2666, 0x2666], [0x3800, 0x3b9a]] {
            for value in pair {
                uv.extend_from_slice(&value.to_le_bytes());
            }
            uv.extend_from_slice(&[0; 12]);
        }
        let part = ComponentPartition {
            face_candidates: vec![0, 1],
            teeth_candidates: vec![2],
            texcoords: uv,
            ..Default::default()
        };
        let transfer = transfer_legacy_surface(&asset, &mod_pos, &part, 2, 5).unwrap();
        assert!(transfer.uv_untrusted);
        assert!((transfer.head_shift[0] - 0.10).abs() < 1e-4);
        assert_eq!(transfer.correspondence, vec![(0, 0), (1, 1), (2, 2)]);
    }

    #[test]
    fn tight_uv_match_beats_tight_nearest_on_coincident_mouth_seam() {
        let mut asset = ReferenceAsset::parse(&sample()).unwrap();
        let q = |x: f32| f16_to_f32(f32_to_f16(x));
        asset.positions = vec![
            [0.0, 3.04, 135.69],
            [0.0, 3.04, 135.71],
            [1.0, 0.0, 0.0],
            [2.0, 0.0, 0.0],
            [3.0, 0.0, 0.0],
        ];
        asset.surface = vec![
            ([q(0.50), q(0.91)], 2),
            ([q(0.92), q(0.56)], 2),
            ([q(0.10), q(0.10)], 2),
            ([q(0.15), q(0.15)], 2),
            ([q(0.20), q(0.20)], 2),
        ];
        asset.channels = vec![(113, vec![0, 1], vec![0, 0, 0x3200, 0, 0, 0, 0, 0, 0xba00, 0, 0, 0])];

        let mod_pos: Vec<u8> = [
            -0.10f32, 3.04, 135.67, 0.90, 0.0, 0.0, 1.90, 0.0, 0.0, 2.90, 0.0, 0.0, 2.95, 0.0, 0.0,
        ]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
        let mut uv = Vec::new();
        for pair in [[0.92f32, 0.56], [0.10, 0.10], [0.15, 0.15], [0.20, 0.20], [0.77, 0.77]] {
            for value in pair {
                uv.extend_from_slice(&f32_to_f16(value).to_le_bytes());
            }
            uv.extend_from_slice(&[0; 12]);
        }
        let part = ComponentPartition {
            face_candidates: vec![0, 1, 2, 3, 4],
            texcoords: uv,
            ..Default::default()
        };
        let transfer = transfer_legacy_surface(&asset, &mod_pos, &part, 2, 5).unwrap();
        assert!(transfer.uv_untrusted);
        assert!(transfer.uv_matched.contains(&0));
        assert!(!transfer.uv_matched.contains(&4));
        assert_eq!(transfer.correspondence, vec![(0, 1), (1, 2), (2, 3), (3, 4), (4, 4)]);
    }
}

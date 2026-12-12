//! Transfer expression fields through component, anatomical region, and 3D position correspondence.

use super::{math::f16_to_f32, surface_transfer::SpatialGrid};

pub use super::reference_asset::{ComponentType, ReferenceAsset, RigKind, load_asset, ref_vertex_component};
pub use super::surface_transfer::{SurfaceTransfer, transfer_legacy_surface};

/// Result of transplanting one channel.
pub struct Transplanted {
    pub channel: usize,
    /// mod vertex ids (sorted, unique) with their 6 x f16 payload
    pub ids: Vec<u32>,
    pub vals: Vec<u16>,
    pub matched: usize,
    pub reference_len: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ComponentPartition {
    pub face_candidates: Vec<u32>,
    pub eyes_candidates: Vec<u32>,
    pub teeth_candidates: Vec<u32>,
    /// Original UV0 (R16G16_FLOAT in the 16-byte WWMI TexCoord record).
    pub texcoords: Vec<u8>,
    /// Authored AA motion disambiguates touching upper/lower mouth surfaces.
    pub mouth_motion: std::collections::HashMap<u32, [f32; 3]>,
}

impl ComponentPartition {
    /// Keep authored AA evidence local to the touching inner-mouth UV islands
    /// (female rover uses v ~ 0.90..0.93, male rover uses v ~ 0.68..0.72).
    pub fn with_mouth_motion(&self, ids: &[u8], values: &[u8]) -> Self {
        let mut part = self.clone();
        for (id, value) in ids.chunks_exact(4).zip(values.chunks_exact(12)) {
            let vid = u32::from_le_bytes(id.try_into().unwrap());
            if let Some(uv) = part.texcoords.get(vid as usize * 16..vid as usize * 16 + 4) {
                let half = |b: &[u8]| f16_to_f32(u16::from_le_bytes(b.try_into().unwrap()));
                let u = half(&uv[..2]);
                let v = half(&uv[2..4]);
                if (0.4..0.6).contains(&u) && ((0.90..0.93).contains(&v) || (0.68..0.72).contains(&v)) {
                    part.mouth_motion
                        .insert(vid, std::array::from_fn(|i| half(&value[i * 2..i * 2 + 2])));
                }
            }
        }
        part
    }
}

/// Nearest-position matching of every reference vertex of `channels` onto the
/// mod's shape-key vertices.
pub fn transplant(
    asset: &ReferenceAsset,
    mod_positions: &[u8],
    candidates: &[u32],
    channels: &[usize],
    tolerance: f32,
    diffusion: f32,
) -> Vec<Transplanted> {
    transplant_partitioned(asset, mod_positions, candidates, None, channels, tolerance, diffusion)
}

/// Anatomical sub-regions for face feature isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnatomicalPool {
    UpperLip,
    LowerLip,
    UpperEyelid,
    LowerEyelid,
    FaceSkin,
}

/// Nearest-position matching with component-partitioned candidate pools to
/// prevent cross-component vertex bleed (e.g., eyes/face/hair isolation),
/// anatomical lip/eyelid cross-over prevention, dedicated teeth isolation, and coincident seam preservation.
pub fn transplant_partitioned(
    asset: &ReferenceAsset,
    mod_positions: &[u8],
    candidates: &[u32],
    partition: Option<&ComponentPartition>,
    channels: &[usize],
    tolerance: f32,
    _diffusion: f32,
) -> Vec<Transplanted> {
    let vertex_count = mod_positions.len() / 12;
    let pos_of = |id: u32| -> [f32; 3] {
        let o = id as usize * 12;
        [
            f32::from_le_bytes([
                mod_positions[o],
                mod_positions[o + 1],
                mod_positions[o + 2],
                mod_positions[o + 3],
            ]),
            f32::from_le_bytes([
                mod_positions[o + 4],
                mod_positions[o + 5],
                mod_positions[o + 6],
                mod_positions[o + 7],
            ]),
            f32::from_le_bytes([
                mod_positions[o + 8],
                mod_positions[o + 9],
                mod_positions[o + 10],
                mod_positions[o + 11],
            ]),
        ]
    };

    let filter_valid =
        |list: &[u32]| -> Vec<u32> { list.iter().copied().filter(|v| (*v as usize) < vertex_count).collect() };

    let default_cands = filter_valid(candidates);
    let default_pos: Vec<[f32; 3]> = default_cands.iter().map(|v| pos_of(*v)).collect();

    let is_female = asset.is_female();
    let is_male = asset.is_male();
    let is_rover = is_female || is_male;

    let mut up_tooth_rank = Vec::new();
    let mut lo_tooth_rank = Vec::new();
    if !asset.roles.is_empty() {
        up_tooth_rank.resize(asset.positions.len(), None);
        lo_tooth_rank.resize(asset.positions.len(), None);
        let mut up_idx = 0usize;
        let mut lo_idx = 0usize;
        for (ri, &role) in asset.roles.iter().enumerate() {
            match role {
                ComponentType::TeethUpper => {
                    up_tooth_rank[ri] = Some(up_idx);
                    up_idx += 1;
                }
                ComponentType::TeethLower => {
                    lo_tooth_rank[ri] = Some(lo_idx);
                    lo_idx += 1;
                }
                _ => {}
            }
        }
    }

    let (z_lip, lip_z_min, lip_z_max, z_lid, lid_z_min, lid_z_max) = if is_female {
        (135.405f32, 134.0f32, 137.5f32, 140.50f32, 138.0f32, 144.0f32)
    } else if is_male {
        (138.50f32, 136.5f32, 140.5f32, 146.50f32, 144.0f32, 150.0f32)
    } else {
        (0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32, 0.0f32)
    };

    let classify = |p: [f32; 3]| -> AnatomicalPool {
        if is_rover && p[0].abs() < 2.5 && p[2] > lip_z_min && p[2] < lip_z_max {
            if p[2] >= z_lip {
                AnatomicalPool::UpperLip
            } else {
                AnatomicalPool::LowerLip
            }
        } else if is_rover && p[0].abs() >= 1.0 && p[2] > lid_z_min && p[2] < lid_z_max {
            if p[2] >= z_lid {
                AnatomicalPool::UpperEyelid
            } else {
                AnatomicalPool::LowerEyelid
            }
        } else {
            AnatomicalPool::FaceSkin
        }
    };

    let face_cands = partition.map(|p| filter_valid(&p.face_candidates));
    let teeth_cands = partition.map(|p| filter_valid(&p.teeth_candidates)).unwrap_or_default();
    let teeth_pos: Vec<[f32; 3]> = teeth_cands.iter().map(|v| pos_of(*v)).collect();

    let (mod_up_teeth, mod_lo_teeth) = if is_female && teeth_cands.len() >= 138 {
        (teeth_cands[..26].to_vec(), teeth_cands[26..138].to_vec())
    } else if is_male && teeth_cands.len() >= 168 {
        (teeth_cands[..42].to_vec(), teeth_cands[42..168].to_vec())
    } else {
        (Vec::new(), Vec::new())
    };

    let mut coincident_map: std::collections::HashMap<(i32, i32, i32), Vec<u32>> = std::collections::HashMap::new();

    let (ulip_cands, ulip_pos, llip_cands, llip_pos, ulid_cands, ulid_pos, llid_cands, llid_pos, skin_cands, skin_pos) =
        if let Some(cands) = &face_cands {
            let mut uc = Vec::new();
            let mut up = Vec::new();
            let mut lc = Vec::new();
            let mut lp = Vec::new();
            let mut uec = Vec::new();
            let mut uep = Vec::new();
            let mut lec = Vec::new();
            let mut lep = Vec::new();
            let mut sc = Vec::new();
            let mut sp = Vec::new();

            for &v in cands {
                let p = pos_of(v);
                let key = (
                    (p[0] * 1000.0).round() as i32,
                    (p[1] * 1000.0).round() as i32,
                    (p[2] * 1000.0).round() as i32,
                );
                coincident_map.entry(key).or_default().push(v);

                match classify(p) {
                    AnatomicalPool::UpperLip => {
                        uc.push(v);
                        up.push(p);
                        sc.push(v);
                        sp.push(p);
                    }
                    AnatomicalPool::LowerLip => {
                        lc.push(v);
                        lp.push(p);
                        sc.push(v);
                        sp.push(p);
                    }
                    AnatomicalPool::UpperEyelid => {
                        uec.push(v);
                        uep.push(p);
                        sc.push(v);
                        sp.push(p);
                    }
                    AnatomicalPool::LowerEyelid => {
                        lec.push(v);
                        lep.push(p);
                        sc.push(v);
                        sp.push(p);
                    }
                    AnatomicalPool::FaceSkin => {
                        sc.push(v);
                        sp.push(p);
                    }
                }
            }
            (uc, up, lc, lp, uec, uep, lec, lep, sc, sp)
        } else {
            (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };

    let eyes_cands = partition.map(|p| filter_valid(&p.eyes_candidates));
    let eyes_pos: Option<Vec<[f32; 3]>> = eyes_cands.as_ref().map(|c| c.iter().map(|v| pos_of(*v)).collect());

    let grid_cell_size = tolerance.max(0.5);
    let default_grid = if !default_pos.is_empty() {
        Some(SpatialGrid::new(&default_pos, grid_cell_size))
    } else {
        None
    };
    let teeth_grid = if !teeth_pos.is_empty() {
        Some(SpatialGrid::new(&teeth_pos, grid_cell_size))
    } else {
        None
    };
    let ulip_grid = if !ulip_pos.is_empty() {
        Some(SpatialGrid::new(&ulip_pos, grid_cell_size))
    } else {
        None
    };
    let llip_grid = if !llip_pos.is_empty() {
        Some(SpatialGrid::new(&llip_pos, grid_cell_size))
    } else {
        None
    };
    let ulid_grid = if !ulid_pos.is_empty() {
        Some(SpatialGrid::new(&ulid_pos, grid_cell_size))
    } else {
        None
    };
    let llid_grid = if !llid_pos.is_empty() {
        Some(SpatialGrid::new(&llid_pos, grid_cell_size))
    } else {
        None
    };
    let skin_grid = if !skin_pos.is_empty() {
        Some(SpatialGrid::new(&skin_pos, grid_cell_size))
    } else {
        None
    };
    let eyes_grid = eyes_pos
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|p| SpatialGrid::new(p, grid_cell_size));

    let is_compatible_hemisphere = |rx: f32, mx: f32| -> bool {
        if rx > 0.005 {
            mx > -0.005
        } else if rx < -0.005 {
            mx < 0.005
        } else {
            mx.abs() < 0.05
        }
    };

    let mut out = Vec::new();

    for &ch in channels {
        let Some((_, ref_ids, ref_vals)) = asset.channel(ch) else {
            continue;
        };

        let mut hits: Vec<(u32, f32, usize)> = Vec::new();
        for (i, rid) in ref_ids.iter().enumerate() {
            let ri = *rid as usize;
            if ri >= asset.positions.len() {
                continue;
            }
            let rp = asset.positions[ri];

            let comp_type = if !asset.roles.is_empty() {
                asset.roles.get(ri).copied()
            } else {
                ref_vertex_component(asset.positions.len(), ri)
            };
            match comp_type {
                Some(ComponentType::TeethUpper) => {
                    let k = if !up_tooth_rank.is_empty() {
                        up_tooth_rank.get(ri).copied().flatten()
                    } else if is_female {
                        ri.checked_sub(11281)
                    } else if is_male {
                        ri.checked_sub(11434)
                    } else {
                        None
                    };
                    if let Some(idx) = k {
                        if idx < mod_up_teeth.len() {
                            hits.push((mod_up_teeth[idx], 0.0, i));
                            continue;
                        }
                    }
                    if let Some(grid) = teeth_grid.as_ref() {
                        grid.for_each_within(rp, tolerance.min(0.25), |j, dist| {
                            hits.push((teeth_cands[j], dist, i));
                        });
                    }
                    continue;
                }
                Some(ComponentType::TeethLower) => {
                    let k = if !lo_tooth_rank.is_empty() {
                        lo_tooth_rank.get(ri).copied().flatten()
                    } else if is_female {
                        ri.checked_sub(12115)
                    } else if is_male {
                        ri.checked_sub(12770)
                    } else {
                        None
                    };
                    if let Some(idx) = k {
                        if idx < mod_lo_teeth.len() {
                            hits.push((mod_lo_teeth[idx], 0.0, i));
                            continue;
                        }
                    }
                    if let Some(grid) = teeth_grid.as_ref() {
                        grid.for_each_within(rp, tolerance.min(0.25), |j, dist| {
                            hits.push((teeth_cands[j], dist, i));
                        });
                    }
                    continue;
                }
                Some(ComponentType::Eyes) if eyes_grid.is_some() => {
                    let eyes_c = eyes_cands.as_ref().unwrap().as_slice();
                    let grid = eyes_grid.as_ref().unwrap();
                    let mut best: Option<(usize, f32)> = None;
                    grid.for_each_within(rp, tolerance.min(0.05), |j, dist| {
                        if let Some((_, best_d)) = best {
                            if dist < best_d {
                                best = Some((j, dist));
                            }
                        } else {
                            best = Some((j, dist));
                        }
                    });
                    if let Some((best_j, dist)) = best {
                        hits.push((eyes_c[best_j], dist, i));
                    }
                    continue;
                }
                Some(ComponentType::FaceSkin) => {
                    let (target_cands, maybe_grid, max_r) = match classify(rp) {
                        AnatomicalPool::UpperLip => {
                            if ulip_grid.is_some() {
                                (ulip_cands.as_slice(), ulip_grid.as_ref(), tolerance)
                            } else if skin_grid.is_some() {
                                (skin_cands.as_slice(), skin_grid.as_ref(), tolerance)
                            } else {
                                (default_cands.as_slice(), default_grid.as_ref(), tolerance)
                            }
                        }
                        AnatomicalPool::LowerLip => {
                            if llip_grid.is_some() {
                                (llip_cands.as_slice(), llip_grid.as_ref(), tolerance)
                            } else if skin_grid.is_some() {
                                (skin_cands.as_slice(), skin_grid.as_ref(), tolerance)
                            } else {
                                (default_cands.as_slice(), default_grid.as_ref(), tolerance)
                            }
                        }
                        AnatomicalPool::UpperEyelid => {
                            if ulid_grid.is_some() {
                                (ulid_cands.as_slice(), ulid_grid.as_ref(), tolerance)
                            } else if skin_grid.is_some() {
                                (skin_cands.as_slice(), skin_grid.as_ref(), tolerance)
                            } else {
                                (default_cands.as_slice(), default_grid.as_ref(), tolerance)
                            }
                        }
                        AnatomicalPool::LowerEyelid => {
                            if llid_grid.is_some() {
                                (llid_cands.as_slice(), llid_grid.as_ref(), tolerance)
                            } else if skin_grid.is_some() {
                                (skin_cands.as_slice(), skin_grid.as_ref(), tolerance)
                            } else {
                                (default_cands.as_slice(), default_grid.as_ref(), tolerance)
                            }
                        }
                        AnatomicalPool::FaceSkin => {
                            if skin_grid.is_some() {
                                (skin_cands.as_slice(), skin_grid.as_ref(), tolerance)
                            } else {
                                (default_cands.as_slice(), default_grid.as_ref(), tolerance)
                            }
                        }
                    };

                    let Some(grid) = maybe_grid else {
                        continue;
                    };

                    let mut best: Option<(usize, f32)> = None;
                    grid.for_each_within(rp, max_r, |j, dist| {
                        let mp = pos_of(target_cands[j]);
                        if is_compatible_hemisphere(rp[0], mp[0]) {
                            if let Some((_, best_d)) = best {
                                if dist < best_d {
                                    best = Some((j, dist));
                                }
                            } else {
                                best = Some((j, dist));
                            }
                        }
                    });

                    if let Some((best_j, dist)) = best {
                        let cand_vid = target_cands[best_j];
                        let p = pos_of(cand_vid);
                        let key = (
                            (p[0] * 1000.0).round() as i32,
                            (p[1] * 1000.0).round() as i32,
                            (p[2] * 1000.0).round() as i32,
                        );
                        if let Some(coincident) = coincident_map.get(&key) {
                            for &cv in coincident {
                                hits.push((cv, dist, i));
                            }
                        } else {
                            hits.push((cand_vid, dist, i));
                        }
                    }
                    continue;
                }
                Some(ComponentType::Other) if skin_grid.is_some() || eyes_grid.is_some() => {
                    continue; // Skip reference clothing/body for Rover models with partitions
                }
                _ => {
                    let Some(grid) = default_grid.as_ref() else {
                        continue;
                    };
                    let mut best: Option<(usize, f32)> = None;
                    grid.for_each_within(rp, tolerance, |j, dist| {
                        if let Some((_, best_d)) = best {
                            if dist < best_d {
                                best = Some((j, dist));
                            }
                        } else {
                            best = Some((j, dist));
                        }
                    });
                    if let Some((best_j, dist)) = best {
                        hits.push((default_cands[best_j], dist, i));
                    }
                }
            }
        }

        hits.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        hits.dedup_by_key(|h| h.0);

        let mut ids = Vec::with_capacity(hits.len());
        let mut vals = Vec::with_capacity(hits.len() * 6);
        for (mod_id, _, i) in &hits {
            ids.push(*mod_id);
            vals.extend_from_slice(&ref_vals[i * 6..i * 6 + 6]);
        }
        out.push(Transplanted {
            channel: ch,
            ids,
            vals,
            matched: hits.len(),
            reference_len: ref_ids.len(),
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixers::shapekey::reference_asset::MAGIC_V1;

    /// Minimal in-memory asset: two positions, one channel with 2 vertices.
    fn sample() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(MAGIC_V1);
        b.extend_from_slice(&2u32.to_le_bytes()); // positions
        b.extend_from_slice(&1u32.to_le_bytes()); // channels
        for p in [[0.0f32, 0.0, 0.0], [1.0, 0.0, 0.0]] {
            for c in p {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b.extend_from_slice(&7u32.to_le_bytes()); // channel 7
        b.extend_from_slice(&2u32.to_le_bytes()); // 2 entries
        b.extend_from_slice(&0u32.to_le_bytes()); // ref vertex 0
        b.extend_from_slice(&1u32.to_le_bytes()); // ref vertex 1
        for v in [1u16, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn mod_positions() -> Vec<u8> {
        // mod vertices: id 0 at (0.01,0,0), id 1 at (0.99,0,0), id 2 far away
        let mut b = Vec::new();
        for p in [[0.0f32, 0.0, 0.0], [0.99, 0.0, 0.0], [50.0, 0.0, 0.0]] {
            for c in p {
                b.extend_from_slice(&c.to_le_bytes());
            }
        }
        b
    }

    #[test]
    fn parses_and_matches_within_radius() {
        let raw = sample();
        assert!(ReferenceAsset::parse(b"not an asset at all").is_err());
        assert!(ReferenceAsset::parse(&raw[..20]).is_err());

        let asset = ReferenceAsset::parse(&raw).expect("parse");
        assert_eq!(asset.positions.len(), 2);

        let within = transplant(&asset, &mod_positions(), &[0, 1, 2], &[7], 0.1, 0.0);
        assert_eq!(within.len(), 1);
        assert_eq!(within[0].channel, 7);
        assert_eq!(within[0].matched, 2);
        assert_eq!(within[0].ids, vec![0, 1]);
        assert_eq!(&within[0].vals[0..6], &[1, 2, 3, 4, 5, 6]);

        let tight = transplant(&asset, &mod_positions(), &[0, 1, 2], &[7], 0.001, 0.0);
        assert_eq!(tight[0].matched, 1);
        assert_eq!(tight[0].ids, vec![0]);
    }

    /// Real data: the 3.5 default export is used as both reference and "mod".
    /// Every reference vertex must find its own position, so the transplant has
    /// to reproduce the payload exactly.
    #[test]
    fn real_asset_round_trip() {
        let asset_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/resources/shapekey/FRover35.skref");
        let bytes = std::fs::read(&asset_path).expect("read FRover35.skref");
        let asset = ReferenceAsset::parse(&bytes).expect("parse real asset");
        let pos: Vec<u8> = asset
            .positions
            .iter()
            .flat_map(|p| p.iter().flat_map(|f| f.to_le_bytes()))
            .collect();

        // candidates = every vertex id referenced by the asset's channels
        let mut candidates: Vec<u32> = asset.channels.iter().flat_map(|c| c.1.iter().copied()).collect();
        candidates.sort_unstable();
        candidates.dedup();

        let mut face_candidates = Vec::new();
        let mut eyes_candidates = Vec::new();
        let mut upper_teeth = Vec::new();
        let mut lower_teeth = Vec::new();
        for vid in 0..asset.positions.len() {
            match ref_vertex_component(asset.positions.len(), vid) {
                Some(ComponentType::FaceSkin) => face_candidates.push(vid as u32),
                Some(ComponentType::Eyes) => eyes_candidates.push(vid as u32),
                Some(ComponentType::TeethUpper) => upper_teeth.push(vid as u32),
                Some(ComponentType::TeethLower) => lower_teeth.push(vid as u32),
                _ => {}
            }
        }
        let mut teeth_candidates = upper_teeth;
        teeth_candidates.extend(lower_teeth);
        let partition = ComponentPartition {
            face_candidates,
            eyes_candidates,
            teeth_candidates,
            ..Default::default()
        };

        let channels: Vec<usize> = asset.channels.iter().map(|c| c.0).collect();
        let out = transplant_partitioned(&asset, &pos, &candidates, Some(&partition), &channels, 0.05, 0.0);
        for t in &out {
            assert!(
                t.matched as f32 >= t.reference_len as f32 * 0.95,
                "channel {} matched only {}/{}",
                t.channel,
                t.matched,
                t.reference_len
            );
        }
        // ch44 of the 3.5 export has 258 vertices; positions are identical on
        // both sides so a correct transplant reproduces them 1:1
        let ch44 = out.iter().find(|t| t.channel == 44).expect("ch44");
        assert_eq!(ch44.reference_len, 258);
        assert_eq!(ch44.matched, 258);
    }
}

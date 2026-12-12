// src-core/src/fixers/shapekey/reference_asset.rs
// Binary SKREF v1/v2 reference asset parser, encoder, and embedded asset loader.

use std::io::{Read, Write};

use super::math::{f16_to_f32, f32_to_f16};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RigKind {
    #[default]
    Unspecified = 0,
    Female = 1,
    Male = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentType {
    FaceSkin,
    TeethUpper,
    TeethLower,
    Eyes,
    Other,
}

/// Binary layout (see `scripts/build_shapekey_ref_asset.py`).
#[derive(Default)]
pub struct ReferenceAsset {
    pub positions: Vec<[f32; 3]>,
    /// channel -> (vertex ids, 6 x f16 per entry)
    pub channels: Vec<(usize, Vec<u32>, Vec<u16>)>,
    pub surface: Vec<([f32; 2], u32)>,
    pub vectors: Vec<[u8; 8]>,
    pub colors: Vec<[u8; 4]>,
    pub rig_kind: RigKind,
    pub roles: Vec<ComponentType>,
}

pub(super) const MAGIC_V1: &[u8; 8] = b"SKREF1\0\0";
const MAGIC_V2: &[u8; 8] = b"SKREF2\0\0";
const MAGIC_V2_BROTLI: &[u8; 8] = b"SKREF2B\0";

const FLAG_VECTORS: u8 = 1 << 0;
const FLAG_COLORS: u8 = 1 << 1;
const FLAG_ROLES: u8 = 1 << 2;

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn push_varint(out: &mut Vec<u8>, mut n: u32) {
    while n >= 0x80 {
        out.push(((n & 0x7F) as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn read_varint(buf: &[u8], cursor: &mut usize) -> Result<u32, String> {
    let mut val = 0u32;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*cursor).ok_or("truncated varint")?;
        *cursor += 1;
        if shift >= 32 {
            return Err("varint overflow".into());
        }
        val |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn read_delta_indices(buf: &[u8], cursor: &mut usize, count: usize) -> Result<Vec<u32>, String> {
    let mut ids = Vec::with_capacity(count);
    let mut prev = 0u32;
    for _ in 0..count {
        let delta = read_varint(buf, cursor)?;
        prev = prev.checked_add(delta).ok_or("delta index overflow")?;
        ids.push(prev);
    }
    Ok(ids)
}

fn role_to_u8(role: ComponentType) -> u8 {
    match role {
        ComponentType::Other => 0,
        ComponentType::FaceSkin => 1,
        ComponentType::TeethUpper => 2,
        ComponentType::TeethLower => 3,
        ComponentType::Eyes => 4,
    }
}

fn u8_to_role(v: u8) -> Result<ComponentType, String> {
    match v {
        0 => Ok(ComponentType::Other),
        1 => Ok(ComponentType::FaceSkin),
        2 => Ok(ComponentType::TeethUpper),
        3 => Ok(ComponentType::TeethLower),
        4 => Ok(ComponentType::Eyes),
        _ => Err(format!("invalid vertex role byte: {v}")),
    }
}

impl ReferenceAsset {
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        if buf.len() >= 8 && &buf[0..8] == MAGIC_V2_BROTLI {
            let mut decompressed = Vec::new();
            let mut reader = brotli::Decompressor::new(&buf[8..], 4096);
            reader
                .read_to_end(&mut decompressed)
                .map_err(|e| format!("brotli decompress failed: {e}"))?;
            return Self::parse_v2(&decompressed);
        }
        if buf.len() >= 8 && &buf[0..8] == MAGIC_V2 {
            return Self::parse_v2(buf);
        }
        Self::parse_v1(buf)
    }

    fn parse_v1(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 16 || &buf[0..8] != MAGIC_V1 {
            return Err("not a SKREF asset".into());
        }
        let pos_count = u32_at(buf, 8).ok_or("truncated header")? as usize;
        let channel_count = u32_at(buf, 12).ok_or("truncated header")? as usize;
        let mut cursor = 16;

        let pos_bytes = pos_count.checked_mul(12).ok_or("position count overflow")?;
        let raw = buf.get(cursor..cursor + pos_bytes).ok_or("truncated positions")?;
        let positions: Vec<[f32; 3]> = raw
            .chunks_exact(12)
            .map(|c| {
                [
                    f32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                    f32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                    f32::from_le_bytes([c[8], c[9], c[10], c[11]]),
                ]
            })
            .collect();
        cursor += pos_bytes;

        let mut channels = Vec::with_capacity(channel_count);
        for _ in 0..channel_count {
            let ch = u32_at(buf, cursor).ok_or("truncated channel header")? as usize;
            let n = u32_at(buf, cursor + 4).ok_or("truncated channel header")? as usize;
            cursor += 8;
            let ids_len = n.checked_mul(4).ok_or("id count overflow")?;
            let vals_len = n.checked_mul(12).ok_or("val count overflow")?;
            let id_raw = buf.get(cursor..cursor + ids_len).ok_or("truncated ids")?;
            let ids: Vec<u32> = id_raw
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            cursor += ids_len;
            let val_raw = buf.get(cursor..cursor + vals_len).ok_or("truncated vals")?;
            let vals: Vec<u16> = val_raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            cursor += vals_len;
            channels.push((ch, ids, vals));
        }
        let mut surface = Vec::new();
        if buf.get(cursor..cursor + 8) == Some(b"SKUV1\0\0\0") {
            cursor += 8;
            let raw = buf
                .get(cursor..cursor + pos_count * 12)
                .ok_or("truncated surface metadata")?;
            for row in raw.chunks_exact(12) {
                surface.push((
                    [
                        f32::from_le_bytes(row[0..4].try_into().unwrap()),
                        f32::from_le_bytes(row[4..8].try_into().unwrap()),
                    ],
                    u32::from_le_bytes(row[8..12].try_into().unwrap()),
                ));
            }
            cursor += pos_count * 12;
        }
        let mut vectors = Vec::new();
        if buf.get(cursor..cursor + 8) == Some(b"SKVT1\0\0\0") {
            cursor += 8;
            let raw = buf
                .get(cursor..cursor + pos_count * 8)
                .ok_or("truncated reference vectors")?;
            vectors = raw.chunks_exact(8).map(|row| row.try_into().unwrap()).collect();
            cursor += pos_count * 8;
        }
        let mut colors = Vec::new();
        if buf.get(cursor..cursor + 8) == Some(b"SKCL1\0\0\0") {
            cursor += 8;
            let raw = buf
                .get(cursor..cursor + pos_count * 4)
                .ok_or("truncated reference colors")?;
            colors = raw
                .chunks_exact(4)
                .map(|row| [row[0], row[1], row[2], row[3]])
                .collect();
        }
        let rig_kind = if (40000..=45000).contains(&positions.len()) {
            RigKind::Female
        } else if (65000..=70000).contains(&positions.len()) {
            RigKind::Male
        } else {
            RigKind::Unspecified
        };
        Ok(Self {
            positions,
            channels,
            surface,
            vectors,
            colors,
            rig_kind,
            roles: Vec::new(),
        })
    }

    fn parse_v2(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 20 || &buf[0..8] != MAGIC_V2 {
            return Err("not a SKREF2 asset".into());
        }
        let rig_kind = match buf[8] {
            0 => RigKind::Unspecified,
            1 => RigKind::Female,
            2 => RigKind::Male,
            other => return Err(format!("invalid rig kind: {other}")),
        };
        let flags = buf[9];
        let pos_count = u32_at(buf, 12).ok_or("truncated SKREF2 header")? as usize;
        let channel_count = u32_at(buf, 16).ok_or("truncated SKREF2 header")? as usize;
        let mut cursor = 20;

        let pos_bytes = pos_count.checked_mul(12).ok_or("position count overflow")?;
        let pos_raw = buf.get(cursor..cursor + pos_bytes).ok_or("truncated positions")?;
        let positions: Vec<[f32; 3]> = pos_raw
            .chunks_exact(12)
            .map(|c| {
                [
                    f32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                    f32::from_le_bytes([c[4], c[5], c[6], c[7]]),
                    f32::from_le_bytes([c[8], c[9], c[10], c[11]]),
                ]
            })
            .collect();
        cursor += pos_bytes;

        let surf_bytes = pos_count.checked_mul(5).ok_or("surface count overflow")?;
        let surf_raw = buf.get(cursor..cursor + surf_bytes).ok_or("truncated surface")?;
        let surface: Vec<([f32; 2], u32)> = surf_raw
            .chunks_exact(5)
            .map(|row| {
                let u = f16_to_f32(u16::from_le_bytes([row[0], row[1]]));
                let v = f16_to_f32(u16::from_le_bytes([row[2], row[3]]));
                ([u, v], row[4] as u32)
            })
            .collect();
        cursor += surf_bytes;

        let mut roles = Vec::new();
        if flags & FLAG_ROLES != 0 {
            let role_raw = buf.get(cursor..cursor + pos_count).ok_or("truncated roles")?;
            roles = role_raw.iter().copied().map(u8_to_role).collect::<Result<_, _>>()?;
            cursor += pos_count;
        }

        let mut vectors = Vec::new();
        if flags & FLAG_VECTORS != 0 {
            let count = u32_at(buf, cursor).ok_or("truncated vector count")? as usize;
            cursor += 4;
            let indices = read_delta_indices(buf, &mut cursor, count)?;
            let data_len = count.checked_mul(8).ok_or("vector count overflow")?;
            let data = buf.get(cursor..cursor + data_len).ok_or("truncated vectors")?;
            cursor += data_len;
            vectors = vec![[0u8; 8]; pos_count];
            for (idx, row) in indices.into_iter().zip(data.chunks_exact(8)) {
                let dst = vectors.get_mut(idx as usize).ok_or("vector index out of range")?;
                *dst = row.try_into().unwrap();
            }
        }

        let mut colors = Vec::new();
        if flags & FLAG_COLORS != 0 {
            let count = u32_at(buf, cursor).ok_or("truncated color count")? as usize;
            cursor += 4;
            let indices = read_delta_indices(buf, &mut cursor, count)?;
            let data_len = count.checked_mul(4).ok_or("color count overflow")?;
            let data = buf.get(cursor..cursor + data_len).ok_or("truncated colors")?;
            cursor += data_len;
            colors = vec![[0u8; 4]; pos_count];
            for (idx, row) in indices.into_iter().zip(data.chunks_exact(4)) {
                let dst = colors.get_mut(idx as usize).ok_or("color index out of range")?;
                *dst = [row[0], row[1], row[2], row[3]];
            }
        }

        let mut channels = Vec::with_capacity(channel_count);
        for _ in 0..channel_count {
            let ch = u32_at(buf, cursor).ok_or("truncated channel header")? as usize;
            let n = u32_at(buf, cursor + 4).ok_or("truncated channel header")? as usize;
            cursor += 8;
            let ids = read_delta_indices(buf, &mut cursor, n)?;
            let val_bytes = n.checked_mul(6).ok_or("val count overflow")?;
            let val_raw = buf.get(cursor..cursor + val_bytes).ok_or("truncated vals")?;
            cursor += val_bytes;
            let mut vals = Vec::with_capacity(n * 6);
            for chunk in val_raw.chunks_exact(6) {
                vals.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                vals.push(u16::from_le_bytes([chunk[2], chunk[3]]));
                vals.push(u16::from_le_bytes([chunk[4], chunk[5]]));
                vals.extend_from_slice(&[0, 0, 0]);
            }
            channels.push((ch, ids, vals));
        }

        Ok(Self {
            positions,
            channels,
            surface,
            vectors,
            colors,
            rig_kind,
            roles,
        })
    }

    /// Serializes a compact, Brotli-compressed `SKREF2B` asset keeping only
    /// vertices in `keep_components` (and stripping redundant zero normal-deltas
    /// and unused per-component attributes).
    pub fn to_skref2_brotli(
        &self,
        keep_components: &[u32],
        hair_component: Option<u32>,
        face_component: u32,
    ) -> Result<Vec<u8>, String> {
        self.to_skref2_brotli_with_quality(keep_components, hair_component, face_component, 11)
    }

    pub fn to_skref2_brotli_with_quality(
        &self,
        keep_components: &[u32],
        hair_component: Option<u32>,
        face_component: u32,
        quality: u32,
    ) -> Result<Vec<u8>, String> {
        if self.surface.len() != self.positions.len() {
            return Err("surface metadata length mismatch".into());
        }
        let mut active = Vec::new();
        let mut remap = vec![u32::MAX; self.positions.len()];
        for (old_idx, (_, comp)) in self.surface.iter().enumerate() {
            if keep_components.contains(comp) {
                remap[old_idx] = active.len() as u32;
                active.push(old_idx);
            }
        }
        let npc = active.len();
        let has_roles = self.rig_kind != RigKind::Unspecified || !self.roles.is_empty();
        let hair_indices: Vec<usize> = match hair_component {
            Some(hc) if self.vectors.len() == self.positions.len() => active
                .iter()
                .enumerate()
                .filter_map(|(k, &old)| (self.surface[old].1 == hc).then_some(k))
                .collect(),
            _ => Vec::new(),
        };
        let color_indices: Vec<usize> = if self.colors.len() == self.positions.len() {
            active
                .iter()
                .enumerate()
                .filter_map(|(k, &old)| (self.surface[old].1 == face_component).then_some(k))
                .collect()
        } else {
            Vec::new()
        };

        let mut flags = 0u8;
        if !hair_indices.is_empty() {
            flags |= FLAG_VECTORS;
        }
        if !color_indices.is_empty() {
            flags |= FLAG_COLORS;
        }
        if has_roles {
            flags |= FLAG_ROLES;
        }

        let mut raw = Vec::with_capacity(npc * 20);
        raw.extend_from_slice(MAGIC_V2);
        raw.push(self.rig_kind as u8);
        raw.push(flags);
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&(npc as u32).to_le_bytes());
        raw.extend_from_slice(&(self.channels.len() as u32).to_le_bytes());

        for &old in &active {
            for f in self.positions[old] {
                raw.extend_from_slice(&f.to_le_bytes());
            }
        }
        for &old in &active {
            let (uv, comp) = self.surface[old];
            let u = f32_to_f16(uv[0]);
            let v = f32_to_f16(uv[1]);
            if (f16_to_f32(u) - uv[0]).abs() > 1e-6 || (f16_to_f32(v) - uv[1]).abs() > 1e-6 {
                return Err(format!("non-f16 UV at vertex {old}: {uv:?}"));
            }
            let comp_u8 = u8::try_from(comp).map_err(|_| format!("component id out of u8 range: {comp}"))?;
            raw.extend_from_slice(&u.to_le_bytes());
            raw.extend_from_slice(&v.to_le_bytes());
            raw.push(comp_u8);
        }
        if has_roles {
            for &old in &active {
                let role = if !self.roles.is_empty() {
                    self.roles[old]
                } else {
                    ref_vertex_component(self.positions.len(), old).unwrap_or(ComponentType::Other)
                };
                raw.push(role_to_u8(role));
            }
        }
        if !hair_indices.is_empty() {
            raw.extend_from_slice(&(hair_indices.len() as u32).to_le_bytes());
            let mut prev = 0u32;
            for &k in &hair_indices {
                push_varint(&mut raw, k as u32 - prev);
                prev = k as u32;
            }
            for &k in &hair_indices {
                raw.extend_from_slice(&self.vectors[active[k]]);
            }
        }
        if !color_indices.is_empty() {
            raw.extend_from_slice(&(color_indices.len() as u32).to_le_bytes());
            let mut prev = 0u32;
            for &k in &color_indices {
                push_varint(&mut raw, k as u32 - prev);
                prev = k as u32;
            }
            for &k in &color_indices {
                raw.extend_from_slice(&self.colors[active[k]]);
            }
        }
        for (ch, ids, vals) in &self.channels {
            let mut kept_ids = Vec::new();
            let mut kept_vals = Vec::new();
            for (&old_id, chunk) in ids.iter().zip(vals.chunks_exact(6)) {
                let new_id = remap.get(old_id as usize).copied().filter(|&v| v != u32::MAX);
                if let Some(id) = new_id {
                    if chunk[3] != 0 || chunk[4] != 0 || chunk[5] != 0 {
                        return Err(format!("non-zero trailing displacement in ch{ch} at {old_id}"));
                    }
                    kept_ids.push(id);
                    kept_vals.extend_from_slice(&chunk[..3]);
                }
            }
            raw.extend_from_slice(&(*ch as u32).to_le_bytes());
            raw.extend_from_slice(&(kept_ids.len() as u32).to_le_bytes());
            let mut prev = 0u32;
            for id in kept_ids {
                push_varint(&mut raw, id - prev);
                prev = id;
            }
            for v in kept_vals {
                raw.extend_from_slice(&v.to_le_bytes());
            }
        }

        let mut out = Vec::from(*MAGIC_V2_BROTLI);
        {
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, quality, 22);
            writer
                .write_all(&raw)
                .map_err(|e| format!("brotli compress failed: {e}"))?;
        }
        Ok(out)
    }

    pub fn is_female(&self) -> bool {
        self.rig_kind == RigKind::Female || (40000..=45000).contains(&self.positions.len())
    }

    pub fn is_male(&self) -> bool {
        self.rig_kind == RigKind::Male || (65000..=70000).contains(&self.positions.len())
    }

    pub fn channel(&self, ch: usize) -> Option<&(usize, Vec<u32>, Vec<u16>)> {
        self.channels.iter().find(|c| c.0 == ch)
    }
}

fn embedded_asset_bytes(rel: &str) -> Option<&'static [u8]> {
    let normalized = rel.replace('\\', "/");
    let stripped = normalized.strip_prefix("./").unwrap_or(&normalized);
    let name = stripped
        .strip_prefix("resources/shapekey/")
        .or_else(|| stripped.strip_prefix("src-core/src/resources/shapekey/"))
        .or_else(|| stripped.strip_prefix("assets/shapekey/"))?;
    match name {
        "FRoverSkin1.skref" => Some(include_bytes!("../../resources/shapekey/FRoverSkin1.skref")),
        "MRoverSkin1.skref" => Some(include_bytes!("../../resources/shapekey/MRoverSkin1.skref")),
        "RoverFemale.skref" => Some(include_bytes!("../../resources/shapekey/RoverFemale.skref")),
        "RoverMale.skref" => Some(include_bytes!("../../resources/shapekey/RoverMale.skref")),
        _ => None,
    }
}

/// Loads a `.skref` asset from disk first (allowing local overrides in dev or
/// beside the executable), falling back to the copy embedded at build time so
/// standalone packaged binaries do not depend on an external directory.
pub fn load_asset(rel: &str) -> Result<ReferenceAsset, String> {
    let mut candidates = vec![std::path::PathBuf::from(rel)];
    let dev_rel = format!("src-core/src/{rel}");
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join(rel));
        candidates.push(cwd.join(&dev_rel));
        if let Some(parent) = cwd.parent() {
            candidates.push(parent.join(rel));
            candidates.push(parent.join(&dev_rel));
        }
    }
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
    {
        candidates.push(exe_dir.join(rel));
        if let Some(parent) = exe_dir.parent() {
            candidates.push(parent.join(rel));
        }
    }
    for path in candidates {
        if path.is_file() {
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            return ReferenceAsset::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()));
        }
    }
    if let Some(bytes) = embedded_asset_bytes(rel) {
        return ReferenceAsset::parse(bytes).map_err(|e| format!("{rel} (embedded): {e}"));
    }
    Err(format!("no such reference asset: {rel}"))
}

pub fn ref_vertex_component(ref_position_count: usize, ref_vid: usize) -> Option<ComponentType> {
    if (40000..=45000).contains(&ref_position_count) {
        // Female Rover reference space (~41562 - 41591)
        if (11281..=11306).contains(&ref_vid) {
            Some(ComponentType::TeethUpper)
        } else if (12115..=12226).contains(&ref_vid) {
            Some(ComponentType::TeethLower)
        } else if (11240..=14678).contains(&ref_vid) {
            Some(ComponentType::FaceSkin)
        } else if (41089..=41555).contains(&ref_vid) {
            Some(ComponentType::Eyes)
        } else {
            Some(ComponentType::Other)
        }
    } else if (65000..=70000).contains(&ref_position_count) {
        // Male Rover reference space (~66580 - 66626)
        if (11434..=11475).contains(&ref_vid) {
            Some(ComponentType::TeethUpper)
        } else if (12770..=12895).contains(&ref_vid) {
            Some(ComponentType::TeethLower)
        } else if (14280..=17720).contains(&ref_vid) {
            Some(ComponentType::FaceSkin)
        } else if (43762..=44125).contains(&ref_vid) {
            Some(ComponentType::Eyes)
        } else {
            Some(ComponentType::Other)
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_reference_assets_cover_config() {
        let cfg: crate::config::GlobalConfig =
            serde_json::from_str(include_str!("../../../../config.json")).expect("parse embedded config.json");
        let refs: Vec<String> = cfg
            .characters_ref()
            .values()
            .filter_map(|c| c.shapekey_fix.as_ref()?.reference_asset.clone())
            .collect();
        assert!(!refs.is_empty(), "expected at least one configured reference_asset");
        for rel in refs {
            let bytes = embedded_asset_bytes(&rel)
                .unwrap_or_else(|| panic!("missing embedded shapekey reference asset for config entry: {rel}"));
            let parsed =
                ReferenceAsset::parse(bytes).unwrap_or_else(|e| panic!("failed to parse embedded asset {rel}: {e}"));
            assert!(!parsed.positions.is_empty(), "embedded asset {rel} has no positions");
        }
        assert!(embedded_asset_bytes(r"src-core\src\resources\shapekey\RoverFemale.skref").is_some());
        assert!(embedded_asset_bytes("assets/shapekey/RoverFemale.skref").is_some());
        assert!(load_asset("src-core/src/resources/shapekey/DoesNotExist.skref").is_err());
    }

    #[test]
    fn test_skref2_brotli_roundtrip_and_equivalence() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/resources/shapekey");
        let specs: &[(&str, &[u32], Option<u32>, u32)] = &[
            ("FRoverSkin1.skref", &[2, 5], None, 2),
            ("RoverFemale.skref", &[2, 5], None, 2),
            ("MRoverSkin1.skref", &[0, 1, 4], Some(0), 1),
            ("RoverMale.skref", &[1, 4], None, 1),
        ];
        let mut total_disk = 0usize;
        let mut total_repacked = 0usize;
        for &(name, keep, hair, face) in specs {
            let raw = std::fs::read(dir.join(name)).expect("read skref");
            let orig = ReferenceAsset::parse(&raw).expect("parse original");
            let packed = orig
                .to_skref2_brotli_with_quality(keep, hair, face, 4)
                .unwrap_or_else(|e| panic!("encode {name}: {e}"));
            total_disk += raw.len();
            total_repacked += packed.len();
            let decoded = ReferenceAsset::parse(&packed).unwrap_or_else(|e| panic!("decode {name}: {e}"));
            assert_eq!(orig.is_female(), decoded.is_female(), "{name} is_female");
            assert_eq!(orig.is_male(), decoded.is_male(), "{name} is_male");

            let mut remap = vec![u32::MAX; orig.positions.len()];
            let mut active = Vec::new();
            for (i, (_, c)) in orig.surface.iter().enumerate() {
                if keep.contains(c) {
                    remap[i] = active.len() as u32;
                    active.push(i);
                }
            }
            assert_eq!(decoded.positions.len(), active.len(), "{name} active count");
            for (new_i, &old_i) in active.iter().enumerate() {
                assert_eq!(decoded.positions[new_i], orig.positions[old_i], "{name} pos {new_i}");
                assert_eq!(decoded.surface[new_i].1, orig.surface[old_i].1, "{name} comp {new_i}");
                assert!(
                    (decoded.surface[new_i].0[0] - orig.surface[old_i].0[0]).abs() < 1e-6
                        && (decoded.surface[new_i].0[1] - orig.surface[old_i].0[1]).abs() < 1e-6,
                    "{name} uv {new_i}"
                );
                if orig.surface[old_i].1 == face {
                    assert_eq!(decoded.colors[new_i], orig.colors[old_i], "{name} color {new_i}");
                }
                if hair == Some(orig.surface[old_i].1) {
                    assert_eq!(decoded.vectors[new_i], orig.vectors[old_i], "{name} vec {new_i}");
                }
            }
            assert_eq!(decoded.channels.len(), orig.channels.len());
            for ((och, oids, ovals), (dch, dids, dvals)) in orig.channels.iter().zip(&decoded.channels) {
                assert_eq!(och, dch);
                let mut exp_ids = Vec::new();
                let mut exp_vals = Vec::new();
                for (&oid, chunk) in oids.iter().zip(ovals.chunks_exact(6)) {
                    let nid = remap[oid as usize];
                    if nid != u32::MAX {
                        exp_ids.push(nid);
                        exp_vals.extend_from_slice(chunk);
                    }
                }
                assert_eq!(dids, &exp_ids, "{name} ch{och} ids");
                assert_eq!(dvals, &exp_vals, "{name} ch{och} vals");
            }
        }
        assert!(
            total_disk < 1_200_000,
            "expected on-disk SKREF2B assets under 1.2 MB total, got {total_disk}"
        );
        assert!(
            total_repacked < 1_500_000,
            "expected repacked assets under 1.5 MB total, got {total_repacked}"
        );
    }
}

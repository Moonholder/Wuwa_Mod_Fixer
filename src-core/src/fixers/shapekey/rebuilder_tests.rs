// src-core/src/fixers/shapekey/rebuilder_tests.rs

use super::*;
use crate::fixers::shapekey::math::f32_to_f16;

fn config() -> ShapeKeyFixConfig {
    ShapeKeyFixConfig {
        trigger_hash: Vec::new(),
        section_rewrites: None,
        custom_values_array: None,
        expression_remap: None,
        offset_stride: Some(12),
        channel_substitutes: None,
        reference_asset: None,
        channel_transplant: None,
        channel_transplant_force: None,
        channel_transplant_force_legacy: None,
        transplant_tolerance: None,
        transplant_diffusion: None,
        face_partition_components: None,
        mouth_open_channel: None,
        modern_channel_shift: None,
    }
}

/// 128 u32 slots per batch: `counts` are per-channel vertex counts.
fn batch_slots(counts: &[u32; 127]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let mut total = 0u32;
    out.extend_from_slice(&0u32.to_le_bytes());
    for c in counts {
        total += *c;
        out.extend_from_slice(&total.to_le_bytes());
    }
    out
}

struct TempSkref(std::path::PathBuf);

impl Drop for TempSkref {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("reference.skref"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn write_temp_skref(
    tag: &str,
    pos: &[[f32; 3]],
    uvs: &[[f32; 2]],
    channels: &[(u32, &[u32], [u16; 6])],
) -> (TempSkref, String, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("reference.skref");
    let pos_bytes: Vec<u8> = pos.iter().flatten().flat_map(|x| x.to_le_bytes()).collect();
    let mut asset = b"SKREF1\0\0".to_vec();
    asset.extend((pos.len() as u32).to_le_bytes());
    asset.extend((channels.len() as u32).to_le_bytes());
    asset.extend_from_slice(&pos_bytes);
    for &(ch, vids, val) in channels {
        asset.extend(ch.to_le_bytes());
        asset.extend((vids.len() as u32).to_le_bytes());
        for &id in vids {
            asset.extend(id.to_le_bytes());
        }
        for _ in 0..vids.len() {
            for v in val {
                asset.extend(v.to_le_bytes());
            }
        }
    }
    asset.extend_from_slice(b"SKUV1\0\0\0");
    for uv in uvs {
        asset.extend_from_slice(&uv[0].to_le_bytes());
        asset.extend_from_slice(&uv[1].to_le_bytes());
        asset.extend(2u32.to_le_bytes());
    }
    std::fs::write(&path, asset).unwrap();
    let ref_str = path.to_string_lossy().into_owned();
    (TempSkref(dir), ref_str, pos_bytes)
}

#[test]
fn legacy_rebuild_replaces_author_motion_including_reference_zeroes() {
    let (_guard, ref_path, positions) = write_temp_skref(
        "surface_rebuild",
        &[[0., 0., 0.], [1., 0., 0.]],
        &[[0., 0.], [0., 0.]],
        &[(7, &[0], [0x3c00, 0, 0, 0, 0, 0])],
    );
    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    cfg.channel_transplant_force_legacy = Some("7".into());
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();
    let mut counts = [0; 127];
    counts[7] = 3;
    let ids: Vec<u8> = [0u32, 1, 2].iter().flat_map(|x| x.to_le_bytes()).collect();
    let values = [0x4000u16, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect::<Vec<_>>()
        .repeat(3);
    let part = transplant::ComponentPartition {
        face_candidates: vec![0, 1],
        texcoords: vec![0; 32],
        ..Default::default()
    };
    let result = fixer
        .rebuild_buffers_partitioned(&batch_slots(&counts), &ids, &values, Some(&positions), Some(&part))
        .unwrap();
    assert_eq!(
        result.vertex_id_buf,
        [2u32, 0].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>(),
        "unmatched author vertex must survive forced channel completion"
    );
    assert_eq!(
        result.vertex_offset_buf,
        [0x4000u16, 0, 0, 0, 0, 0, 0x3c00, 0, 0, 0, 0, 0]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect::<Vec<_>>()
    );
}

#[test]
fn converted_two_batch_expressions_self_heal_and_then_stay_identical() {
    let (_guard, ref_path, positions) = write_temp_skref(
        "surface_heal",
        &[[0., 0., 0.], [1., 0., 0.]],
        &[[0., 0.], [0., 0.]],
        &[(44, &[0], [0x3c00, 0, 0, 0, 0, 0]), (48, &[0], [0x3c00, 0, 0, 0, 0, 0])],
    );
    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();
    let mut counts = [0; 127];
    counts[44] = 2;
    counts[48] = 2;
    let off = [batch_slots(&counts), batch_slots(&[0; 127])].concat();
    let ids: Vec<u8> = [0u32, 1, 0, 1].iter().flat_map(|x| x.to_le_bytes()).collect();
    let vals = [0x4000u16, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect::<Vec<_>>()
        .repeat(4);
    let part = transplant::ComponentPartition {
        face_candidates: vec![0, 1],
        texcoords: vec![0; 32],
        ..Default::default()
    };
    let fixed = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&positions), Some(&part))
        .unwrap();
    assert_ne!(
        fixed.vertex_offset_buf, vals,
        "a converted layout must not hide incorrect populated channels"
    );
    assert_eq!(
        fixed.vertex_id_buf,
        [0u32, 0].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>()
    );
    let again = fixer
        .rebuild_buffers_partitioned(
            &fixed.offset_buf,
            &fixed.vertex_id_buf,
            &fixed.vertex_offset_buf,
            Some(&positions),
            Some(&part),
        )
        .unwrap();
    assert_eq!(fixed.offset_buf, again.offset_buf);
    assert_eq!(fixed.vertex_id_buf, again.vertex_id_buf);
    assert_eq!(fixed.vertex_offset_buf, again.vertex_offset_buf);
}

#[test]
fn converted_two_batch_with_unpopulated_mouth_anchors_preserves_authored_channels() {
    let (_guard, ref_path, positions) = write_temp_skref(
        "surface_unpop",
        &[[0., 0., 0.], [1., 0., 0.]],
        &[[0., 0.], [0., 0.]],
        &[(44, &[0], [0x3c00, 0, 0, 0, 0, 0]), (75, &[0], [0x3c00, 0, 0, 0, 0, 0])],
    );
    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();
    let mut counts = [0; 127];
    counts[44] = 1;
    // ch 75 is unpopulated (0 count) in the mod
    let off = [batch_slots(&counts), batch_slots(&[0; 127])].concat();
    let ids: Vec<u8> = 0u32.to_le_bytes().to_vec();
    let vals: Vec<u8> = [0x3c00u16, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    let part = transplant::ComponentPartition {
        face_candidates: vec![0, 1],
        texcoords: vec![0; 32],
        ..Default::default()
    };
    let fixed = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&positions), Some(&part))
        .unwrap();
    // Channel 75 must not be populated by self-healing since ch 44 agreed and ch 75 was unpopulated.
    let ch75_start = u32::from_le_bytes(fixed.offset_buf[75 * 4..76 * 4].try_into().unwrap());
    let ch75_end = u32::from_le_bytes(fixed.offset_buf[76 * 4..77 * 4].try_into().unwrap());
    assert_eq!(
        ch75_start, ch75_end,
        "unpopulated anchor channel must not trigger self-healing"
    );
    assert_eq!(fixed.vertex_offset_buf, vals);
}

#[test]
fn custom_shapekeys_registered_in_ini_are_protected_and_unregistered_105_is_populated() {
    let (_guard, ref_path, positions) = write_temp_skref(
        "custom_sk",
        &[[0., 0., 0.], [1., 0., 0.]],
        &[[0., 0.], [0., 0.]],
        &[
            (105, &[0], [0x3c00, 0, 0, 0, 0, 0]),
            (108, &[0], [0x3c00, 0, 0, 0, 0, 0]),
        ],
    );

    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    let mut custom_ids = std::collections::HashSet::new();
    custom_ids.insert(108); // Mod author uses channel 108 as custom body slider!

    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale")
        .unwrap()
        .with_custom_shapekeys(custom_ids);

    let mut counts = [0; 127];
    counts[108] = 1; // Channel 108 has custom author displacement
    let off = [batch_slots(&counts), batch_slots(&[0; 127])].concat();
    let ids: Vec<u8> = 1u32.to_le_bytes().to_vec(); // Vertex 1 (body/custom)
    let vals: Vec<u8> = [0x4200u16, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect();

    let part = transplant::ComponentPartition {
        face_candidates: vec![0],
        texcoords: vec![0; 32],
        ..Default::default()
    };

    let fixed = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&positions), Some(&part))
        .unwrap();

    // 1. Channel 108 must be 100% protected: must keep author's original displacement
    let ch108_start = u32::from_le_bytes(fixed.offset_buf[108 * 4..109 * 4].try_into().unwrap()) as usize;
    let ch108_end = u32::from_le_bytes(fixed.offset_buf[109 * 4..110 * 4].try_into().unwrap()) as usize;
    assert_eq!(
        ch108_end - ch108_start,
        1,
        "custom channel 108 must retain author vertex"
    );
    let val108 = &fixed.vertex_offset_buf[ch108_start * 12..ch108_end * 12];
    assert_eq!(
        val108, &vals,
        "custom channel 108 must not be overwritten by reference asset"
    );

    // 2. Channel 105 (not registered as custom) must be populated with official facial data
    let ch105_start = u32::from_le_bytes(fixed.offset_buf[105 * 4..106 * 4].try_into().unwrap()) as usize;
    let ch105_end = u32::from_le_bytes(fixed.offset_buf[106 * 4..107 * 4].try_into().unwrap()) as usize;
    assert_eq!(
        ch105_end - ch105_start,
        1,
        "unregistered channel 105 must be populated with official viseme"
    );
}

#[test]
fn modern_buffers_with_populated_trailing_channels_are_left_alone() {
    let mut counts = [0u32; 127];
    for c in counts.iter_mut() {
        *c = 3;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(&batch_slots(&counts));
    buf.extend_from_slice(&batch_slots(&counts));
    assert_eq!(ShapeKeyLayout::detect(&buf), ShapeKeyLayout::Modern);
    let cfg = config();
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();
    assert!(!fixer.needs_fix(&buf));
}

#[test]
fn modern_stub_channels_are_completed_from_substitutes() {
    assert_eq!(ShapeKeyLayout::detect(&[1, 2, 3]), ShapeKeyLayout::Malformed);
    let mut cfg = config();
    cfg.channel_substitutes = Some([(113.to_string(), 44.to_string())].into_iter().collect());
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();

    // batch 0: ch44 = 10 verts, ch113 = 2 verts (stub); batch 1: ch0 = 4 verts
    let mut counts0 = [0u32; 127];
    counts0[44] = 10;
    counts0[113] = 2;
    let mut counts1 = [0u32; 127];
    counts1[0] = 4;
    let mut off = Vec::new();
    off.extend_from_slice(&batch_slots(&counts0));
    off.extend_from_slice(&batch_slots(&counts1));

    let mut ids = Vec::new();
    let mut vals = Vec::new();
    for ch in [44usize, 113] {
        for i in 0..counts0[ch] {
            ids.extend_from_slice(&((ch * 100 + i as usize) as u32).to_le_bytes());
            vals.extend_from_slice(&[ch as u8; 12]);
        }
    }
    for i in 0..4usize {
        ids.extend_from_slice(&(9000 + i as u32).to_le_bytes());
        vals.extend_from_slice(&[7u8; 12]);
    }

    assert!(fixer.needs_fix(&off));
    let out = fixer.rebuild_buffers(&off, &ids, &vals, None).unwrap();

    let slots: Vec<u32> = out
        .offset_buf
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let cnt = |k: usize| slots[k + 1] - slots[k];
    assert_eq!(cnt(44), 10);
    assert_eq!(cnt(113), 10, "stub channel must be completed");
    // batch 1 starts at slot 128 in the flattened table
    assert_eq!(slots[129] - slots[128], 4);
    assert_eq!(slots[255], 4);
    // the completed payload equals the source channel payload
    let a = (slots[44] as usize * 12)..(slots[45] as usize * 12);
    let b = (slots[113] as usize * 12)..(slots[114] as usize * 12);
    assert_eq!(out.vertex_offset_buf[a], out.vertex_offset_buf[b]);
    let ia = (slots[44] as usize * 4)..(slots[45] as usize * 4);
    let ib = (slots[113] as usize * 4)..(slots[114] as usize * 4);
    assert_eq!(out.vertex_id_buf[ia], out.vertex_id_buf[ib]);
}

#[test]
fn legacy_rebuild_applies_scaled_channel_substitutes() {
    use crate::config::{SymmetryFilter, TargetShapeKey};
    use std::collections::HashMap;

    let mut cfg = config();
    let mut remap = HashMap::new();
    remap.insert(
        22u16,
        vec![TargetShapeKey {
            target_channel: 44,
            filter: SymmetryFilter::All,
        }],
    );
    cfg.expression_remap = Some(remap);
    cfg.channel_substitutes = Some([(113.to_string(), "44:0.72".to_string())].into_iter().collect());

    let mut counts = [0u32; 127];
    counts[22] = 5;
    let offset = batch_slots(&counts);
    assert_eq!(ShapeKeyLayout::detect(&offset), ShapeKeyLayout::Legacy);
    let mut ids = Vec::new();
    let mut vals = Vec::new();
    for i in 0..5u32 {
        ids.extend_from_slice(&(100 + i).to_le_bytes());
        // Pack f16 values representing 1.0
        let f16_one = f32_to_f16(1.0);
        for _ in 0..6 {
            vals.extend_from_slice(&f16_one.to_le_bytes());
        }
    }

    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();
    assert!(fixer.needs_fix(&offset));
    let out = fixer.rebuild_buffers(&offset, &ids, &vals, None).unwrap();

    let slots: Vec<u32> = out
        .offset_buf
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(out.offset_buf.len(), 512);
    assert_eq!(slots[0], 0);
    assert!(slots.windows(2).all(|w| w[1] >= w[0]), "offsets must be monotonic");
    assert_eq!(out.batch0_count, slots[127]);
    let cnt = |k: usize| slots[k + 1] - slots[k];
    assert_eq!(cnt(44), 5, "legacy 22 must remap 1:1 to 44");
    assert_eq!(cnt(113), 5, "channel 113 must be completed from 44 via substitutes");

    // Verify that 113 payload is scaled by 0.72
    let start_113 = slots[113] as usize * 12;
    let val_113_u16 = u16::from_le_bytes([out.vertex_offset_buf[start_113], out.vertex_offset_buf[start_113 + 1]]);
    let val_113_f32 = f16_to_f32(val_113_u16);
    assert!(
        (val_113_f32 - 0.72).abs() < 0.01,
        "expected scaled ~0.72, got {}",
        val_113_f32
    );
}

#[test]
fn heal_only_heals_hybrid_uv_head_but_skips_fully_custom_uv_head() {
    let (_guard, ref_path, ref_pos_bytes) = write_temp_skref(
        "hybrid_uv_heal",
        &[[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [2.0, 0.0, 0.0]],
        &[[0.1, 0.1], [0.2, 0.2], [0.3, 0.3]],
        &[
            (44, &[0, 1, 2], [0x3c00, 0, 0, 0, 0, 0]),
            (75, &[0, 1, 2], [0x3c00, 0, 0, 0, 0, 0]),
        ],
    );

    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    let fixer = ShapeKeyRebuilder::new(&cfg, "RoverFemale").unwrap();

    let mut counts = [0; 127];
    counts[44] = 3;
    let off = [batch_slots(&counts), batch_slots(&[0; 127])].concat();
    let ids: Vec<u8> = [0u32, 1, 2].iter().flat_map(|x| x.to_le_bytes()).collect();
    // Divergent ch 44 payload (2.0 instead of 1.0)
    let vals = [0x4000u16, 0, 0, 0, 0, 0]
        .iter()
        .flat_map(|x| x.to_le_bytes())
        .collect::<Vec<_>>()
        .repeat(3);

    let build_tc = |pairs: &[[f32; 2]]| -> Vec<u8> {
        let mut tc = Vec::with_capacity(pairs.len() * 16);
        for &[u, v] in pairs {
            tc.extend_from_slice(&f32_to_f16(u).to_le_bytes());
            tc.extend_from_slice(&f32_to_f16(v).to_le_bytes());
            tc.extend_from_slice(&[0; 12]);
        }
        tc
    };

    // 1) Hybrid head: 2/3 (66.7%) official UVs, 1/3 custom UV -> must heal divergent ch44 and complete ch75.
    let part_hybrid = transplant::ComponentPartition {
        face_candidates: vec![0, 1, 2],
        texcoords: build_tc(&[[0.1, 0.1], [0.2, 0.2], [0.85, 0.85]]),
        ..Default::default()
    };
    let healed = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&ref_pos_bytes), Some(&part_hybrid))
        .unwrap();
    let ch75_s = u32::from_le_bytes(healed.offset_buf[75 * 4..76 * 4].try_into().unwrap());
    let ch75_e = u32::from_le_bytes(healed.offset_buf[76 * 4..77 * 4].try_into().unwrap());
    assert_eq!(ch75_e - ch75_s, 3, "hybrid head must complete missing ch75");

    // 2) Fully custom head: 1/3 (33.3%) official UV (< 50%) -> must preserve custom ch44 and skip heal_only.
    let part_custom = transplant::ComponentPartition {
        face_candidates: vec![0, 1, 2],
        texcoords: build_tc(&[[0.1, 0.1], [0.75, 0.75], [0.85, 0.85]]),
        ..Default::default()
    };
    let preserved = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&ref_pos_bytes), Some(&part_custom))
        .unwrap();
    let ch75_s_c = u32::from_le_bytes(preserved.offset_buf[75 * 4..76 * 4].try_into().unwrap());
    let ch75_e_c = u32::from_le_bytes(preserved.offset_buf[76 * 4..77 * 4].try_into().unwrap());
    assert_eq!(ch75_s_c, ch75_e_c, "fully custom head (<50% UV) must skip heal_only");
    assert_eq!(preserved.vertex_offset_buf, vals);
}

#[test]
fn modern_channel_shift_inserts_channel_16_and_shifts_batch0_idempotently() {
    use crate::config::ModernChannelShift;

    let (_guard, ref_path, positions) = write_temp_skref(
        "modern_shift_ch16",
        &[[0.0, 0.0, 0.0], [1.0, 0.0, 0.0]],
        &[[0.1, 0.1], [0.2, 0.2]],
        &[(16, &[0], [0x3c00, 0, 0, 0, 0, 0]), (45, &[0], [0x4000, 0, 0, 0, 0, 0])],
    );

    let mut cfg = config();
    cfg.reference_asset = Some(ref_path);
    cfg.mouth_open_channel = Some(45);
    cfg.channel_transplant = Some("16".into());
    cfg.modern_channel_shift = Some(ModernChannelShift {
        trigger_hash: vec!["3b64306a".into()],
        from_channel: 16,
        to_channel: 125,
        delta: 1,
    });

    let mut counts0 = [0u32; 127];
    counts0[15] = 1;
    counts0[16] = 1;
    counts0[44] = 1;
    let mut counts1 = [0u32; 127];
    counts1[0] = 1; // ch 127 (Batch 1)
    let off = [batch_slots(&counts0), batch_slots(&counts1)].concat();

    let ids: Vec<u8> = [0u32, 1, 0, 1].iter().flat_map(|x| x.to_le_bytes()).collect();
    let v15 = [0x3800u16, 0, 0, 0, 0, 0]; // 0.5
    let v16 = [0x3e00u16, 0, 0, 0, 0, 0]; // 1.5
    let v44 = [0x4000u16, 0, 0, 0, 0, 0]; // 2.0 (matches ref ch45)
    let v127 = [0x4200u16, 0, 0, 0, 0, 0]; // 3.0
    let vals: Vec<u8> = [v15, v16, v44, v127]
        .iter()
        .flatten()
        .flat_map(|x| x.to_le_bytes())
        .collect();

    let mut tc = Vec::with_capacity(32);
    for &[u, v] in &[[0.1f32, 0.1], [0.2, 0.2]] {
        tc.extend_from_slice(&f32_to_f16(u).to_le_bytes());
        tc.extend_from_slice(&f32_to_f16(v).to_le_bytes());
        tc.extend_from_slice(&[0; 12]);
    }
    let part = transplant::ComponentPartition {
        face_candidates: vec![0, 1],
        texcoords: tc,
        ..Default::default()
    };

    let mut fixer = ShapeKeyRebuilder::new(&cfg, "RoverMale").unwrap();
    fixer.set_apply_modern_shift(true);
    assert!(fixer.needs_fix(&off));
    let shifted = fixer
        .rebuild_buffers_partitioned(&off, &ids, &vals, Some(&positions), Some(&part))
        .unwrap();

    let slots: Vec<u32> = shifted
        .offset_buf
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let cnt0 = |k: usize| slots[k + 1] - slots[k];
    assert_eq!(cnt0(15), 1, "ch15 stays in place");
    assert_eq!(cnt0(16), 1, "new ch16 populated from reference");
    assert_eq!(cnt0(17), 1, "old ch16 shifted to ch17");
    assert_eq!(cnt0(44), 0, "old ch44 moved out to ch45");
    assert_eq!(cnt0(45), 1, "old ch44 shifted to ch45");
    assert_eq!(slots[129] - slots[128], 1, "batch 1 ch127 stays in place");

    let payload = |ch: usize| -> [u16; 6] {
        let base = slots[ch] as usize * 12;
        let mut arr = [0u16; 6];
        for (i, item) in arr.iter_mut().enumerate() {
            *item = u16::from_le_bytes([
                shifted.vertex_offset_buf[base + i * 2],
                shifted.vertex_offset_buf[base + i * 2 + 1],
            ]);
        }
        arr
    };
    assert_eq!(payload(15), v15);
    assert_eq!(payload(16), [0x3c00, 0, 0, 0, 0, 0]);
    assert_eq!(payload(17), v16);
    assert_eq!(payload(45), v44);

    // Second pass with updated hash (apply_modern_shift = false) must not double-shift.
    fixer.set_apply_modern_shift(false);
    let again = fixer
        .rebuild_buffers_partitioned(
            &shifted.offset_buf,
            &shifted.vertex_id_buf,
            &shifted.vertex_offset_buf,
            Some(&positions),
            Some(&part),
        )
        .unwrap();
    assert_eq!(again.offset_buf, shifted.offset_buf);
    assert_eq!(again.vertex_id_buf, shifted.vertex_id_buf);
    assert_eq!(again.vertex_offset_buf, shifted.vertex_offset_buf);
}

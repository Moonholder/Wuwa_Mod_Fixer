use std::collections::{HashMap, HashSet};
use std::path::Path;

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::convert_document_with_dir,
};

use super::write_test_dx10_dds;

fn write_test_l8_dds(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let mut hdr = vec![0u8; 128];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[80..84].copy_from_slice(&0x20000u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&8u32.to_le_bytes());
    hdr[92..96].copy_from_slice(&0xffu32.to_le_bytes());
    std::fs::write(path, &hdr).unwrap();
}

fn make_suisui_like_config() -> CharacterConfig {
    let mut textures = HashMap::new();
    textures.insert(
        "491e2b90".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("339633f0e0b2c8c0:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "63e009b9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![0, 2, 5]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("221521d421a83a0c:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "164df2d5".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0, 3, 8]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("8e959ad5456bdaae:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "bf997bb0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2235378c2bac7532:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "0c9de429".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![2, 7]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2237378c2bbc7434:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "239cabd0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3, 4, 9]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("9ad19ad232aaaab4:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "7a96109f".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3, 5],
                slot: Some(vec![1, 6]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("75cbaa87575515cc:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "7ead6dd3".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1f35dd37165f6475:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "04c4c716".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("aa6870b078117269:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "4f1aa63c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("aa44103030132268:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "ce89633a".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("275565752dbb28b5:7s").unwrap()],
            ..Default::default()
        },
    );
    CharacterConfig {
        textures,
        ..Default::default()
    }
}

#[test]
fn converts_multi_pass_multi_submesh_format_dispatch_with_dead_ps_and_fx_cleanup() {
    let dir = std::env::temp_dir().join("wmf_test_format_dispatch_multi");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    // DXGI format codes: 98=BC7_UNORM, 99=BC7_UNORM_SRGB, 77=BC3_UNORM.
    write_test_dx10_dds(&tex_dir.join("c2_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("texiao_off.dds"), 77);
    write_test_dx10_dds(&tex_dir.join("qunzi_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("qunzi_N.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("qunzi_L.dds"), 77);
    write_test_dx10_dds(&tex_dir.join("qunzi_L2.dds"), 77);
    write_test_l8_dds(&tex_dir.join("M_C3.dds"));
    write_test_dx10_dds(&tex_dir.join("xiong_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("xiong_N.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("xiong_L.dds"), 77);
    write_test_dx10_dds(&tex_dir.join("xie_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("xie_N.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("xie_L.dds"), 77);
    write_test_l8_dds(&tex_dir.join("M_C4.dds"));

    let cfg = make_suisui_like_config();
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t6
CheckTextureOverride = ps-t7
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t1 == 83.666755
        ps-t1 = ref ResourceC2D
        ps-t4 = ref ResourceTexiaoOff
        ps-t5 = ref ResourceTexiaoOff
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t6 == 83.666751 && ps-t7 == 83.666751
        ps-t5 = ref ResourceMC3
        ps-t6 = ref ResourceTexiaoOff
        ps-t7 = ref ResourceQunziL2
        ps-t8 = ref ResourceQunziN
        ps-t9 = ref ResourceQunziD
    elif ps-t1 == 83.666751 && ps-t2 == 83.666751
        ps-t0 = ref ResourceMC3
        ps-t1 = ref ResourceTexiaoOff
        ps-t2 = ref ResourceQunziL2
        ps-t3 = ref ResourceQunziN
        ps-t4 = ref ResourceQunziD
    elif ps-t0 == 83.666755 && ps-t1 == 83.666751
        ps-t0 = ref ResourceQunziN
        ps-t1 = ref ResourceQunziL
        ps-t2 = ref ResourceMC3
        ps-t3 = ref ResourceQunziD
    endif
    if ps == 1111.22 || ps == 1111.33
        ps-t0 = ref ResourceQunziD
    endif
    drawindexed = 200, 100, 0
    if ps-t6 == 83.666751 && ps-t7 == 83.666751
        ps-t5 = ref ResourceMC3
        ps-t6 = ref ResourceTexiaoOff
        ps-t7 = ref ResourceXiongL
        ps-t8 = ref ResourceXiongN
        ps-t9 = ref ResourceXiongD
    elif ps-t1 == 83.666751 && ps-t2 == 83.666751
        ps-t0 = ref ResourceMC3
        ps-t1 = ref ResourceTexiaoOff
        ps-t2 = ref ResourceXiongL
        ps-t3 = ref ResourceXiongN
        ps-t4 = ref ResourceXiongD
    elif ps-t0 == 83.666755 && ps-t1 == 83.666751
        ps-t0 = ref ResourceXiongN
        ps-t1 = ref ResourceXiongL
        ps-t2 = ref ResourceMC3
        ps-t3 = ref ResourceXiongD
    endif
    if ps == 1111.22 || ps == 1111.33
        ps-t0 = ref ResourceXiongD
    endif
    ;drawindexed = 300, 300, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent4]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t6 == 83.666751 && ps-t7 == 83.666751
        ps-t5 = ref ResourceMC4
        ps-t6 = ref ResourceTexiaoOff
        ps-t7 = ref ResourceXieL
        ps-t8 = ref ResourceXieN
        ps-t9 = ref ResourceXieD
    elif ps-t1 == 83.666751 && ps-t2 == 83.666751
        ps-t0 = ref ResourceMC4
        ps-t1 = ref ResourceTexiaoOff
        ps-t2 = ref ResourceXieL
        ps-t3 = ref ResourceXieN
        ps-t4 = ref ResourceXieD
    elif ps-t0 == 83.666755 && ps-t1 == 83.666751
        ps-t0 = ref ResourceXieN
        ps-t1 = ref ResourceXieL
        ps-t2 = ref ResourceMC4
        ps-t3 = ref ResourceXieD
    endif
    if ps == 1111.22 || ps == 1111.33
        ps-t0 = ref ResourceXieD
    endif
    drawindexed = 400, 600, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3BC7_TYPELESS]
match_format = BC7_TYPELESS
filter_index = 83.666755

[TextureOverrideComponent3BC3_UNORM]
match_format = BC3_UNORM
filter_index = 83.666751

[TextureOverrideComponent3R8_UNORM]
match_format = R8_UNORM
filter_index = 83.8256

[ResourceC2D]
filename = Textures/c2_D.dds
[ResourceTexiaoOff]
filename = Textures/texiao_off.dds
[ResourceMC3]
filename = Textures/M_C3.dds
[ResourceQunziD]
filename = Textures/qunzi_D.dds
[ResourceQunziN]
filename = Textures/qunzi_N.dds
[ResourceQunziL]
filename = Textures/qunzi_L.dds
[ResourceQunziL2]
filename = Textures/qunzi_L2.dds
[ResourceXiongD]
filename = Textures/xiong_D.dds
[ResourceXiongN]
filename = Textures/xiong_N.dds
[ResourceXiongL]
filename = Textures/xiong_L.dds
[ResourceMC4]
filename = Textures/M_C4.dds
[ResourceXieD]
filename = Textures/xie_D.dds
[ResourceXieN]
filename = Textures/xie_N.dds
[ResourceXieL]
filename = Textures/xie_L.dds
";

    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir)
    ));
    let out = doc.to_string();

    assert!(out.contains("run = SnapshotInitialTextures"), "{out}");
    assert!(out.contains("run = RestoreInitialTextures"), "{out}");
    assert!(!out.contains("83.666755"), "{out}");
    assert!(!out.contains("83.666751"), "{out}");
    assert!(!out.contains("83.8256"), "{out}");
    assert!(!out.contains("1111.22"), "{out}");
    assert!(!out.contains("[TextureOverrideComponent3BC7_TYPELESS]"), "{out}");
    assert!(out.contains("ps-t[FilterC2D] = ref ResourceC2D"), "{out}");
    // C2 bogus ps-t4/ps-t5 = ResourceTexiaoOff must be dropped, while C3 binds FX Filter cleanly.
    assert!(!out.contains("ps-t4 = ref ResourceTexiaoOff"), "{out}");
    assert!(!out.contains("ps-t5 = ref ResourceTexiaoOff"), "{out}");
    assert!(out.contains("= ref ResourceTexiaoOff"), "{out}");
    // C3 qunzi separates L1 (`2235378c2bac7532`) and L2 (`2237378c2bbc7434`) with confidence >= 0.95.
    assert!(
        out.contains("match_dhash = 2235378c2bac7532\nmatch_confidence = 0.95"),
        "{out}"
    );
    assert!(
        out.contains("match_dhash = 2237378c2bbc7434\nmatch_confidence = 0.95"),
        "{out}"
    );
    // C3 xiong must keep BOTH L1 (`2235378c2bac7532`) and L2 (`2237378c2bbc7434`) bound to ResourceXiongL,
    // while component-invariant FX binding (ResourceTexiaoOff) is emitted once across C3 submeshes.
    let c3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let c3_body = &out[c3_pos..c4_pos];
    let c3_res_pos = out.find("[ResourceC2D]").unwrap();
    let c4_body = &out[c4_pos..c3_res_pos];
    assert_eq!(
        c3_body.matches("= ref ResourceTexiaoOff").count(),
        1,
        "Component-invariant FX binding should be emitted once in C3:\n{c3_body}"
    );
    let xiong_l1_count = c3_body.matches("Filter_C3_L_2235378c] = ref ResourceXiongL").count();
    let xiong_l2_count = c3_body.matches("Filter_C3_L_2237378c] = ref ResourceXiongL").count();
    assert!(xiong_l1_count >= 1, "Missing C3 xiong L1 binding:\n{c3_body}");
    assert!(xiong_l2_count >= 1, "Missing C3 xiong L2 binding:\n{c3_body}");
    // C4 must keep its clean C4 bindings and not bind ResourceTexiaoOff.
    assert!(!c4_body.contains("ResourceTexiaoOff"), "{c4_body}");
    assert!(c4_body.contains("= ref ResourceXieD"), "{c4_body}");
    assert!(c4_body.contains("= ref ResourceMC4"), "{c4_body}");
    // CheckTextureOverride = ps-t* must be pruned since no legacy tags or Pattern A remain.
    assert!(!out.contains("CheckTextureOverride = ps-t"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "Invariant violations:\n{}", report.format_summary());

    // Strict pass-2 idempotency.
    let mut doc2 = IniCstDocument::parse(&out);
    assert!(!convert_document_with_dir(
        &mut doc2,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir)
    ));
    assert_eq!(doc2.to_string(), out);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preserves_rabbitfx_gated_null_and_unaccounted_format_dispatch_blocks() {
    let dir = std::env::temp_dir().join("wmf_test_format_dispatch_guardrails");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    write_test_dx10_dds(&tex_dir.join("c2_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("extra_E1.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("xie_D.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("xie_N.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("xie_L.dds"), 77);
    write_test_l8_dds(&tex_dir.join("M_C4.dds"));

    let cfg = make_suisui_like_config();
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[TextureOverrideComponent2]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if ps-t1 == 83.666755 && ps == 1718.1
        ps-t1 = ref ResourceC2D
    endif
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent4]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if ps-t0 == 83.666755 && ps-t1 == 83.666751
        ps-t0 = ref ResourceXieN
        ps-t1 = ref ResourceXieL
        ps-t2 = ref ResourceMC4
        ps-t3 = ref ResourceXieD
        ps-t5 = ref ResourceExtraE1
    endif
    if ps-t0 == 83.666755 && ps-t1 == 83.666751
        ps-t0 = ref ResourceXieN
        ps-t2 = null
    endif
    drawindexed = 200, 100, 0
endif

[TextureOverrideTagBC7]
match_format = BC7_UNORM_SRGB
filter_index = 83.666755

[TextureOverrideTagBC3]
match_format = BC3_UNORM
filter_index = 83.666751

[ResourceC2D]
filename = Textures/c2_D.dds
[ResourceExtraE1]
filename = Textures/extra_E1.dds
[ResourceMC4]
filename = Textures/M_C4.dds
[ResourceXieD]
filename = Textures/xie_D.dds
[ResourceXieN]
filename = Textures/xie_N.dds
[ResourceXieL]
filename = Textures/xie_L.dds
";

    let mut doc = IniCstDocument::parse(ini);
    // All 3 chains must be conservatively preserved: RabbitFX `ps == 1718.1`, unaccounted `ResourceExtraE1`,
    // and `ps-t2 = null`. Because `83.666755` & `83.666751` remain in use, tag sections stay intact.
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir)
    ));
    let out = doc.to_string();
    assert!(out.contains("if ps-t1 == 83.666755 && ps == 1718.1"), "{out}");
    assert!(out.contains("ps-t5 = ref ResourceExtraE1"), "{out}");
    assert!(out.contains("ps-t2 = null"), "{out}");
    assert!(out.contains("[TextureOverrideTagBC7]"), "{out}");
    assert!(out.contains("[TextureOverrideTagBC3]"), "{out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn converts_single_branch_hairpin_format_dispatch_with_and_one() {
    let dir = std::env::temp_dir().join("wmf_test_format_dispatch_hairpin");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    write_test_dx10_dds(&tex_dir.join("n.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("l.dds"), 77);
    write_test_l8_dds(&tex_dir.join("m.dds"));
    write_test_dx10_dds(&tex_dir.join("d.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "164df2d5".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("8e959ad5456bdaae:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "bf997bb0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2235378c2bac7532:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "63e009b9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("221521d421a83a0c:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "239cabd0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("9ad19ad232aaaab4:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t3
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 6929dc64
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t0 == 83.666755 && ps-t1 == 83.666751 && ps-t2 == 83.8256 && ps-t3 == 83.666755 && 1
        ps-t0 = ref ResourceN
        ps-t1 = ref ResourceL
        ps-t2 = ref ResourceM
        ps-t3 = ref ResourceD
    endif
    drawindexed = 9300, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTagBC7]
match_format = BC7_UNORM
filter_index = 83.666755
[TextureOverrideTagBC3]
match_format = BC3_UNORM
filter_index = 83.666751
[TextureOverrideTagR8]
match_format = R8_UNORM
filter_index = 83.8256

[ResourceN]
filename = Textures/n.dds
[ResourceL]
filename = Textures/l.dds
[ResourceM]
filename = Textures/m.dds
[ResourceD]
filename = Textures/d.dds
";

    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir)
    ));
    let out = doc.to_string();
    assert!(out.contains("ps-t[FilterN] = ref ResourceN"), "{out}");
    assert!(out.contains("ps-t[FilterL] = ref ResourceL"), "{out}");
    assert!(out.contains("ps-t[FilterM] = ref ResourceM"), "{out}");
    assert!(out.contains("ps-t[FilterD] = ref ResourceD"), "{out}");
    assert!(!out.contains("83.666755"), "{out}");
    assert!(!out.contains("CheckTextureOverride = ps-t"), "{out}");
    assert!(InvariantVerifier::verify(&doc).is_clean());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn format_dispatch_prefers_explicit_branch_texture_over_state_variant() {
    let dir = std::env::temp_dir().join("wmf_test_format_dispatch_state_variant_dedup");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    write_test_dx10_dds(&tex_dir.join("l_norm.dds"), 77);
    write_test_dx10_dds(&tex_dir.join("l_charged.dds"), 77);
    write_test_dx10_dds(&tex_dir.join("ef.dds"), 77);

    let mut textures = HashMap::new();
    textures.insert(
        "bf997bb0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                state: Some("normal".to_string()),
                ..Default::default()
            }),
            derive: HashMap::from([("Charged".to_string(), vec!["0c9de429".to_string()])]),
            dh: vec![DHashEntry::parse("2235378c2bac7532:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "7a96109f".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![1, 6]),
                state: Some("charged".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("75cbaa87575515cc:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "0c9de429".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![2, 7]),
                state: Some("charged".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2237378c2bbc7434:3u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Test both branch orders: explicit `ResourceL2` must always own `0c9de429` without duplicating
    // `ps-t[Filter_C3_L_2237378c]` via `bf997bb0`'s expanded Charged `state_variant`.
    for charged_first in [true, false] {
        let chain = if charged_first {
            "    if ps-t6 == 83.666751 && ps-t7 == 83.666751\n\
        ps-t6 = ref ResourceEF\n\
        ps-t7 = ref ResourceL2\n\
    elif ps-t1 == 83.666751 && ps-t2 == 83.666751\n\
        ps-t1 = ref ResourceEF\n\
        ps-t2 = ref ResourceL2\n\
    elif ps-t1 == 83.666751\n\
        ps-t1 = ref ResourceL\n\
    endif"
        } else {
            "    if ps-t1 == 83.666751\n\
        ps-t1 = ref ResourceL\n\
    elif ps-t1 == 83.666751 && ps-t2 == 83.666751\n\
        ps-t1 = ref ResourceEF\n\
        ps-t2 = ref ResourceL2\n\
    elif ps-t6 == 83.666751 && ps-t7 == 83.666751\n\
        ps-t6 = ref ResourceEF\n\
        ps-t7 = ref ResourceL2\n\
    endif"
        };
        let ini = format!(
            "[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t6
CheckTextureOverride = ps-t7

[TextureOverrideComponent3]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
{chain}
    drawindexed = 100, 0, 0
endif

[TextureOverrideTagBC3]
match_format = BC3_UNORM
filter_index = 83.666751

[ResourceL]
filename = Textures/l_norm.dds
[ResourceL2]
filename = Textures/l_charged.dds
[ResourceEF]
filename = Textures/ef.dds
"
        );
        let mut doc = IniCstDocument::parse(&ini);
        assert!(convert_document_with_dir(
            &mut doc,
            &cfg,
            &HashMap::new(),
            &HashSet::new(),
            Some(&dir),
        ));
        let out = doc.to_string();
        assert_eq!(out.matches("ps-t[FilterL2] =").count(), 1, "{out}");
        assert!(out.contains("ps-t[FilterL2] = ref ResourceL2"), "{out}");
        assert!(out.contains("match_dhash = 2237378c2bbc7434"), "{out}");
        assert_eq!(out.matches("ps-t[FilterL] =").count(), 1, "{out}");
        assert!(out.contains("ps-t[FilterL] = ref ResourceL"), "{out}");
        assert!(out.contains("match_dhash = 2235378c2bac7532"), "{out}");
        assert_eq!(out.matches("match_confidence = 0.95").count(), 2, "{out}");
        assert_eq!(out.matches("= ref ResourceL").count(), 2, "{out}");
        assert!(InvariantVerifier::verify(&doc).is_clean(), "{out}");
        assert!(!convert_document_with_dir(
            &mut doc,
            &cfg,
            &HashMap::new(),
            &HashSet::new(),
            Some(&dir),
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

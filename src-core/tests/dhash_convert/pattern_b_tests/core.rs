use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, SharedTextureNode, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::{
        DHashConvertOptions, convert_document, convert_document_with_dir, convert_document_with_options,
        convert_document_with_path,
    },
};

use crate::{make_test_config_and_shared, write_test_dx10_dds};
#[test]
fn test_pattern_b_c_d_and_cross_file_guards() {
    let (cfg, shared) = make_test_config_and_shared();

    // Cross-file `dds.ini`: no host component -> must leave `[TextureOverrideTexture0]` untouched.
    let dds_ini = "\
[TextureOverrideTexture0]
hash = 5e804060
this = ResourceSharedDiff

[ResourceSharedDiff]
filename = Diff.dds
";
    let mut dds_doc = IniCstDocument::parse(dds_ini);
    assert!(!convert_document(&mut dds_doc, &cfg, &shared, &HashSet::new()));
    assert_eq!(dds_doc.to_string(), dds_ini);

    let mixed_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t9

[TextureOverrideComponent3]
hash = 91cff509
    ; @wmf(hiyuki_slot_fix:1:af2d:ps-t0->ps-t0)
    ps-t0 = ResourceNorm3
    ps-t3 = ResourceDiff3
    post ps-t3 = null
    Resource\\RabbitFX\\Glowmap = ref ResourceFxGlow
    run = Commandlist\\RabbitFX\\SetTextures
drawindexed = 100, 0, 0

[TextureOverrideEffectVfx]
hash = aabbccdd
this = ResourceCustomEffect

[TextureOverrideShared]
hash = e5df00a8
this = ResourceSharedTex

[ResourceNorm3]
filename = N3.dds

[ResourceDiff3]
filename = D3.dds
";
    let pending = HashSet::from([("textureoverridecomponent3".to_string(), "ps-t3".to_string())]);
    let opt_in = DHashConvertOptions {
        convert_pattern_b: true,
        ..DHashConvertOptions::default()
    };
    let mut doc = IniCstDocument::parse(mixed_ini);
    assert!(convert_document_with_options(
        &mut doc, &cfg, &shared, &pending, None, opt_in
    ));
    let out = doc.to_string();

    assert!(!out.contains("@wmf("));
    assert!(out.contains("    ps-t[FilterNorm3] = ref ResourceNorm3"));
    assert!(out.contains("    ps-t3 = ResourceDiff3"));
    assert!(out.contains("    post ps-t3 = null"));
    assert!(out.contains("Resource\\RabbitFX\\Glowmap = ref ResourceFxGlow"));
    assert!(out.contains("run = Commandlist\\RabbitFX\\SetTextures"));

    assert!(out.contains("[TextureOverrideShared]"));
    assert!(!out.contains("FilterSharedTex"));

    assert!(out.contains("[TextureOverrideEffectVfx]"));
    assert!(!out.contains("CheckTextureOverride = ps-t9"));

    let side_effect_ini = mixed_ini.replace(
        "this = ResourceCustomEffect",
        "$vfx_active = 1\nthis = ResourceCustomEffect",
    );
    let mut side_doc = IniCstDocument::parse(&side_effect_ini);
    assert!(convert_document_with_options(
        &mut side_doc,
        &cfg,
        &shared,
        &pending,
        None,
        opt_in
    ));
    let side_out = side_doc.to_string();
    assert!(side_out.contains("[TextureOverrideEffectVfx]"));
    assert!(side_out.contains("CheckTextureOverride = ps-t9"));
}

#[test]
fn test_match_confidence_auto_and_explicit() {
    let mut textures = HashMap::new();
    textures.insert(
        "63ec1998".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![6],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1c71f894a2552310:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "c72f568c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![6],
                type_: "D".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1471e89686653b08:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                mc: Some(0.95),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
            ..Default::default()
        },
    );

    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };
    let ini = "\
[TextureOverrideComponent3]
hash = 91cff509
drawindexed = 100, 0, 0

[TextureOverrideComponent6]
hash = 91cff509
drawindexed = 50, 100, 0

[TextureOverrideEyeNormal]
hash = 63ec1998
this = ResourceEyeNormal

[TextureOverrideNorm3]
hash = af2d362b
this = ResourceNorm3
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();
    assert!(out.contains(
        "[FilterEyeNormal]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 1c71f894a2552310\nmatch_confidence = 0.85"
    ));
    assert!(
        out.contains(
            "[FilterNorm3]\nmatch_format = BC7_UNORM\nmatch_dhash = 6c65c9e69684a58d\nmatch_confidence = 0.95"
        )
    );
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn test_multi_candidate_form_b_srgb_filter_and_early_snapshot() {
    let dir = std::env::temp_dir().join("wmf_test_dhash_form_b_srgb");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/N1.dds"), 98);

    let mut textures = HashMap::new();
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "11e01fe8".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("6c53d6a51315f5c7:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![0, 1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("13932b368e83b422:7s").unwrap()],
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

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    if $object_detected
        ps-t0 = ref ResourceTextureN1
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceTextureN1]
filename = Textures/N1.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    // Unconditional multi-candidate narrows (3, 0) to the two 7u variants and excludes the 7s secondary diffuse pass.
    assert!(out.contains("        ps-t[FilterTextureN1] = ref ResourceTextureN1"));
    assert!(out.contains("        ps-t[FilterTextureN1_2] = ref ResourceTextureN1"));
    assert!(!out.contains("13932b368e83b422"));

    let comp_start = out.find("[TextureOverrideComponent3]").unwrap();
    let snap_pos = out[comp_start..].find("run = SnapshotInitialTextures").unwrap() + comp_start;
    let if_obj_pos = out[comp_start..].find("if $object_detected").unwrap() + comp_start;
    let filter_pos = out.find("ps-t[FilterTextureN1").unwrap();
    assert!(snap_pos < if_obj_pos && if_obj_pos < filter_pos);
    assert!(!out[..comp_start].contains("run = SnapshotInitialTextures"));
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    // Inside a custom branch (`if $form2 == 1`), multi-candidate (3, 0) stays native `ps-t0 = ref ...`.
    let branched_ini = ini.replace("if $object_detected", "if $form2 == 1");
    let mut branched_doc = IniCstDocument::parse(&branched_ini);
    assert!(!convert_document_with_dir(
        &mut branched_doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    assert!(branched_doc.to_string().contains("ps-t0 = ref ResourceTextureN1"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_dist2_confidence_and_missing_file_and_rabbitfx_order() {
    let dir = std::env::temp_dir().join("wmf_test_dhash_rabbitfx_missing");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    std::fs::write(tex_dir.join("Existing.dds"), b"DDS ").unwrap();

    let mut textures = HashMap::new();
    textures.insert(
        "0e13b9ce".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("33aaaaf0e0b2f080:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "d4c3878d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "L".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("338eaaf0e0b2f080:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "b416f91f".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("5a3ac245d4d1c272:7u").unwrap()],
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

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 91cff509
if $mod_enabled
    handling = skip
    Resource\\RabbitFX\\Diffuse = ref ResourceFace
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 91cff509
if $mod_enabled
    handling = skip
    Resource\\RabbitFX\\Diffuse = ref ResourceFace
    ps-t0 = ref ResourceMissing
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 200, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideExisting]
hash = 0e13b9ce
if $object_detected
    this = ResourceExisting
endif

[TextureOverrideMissing]
hash = b416f91f
if $object_detected
    this = ResourceMissing
endif

[ResourceExisting]
filename = Textures/Existing.dds

[ResourceMissing]
filename = Textures/DoesNotExist.dds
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

    assert!(out.contains(
        "[FilterExisting]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = 33aaaaf0e0b2f080\nmatch_confidence = 0.98"
    ));
    assert!(!out.contains("match_confidence = 0.99"));

    let set_pos = out.find("run = Commandlist\\RabbitFX\\SetTextures").unwrap();
    let ovr_pos = out.find("run = CommandListOverrideSharedResources").unwrap();
    let flt_pos = out.find("ps-t[FilterExisting] = ref ResourceExisting").unwrap();
    let draw_pos = out.find("drawindexed = 100, 0, 0").unwrap();
    assert!(set_pos < ovr_pos && ovr_pos < flt_pos && flt_pos < draw_pos);

    assert!(!out.contains("[TextureOverrideMissing]"));
    assert!(out.contains("    ps-t0 = ref ResourceMissing"));
    assert!(!out.contains("FilterMissing"));

    // Under adaptive 3A placement, `ensure_trigger_before_texture_mutations` hoists Trigger right after
    // `handling = skip` (before RabbitFX mutations), so `SnapshotInitialTextures` stays in Trigger.
    let trig_sec_pos = out.find("[CommandListTriggerResourceOverrides]").unwrap();
    let comp2_pos = out.find("[TextureOverrideComponent2]").unwrap();
    assert!(out[trig_sec_pos..comp2_pos].contains("run = SnapshotInitialTextures"));
    let trig_call_pos = out[comp2_pos..]
        .find("run = CommandListTriggerResourceOverrides")
        .unwrap()
        + comp2_pos;
    let rfx_pos = out[comp2_pos..].find("Resource\\RabbitFX\\Diffuse").unwrap() + comp2_pos;
    assert!(trig_call_pos < rfx_pos && rfx_pos < set_pos);
    assert!(!out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_default_pattern_b_off_trigger_pruning_and_shared_skip() {
    let dir = std::env::temp_dir().join("wmf_test_dhash_default_pruning");
    let _ = std::fs::remove_dir_all(&dir);
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    std::fs::write(tex_dir.join("ExistA.dds"), b"DDS ").unwrap();
    std::fs::write(tex_dir.join("DirectN.dds"), b"DDS ").unwrap();

    let (mut cfg, shared) = make_test_config_and_shared();
    let mut derive = HashMap::new();
    derive.insert("lod".to_string(), vec!["4aa60446".to_string()]);
    cfg.textures.insert(
        "33445566".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "L".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            derive,
            ..Default::default()
        },
    );
    cfg.textures.insert(
        "11223344".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "D".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("123456789abcdef0:7s").unwrap()],
            ..Default::default()
        },
    );

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t3
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent1]
hash = 91cff509
if $mod_enabled
    handling = skip
    Resource\\RabbitFX\\GlowMap = ref ResourceFace
    run = CommandList\\RabbitFX\\Run
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent2]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    ; @wmf(hiyuki_slot_fix:1:af2d:ps-t0->ps-t0)
    ps-t0 = ref ResourceNorm3
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideExistA]
hash = 11223344
if $object_detected
    this = ResourceExistA
endif

[TextureOverrideShared]
hash = e5df00a8
this = ResourceSharedTex

[TextureOverrideDeadMissing]
hash = af2d362b
this = ResourceDeadMissing

[TextureOverrideForm2]
hash = 4aa60446
match_priority = 0
$form2Check = 1

[ResourceExistA]
filename = Textures/ExistA.dds

[ResourceNorm3]
filename = Textures/DirectN.dds

[ResourceSharedTex]
filename = Textures/ExistA.dds

[ResourceDeadMissing]
filename = Textures/NotOnDisk.dds
";
    let mut doc = IniCstDocument::parse(ini);
    let opt_out = DHashConvertOptions {
        convert_pattern_b: false,
        ..DHashConvertOptions::default()
    };
    assert!(convert_document_with_options(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
        opt_out
    ));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterExistA] = ref ResourceExistA"));
    assert!(out.contains("    ; @wmf(hiyuki_slot_fix:1:af2d:ps-t0->ps-t0)\n    ps-t0 = ref ResourceNorm3"));
    assert!(!out.contains("FilterNorm3"));

    assert!(!out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    assert!(!out.contains("CheckTextureOverride = ps-t2"));
    assert!(out.contains("CheckTextureOverride = ps-t3"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));
    assert!(out.contains("CheckTextureOverride = vs-cb4"));

    let comp1_pos = out.find("[TextureOverrideComponent1]").unwrap();
    let comp3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    // All components invoke Trigger right after `handling = skip` before mutations, so 3A places Snapshot in Trigger.
    assert!(out[..comp1_pos].contains("run = SnapshotInitialTextures"));
    let comp1_body = &out[comp1_pos..comp3_pos];
    let trig_pos = comp1_body.find("run = CommandListTriggerResourceOverrides").unwrap();
    let rabbit_pos = comp1_body.find("Resource\\RabbitFX\\GlowMap").unwrap();
    assert!(trig_pos < rabbit_pos);
    let comp3_body = &out[comp3_pos..];
    let comp3_trig = comp3_body.find("run = CommandListTriggerResourceOverrides").unwrap();
    let comp3_norm = comp3_body.find("ps-t0 = ref ResourceNorm3").unwrap();
    assert!(comp3_trig < comp3_norm);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn drawless_companion_ini_defers_restore_to_post_and_heals_sync_restore() {
    let (cfg, shared) = make_test_config_and_shared();
    let companion_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
run = CommandListTriggerResourceOverrides

[TextureOverrideTexture3N1]
hash = af2d362b
match_priority = 0
if $object_detected
    this = ResourceTexture3N1
endif

[ResourceTexture3N1]
filename = Tex01/3N1.dds
";
    let mut doc = IniCstDocument::parse(companion_ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterTexture3N1] = ref ResourceTexture3N1"));
    assert!(out.contains("post run = RestoreInitialTextures"));
    assert!(!out.contains("\nrun = RestoreInitialTextures"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));

    let broken_ini = out.replace("post run = RestoreInitialTextures", "run = RestoreInitialTextures");
    let mut broken_doc = IniCstDocument::parse(&broken_ini);
    assert!(convert_document(&mut broken_doc, &cfg, &shared, &HashSet::new()));
    assert_eq!(broken_doc.to_string(), out);
    assert!(!convert_document(&mut broken_doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn default_pattern_b_converts_valid_and_preserves_missing_files() {
    assert!(DHashConvertOptions::default().convert_pattern_b);
    let dir = std::env::temp_dir().join("wmf_test_default_pattern_b_missing");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/ValidN.dds"), 98);

    let mut textures = HashMap::new();
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("13932b368e83b422:7s").unwrap()],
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
CheckTextureOverride = vs-cb3

[TextureOverrideComponent3]
hash = 91cff509
if $object_detected
    ps-t0 = ref ResourceValid
    ps-t1 = ref ResourceMissing
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[ResourceValid]
filename = Textures/ValidN.dds

[ResourceMissing]
filename = Textures/TypoMissing.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_path(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
        Some(&dir.join("mod.ini")),
        DHashConvertOptions::default(),
    ));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterValid] = ref ResourceValid"));
    assert!(!out.contains("FilterMissing"));
    assert!(out.contains("ps-t1 = ref ResourceMissing"));
    assert!(!convert_document_with_path(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
        Some(&dir.join("mod.ini")),
        DHashConvertOptions::default(),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_takes_precedence_over_leftover_pattern_a() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_over_a");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/NormB.dds"), 98);
    write_test_dx10_dds(&dir.join("Textures/NormA.dds"), 98);

    let mut textures = HashMap::new();
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 91cff509
if $object_detected
    ps-t0 = ref ResourceNormB
    drawindexed = 100, 0, 0
endif

[TextureOverrideNormA]
hash = af2d362b
if $object_detected
    this = ResourceNormA
endif

[ResourceNormB]
filename = Textures/NormB.dds

[ResourceNormA]
filename = Textures/NormA.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterNormB] = ref ResourceNormB"));
    assert!(!out.contains("ps-t[FilterNormA] = ref ResourceNormA"));
    assert!(!out.contains("[FilterNormA]"));
    assert!(!out.contains("[TextureOverrideNormA]"));
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn secondary_slot_float_and_non_primary_bindings_do_not_hijack_explicit_pattern_a() {
    let dir = std::env::temp_dir().join("wmf_test_secondary_slot_hijack_guard");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/RealNorm.dds"), 98);
    std::fs::write(dir.join("Textures/RenderTarget_R16G16B16A16_FLOAT.jpg"), b"fakejpg").unwrap();
    write_test_dx10_dds(&dir.join("Textures/AltUnknown.dds"), 98);

    let mut textures = HashMap::new();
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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Case 1: Primary slot absent; ps-t8 references a _FLOAT render target alone -> must NOT convert to BC7_UNORM.
    let float_only_ini = "\
[TextureOverrideComponent3]
hash = 46159a16
if $object_detected
    ps-t8 = ref ResourceTextureXX
    drawindexed = 100, 0, 0
endif

[ResourceTextureXX]
filename = Textures/RenderTarget_R16G16B16A16_FLOAT.jpg
";
    let mut float_only_doc = IniCstDocument::parse(float_only_ini);
    assert!(
        !convert_document_with_dir(&mut float_only_doc, &cfg, &HashMap::new(), &HashSet::new(), Some(&dir)),
        "Standalone _FLOAT render-target binding must never mint a BC7_UNORM normalmap filter"
    );

    // Case 2: Both _FLOAT artifact and generic DDS on secondary ps-t8 when Pattern A explicitly overrides 164df2d5.
    for (suffix, res_decl) in [
        ("float", "filename = Textures/RenderTarget_R16G16B16A16_FLOAT.jpg"),
        ("generic_dds", "filename = Textures/AltUnknown.dds"),
    ] {
        let ini = format!(
            "\
[TextureOverrideComponent3]
hash = 46159a16
if $object_detected
    ps-t8 = ref ResourceTextureXX
    drawindexed = 100, 0, 0
endif

[TextureOverrideRealNorm]
hash = 164df2d5
if $object_detected
    this = ResourceRealNorm
endif

[ResourceTextureXX]
{res_decl}

[ResourceRealNorm]
filename = Textures/RealNorm.dds
"
        );
        let mut doc = IniCstDocument::parse(&ini);
        assert!(
            convert_document_with_dir(&mut doc, &cfg, &HashMap::new(), &HashSet::new(), Some(&dir)),
            "Expected conversion for case {suffix}"
        );
        let out = doc.to_string();

        assert!(
            out.contains("ps-t[FilterRealNorm] = ref ResourceRealNorm"),
            "Case {suffix}: Pattern A override should own Normalmap filter:\n{out}"
        );
        assert!(
            out.contains("ps-t8 = ref ResourceTextureXX"),
            "Case {suffix}: secondary slot ps-t8 should stay native:\n{out}"
        );
        assert!(
            !out.contains("[FilterTextureXX]"),
            "Case {suffix}: secondary slot must not mint a hijacked filter:\n{out}"
        );
        assert!(
            !convert_document_with_dir(&mut doc, &cfg, &HashMap::new(), &HashSet::new(), Some(&dir)),
            "Case {suffix}: pass 2 must be strictly idempotent"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn companion_dds_ini_preserves_trigger_ps_t_slots() {
    let dir = std::env::temp_dir().join("wmf_test_companion_dds_ini");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Diff1.dds"), 99);

    let dds_ini = "\
[TextureOverrideExternal]
hash = deadbeef
if $object_detected
    this = ResourceExt
endif

[ResourceExt]
filename = Textures/Diff1.dds
";
    std::fs::write(dir.join("dds.ini"), dds_ini).unwrap();

    let (cfg, shared) = make_test_config_and_shared();
    let mod_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[TextureOverrideComponent0]
hash = 91cff509
if $object_detected
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideDiff1]
hash = fc6b51c6
this = ResourceDiff1

[ResourceDiff1]
filename = Textures/Diff1.dds
";
    let mod_path = dir.join("mod.ini");
    std::fs::write(&mod_path, mod_ini).unwrap();

    let mut mod_doc = IniCstDocument::parse(mod_ini);
    assert!(convert_document_with_path(
        &mut mod_doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
        Some(&mod_path),
        DHashConvertOptions::default(),
    ));
    let out = mod_doc.to_string();

    assert!(out.contains("ps-t[FilterDiff1] = ref ResourceDiff1"));
    assert!(out.contains("CheckTextureOverride = ps-t0"));
    assert!(out.contains("CheckTextureOverride = ps-t1"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));

    let mut dds_doc = IniCstDocument::parse(dds_ini);
    assert!(!convert_document_with_path(
        &mut dds_doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
        Some(&dir.join("dds.ini")),
        DHashConvertOptions::default(),
    ));
    assert!(dds_doc.to_string().contains("hash = deadbeef"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_sibling_variants_exclude_self_collision_confidence() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_sibling_conf");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/L2.dds"), 61);

    let mut textures = HashMap::new();
    textures.insert(
        "d683f054".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("aa01892000404050:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "d91e371b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("aa11092000404050:r8").unwrap()],
            ..Default::default()
        },
    );
    let shared = HashMap::from([(
        "30bf03f4".to_string(),
        SharedTextureNode {
            dh: vec![DHashEntry::parse("8809096013426850:r8").unwrap()],
            ..Default::default()
        },
    )]);
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini_b = "\
[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    ps-t2 = ref ResourceL2
    drawindexed = 100, 0, 0
endif

[ResourceL2]
filename = Textures/L2.dds
";
    let mut doc_b = IniCstDocument::parse(ini_b);
    assert!(convert_document_with_dir(
        &mut doc_b,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));
    let out_b = doc_b.to_string();
    // Co-bound sibling variants exclude each other, and `shared_textures` is a skip-list so
    // `30bf03f4` must not inflate their confidence either.
    assert!(!out_b.contains("match_confidence"), "{out_b}");

    let ini_a = "\
[TextureOverrideComponent4]
hash = 91cff509
drawindexed = 100, 0, 0

[TextureOverrideFormA]
hash = d683f054
this = ResourceL2

[ResourceL2]
filename = Textures/L2.dds
";
    let mut doc_a = IniCstDocument::parse(ini_a);
    assert!(convert_document_with_dir(
        &mut doc_a,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));
    // Same-slot sibling `d91e371b` is within the 4-bit UHD drift budget (dist=2), so it must not inflate confidence.
    assert!(!doc_a.to_string().contains("match_confidence"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trigger_overrides_hoist_right_after_snapshot_when_ps_t_checks_remain() {
    let dir = std::env::temp_dir().join("wmf_test_trigger_hoist");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/D2.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "0b71b442".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("152747b686823422:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "4aa60446".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                slot: Some(vec![3]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    if $object_detected
        ps-t3 = ref ResourceTextureD2
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideForm2]
hash = 4aa60446
if $mod_enabled
    $form2Check = 1
endif

[ResourceTextureD2]
filename = Textures/D2.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();
    // Under adaptive 3A, hoisting Trigger right after `handling = skip` satisfies official placement.
    assert!(out.contains("CheckTextureOverride = ps-t3"));
    let comp3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    assert!(out[..comp3_pos].contains("run = SnapshotInitialTextures"));
    assert!(out.contains(
        "    handling = skip\n    run = CommandListTriggerResourceOverrides\n    if $object_detected\n        ps-t[FilterTextureD2] = ref ResourceTextureD2\n    endif"
    ));
    assert_eq!(out.matches("run = CommandListTriggerResourceOverrides").count(), 1);
    assert_eq!(out.matches("run = SnapshotInitialTextures").count(), 1);

    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn custom_branch_multi_candidate_pattern_b_stays_native_while_single_candidate_converts() {
    let dir = std::env::temp_dir().join("wmf_test_custom_branch_pattern_b");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/D1.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/D2.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/L2.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/JSP1.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/JSP2.dds"), 77);

    let mut textures = HashMap::new();
    for (h, dh) in [("1cf10f04", "13932b368e83b422:7s"), ("0b71b442", "152747b686823422:7s")] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "D".to_string(),
                    slot: Some(vec![3]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    for (h, dh) in [("88cf890d", "3808129524204198:r8"), ("d835bd5b", "380c089564204158:r8")] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "M".to_string(),
                    slot: Some(vec![2]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                binds: Some(HashMap::from([(3, vec![8]), (5, vec![8])])),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    if $form2 == 1
        ps-t3 = ref ResourceTextureD2
        ps-t8 = ref ResourceJSP1
    else
        ps-t3 = ref ResourceTextureD1
        ps-t2 = ref ResourceTextureL2
        ps-t8 = ref ResourceJSP2
    endif
    drawindexed = 100, 0, 0
endif

[ResourceTextureD1]
filename = Textures/D1.dds

[ResourceTextureD2]
filename = Textures/D2.dds

[ResourceTextureL2]
filename = Textures/L2.dds

[ResourceJSP1]
filename = Textures/JSP1.dds

[ResourceJSP2]
filename = Textures/JSP2.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    // Multi-candidate slots inside custom if/else branches stay native with zero misnamed filters.
    assert!(out.contains("        ps-t3 = ref ResourceTextureD2"));
    assert!(out.contains("        ps-t3 = ref ResourceTextureD1"));
    assert!(out.contains("        ps-t2 = ref ResourceTextureL2"));
    assert!(!out.contains("FilterTextureD2"));
    assert!(!out.contains("3808129524204198"));

    // Single-candidate custom-branch slot converts cleanly and uses semantic target name for shared dHash.
    assert!(out.contains("[Filter_fb787461]"));
    assert!(out.contains("        ps-t[Filter_fb787461] = ref ResourceJSP1"));
    assert!(out.contains("        ps-t[Filter_fb787461] = ref ResourceJSP2"));
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unconditional_multi_candidate_order_and_static_r8_exclusion() {
    let dir = std::env::temp_dir().join("wmf_test_uncond_r8_order");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/L2.dds"), 98);
    write_test_dx10_dds(&dir.join("Textures/Mat.dds"), 98);

    let mut textures = HashMap::new();
    textures.insert(
        "4124fa59".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("d0ce5d8d65354b30:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "e6652153".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("b39e149525324bb0:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "88cf890d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("3808129524204198:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "d683f054".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("aa01892000404050:r8").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    ps-t1 = ref ResourceTextureL2
    ps-t2 = ref ResourceTextureL2
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    ps-t2 = ref ResourceMat
    drawindexed = 100, 100, 0
endif

[ResourceTextureL2]
filename = Textures/L2.dds

[ResourceMat]
filename = Textures/Mat.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterTextureL2] = ref ResourceTextureL2"));
    assert!(out.contains("ps-t[FilterTextureL2_2] = ref ResourceTextureL2"));
    // Static Pass 1 sees ResourceTextureL2 bound as non-R8 on ps-t1, so ps-t2 stays untouched.
    assert!(out.contains("    ps-t2 = ref ResourceTextureL2\n"));
    assert!(!out.contains("3808129524204198"));

    let f1_pos = out.find("[FilterTextureL2]\n").unwrap();
    let f2_pos = out.find("[FilterTextureL2_2]\n").unwrap();
    assert!(f1_pos < f2_pos);

    // Standalone BC7_UNORM Materialmap converts cleanly without pixel sampling.
    assert!(out.contains("ps-t[FilterMat] = ref ResourceMat"));
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_propagates_to_drawn_siblings_and_skips_empty_components() {
    let dir = std::env::temp_dir().join("wmf_test_active_sibling_prop");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/JSP.dds"), 77);

    let mut textures = HashMap::new();
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                binds: Some(HashMap::from([(3, vec![8]), (4, vec![11]), (5, vec![8])])),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    handling = skip
    ; Draw skipped: No matching custom components found
endif

[TextureOverrideComponent5]
hash = 91cff509
if $mod_enabled
    ps-t8 = ref ResourceTexture35
    drawindexed = 100, 100, 0
endif

[ResourceTexture35]
filename = Textures/JSP.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    let c3 = out.find("[TextureOverrideComponent3]").unwrap();
    let c4 = out.find("[TextureOverrideComponent4]").unwrap();
    let c5 = out.find("[TextureOverrideComponent5]").unwrap();
    assert!(out[c3..c4].contains("ps-t[FilterTexture35] = ref ResourceTexture35"));
    assert!(!out[c4..c5].contains("FilterTexture35"));
    assert!(out[c5..].contains("ps-t[FilterTexture35] = ref ResourceTexture35"));
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_undrawn_component_is_skipped_while_drawless_companion_ini_converts() {
    let mut textures = HashMap::new();
    textures.insert(
        "320d17d8".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("d5fc34e5d5b2a5a5:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "41894a0f".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("eef6f159549fca85:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("13932b368e83b422:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let main_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    ps-t3 = ref ResourceDiff3
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    ps-t0 = ref ResourceNorm4
    ; Draw skipped: No matching custom components found
    run = CommandListCleanupSharedResources
endif

[TextureOverrideC4Only]
hash = 320d17d8
if $object_detected
    this = ResourceDiff4
endif

[ResourceDiff3]
filename = Textures/D3.dds

[ResourceNorm4]
filename = Textures/N4.dds

[ResourceDiff4]
filename = Textures/D4.dds
";
    let mut main_doc = IniCstDocument::parse(main_ini);
    assert!(convert_document(&mut main_doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = main_doc.to_string();

    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let end_pos = out.find("[ResourceDiff3]").unwrap();
    assert!(!out[c4_pos..end_pos].contains("ps-t[Filter"));
    assert!(!out.contains("[FilterNorm4]"));
    assert!(!out.contains("[FilterDiff4]"));
    assert!(!out.contains("[TextureOverrideC4Only]"));
    assert!(out.contains("ps-t[FilterDiff3] = ref ResourceDiff3"));
    assert!(!convert_document(&mut main_doc, &cfg, &HashMap::new(), &HashSet::new()));

    // Draw-less companion INI (zero drawindexed across all components) still converts normally.
    let companion_ini = "\
[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    ps-t0 = ref ResourceNorm4
endif

[ResourceNorm4]
filename = Textures/N4.dds
";
    let mut comp_doc = IniCstDocument::parse(companion_ini);
    assert!(convert_document(&mut comp_doc, &cfg, &HashMap::new(), &HashSet::new()));
    assert!(comp_doc.to_string().contains("ps-t[FilterNorm4] = ref ResourceNorm4"));
}

#[test]
fn pattern_b_expands_unclaimed_state_variants_and_respects_override_claims() {
    let mut textures = HashMap::new();
    textures.insert(
        "22932116".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1111222233334444:7s").unwrap()],
            derive: HashMap::from([(
                "Charged".to_string(),
                vec!["86c4b5fd".to_string(), "99990000".to_string()],
            )]),
            ..Default::default()
        },
    );
    textures.insert(
        "86c4b5fd".to_string(),
        TextureNode {
            dh: vec![DHashEntry::parse("5555666677778888:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "99990000".to_string(),
        TextureNode {
            dh: vec![DHashEntry::parse("9999aaaabbbbcccc:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Case 1: Unclaimed state variants expand into additional Filter bindings for ps-t3 = ResourceDiff3.
    let ini_unclaimed = "\
[TextureOverrideComponent3]
hash = 8d8097bc
if $mod_enabled
    handling = skip
    ps-t3 = ResourceDiff3
    drawindexed = 100, 0, 0
endif

[ResourceDiff3]
filename = Textures/D3.dds
";
    let mut doc1 = IniCstDocument::parse(ini_unclaimed);
    assert!(convert_document(&mut doc1, &cfg, &HashMap::new(), &HashSet::new()));
    let out1 = doc1.to_string();
    assert!(out1.contains("match_dhash = 1111222233334444"));
    assert!(out1.contains("match_dhash = 5555666677778888"));
    assert!(out1.contains("match_dhash = 9999aaaabbbbcccc"));
    assert!(!convert_document(&mut doc1, &cfg, &HashMap::new(), &HashSet::new()));

    // Case 2: State hash claimed by a `[TextureOverride*]` override is NOT duplicated onto Pattern B.
    let ini_claimed = "\
[TextureOverrideComponent3]
hash = 8d8097bc
if $mod_enabled
    handling = skip
    ps-t3 = ResourceDiff3
    drawindexed = 100, 0, 0
endif

[TextureOverrideChargedKeep]
hash = 86c4b5fd
if $object_detected
    this = ResourceChargedCustom
endif

[ResourceDiff3]
filename = Textures/D3.dds

[ResourceChargedCustom]
filename = Textures/ChargedCustom.dds
";
    let mut doc2 = IniCstDocument::parse(ini_claimed);
    assert!(convert_document(&mut doc2, &cfg, &HashMap::new(), &HashSet::new()));
    let out2 = doc2.to_string();
    assert!(out2.contains("match_dhash = 1111222233334444"));
    assert!(out2.contains("match_dhash = 9999aaaabbbbcccc"));
    // Both Component3 and the `[TextureOverrideChargedKeep]` pattern A conversion get 5555666677778888 once,
    // without Pattern B injecting a duplicate 5555666677778888 binding using `ResourceDiff3`.
    assert!(!out2.contains("ps-t[FilterChargedCustom] = ref ResourceDiff3"));
    assert!(out2.contains("ResourceChargedCustom"));
}

#[test]
fn conditional_multi_candidate_pattern_b_falls_back_to_pattern_a_and_prunes_shadowed_slots() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_fallback_a");
    let _ = std::fs::remove_dir_all(&dir);
    for name in [
        "T2.dds",
        "T3.dds",
        "T4.dds",
        "T5.dds",
        "T6.dds",
        "T7.dds",
        "T8.dds",
        "T9.dds",
        "T10.dds",
        "T11.dds",
        "Custom.dds",
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), 99);
    }

    let mut textures = HashMap::new();
    for (h, slot, typ, dh) in [
        ("11e01fe8", 0, "N", "6c53d6a51315f5c7:7u"),
        ("af2d362b", 0, "N", "6c65c9e69684a58d:7u"),
        ("4124fa59", 1, "L", "d0ce5d8d65354b30:3u"),
        ("e6652153", 1, "L", "b39e149525324bb0:3u"),
        ("d835bd5b", 2, "M", "380c089564204158:r8"),
        ("88cf890d", 2, "M", "3808129524204198:r8"),
        ("0b71b442", 3, "D", "152747b686823422:7s"),
        ("1cf10f04", 3, "D", "13932b368e83b422:7s"),
        ("44f6cee1", 7, "", "0000200000000000:7s"),
        ("5d109d68", 8, "", "fb78746151495a7a:3u"),
    ] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: typ.to_string(),
                    slot: Some(vec![slot]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                derive: if h == "11e01fe8" {
                    HashMap::from([("LOD".to_string(), vec!["5012612e".to_string()])])
                } else {
                    HashMap::new()
                },
                ..Default::default()
            },
        );
    }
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
CheckTextureOverride = ps-t7
CheckTextureOverride = ps-t8
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if $body == 1
        ps-t1 = ResourceTexture5
        ps-t2 = ResourceTexture9
        ps-t3 = ResourceTexture10
        ps-t7 = ResourceTexture7
    else
        ps-t0 = ResourceTexture8
        ps-t1 = ResourceTexture3
        ps-t2 = ResourceTexture6
        ps-t3 = ResourceTexture2
    endif
    if $custom_override == 1
        ps-t3 = ResourceCustomNoPatternA
    else
        ps-t3 = ResourceTexture2
    endif
    ps-t8 = ResourceTexture11
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTexture2]
hash = 1cf10f04
if $object_detected
    this = ResourceTexture2
endif

[TextureOverrideTexture3]
hash = e6652153
if $object_detected
    this = ResourceTexture3
endif

[TextureOverrideTexture4]
$body = 1
hash = 11e01fe8
if $object_detected
    this = ResourceTexture4
endif

[TextureOverrideTexture4_LOD]
$body = 1
hash = 5012612e
if $object_detected
    this = ResourceTexture4
endif

[TextureOverrideTexture5]
hash = 4124fa59
if $object_detected
    this = ResourceTexture5
endif

[TextureOverrideTexture6]
hash = 88cf890d
if $object_detected
    this = ResourceTexture6
endif

[TextureOverrideTexture7]
hash = 44f6cee1
if $object_detected
    this = ResourceTexture7
endif

[TextureOverrideTexture8]
hash = af2d362b
if $object_detected
    this = ResourceTexture8
endif

[TextureOverrideTexture9]
hash = d835bd5b
if $object_detected
    this = ResourceTexture9
endif

[TextureOverrideTexture10]
hash = 0b71b442
if $object_detected
    this = ResourceTexture10
endif

[TextureOverrideTexture11]
hash = 5d109d68
if $object_detected
    this = ResourceTexture11
endif

[ResourceTexture2]
filename = Textures/T2.dds
[ResourceTexture3]
filename = Textures/T3.dds
[ResourceTexture4]
filename = Textures/T4.dds
[ResourceTexture5]
filename = Textures/T5.dds
[ResourceTexture6]
filename = Textures/T6.dds
[ResourceTexture7]
filename = Textures/T7.dds
[ResourceTexture8]
filename = Textures/T8.dds
[ResourceTexture9]
filename = Textures/T9.dds
[ResourceTexture10]
filename = Textures/T10.dds
[ResourceTexture11]
filename = Textures/T11.dds
[ResourceCustomNoPatternA]
filename = Textures/Custom.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();

    // Texture4 (`$body = 1`) MUST produce [FilterTexture4] + Component3 binding while preserving `$body = 1`
    // and `CheckTextureOverride = ps-t0`, with zero duplicate FilterTexture4 injections from LOD section.
    assert!(out.contains("[FilterTexture4]"));
    assert_eq!(out.matches("ps-t[FilterTexture4] = ref ResourceTexture4").count(), 1);
    assert!(out.contains("[TextureOverrideTexture4]\n$body = 1\nhash = 11e01fe8"));
    assert!(out.contains("[TextureOverrideTexture4_LOD]\n$body = 1\nhash = 5012612e"));
    assert!(out.contains("CheckTextureOverride = ps-t0"));

    // All remaining Component3 textures convert to [Filter*] bindings, not suppressed by skipped conditional Pattern B.
    for tex in [
        "FilterTexture2",
        "FilterTexture3",
        "FilterTexture5",
        "FilterTexture6",
        "FilterTexture7",
        "FilterTexture8",
        "FilterTexture9",
        "FilterTexture10",
        "FilterTexture11",
    ] {
        assert!(
            out.contains(&format!("ps-t[{}] = ref Resource{}", tex, &tex[6..])),
            "missing {}",
            tex
        );
    }

    // Shadowed conditional `ps-t0..3` bindings matching converted Pattern A resources are pruned,
    // while non-Pattern-A `ps-t3 = ResourceCustomNoPatternA` and Pattern-B `FilterTexture7` remain intact.
    assert!(!out.contains("ps-t0 = ResourceTexture8"));
    assert!(!out.contains("ps-t1 = ResourceTexture5"));
    assert!(!out.contains("ps-t1 = ResourceTexture3"));
    assert!(!out.contains("ps-t2 = ResourceTexture9"));
    assert!(!out.contains("ps-t2 = ResourceTexture6"));
    assert!(!out.contains("ps-t3 = ResourceTexture10"));
    assert!(!out.contains("ps-t3 = ResourceTexture2"));
    assert!(out.contains("ps-t3 = ResourceCustomNoPatternA"));
    assert!(
        out.contains("if $body == 1\n        ps-t[FilterTexture7] = ref ResourceTexture7\n    endif"),
        "{out}"
    );

    // Trigger prunes obsolete ps-t1..ps-t8 checks cleanly.
    for slot in ["ps-t1", "ps-t2", "ps-t3", "ps-t7", "ps-t8"] {
        assert!(!out.contains(&format!("CheckTextureOverride = {}", slot)));
    }

    let report = InvariantVerifier::verify(&doc);
    assert!(
        report.is_clean(),
        "unexpected invariant violations: {}",
        report.format_summary()
    );

    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn main_hash_isolates_shared_textures_between_parent_and_accessory_configs() {
    let dir = std::env::temp_dir().join("wmf_test_main_hash_isolation");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Norm.dds"), 98);

    let suisui_cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["46159a16".to_string()],
            new: "46159a16".to_string(),
        }],
        textures: HashMap::from([(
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
        )]),
        ..Default::default()
    };

    let hairpin_cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["6929dc64".to_string()],
            new: "6929dc64".to_string(),
        }],
        textures: HashMap::from([(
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
        )]),
        ..Default::default()
    };

    // Hairpin INI (`hash = 6929dc64`) must not be touched by `Suisui` config (`46159a16`).
    let hairpin_ini = "\
[TextureOverrideComponent0]
hash = 6929dc64
if $object_detected
    ps-t0 = ref ResourceNorm
    drawindexed = 100, 0, 0
endif

[ResourceNorm]
filename = Textures/Norm.dds
";
    let mut hairpin_doc = IniCstDocument::parse(hairpin_ini);
    assert!(!convert_document_with_dir(
        &mut hairpin_doc,
        &suisui_cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    // Body INI (`hash = 46159a16`) must not be touched by `SuisuiHairpin` config (`6929dc64`).
    let body_ini = "\
[TextureOverrideComponent0]
hash = 46159a16
if $object_detected
    ps-t0 = ref ResourceNorm
    drawindexed = 100, 0, 0
endif

[ResourceNorm]
filename = Textures/Norm.dds
";
    let mut body_doc = IniCstDocument::parse(body_ini);
    assert!(!convert_document_with_dir(
        &mut body_doc,
        &hairpin_cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

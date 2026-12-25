use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, SharedTextureNode, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::{
        DHashConvertOptions, convert_document, convert_document_with_dir, convert_document_with_options,
        convert_document_with_path,
    },
};

use super::{make_test_config_and_shared, write_test_dx10_dds};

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
                slot: Some(vec![1]),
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
    assert!(!out_b.contains("match_confidence = 0.98"));
    assert!(out_b.contains("match_confidence = 0.85"));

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
    assert!(doc_a.to_string().contains("match_confidence = 0.98"));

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

#[test]
fn pattern_b_unwraps_inline_native_format_guard_and_hoists_mixed_blocks() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_inline_native_guard");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c0_l.dds", 77u32),
        ("c0_d.dds", 99u32),
        ("c0_n.dds", 98u32),
        ("c4_n.dds", 98u32),
        ("c4_l.dds", 77u32),
        ("c4_m.dds", 61u32),
        ("c4_d.dds", 99u32),
        ("shared_c4.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    // Component 0 shares slot 0 between L (BC3) and D (BC7_SRGB); format guard selects L on slot 0.
    textures.insert(
        "cd4c35eb".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "L".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("74b0a4a451508307:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "07157b4f".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![0, 1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("b5d9b43693256b4d:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dd4c76cc".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "N".to_string(),
                slot: Some(vec![5]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("62e934b49555532b:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "4d049436".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("f8be18fad4a21a1a:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "6ea807cd".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("599595313aa87024:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dcd47e39".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1014051132101814:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "c7f6a9e9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![0, 3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("ce692496d6595424:7s").unwrap()],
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
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 49ea4558
if $mod_enabled
    handling = skip
    ; run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t0->format == 77 && ps-t1->format == 99 && ps-t5->format == 98 && 1
        ps-t0 = ref ResourceC0_L
        ps-t1 = ref ResourceC0_D
        ps-t5 = ref ResourceC0_N
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent4]
hash = 49ea4558
if $mod_enabled
    handling = skip
    ; run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61 && ps-t3->format == 99 && ps-t4->format == 99 && 1
        ps-t0 = ref ResourceC4_N
        ps-t1 = ref ResourceC4_L
        ps-t2 = ref ResourceC4_M
        ps-t3 = ref ResourceC4_D
        ps-t4 = ref ResourceSharedSlot4
    endif
    drawindexed = 200, 100, 0
    run = CommandListCleanupSharedResources
endif

[ResourceC0_L]
filename = Textures/c0_l.dds
[ResourceC0_D]
filename = Textures/c0_d.dds
[ResourceC0_N]
filename = Textures/c0_n.dds
[ResourceC4_N]
filename = Textures/c4_n.dds
[ResourceC4_L]
filename = Textures/c4_l.dds
[ResourceC4_M]
filename = Textures/c4_m.dds
[ResourceC4_D]
filename = Textures/c4_d.dds
[ResourceSharedSlot4]
filename = Textures/shared_c4.dds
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

    let c0_pos = out.find("[TextureOverrideComponent0]").unwrap();
    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let res_pos = out.find("[ResourceC0_L]").unwrap();
    let c0_body = &out[c0_pos..c4_pos];
    let c4_body = &out[c4_pos..res_pos];

    // Component 0 had all lines converted -> entire format guard unwrapped.
    assert!(!c0_body.contains("ps-t0->format"), "{c0_body}");
    assert!(c0_body.contains("ps-t[FilterC0_L] = ref ResourceC0_L"), "{c0_body}");
    assert!(c0_body.contains("ps-t[FilterC0_D] = ref ResourceC0_D"), "{c0_body}");
    assert!(c0_body.contains("ps-t[FilterC0_N] = ref ResourceC0_N"), "{c0_body}");
    assert!(c0_body.contains("run = SnapshotInitialTextures"), "{c0_body}");

    // Component 4 kept unconverted shared `ps-t4`, so format guard survives around `ps-t4` and
    // converted filters hoist right after `endif`.
    assert!(c4_body.contains("if ps-t0->format == 98"), "{c4_body}");
    assert!(c4_body.contains("ps-t4 = ref ResourceSharedSlot4"), "{c4_body}");
    let endif_pos = c4_body.find("endif\n    ps-t[").expect("hoisted after endif");
    let guard_pos = c4_body.find("if ps-t0->format == 98").unwrap();
    assert!(guard_pos < endif_pos, "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_N] = ref ResourceC4_N"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_L] = ref ResourceC4_L"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_M] = ref ResourceC4_M"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_D] = ref ResourceC4_D"), "{c4_body}");
    assert!(c4_body.contains("run = SnapshotInitialTextures"), "{c4_body}");
    assert!(out.contains("run = RestoreInitialTextures"), "{out}");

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
fn pattern_b_converts_single_component_commandlist_helpers_with_captured_format_vars() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_helper_cmdlists");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c4_n.dds", 98u32),
        ("c4_n_alt.dds", 98u32),
        ("c4_l.dds", 77u32),
        ("c4_l_alt.dds", 77u32),
        ("c4_m.dds", 61u32),
        ("c4_d.dds", 99u32),
        ("c5_n.dds", 98u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    textures.insert(
        "4d049436".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("f8be18fad4a21a1a:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "6ea807cd".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("599595313aa87024:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dcd47e39".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1014051132101814:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "c7f6a9e9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![0, 3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("ce692496d6595424:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "4dfdde59".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("40702c6a906a7baf:7u").unwrap()],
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
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent4]
hash = 49ea4558
$object_detected = 1
if $mod_enabled
    handling = skip
    $slot_original_format_t0 = ps-t0->Format
    $slot_original_format_t1 = ps-t1->Format
    $slot_original_format_t2 = ps-t2->Format
    $slot_original_format_t3 = ps-t3->Format
    $slot_original_format_t4 = ps-t4->Format
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    run = CommandListSetTexturesComponent4
    drawindexed = 200, 0, 0
    run = CommandListSetTexturesComponent4_1
    drawindexed = 100, 200, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 49ea4558
$object_detected = 1
if $mod_enabled
    handling = skip
endif

[CommandListSetTexturesComponent4]
if $object_detected == 1
    if $slot_original_format_t2 == DXGI_FORMAT_R8_UNORM
        ps-t2 = ref ResourceC4_M
    endif
    if $slot_original_format_t3 == DXGI_FORMAT_BC7_UNORM_SRGB
        ps-t3 = ref ResourceC4_D
    endif
    if $slot_original_format_t4 == DXGI_FORMAT_BC7_UNORM_SRGB
        ps-t4 = null
    endif
    if ($slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM || $slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM_SRGB) && $slot_original_format_t1 == DXGI_FORMAT_BC3_UNORM
        ps-t0 = ref ResourceC4_N
    endif
    if $slot_original_format_t1 == DXGI_FORMAT_BC3_UNORM
        ps-t1 = ref ResourceC4_L
    endif
endif

[CommandListSetTexturesComponent4_1]
if $object_detected == 1
    if ($slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM || $slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM_SRGB) && $slot_original_format_t1 == DXGI_FORMAT_BC3_UNORM
        ps-t0 = ref ResourceC4_N_Alt
    endif
    if $slot_original_format_t1 == DXGI_FORMAT_BC3_UNORM
        ps-t1 = ref ResourceC4_L_Alt
    endif
endif

[CommandListSetTexturesComponent5]
if $object_detected == 1
    if $slot_original_format_t0 == DXGI_FORMAT_BC7_UNORM
        ps-t0 = ref ResourceC5_N
    endif
endif

[ResourceC4_N]
filename = Textures/c4_n.dds
[ResourceC4_N_Alt]
filename = Textures/c4_n_alt.dds
[ResourceC4_L]
filename = Textures/c4_l.dds
[ResourceC4_L_Alt]
filename = Textures/c4_l_alt.dds
[ResourceC4_M]
filename = Textures/c4_m.dds
[ResourceC4_D]
filename = Textures/c4_d.dds
[ResourceC5_N]
filename = Textures/c5_n.dds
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

    let trig_pos = out.find("[CommandListTriggerResourceOverrides]").unwrap();
    let cleanup_pos = out.find("[CommandListCleanupSharedResources]").unwrap();
    let trig_body = &out[trig_pos..cleanup_pos];
    assert!(trig_body.contains("run = SnapshotInitialTextures"), "{trig_body}");
    assert!(!trig_body.contains("CheckTextureOverride = ps-t0"), "{trig_body}");
    assert!(out.contains("run = RestoreInitialTextures"), "{out}");

    let helper4_pos = out.find("[CommandListSetTexturesComponent4]").unwrap();
    let helper4_1_pos = out.find("[CommandListSetTexturesComponent4_1]").unwrap();
    let helper5_pos = out.find("[CommandListSetTexturesComponent5]").unwrap();
    let res_pos = out.find("[ResourceC4_N]").unwrap();
    let helper4 = &out[helper4_pos..helper4_1_pos];
    let helper4_1 = &out[helper4_1_pos..helper5_pos];
    let helper5 = &out[helper5_pos..res_pos];

    assert!(helper4.contains("if $object_detected == 1"), "{helper4}");
    assert!(
        helper4.contains("ps-t[Filter_C4_N_f8be18fa] = ref ResourceC4_N"),
        "{helper4}"
    );
    assert!(
        helper4.contains("ps-t[Filter_C4_L_59959531] = ref ResourceC4_L"),
        "{helper4}"
    );
    assert!(helper4.contains("ps-t[FilterC4_M] = ref ResourceC4_M"), "{helper4}");
    assert!(helper4.contains("ps-t[FilterC4_D] = ref ResourceC4_D"), "{helper4}");
    // Unbind branch `ps-t4 = null` must keep its original format guard untouched.
    assert!(
        helper4.contains("if $slot_original_format_t4 == DXGI_FORMAT_BC7_UNORM_SRGB"),
        "{helper4}"
    );
    assert!(helper4.contains("ps-t4 = null"), "{helper4}");

    assert!(
        helper4_1.contains("ps-t[Filter_C4_N_f8be18fa] = ref ResourceC4_N_Alt"),
        "{helper4_1}"
    );
    assert!(
        helper4_1.contains("ps-t[Filter_C4_L_59959531] = ref ResourceC4_L_Alt"),
        "{helper4_1}"
    );

    // Uncalled helper `[CommandListSetTexturesComponent5]` must not generate orphan filters.
    assert!(!helper5.contains("ps-t["), "{helper5}");
    assert!(helper5.contains("ps-t0 = ref ResourceC5_N"), "{helper5}");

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
fn pattern_b_skips_unsatisfiable_native_format_guards_without_regressing_valid_unmapped_slots() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_unsat_native_guard");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c2_l.dds", 77u32),
        ("c2_d.dds", 99u32),
        ("c2_placeholder.dds", 87u32),
        ("c4_n.dds", 98u32),
        ("c4_l.dds", 77u32),
        ("c4_m.dds", 61u32),
        ("c4_d.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut shared = HashMap::new();
    shared.insert(
        "3e171584".to_string(),
        wuwa_mod_core::config::SharedTextureNode {
            dh: vec![DHashEntry::parse("83c242a080908080:b8").unwrap()],
            ..Default::default()
        },
    );

    let mut textures = HashMap::new();
    textures.insert(
        "40623fa2".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "L".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("000020068201030c:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "f6057058".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("33aa33f0f0b2f0f0:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "4d049436".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("f8be18fad4a21a1a:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "6ea807cd".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("599595313aa87024:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dcd47e39".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("1014051132101814:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "c7f6a9e9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![0, 3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("ce692496d6595424:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // C2 requires `ps-t2->format == 28 && ps-t3->format == 28` (R8G8B8A8_UNORM), which cannot match
    // because game slot 2/3 (`3e171584`) is B8G8R8A8_UNORM (87) and format 28 never appears in the index.
    // C4 checks an unmapped slot (`ps-t4->format == 99`) whose format (BC7_UNORM_SRGB) IS valid, so C4 converts.
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 49ea4558
if ps-t0->format == 77 && ps-t1->format == 99 && ps-t2->format == 28 && ps-t3->format == 28 && 1
    ps-t0 = ref ResourceC2_L
    ps-t1 = ref ResourceC2_Placeholder
    ps-t2 = ref ResourceTexture_3e171584
    ps-t3 = ref ResourceTexture_3e171584
endif
drawindexed = 100, 0, 0

[TextureOverrideComponent4]
hash = 49ea4558
if ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61 && ps-t3->format == 99 && ps-t4->format == 99 && 1
    ps-t0 = ref ResourceC4_N
    ps-t1 = ref ResourceC4_L
    ps-t2 = ref ResourceC4_M
    ps-t3 = ref ResourceC4_D
endif
drawindexed = 200, 100, 0

[ResourceC2_L]
filename = Textures/c2_l.dds
[ResourceC2_Placeholder]
filename = Textures/c2_placeholder.dds
[ResourceTexture_3e171584]
filename = Textures/c2_placeholder.dds
[ResourceC4_N]
filename = Textures/c4_n.dds
[ResourceC4_L]
filename = Textures/c4_l.dds
[ResourceC4_M]
filename = Textures/c4_m.dds
[ResourceC4_D]
filename = Textures/c4_d.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    let out = doc.to_string();

    let c2_pos = out.find("[TextureOverrideComponent2]").unwrap();
    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let res_pos = out.find("[ResourceC2_L]").unwrap();
    let c2_body = &out[c2_pos..c4_pos];
    let c4_body = &out[c4_pos..res_pos];

    // C2 dead block must remain 100% untouched.
    assert!(
        c2_body.contains(
            "if ps-t0->format == 77 && ps-t1->format == 99 && ps-t2->format == 28 && ps-t3->format == 28 && 1"
        ),
        "{c2_body}"
    );
    assert!(c2_body.contains("ps-t0 = ref ResourceC2_L"), "{c2_body}");
    assert!(c2_body.contains("ps-t1 = ref ResourceC2_Placeholder"), "{c2_body}");
    assert!(!c2_body.contains("ps-t["), "{c2_body}");

    // C4 valid block must unwrap and convert cleanly.
    assert!(!c4_body.contains("ps-t4->format == 99"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_D] = ref ResourceC4_D"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_N] = ref ResourceC4_N"), "{c4_body}");

    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_unwraps_elif_native_guards_resolves_secondary_t0_diffuse_and_collapses_state_variants() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_elif_secondary_t0_and_forte");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c3_n.dds", 98u32),
        ("c3_l.dds", 77u32),
        ("c3_m.dds", 61u32),
        ("c3_d.dds", 99u32),
        ("c4_d0.dds", 99u32),
        ("c4_d1.dds", 99u32),
        ("c4_n.dds", 98u32),
        ("c4_l.dds", 77u32),
        ("c4_m.dds", 61u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    textures.insert(
        "70f02d8c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("762baaa2dc0859f6:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "0acb6ff3".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("09be7495a925b569:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "2ba4a81b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0888308020001429:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dbf9f5a9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            derive: HashMap::from([("Forte".to_string(), vec!["10d05b83".to_string()])]),
            dh: vec![DHashEntry::parse("e9b5a44d1a55258d:7s").unwrap()],
            ..Default::default()
        },
    );
    // Registered Forte child sharing slot 3 on component 3; must collapse into `dbf9f5a9` root.
    textures.insert(
        "10d05b83".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("e9b7a44d1a75358d:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "3ca8cabe".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("cd58d852d5d55198:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "9b20ef18".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("4834343308202494:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "5d7c27a8".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("04242422202000a8:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "1b9a329e".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2bab8a8959d4d556:7s").unwrap()],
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
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 3d7b9c89
if $pants == 0
    if ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61 && ps-t3->format == 99 && 1
        ps-t0 = ref ResourceC3_N
        ps-t1 = ref ResourceC3_L
        ps-t2 = ref ResourceC3_M
        ps-t3 = ref ResourceC3_D
    elif ps-t0->format == 99 && 1
        ps-t0 = ref ResourceC3_D
    endif
endif
drawindexed = 100, 0, 0

[TextureOverrideComponent4]
hash = 3d7b9c89
if ps-t0->format == 99 && 1
    if $color == 0
        ps-t0 = ref ResourceC4_D0
    endif
    if $color == 1
        ps-t0 = ref ResourceC4_D1
    endif
elif ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61 && ps-t3->format == 99 && 1
    ps-t0 = ref ResourceC4_N
    ps-t1 = ref ResourceC4_L
    ps-t2 = ref ResourceC4_M
    if $color == 0
        ps-t3 = ref ResourceC4_D0
    endif
    if $color == 1
        ps-t3 = ref ResourceC4_D1
    endif
endif
drawindexed = 200, 100, 0

[ResourceC3_N]
filename = Textures/c3_n.dds
[ResourceC3_L]
filename = Textures/c3_l.dds
[ResourceC3_M]
filename = Textures/c3_m.dds
[ResourceC3_D]
filename = Textures/c3_d.dds
[ResourceC4_N]
filename = Textures/c4_n.dds
[ResourceC4_L]
filename = Textures/c4_l.dds
[ResourceC4_M]
filename = Textures/c4_m.dds
[ResourceC4_D0]
filename = Textures/c4_d0.dds
[ResourceC4_D1]
filename = Textures/c4_d1.dds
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

    let c3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let res_pos = out.find("[ResourceC3_N]").unwrap();
    let c3_body = &out[c3_pos..c4_pos];
    let c4_body = &out[c4_pos..res_pos];

    // C3 flat if/elif block unwraps completely; Diffuse + Forte emit once each (no duplicate from `elif`).
    assert!(!c3_body.contains("ps-t0->format"), "{c3_body}");
    assert!(!c3_body.contains("elif"), "{c3_body}");
    assert_eq!(c3_body.matches("= ref ResourceC3_D").count(), 2, "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterC3_D] = ref ResourceC3_D"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterC3_D_2] = ref ResourceC3_D"), "{c3_body}");
    assert!(out.contains("match_dhash = e9b7a44d1a75358d"), "{out}");

    // C4 nested `if ps-t0->format == 99` must map `ResourceC4_D0`/`ResourceC4_D1` strictly to C4 Diffuse, never Normal.
    assert!(
        c4_body.contains("ps-t[Filter_C4_D_2bab8a89] = ref ResourceC4_D0"),
        "{c4_body}"
    );
    assert!(
        c4_body.contains("ps-t[Filter_C4_D_2bab8a89] = ref ResourceC4_D1"),
        "{c4_body}"
    );
    assert!(!c4_body.contains("ps-t[FilterC4_N] = ref ResourceC4_D0"), "{c4_body}");
    assert!(!c4_body.contains("ps-t[FilterC4_N] = ref ResourceC4_D1"), "{c4_body}");
    assert!(c4_body.contains("ps-t[FilterC4_N] = ref ResourceC4_N"), "{c4_body}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn pattern_b_excludes_custom_shader_and_constant_buffer_helper_commandlists() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_custom_shader_helper_exclusion");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c3_n.dds", 98u32),
        ("c3_d.dds", 99u32),
        ("water_a.dds", 98u32),
        ("donor_a.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    textures.insert(
        "3845f69e".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2ab2bbbc0b2578ca:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "34525bd1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("a9faaa6d9466eaed:7s").unwrap()],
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
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 3ab7eda1
run = CommandListNormalSetTextures
drawindexed = 100, 0, 0
run = CommandListSkinEffectCustomShader
run = CommandListBindDonorMaterial

[CommandListNormalSetTextures]
ps-t0 = ref ResourceC3_N
ps-t3 = ref ResourceC3_D

[CommandListSkinEffectCustomShader]
ps-t0 = ref ResourceWaterA
ps-t3 = ref ResourceDonorA
run = CustomShaderLucillaWaterEffect

[CommandListBindDonorMaterial]
ps-t0 = ref ResourceWaterA
ps-t3 = ref ResourceDonorA
ps-cb4 = ResourceDonorMatCB

[ResourceC3_N]
filename = Textures/c3_n.dds
[ResourceC3_D]
filename = Textures/c3_d.dds
[ResourceWaterA]
filename = Textures/water_a.dds
[ResourceDonorA]
filename = Textures/donor_a.dds
[ResourceDonorMatCB]
type = Buffer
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

    let normal_pos = out.find("[CommandListNormalSetTextures]").unwrap();
    let water_pos = out.find("[CommandListSkinEffectCustomShader]").unwrap();
    let donor_pos = out.find("[CommandListBindDonorMaterial]").unwrap();
    let res_pos = out.find("[ResourceC3_N]").unwrap();
    let normal_body = &out[normal_pos..water_pos];
    let water_body = &out[water_pos..donor_pos];
    let donor_body = &out[donor_pos..res_pos];

    assert!(
        normal_body.contains("ps-t[FilterC3_N] = ref ResourceC3_N"),
        "{normal_body}"
    );
    assert!(
        normal_body.contains("ps-t[FilterC3_D] = ref ResourceC3_D"),
        "{normal_body}"
    );
    assert!(!water_body.contains("ps-t["), "{water_body}");
    assert!(water_body.contains("ps-t0 = ref ResourceWaterA"), "{water_body}");
    assert!(!donor_body.contains("ps-t["), "{donor_body}");
    assert!(donor_body.contains("ps-t3 = ref ResourceDonorA"), "{donor_body}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn pattern_b_unwraps_local_shader_override_ps_dispatch_without_secondary_slot_misbinding() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_lucy_ps_dispatch");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("A1.dds", 99u32),
        ("B1.dds", 98u32),
        ("C1.dds", 98u32),
        ("D1.dds", 98u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    textures.insert(
        "6695c69a".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("9905263637a076ba:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "b2b1ac19".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("02010102a1702838:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "b38bb321".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("24404040a1100000:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "8065e6f8".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("b093111c73819cf2:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[ShaderOverrideCustom0]
hash = 30820f2f38b8790e
filter_index = 18.0

[ShaderOverrideCustom1]
hash = 21176cf68a65ab7a
filter_index = 18.4

[ShaderOverrideCustom2]
hash = aa54fc760ee34558
filter_index = 18.8

[TextureOverrideComponent3]
hash = aceabae4
if $mod_enabled
    if ResourceMergedSkeleton !== null
        handling = skip
        run = CommandListTriggerResourceOverrides
        if ps == 18.0
            ps-t0 = ResourceC1
            ps-t1 = ResourceB1
            ps-t2 = ResourceD1
            ps-t3 = ResourceA1
        endif
        if ps == 18.4
            ps-t0 = ResourceA1
        endif
        if ps == 18.8
            ps-t1 = ResourceA1
        endif
        drawindexed = 240, 50571, 0
        run = CommandListCleanupSharedResources
    endif
endif

[ResourceA1]
filename = Textures/A1.dds
[ResourceB1]
filename = Textures/B1.dds
[ResourceC1]
filename = Textures/C1.dds
[ResourceD1]
filename = Textures/D1.dds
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

    let c3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let res_pos = out.find("[ResourceA1]").unwrap();
    let c3_body = &out[c3_pos..res_pos];

    assert!(!c3_body.contains("if ps == 18."), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterC1] = ref ResourceC1"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterB1] = ref ResourceB1"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterD1] = ref ResourceD1"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterA1] = ref ResourceA1"), "{c3_body}");
    assert!(!c3_body.contains("FilterC1] = ref ResourceA1"), "{c3_body}");
    assert!(!c3_body.contains("FilterB1] = ref ResourceA1"), "{c3_body}");
    assert!(
        out.contains("[FilterA1]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = b093111c73819cf2"),
        "{out}"
    );
    assert!(
        out.contains("[FilterC1]\nmatch_format = BC7_UNORM\nmatch_dhash = 9905263637a076ba"),
        "{out}"
    );

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn pattern_b_unwraps_if_else_ps_dispatch_and_rejects_conflicting_resource_assignments() {
    let dir = std::env::temp_dir().join("wmf_test_pattern_b_ps_dispatch_if_else");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("n.dds", 98u32),
        ("l.dds", 77u32),
        ("m.dds", 61u32),
        ("d.dds", 99u32),
        ("alt_d.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    textures.insert(
        "70f02d8c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("762baaa2dc0859f6:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "0acb6ff3".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("09be7495a925b569:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "2ba4a81b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0888308020001429:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "dbf9f5a9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("e9b5a44d1a55258d:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Component 3 has an unconditional `if ps == 702 ... else ... endif` where every resource agrees -> unwraps.
    // CommandListConflict maps `ResourceD` vs `ResourceAltD` on the same target across branches -> stays native.
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[ShaderOverrideBackface]
hash = 30820f2f38b8790e
filter_index = 702

[TextureOverrideComponent3]
hash = 3d7b9c89
handling = skip
run = CommandListTriggerResourceOverrides
if ps == 702
    ps-t0 = ResourceL
    ps-t1 = ResourceD
else
    ps-t0 = ResourceN
    ps-t1 = ResourceL
    ps-t2 = ResourceM
    ps-t3 = ResourceD
endif
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent4]
hash = 3d7b9c89
handling = skip
run = CommandListConflict
drawindexed = 200, 100, 0

[CommandListConflict]
if ps == 702
    ps-t3 = ResourceAltD
else
    ps-t3 = ResourceD
endif

[ResourceN]
filename = Textures/n.dds
[ResourceL]
filename = Textures/l.dds
[ResourceM]
filename = Textures/m.dds
[ResourceD]
filename = Textures/d.dds
[ResourceAltD]
filename = Textures/alt_d.dds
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

    let c3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let c4_pos = out.find("[TextureOverrideComponent4]").unwrap();
    let conflict_pos = out.find("[CommandListConflict]").unwrap();
    let res_pos = out.find("[ResourceN]").unwrap();
    let c3_body = &out[c3_pos..c4_pos];
    let conflict_body = &out[conflict_pos..res_pos];

    assert!(!c3_body.contains("if ps == 702"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterN] = ref ResourceN"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterL] = ref ResourceL"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterM] = ref ResourceM"), "{c3_body}");
    assert!(c3_body.contains("ps-t[FilterD] = ref ResourceD"), "{c3_body}");

    assert!(conflict_body.contains("if ps == 702"), "{conflict_body}");
    assert!(!conflict_body.contains("ps-t["), "{conflict_body}");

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
fn rabbitfx_conversion_prunes_unlisted_legacy_twin_override_in_single_pass() {
    let dir = std::env::temp_dir().join("wmf_test_rabbitfx_prunes_twin_single_pass");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/c7_d.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "0d4c30e1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![7],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("4555b48ab9d98ba9:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Notice `[TextureOverrideTwinUnlisted]` has an unlisted `hash` referencing the same `ResourceTexD`
    // that RabbitFX TSR converts in Pass 1; it must be removed in Pass 1 so Pass 2 is a no-op.
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent7]
hash = 4705b82b
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    Resource\\RabbitFX\\Diffuse = ref ResourceTexD
    run = Commandlist\\RabbitFX\\SetTextures
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTwinUnlisted]
hash = 930cdaa3
match_priority = 0
if $object_detected
    this = ResourceTexD
endif

[ResourceTexD]
filename = Textures/c7_d.dds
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

    assert!(out.contains("ps-t[FilterTexD] = ref ResourceTexD"), "{out}");
    assert!(!out.contains("[TextureOverrideTwinUnlisted]"), "{out}");

    // Strict Pass-2 idempotency on the very first run!
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_deduplicates_identical_filter_across_multiple_ps_t_slots_in_same_branch() {
    let mut textures = HashMap::new();
    textures.insert(
        "c3b2fd1a".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![6],
                slot: Some(vec![0, 1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("043249d4d4f42a00:7s").unwrap()],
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

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent6]
hash = 691e4f5f
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $eyes == 0
        drawindexed = 1596, 0, 0
    elif $eyes == 1
        ps-t0 = ResourceTex28
        ps-t1 = ResourceTex28
        run = CustomShaderGlowEyes
    endif
    run = CommandListCleanupSharedResources
endif

[ResourceTex28]
filename = Textures/eye.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert_eq!(out.matches("ps-t[FilterTex28] = ref ResourceTex28").count(), 1, "{out}");
    assert!(!out.contains("ps-t0 = ResourceTex28"), "{out}");
    assert!(!out.contains("ps-t1 = ResourceTex28"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn pattern_b_keeps_slot_snapshot_restore_buffers_native_around_custom_shader() {
    let mut textures = HashMap::new();
    textures.insert(
        "c3b2fd1a".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![6],
                slot: Some(vec![0, 1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("043249d4d4f42a00:7s").unwrap()],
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

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[ResourcePST0Ref]
[ResourcePST1Ref]

[TextureOverrideComponent6]
hash = 691e4f5f
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $eyes == 0
        drawindexed = 1596, 0, 0
    elif $eyes == 1
        ResourcePST0Ref = ref ps-t0
        ResourcePST1Ref = ref ps-t1
        ps-t0 = ResourceTex28
        ps-t1 = ResourceTex28
        run = CustomShaderGlowEyes
        ps-t0 = ref ResourcePST0Ref
        ps-t1 = ref ResourcePST1Ref
    endif
    run = CommandListCleanupSharedResources
endif

[ResourceTex28]
filename = Textures/eye.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert_eq!(out.matches("ps-t[FilterTex28] = ref ResourceTex28").count(), 1, "{out}");
    assert!(!out.contains("ps-t[FilterTex28] = ref ResourcePST0Ref"), "{out}");
    assert!(!out.contains("ps-t[FilterTex28] = ref ResourcePST1Ref"), "{out}");
    assert!(out.contains("ps-t0 = ref ResourcePST0Ref"), "{out}");
    assert!(out.contains("ps-t1 = ref ResourcePST1Ref"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn pattern_b_skips_same_branch_collision_with_existing_null_or_other_filter_binding() {
    let mut textures = HashMap::new();
    textures.insert(
        "44f6cee1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![7]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0000200000000000:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![8]),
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
[FilterTexture30]
match_format = BC3_UNORM
match_dhash = fb78746151495a7a

[FilterTexture31]
match_format = BC7_UNORM_SRGB
match_dhash = 0000200000000000

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    ps-t8 = ResourceB1
    ps-t7 = ResourceB2
    ps-t[FilterTexture30] = null
    ps-t[FilterTexture31] = ref ResourceOther
    drawindexed = 100, 0, 0
endif

[ResourceB1]
filename = Textures/b1.dds

[ResourceB2]
filename = Textures/b2.dds

[ResourceOther]
filename = Textures/other.dds
";
    let mut doc = IniCstDocument::parse(ini);
    let _ = convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new());
    let out = doc.to_string();

    assert_eq!(out.matches("ps-t[FilterTexture30]").count(), 1, "{out}");
    assert_eq!(out.matches("ps-t[FilterTexture31]").count(), 1, "{out}");
    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
}

#[test]
fn deferred_slot_fix_defers_pattern_a_until_resolution_for_shift_and_keep() {
    use std::sync::Arc;
    use wuwa_mod_core::{
        domain::{context::ModContext, options::FixerOptions, pipeline::PipelineFixer},
        fixers::{
            dhash_convert::DHashConvertFixer,
            slot_fix::{AmbiguousLinePreview, AmbiguousSlotItem, OverlapPolicy, SlotFixSession},
            traits::FixerContext,
        },
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_deferred_slot_fix_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    write_test_dx10_dds(&tex_dir.join("b1.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("t31.dds"), 99);
    let ini_path = dir.join("mod.ini");

    let mut textures = HashMap::new();
    textures.insert(
        "44f6cee1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![7]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0000200000000000:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3, 5],
                slot: Some(vec![8]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "77bceda6".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0000400000000000:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };
    write_test_dx10_dds(&tex_dir.join("t32.dds"), 99);

    let make_ini = |slot_line: &str| {
        format!(
            "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t7
CheckTextureOverride = ps-t8

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    {slot_line}
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent5]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 50, 0, 0
endif

[ResourceTexture0b1]
filename = Textures/b1.dds

[ResourceTexture30]
filename = Textures/missing_t30.dds

[TextureOverrideTexture30]
hash = 5d109d68
match_priority = 0
if $object_detected
    this = ResourceTexture30
endif

[ResourceTexture31]
filename = Textures/t31.dds

[TextureOverrideTexture31]
hash = 44f6cee1
match_priority = 0
if $object_detected
    this = ResourceTexture31
endif

[ResourceTexture32]
filename = Textures/t32.dds

[TextureOverrideTexture32]
hash = 77bceda6
match_priority = 0
if $object_detected
    this = ResourceTexture32
endif
"
        )
    };

    // Phase 1: pending ambiguous item on C3 (ps-t7 / ps-t8) defers both TextureOverrideTexture30 and TextureOverrideTexture31
    // while still allowing unrelated TextureOverrideTexture32 to convert.
    let phase1_ini = make_ini("ps-t7 = ResourceTexture0b1");
    std::fs::write(&ini_path, &phase1_ini).unwrap();
    let session = Arc::new(SlotFixSession::new(
        "2026-01-01 00-00-00",
        OverlapPolicy::Ask,
        dir.clone(),
    ));
    session.push_ambiguous(AmbiguousSlotItem {
        item_id: "1ef94d15".to_string(),
        mod_folder_name: "sample".to_string(),
        rel_ini_path: "mod.ini".to_string(),
        abs_ini_path: ini_path.to_string_lossy().to_string(),
        section_name: "TextureOverrideComponent3".to_string(),
        rule_id: "hiyuki_slot_fix".to_string(),
        character: "Hiyuki".to_string(),
        rev: 1,
        affected_lines: vec![AmbiguousLinePreview {
            line_number: 11,
            raw_code: "ps-t7 = ResourceTexture0b1".to_string(),
            current_slot: "ps-t7".to_string(),
            if_shifted_slot: "ps-t8".to_string(),
            if_kept_orig_slot: "ps-t6".to_string(),
            epoch_targets: HashMap::from([(0, "ps-t8".to_string()), (1, "ps-t7".to_string())]),
        }],
        candidate_epochs: vec![0, 1],
        conflict_reason: None,
    });
    let mut mod_ctx = ModContext::with_options(
        &ini_path,
        phase1_ini,
        HashSet::new(),
        FixerOptions::new(true, false, false, true, 0),
    );
    mod_ctx.slot_session = session;
    let mut ctx = FixerContext::new(&mut mod_ctx, &cfg, "Hiyuki");
    assert!(DHashConvertFixer.run(&mut ctx).unwrap());
    let phase1_out = ctx.ini().to_string();
    assert!(phase1_out.contains("ps-t7 = ResourceTexture0b1"), "{phase1_out}");
    assert!(phase1_out.contains("[TextureOverrideTexture30]"), "{phase1_out}");
    assert!(phase1_out.contains("[TextureOverrideTexture31]"), "{phase1_out}");
    assert!(!phase1_out.contains("= null"), "{phase1_out}");
    assert!(!phase1_out.contains("= ref ResourceTexture31"), "{phase1_out}");
    assert!(phase1_out.contains("= ref ResourceTexture32"), "{phase1_out}");
    let report = InvariantVerifier::verify(ctx.ini());
    assert!(report.is_clean(), "{}", report.format_summary());

    // Phase 3 (shift): line was shifted to ps-t8, so Pattern B claims FilterTexture30 on C3
    // while Pattern A converts TextureOverrideTexture31 on C3 and FilterTexture30 = null on C5 only.
    let shifted_ini = phase1_out.replace("ps-t7 = ResourceTexture0b1", "ps-t8 = ResourceTexture0b1");
    let mut mod_ctx_shift = ModContext::with_options(
        &ini_path,
        shifted_ini,
        HashSet::new(),
        FixerOptions::new(true, false, false, true, 0),
    );
    let mut ctx_shift = FixerContext::new(&mut mod_ctx_shift, &cfg, "Hiyuki");
    assert!(DHashConvertFixer.run(&mut ctx_shift).unwrap());
    let shift_out = ctx_shift.ini().to_string();
    assert!(shift_out.contains("= ref ResourceTexture0b1"), "{shift_out}");
    assert!(shift_out.contains("= ref ResourceTexture31"), "{shift_out}");
    assert_eq!(shift_out.matches("= null").count(), 1, "{shift_out}");
    let shift_report = InvariantVerifier::verify(ctx_shift.ini());
    assert!(shift_report.is_clean(), "{}", shift_report.format_summary());
    assert!(!DHashConvertFixer.run(&mut ctx_shift).unwrap());

    // Phase 3 (keep): line stayed on ps-t7, so Pattern B claims FilterTexture31 on C3
    // while Pattern A converts TextureOverrideTexture30 = null on both C3 and C5.
    let mut mod_ctx_keep = ModContext::with_options(
        &ini_path,
        phase1_out,
        HashSet::new(),
        FixerOptions::new(true, false, false, true, 0),
    );
    let mut ctx_keep = FixerContext::new(&mut mod_ctx_keep, &cfg, "Hiyuki");
    assert!(DHashConvertFixer.run(&mut ctx_keep).unwrap());
    let keep_out = ctx_keep.ini().to_string();
    assert!(keep_out.contains("= ref ResourceTexture0b1"), "{keep_out}");
    assert!(!keep_out.contains("= ref ResourceTexture31"), "{keep_out}");
    assert_eq!(keep_out.matches("= null").count(), 2, "{keep_out}");
    let keep_report = InvariantVerifier::verify(ctx_keep.ini());
    assert!(keep_report.is_clean(), "{}", keep_report.format_summary());
    assert!(!DHashConvertFixer.run(&mut ctx_keep).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_file_null_fallback_does_not_wipe_preserved_conditional_direct_bindings() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_null_fallback_guard_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    write_test_dx10_dds(&tex_dir.join("D1.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("D2.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("N1.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("C0.dds"), 99);

    let mut textures = HashMap::new();
    for (h, id, slot, dh) in [
        ("11e01fe8", 3, 0, "6c53d6a51315f5c7:7u"),
        ("af2d362b", 3, 0, "6c65c9e69684a58d:7u"),
        ("0b71b442", 3, 3, "152747b686823422:7s"),
        ("1cf10f04", 3, 3, "13932b368e83b422:7s"),
        ("259b7976", 4, 0, "ae76b1cf565eda85:7u"),
        ("41894a0f", 4, 0, "eef6f159549fca85:7u"),
        ("320d17d8", 4, 3, "d5fc34e5d5b2a5a5:7s"),
        ("e856d57c", 4, 3, "d4f834ed6dad89bd:7s"),
        ("5e804060", 0, 1, "31a856ca3a9999f2:7s"),
    ] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![id],
                    slot: Some(vec![slot]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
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
CheckTextureOverride = ps-t3

[TextureOverrideComponent0]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 10, 0, 0
endif

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $form2 == 1
        ps-t3 = ref ResourceTextureD2
        ps-t0 = ref ResourceTextureN1
    else
        ps-t3 = ref ResourceTextureD1
        ps-t0 = ref ResourceTextureN1
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent4]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $form2 == 1
        ps-t3 = ref ResourceTextureD2
        ps-t0 = ref ResourceTextureN1
    else
        ps-t3 = ref ResourceTextureD1
        ps-t0 = ref ResourceTextureN1
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 50, 0, 0
endif

[ResourceTextureD1]
filename = Textures/D1.dds

[ResourceTextureD2]
filename = Textures/D2.dds

[ResourceTextureN1]
filename = Textures/N1.dds

[ResourceTextureC0]
filename = Textures/C0.dds

[TextureOverrideTextureC0]
hash = 5e804060
if $object_detected
    this = ResourceTextureC0
endif

[ResourceTexture5]
filename = Textures/missing_5.dds

[TextureOverrideTexture5]
hash = e856d57c
if $object_detected
    this = ResourceTexture5
endif

[ResourceTexture6]
filename = Textures/missing_6.dds

[TextureOverrideTexture6]
hash = 259b7976
if $object_detected
    this = ResourceTexture6
endif

[ResourceTexture15]
filename = Textures/missing_15.dds

[TextureOverrideTexture15]
hash = 1cf10f04
if $object_detected
    this = ResourceTexture15
endif

[ResourceTexture16]
filename = Textures/missing_16.dds

[TextureOverrideTexture16]
hash = af2d362b
if $object_detected
    this = ResourceTexture16
endif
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

    assert!(out.contains("= ref ResourceTextureC0"), "{out}");
    assert!(!out.contains("= null"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture5]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture6]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture15]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture16]"), "{out}");
    assert!(out.contains("ps-t3 = ref ResourceTextureD1"), "{out}");
    assert!(out.contains("ps-t3 = ref ResourceTextureD2"), "{out}");
    assert!(out.contains("ps-t0 = ref ResourceTextureN1"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn state_trigger_lifts_paired_rabbitfx_form_and_replaces_hash_trigger() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_state_trig_rfx_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    for name in ["Face.dds", "Face2.dds", "D5.dds", "D6.dds", "L5.dds", "N5.dds"] {
        write_test_dx10_dds(&tex_dir.join(name), 99);
    }

    let mut textures = HashMap::new();
    for (h, id, typ, slot, state, dh, lods) in [
        ("0e13b9ce", 2, "D", 1, Some("normal"), "33aaaaf0e0b2f080:7s", vec![]),
        ("d4c3878d", 2, "D", 1, Some("ult"), "338eaaf0e0b2f080:7s", vec![]),
        ("b416f91f", 5, "N", 0, Some("normal"), "5a3ac245d4d1c272:7u", vec![]),
        ("11d33f73", 5, "N", 0, Some("ult"), "3255c8e9d2d96a0a:7u", vec![]),
        ("66d1e065", 5, "L", 1, Some("normal"), "ce72a9abaa26b4f1:3u", vec![]),
        ("349e8273", 5, "L", 1, Some("ult"), "292d4b2baca6b5a1:3u", vec![]),
        ("22f7e214", 5, "D", 3, Some("normal"), "43c7ad9a2bae2f1e:7s", vec![]),
        (
            "4aa60446",
            5,
            "D",
            3,
            Some("ult"),
            "f313e9aa2eae2916:7s",
            vec!["7d99ed6f".to_string(), "97f99a61".to_string()],
        ),
    ] {
        let mut derive = HashMap::new();
        if !lods.is_empty() {
            derive.insert("LOD".to_string(), lods);
        }
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![id],
                    type_: typ.to_string(),
                    slot: Some(vec![slot]),
                    state: state.map(str::to_string),
                    ..Default::default()
                }),
                derive,
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $form2 = 0
global $form2Check = 0

[Present]
if $form2 != $form2Check
    $form2 = $form2Check
endif
$form2Check = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t3

[CommandListOverrideSharedResources]
ResourceBypassVB0 = ref vb0

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $form2 == 1
        Resource\\RabbitFX\\Diffuse = ref ResourceTextureFace2
    else
        Resource\\RabbitFX\\Diffuse = ref ResourceTextureFace
    endif
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $object_detected
        if $form2 == 1
            Resource\\RabbitFX\\Diffuse = ref ResourceTextureD6
            Resource\\RabbitFX\\Lightmap = ref ResourceTextureL5
            Resource\\RabbitFX\\Normalmap = ref ResourceTextureN5
        else
            Resource\\RabbitFX\\Diffuse = ref ResourceTextureD5
            Resource\\RabbitFX\\Lightmap = ref ResourceTextureL5
            Resource\\RabbitFX\\Normalmap = ref ResourceTextureN5
        endif
    endif
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if $form2 == 1
        drawindexed = 200, 0, 0
    else
        drawindexed = 150, 0, 0
    endif
    run = CommandListCleanupSharedResources
endif

[TextureOverrideForm2]
hash = 4aa60446
if $mod_enabled
    $form2Check = 1
endif

[TextureOverrideForm2_LOD]
hash = 7d99ed6f
if $mod_enabled
    $form2Check = 1
endif

[TextureOverrideForm2_LOD_1]
hash = 97f99a61
if $mod_enabled
    $form2Check = 1
endif

[ResourceTextureFace]
filename = Textures/Face.dds

[ResourceTextureFace2]
filename = Textures/Face2.dds

[ResourceTextureD5]
filename = Textures/D5.dds

[ResourceTextureD6]
filename = Textures/D6.dds

[ResourceTextureL5]
filename = Textures/L5.dds

[ResourceTextureN5]
filename = Textures/N5.dds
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

    assert!(!out.contains("[TextureOverrideForm2]"), "{out}");
    assert!(!out.contains("[TextureOverrideForm2_LOD]"), "{out}");
    assert!(!out.contains("[TextureOverrideForm2_LOD_1]"), "{out}");
    assert!(
        out.contains("if @ResourceTextureD6 != 0 && @ps-t3 == @ResourceTextureD6"),
        "{out}"
    );
    assert!(out.contains("$form2Check = 1"), "{out}");

    // C5 diffuse pair must be hoisted unconditionally before `if $form2 == 1` with no cross-state duplicates.
    let c5 = out.split("[TextureOverrideComponent5]").nth(1).unwrap();
    let if_pos = c5.find("if $form2 == 1").unwrap();
    assert!(c5.find("= ref ResourceTextureD5").unwrap() < if_pos, "{c5}");
    assert!(c5.find("= ref ResourceTextureD6").unwrap() < if_pos, "{c5}");
    assert_eq!(c5.matches("= ref ResourceTextureD5").count(), 1, "{c5}");
    assert_eq!(c5.matches("= ref ResourceTextureD6").count(), 1, "{c5}");
    assert!(c5.find("= ref ResourceTextureL5").unwrap() < if_pos, "{c5}");
    assert!(c5.find("= ref ResourceTextureN5").unwrap() < if_pos, "{c5}");

    // C2 face pair has Hamming distance 2 (< 6), so it must remain guarded by `if $form2 == 1`.
    let c2 = out
        .split("[TextureOverrideComponent2]")
        .nth(1)
        .unwrap()
        .split("[TextureOverrideComponent5]")
        .next()
        .unwrap();
    let c2_if = c2.find("if $form2 == 1").unwrap();
    assert!(c2.find("= ref ResourceTextureFace2").unwrap() > c2_if, "{c2}");
    assert!(
        c2.find("= ref ResourceTextureFace\n")
            .or_else(|| c2.find("= ref ResourceTextureFace\r\n"))
            .unwrap()
            > c2_if,
        "{c2}"
    );

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn state_trigger_disambiguates_cross_component_and_heals_swapped_lightmap_slot() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_state_trig_c3_swap_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    write_test_dx10_dds(&tex_dir.join("D1.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("D2.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("L2.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("N1.dds"), 98);
    write_test_dx10_dds(&tex_dir.join("D5.dds"), 99);
    write_test_dx10_dds(&tex_dir.join("D6.dds"), 99);

    let mut textures = HashMap::new();
    for (h, id, typ, slot, state, dh) in [
        ("af2d362b", 3, "N", 0, "normal", "6c65c9e69684a58d:7u"),
        ("11e01fe8", 3, "N", 0, "ult", "6c53d6a51315f5c7:7u"),
        ("e6652153", 3, "L", 1, "normal", "b39e149525324bb0:3u"),
        ("4124fa59", 3, "L", 1, "ult", "d0ce5d8d65354b30:3u"),
        ("88cf890d", 3, "M", 2, "normal", "3808129524204198:r8"),
        ("d835bd5b", 3, "M", 2, "ult", "380c089564204158:r8"),
        ("1cf10f04", 3, "D", 3, "normal", "13932b368e83b422:7s"),
        ("0b71b442", 3, "D", 3, "ult", "152747b686823422:7s"),
        ("22f7e214", 5, "D", 3, "normal", "43c7ad9a2bae2f1e:7s"),
        ("4aa60446", 5, "D", 3, "ult", "f313e9aa2eae2916:7s"),
    ] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![id],
                    type_: typ.to_string(),
                    slot: Some(vec![slot]),
                    state: Some(state.to_string()),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $form2 = 0
global $form2Check = 0

[Present]
if $form2 != $form2Check
    $form2 = $form2Check
endif
$form2Check = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t3

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $form2 == 1
        ps-t3 = ref ResourceTextureD2
        ps-t1 = ref ResourceTextureL2
        ps-t0 = ref ResourceTextureN1
        ps-t2 = ref ResourceTextureM1
    else
        ps-t3 = ref ResourceTextureD1
        ps-t2 = ref ResourceTextureL2
        ps-t0 = ref ResourceTextureN1
        ps-t1 = ref ResourceTextureM1
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent5]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    if $form2 == 1
        ps-t3 = ref ResourceTextureD6
    else
        ps-t3 = ref ResourceTextureD5
    endif
    run = CommandListTriggerResourceOverrides
    drawindexed = 50, 0, 0
endif

[TextureOverrideForm2]
hash = 4aa60446
if $mod_enabled
    $form2Check = 1
endif

[TextureOverrideTexture15]
hash = 1cf10f04
if $object_detected
    this = ResourceMissing15
endif

[TextureOverrideTexture16]
hash = af2d362b
if $object_detected
    this = ResourceMissing16
endif

[ResourceTextureD1]
filename = Textures/D1.dds

[ResourceTextureD2]
filename = Textures/D2.dds

[ResourceTextureL2]
filename = Textures/L2.dds

[ResourceTextureN1]
filename = Textures/N1.dds

[ResourceTextureM1]
filename = Textures/missing_M1.jpg

[ResourceTextureD5]
filename = Textures/D5.dds

[ResourceTextureD6]
filename = Textures/D6.dds

[ResourceMissing15]
filename = Textures/missing_15.dds

[ResourceMissing16]
filename = Textures/missing_16.dds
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

    assert!(!out.contains("[TextureOverrideForm2]"), "{out}");
    assert!(!out.contains("= null"), "{out}");
    assert!(
        out.contains("if @ResourceTextureD6 != 0 && @ps-t3 == @ResourceTextureD6"),
        "{out}"
    );

    let c3 = out
        .split("[TextureOverrideComponent3]")
        .nth(1)
        .unwrap()
        .split("[TextureOverrideComponent5]")
        .next()
        .unwrap();
    let c3_if = c3.find("if $form2 == 1").unwrap();
    assert!(c3.find("= ref ResourceTextureD1").unwrap() < c3_if, "{c3}");
    assert!(c3.find("= ref ResourceTextureD2").unwrap() < c3_if, "{c3}");
    assert!(c3.find("= ref ResourceTextureN1").unwrap() < c3_if, "{c3}");
    // Because `else` keeps raw missing `ps-t1 = ref ResourceTextureM1`, `L2` must NOT be remapped
    // onto `ps-t1` or hoisted above `if $form2 == 1` where `ps-t1 = ref ResourceTextureM1` would clobber it.
    assert!(c3.find("ps-t2 = ref ResourceTextureL2").unwrap() > c3_if, "{c3}");
    assert!(c3.contains("ps-t2 = ref ResourceTextureM1"), "{c3}");
    assert!(c3.contains("ps-t1 = ref ResourceTextureM1"), "{c3}");
    assert!(c3.find("= ref ResourceTextureL2").unwrap() > c3_if, "{c3}");
    assert!(out.contains("match_dhash = d0ce5d8d65354b30"), "{out}");
    assert!(!out.contains("match_dhash = b39e149525324bb0"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    // When `else` does NOT contain a conflicting raw `ps-t1 = ...` binding, `L2` cleanly heals
    // from `ps-t2` to slot 1 and hoists unconditionally above `if $form2 == 1`.
    let clean_swap_ini = ini
        .replace("        ps-t2 = ref ResourceTextureM1\n", "")
        .replace("        ps-t1 = ref ResourceTextureM1\n", "");
    let mut clean_doc = IniCstDocument::parse(&clean_swap_ini);
    assert!(convert_document_with_dir(
        &mut clean_doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let clean_out = clean_doc.to_string();
    let clean_c3 = clean_out
        .split("[TextureOverrideComponent3]")
        .nth(1)
        .unwrap()
        .split("[TextureOverrideComponent5]")
        .next()
        .unwrap();
    assert!(!clean_c3.contains("if $form2 == 1"), "{clean_c3}");
    assert!(clean_c3.contains("= ref ResourceTextureL2"), "{clean_c3}");
    assert!(!clean_c3.contains("ps-t2 = ref ResourceTextureL2"), "{clean_c3}");
    assert!(clean_out.contains("match_dhash = b39e149525324bb0"), "{clean_out}");
    assert!(InvariantVerifier::verify(&clean_doc).is_clean());
    assert!(!convert_document_with_dir(
        &mut clean_doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn state_trigger_upgrades_already_converted_mod_and_preserves_multi_hash_triggers() {
    let mut textures = HashMap::new();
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
    textures.insert(
        "0b71b442".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            derive: HashMap::from([("LOD".to_string(), vec!["136e8f0e".to_string()])]),
            dh: vec![DHashEntry::parse("152747b686823422:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $ult = 0
global $ultcheck = 0
global $field = 0
global $fieldCheck = 0

[Present]
if $ult != $ultcheck
    $ult = $ultcheck
endif
$ultcheck = 0
if $field != $fieldCheck
    $field = $fieldCheck
endif
$fieldCheck = 0

[TextureOverrideUltForm]
hash = 0b71b442
$ultcheck = 1

[TextureOverrideUltForm_LOD]
hash = 136e8f0e
$ultcheck = 1

[TextureOverrideJellyA]
hash = c5e0b25f
$fieldCheck = 1

[TextureOverrideJellyB]
hash = c170b658
$fieldCheck = 1

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    if $ult == 0
        ps-t[Filter_C3_D_152747b6] = ref ResourceTexNorm
        ps-t[Filter_C3_D_13932b36] = ref ResourceTexNorm
    else
        ps-t[Filter_C3_D_152747b6] = ref ResourceTexUlt
        ps-t[Filter_C3_D_13932b36] = ref ResourceTexUlt
    endif
    drawindexed = 100, 0, 0
endif

[Filter_C3_D_13932b36]
match_format = BC7_UNORM_SRGB
match_dhash = 13932b368e83b422

[Filter_C3_D_152747b6]
match_format = BC7_UNORM_SRGB
match_dhash = 152747b686823422

[ResourceTexNorm]
filename = Textures/norm.dds

[ResourceTexUlt]
filename = Textures/ult.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(!out.contains("[TextureOverrideUltForm]"), "{out}");
    assert!(!out.contains("[TextureOverrideUltForm_LOD]"), "{out}");
    assert!(
        out.contains("if @ResourceTexUlt != 0 && @ps-t3 == @ResourceTexUlt"),
        "{out}"
    );
    assert_eq!(out.matches("= ref ResourceTexNorm").count(), 1, "{out}");
    assert_eq!(out.matches("= ref ResourceTexUlt").count(), 1, "{out}");
    assert!(out.contains("[TextureOverrideJellyA]"), "{out}");
    assert!(out.contains("[TextureOverrideJellyB]"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn countdown_state_latch_prefers_pattern_a_owners_and_recovers_sibling_slots() {
    let dir = std::env::temp_dir().join("wmf_test_countdown_state_latch");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("B.dds", 99),
        ("N.dds", 98),
        ("P.dds", 77),
        ("P_A.dds", 77),
        ("S.dds", 61),
        ("EF.dds", 77),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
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
                id: vec![3, 5],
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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $check_val = 1
global $key_38 = 0

[Present]
post $check_val = $check_val - 1

[TextureOverrideComponent3]
hash = 46159a16
$object_detected = 1
if $mod_enabled
    handling = skip
    if $check_val < 0
        ps-t3 = ResourceB
        if $key_38 == 0
            ps-t1 = ResourceP
        endif
        if $key_38 == 1
            ps-t1 = ResourceP_A
        endif
        ps-t0 = ResourceN
        ps-t2 = ResourceS
    else
        ps-t9 = ResourceB
        ps-t8 = ResourceN
        ps-t13 = ResourceS
        ps-t12 = ResourceP
    endif
    drawindexed = 100, 0, 0
endif

[TextureOverrideTextureS]
hash = 63e009b9
if $object_detected
    this = ResourceS
endif

[TextureOverrideTextureEF]
hash = 7a96109f
$check_val = 2
if $object_detected
    this = ResourceEF
endif

[ResourceEF2]

[TextureOverrideTextureEF2]
hash = b77330ff
if $object_detected
    $check_val = 3
    this = ResourceEF2
endif

[ResourceB]
filename = Textures/B.dds
[ResourceN]
filename = Textures/N.dds
[ResourceP]
filename = Textures/P.dds
[ResourceP_A]
filename = Textures/P_A.dds
[ResourceS]
filename = Textures/S.dds
[ResourceEF]
filename = Textures/EF.dds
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

    assert!(!out.contains("[TextureOverrideTextureS]"), "{out}");
    assert!(!out.contains("[TextureOverrideTextureEF]"), "{out}");
    assert!(out.contains("[TextureOverrideTextureEF2]"), "{out}");
    assert!(
        out.contains("if @ResourceEF != 0 && (@ps-t1 == @ResourceEF || @ps-t6 == @ResourceEF)"),
        "{out}"
    );
    assert!(out.contains("$check_val = 2"), "{out}");

    // Stale enhanced-E raw slot bindings are recovered onto sibling slots; ResourceS stays R8 (not 0c9de429).
    assert!(!out.contains("ps-t12 = ResourceP"), "{out}");
    assert!(!out.contains("ps-t13 = ResourceS"), "{out}");
    assert!(!out.contains("ps-t[Filter_C3_L_2237378c] = ref ResourceS"), "{out}");
    assert!(!out.contains("ps-t[Filter_C3_L_2235378c] = ref ResourceS"), "{out}");
    assert_eq!(out.matches("= ref ResourceS").count(), 1, "{out}");
    assert_eq!(out.matches("= ref ResourceB").count(), 1, "{out}");
    assert_eq!(out.matches("= ref ResourceN").count(), 1, "{out}");

    // Both colliding lightmap filters carry symmetric 0.95 confidence.
    assert_eq!(out.matches("match_confidence = 0.95").count(), 2, "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn countdown_latch_tolerates_undeclared_echo_and_preserves_unconditional_pattern_a_owner() {
    let dir = std::env::temp_dir().join("wmf_test_countdown_undeclared_echo");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("B.dds", 99),
        ("N.dds", 98),
        ("P.dds", 77),
        ("S.dds", 61),
        ("EF.dds", 77),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    for (h, id, typ, slots, state, dh, derive) in [
        (
            "63e009b9",
            vec![3],
            "M",
            vec![0, 2, 5],
            None,
            "221521d421a83a0c:r8",
            HashMap::new(),
        ),
        (
            "164df2d5",
            vec![3],
            "N",
            vec![0, 3, 8],
            None,
            "8e959ad5456bdaae:7u",
            HashMap::new(),
        ),
        (
            "bf997bb0",
            vec![3],
            "L",
            vec![1],
            Some("normal"),
            "2235378c2bac7532:3u",
            HashMap::from([("Charged".to_string(), vec!["0c9de429".to_string()])]),
        ),
        (
            "7a96109f",
            vec![3, 5],
            "",
            vec![1, 6],
            Some("charged"),
            "75cbaa87575515cc:3u",
            HashMap::new(),
        ),
        (
            "0c9de429",
            vec![3],
            "L",
            vec![2, 7],
            Some("charged"),
            "2237378c2bbc7434:3u",
            HashMap::new(),
        ),
        (
            "239cabd0",
            vec![3],
            "D",
            vec![3, 4, 9],
            None,
            "9ad19ad232aaaab4:7s",
            HashMap::new(),
        ),
    ] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id,
                    type_: typ.to_string(),
                    slot: Some(slots),
                    state: state.map(str::to_string),
                    ..Default::default()
                }),
                derive,
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    // Mirrors VF3.6: no `[ResourceEF2]` header at all, and `; ps-t13 = ResourceS` / `; ps-t12 = ResourceP`
    // are commented out in `else`. `$check_val` must still migrate to a pointer probe and `FilterS` must
    // stay active unconditionally via Pattern A instead of being trapped inside `if $check_val < 0`.
    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $check_val = 1

[Present]
post $check_val = $check_val - 1

[TextureOverrideComponent3]
hash = 46159a16
$object_detected = 1
if $mod_enabled
    handling = skip
    if $check_val < 0
        ps-t3 = ResourceB
        ps-t1 = ResourceP
        ps-t0 = ResourceN
        ps-t2 = ResourceS
    else
        ps-t9 = ResourceB
        ps-t8 = ResourceN
        ; ps-t13 = ResourceS
        ; ps-t12 = ResourceP
    endif
    drawindexed = 100, 0, 0
endif

[TextureOverrideTextureS]
hash = 63e009b9
if $object_detected
    this = ResourceS
endif

[TextureOverrideTextureEF]
hash = 7a96109f
$check_val = 2
if $object_detected
    this = ResourceEF
endif

[TextureOverrideTextureEF2]
hash = b77330ff
if $object_detected
    $check_val = 3
    this = ResourceEF2
endif

[ResourceB]
filename = Textures/B.dds
[ResourceN]
filename = Textures/N.dds
[ResourceP]
filename = Textures/P.dds
[ResourceS]
filename = Textures/S.dds
[ResourceEF]
filename = Textures/EF.dds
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

    assert!(!out.contains("[TextureOverrideTextureEF]"), "{out}");
    assert!(out.contains("[TextureOverrideTextureEF2]"), "{out}");
    assert!(
        out.contains("if @ResourceEF != 0 && (@ps-t1 == @ResourceEF || @ps-t6 == @ResourceEF)"),
        "{out}"
    );
    // `FilterS` must sit outside `if $check_val < 0 ... endif` so enhanced E keeps `ResourceS`.
    let if_pos = out.find("if $check_val < 0").expect(&out);
    let endif_rel = out[if_pos..].find("endif").expect(&out);
    let endif_pos = if_pos + endif_rel;
    let filter_s_pos = out.find("ps-t[FilterS] = ref ResourceS").expect(&out);
    assert!(
        filter_s_pos < if_pos || filter_s_pos > endif_pos,
        "FilterS trapped inside conditional branch:\n{out}"
    );
    assert_eq!(out.matches("= ref ResourceS").count(), 1, "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn direct_post_reset_flag_trigger_migrates_to_dhash_pointer_probe() {
    let dir = std::env::temp_dir().join(format!("wmf_direct_post_reset_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/n_ult.dds"), 98);
    write_test_dx10_dds(&dir.join("Textures/n_norm.dds"), 98);
    write_test_dx10_dds(&dir.join("Textures/ef_ult.dds"), 98);

    let mut textures = HashMap::new();
    textures.insert(
        "11e01fe8".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            replace: vec!["750c7901".to_string()],
            derive: HashMap::from([("LOD".to_string(), vec!["5012612e".to_string(), "ccbf81cf".to_string()])]),
            dh: vec![DHashEntry::parse("6c53d6a51315f5c7:7u").unwrap()],
        },
    );
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                state: Some("normal".to_string()),
                ..Default::default()
            }),
            replace: vec!["bf052424".to_string()],
            derive: HashMap::new(),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
        },
    );
    textures.insert(
        "44f6cee1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![7]),
                ..Default::default()
            }),
            replace: vec!["97f11e2e".to_string()],
            derive: HashMap::new(),
            dh: vec![DHashEntry::parse("0000200000000000:7s").unwrap()],
        },
    );
    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["91cff509".to_string()],
            new: "91cff509".to_string(),
        }],
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 0
global $active = 0
global $body = 0

[Present]
post $body = 0
post $active = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t7

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
$active = 1
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $body == 1
        ps-t7 = ResourceTexture7
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceTexture4]
filename = Textures/n_ult.dds

[TextureOverrideTexture4]
$body = 1
hash = 11e01fe8
match_priority = 0
if $object_detected
    this = ResourceTexture4
endif

[ResourceTexture8]
filename = Textures/n_norm.dds

[TextureOverrideTexture8]
hash = af2d362b
match_priority = 0
if $object_detected
    this = ResourceTexture8
endif

[ResourceTexture7]
filename = Textures/ef_ult.dds

[TextureOverrideTexture7]
hash = 44f6cee1
match_priority = 0
if $object_detected
    this = ResourceTexture7
endif

[TextureOverrideTexture4_LOD]
hash = 5012612e
match_priority = 0
$body = 1
if $object_detected
    this = ResourceTexture4
endif

[TextureOverrideTexture4_LOD_0]
hash = ccbf81cf
match_priority = 0
$body = 1
if $object_detected
    this = ResourceTexture4
endif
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

    assert!(!out.contains("[TextureOverrideTexture4]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture4_LOD]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture4_LOD_0]"), "{out}");
    assert!(
        !out.contains("if @ResourceTexture8"),
        "unrelated active flag must not probe: {out}"
    );
    let probe_pos = out
        .find("if @ResourceTexture4 != 0 && @ps-t0 == @ResourceTexture4")
        .expect(&out);
    let body_if_pos = out.find("if $body == 1").expect(&out);
    assert!(
        probe_pos < body_if_pos,
        "probe must set $body before Component3 checks it:\n{out}"
    );
    assert!(out[probe_pos..body_if_pos].contains("$body = 1"), "{out}");
    assert!(out.contains("ps-t[FilterTexture7] = ref ResourceTexture7"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn pattern_b_skips_slot_already_nulled_on_dominating_path() {
    let dir = std::env::temp_dir().join(format!("wmf_prior_null_slot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/other_3.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "bcd329eb".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![7]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("a763a9e9661baf27:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $swapvar_toggle_29 = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t7

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 4705b82b
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    ps-t7 = null
    if $swapvar_toggle_29 == 0
        ps-t7 = ref Resource_Texture_other_3
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[Resource_Texture_other_3]
filename = Textures/other_3.dds
";
    let mut doc = IniCstDocument::parse(ini);
    convert_document_with_dir(&mut doc, &cfg, &HashMap::new(), &HashSet::new(), Some(&dir));
    let out = doc.to_string();

    assert!(out.contains("ps-t7 = ref Resource_Texture_other_3"), "{out}");
    assert!(!out.contains("ps-t[Filter"), "{out}");
    assert!(!out.contains("[Filter_Texture_other_3]"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_skips_conditional_srgb_resource_bound_to_linear_unorm_slot() {
    let dir = std::env::temp_dir().join(format!("wmf_cond_srgb_mismatch_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/other_3.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "0d9d3a97".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![7]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("18d88b8739264796:3u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $swapvar_toggle_23 = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t7

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 9bb8b247
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $swapvar_toggle_23 == 0
        ps-t7 = ref Resource_Texture_other_3
        ps-t8 = ref Resource_Texture_other_3
    else
        ps-t8 = null
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[Resource_Texture_other_3]
filename = Textures/other_3.dds
";
    let mut doc = IniCstDocument::parse(ini);
    convert_document_with_dir(&mut doc, &cfg, &HashMap::new(), &HashSet::new(), Some(&dir));
    let out = doc.to_string();

    assert!(out.contains("ps-t7 = ref Resource_Texture_other_3"), "{out}");
    assert!(!out.contains("ps-t[Filter"), "{out}");
    assert!(!out.contains("[Filter_Texture_other_3]"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pattern_b_unwraps_shared_helper_vs_draw_type_guard_with_nested_toggle() {
    let dir = std::env::temp_dir().join(format!("wmf_shared_helper_vs_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/normal.dds"), 98);
    write_test_dx10_dds(&dir.join("Textures/other_2.dds"), 99);
    std::fs::write(dir.join("Textures/other_1.jpg"), b"fakejpg").unwrap();
    write_test_dx10_dds(&dir.join("Textures/main.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/main_flower.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/other_3.dds"), 99);

    let mut textures = HashMap::new();
    for (h, id, typ, slot, dh) in [
        ("c3n00001", 3, "N", 0, "1111111111111111:7u"),
        ("c3l00001", 3, "L", 1, "2222222222222222:3u"),
        ("c3m00001", 3, "M", 2, "3333333333333333:r8"),
        ("c3d00001", 3, "D", 3, "4444444444444444:7s"),
        ("c3o00001", 3, "", 7, "5555555555555555:7s"),
        ("c7n00001", 7, "N", 0, "6666666666666666:7u"),
        ("c7l00001", 7, "L", 1, "7777777777777777:3u"),
        ("c7m00001", 7, "M", 2, "8888888888888888:r8"),
        ("c7d00001", 7, "D", 3, "9999999999999999:7s"),
    ] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![id],
                    type_: typ.to_string(),
                    slot: Some(vec![slot]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $swapvar_toggle_29 = 0

[ShaderOverrideVS]
hash = 7063a29e3f10134e
filter_index = 114514.1

[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[CommandListSetTexture]
if vs == 114514.1 && draw_type == 2
    ps-t0 = ref Resource_Texture_normal
    ps-t1 = ref Resource_Texture_other_2
    ps-t2 = ref Resource_Texture_other_1
    if $swapvar_toggle_29 == 0
        ps-t3 = ref Resource_Texture_main_flower
    else
        ps-t3 = ref Resource_Texture_main
    endif
endif

[TextureOverrideComponent3]
hash = 4705b82b
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListSetTexture
    ps-t7 = null
    if $swapvar_toggle_29 == 0
        ps-t7 = ref Resource_Texture_other_3
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent7]
hash = 4705b82b
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListSetTexture
    drawindexed = 50, 100, 0
    run = CommandListCleanupSharedResources
endif

[Resource_Texture_normal]
filename = Textures/normal.dds
[Resource_Texture_other_2]
filename = Textures/other_2.dds
[Resource_Texture_other_1]
filename = Textures/other_1.jpg
[Resource_Texture_main]
filename = Textures/main.dds
[Resource_Texture_main_flower]
filename = Textures/main_flower.dds
[Resource_Texture_other_3]
filename = Textures/other_3.dds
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

    let helper_pos = out.find("[CommandListSetTexture]").unwrap();
    let comp3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let helper_body = &out[helper_pos..comp3_pos];

    // Outer stale VS guard is unwrapped while inner user toggle is preserved.
    assert!(!helper_body.contains("vs == 114514.1"), "{helper_body}");
    assert!(helper_body.contains("if $swapvar_toggle_29 == 0"), "{helper_body}");
    assert!(helper_body.contains("else"), "{helper_body}");
    assert!(helper_body.contains("endif"), "{helper_body}");

    // Both C3 and C7 dHashes are emitted for all 4 slots (N/L/M/D).
    for dh in [
        "1111111111111111",
        "2222222222222222",
        "3333333333333333",
        "4444444444444444",
        "6666666666666666",
        "7777777777777777",
        "8888888888888888",
        "9999999999999999",
    ] {
        assert!(out.contains(dh), "missing dHash {dh} in:\n{out}");
    }
    assert_eq!(
        helper_body.matches("= ref Resource_Texture_normal").count(),
        2,
        "{helper_body}"
    );
    assert_eq!(
        helper_body.matches("= ref Resource_Texture_other_2").count(),
        2,
        "{helper_body}"
    );
    assert_eq!(
        helper_body.matches("= ref Resource_Texture_other_1").count(),
        2,
        "{helper_body}"
    );
    assert_eq!(
        helper_body.matches("= ref Resource_Texture_main_flower").count(),
        2,
        "{helper_body}"
    );
    assert_eq!(
        helper_body.matches("= ref Resource_Texture_main\n").count(),
        2,
        "{helper_body}"
    );

    // Component3 `ps-t7` remains native because `ps-t7 = null` dominates it.
    assert!(out.contains("ps-t7 = ref Resource_Texture_other_3"), "{out}");
    assert!(!out.contains("5555555555555555"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

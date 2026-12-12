use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, Replacement, TextureMeta, TextureNode},
    domain::cst::IniCstDocument,
    fixers::dhash_convert::{convert_document, convert_document_with_dir},
};

use super::{make_test_config_and_shared, write_test_dx10_dds};

#[test]
fn test_pattern_a_control_flow_and_idempotence() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[TextureOverrideMarkBoneDataCB]
hash = 229d2f22
match_priority = 0
filter_index = 3381.7777

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
if $mod_enabled
    if ResourceMergedSkeleton !== null
        handling = skip
        run = CommandListTriggerResourceOverrides
        run = CommandListOverrideSharedResources
        if $show_c3
            drawindexed = 115707, 75486, 0
        endif
        run = CommandListCleanupSharedResources
    endif
endif

[TextureOverrideNormal]
hash = bf052424
match_priority = 0
if $object_detected
    if $variant == 0
        this = ResourceNormA
    else
        this = ResourceNormB
    endif
endif

[ResourceNormA]
filename = Textures/NormA.dds

[ResourceNormB]
filename = Textures/NormB.dds
";
    let mut doc = IniCstDocument::parse(ini);
    let modified = convert_document(&mut doc, &cfg, &shared, &HashSet::new());
    assert!(modified);

    let out = doc.to_string();
    assert!(!out.contains("[TextureOverrideNormal]"));
    // Multi-resource target `(BC7_UNORM, 6c65c9e69684a58d)` uses hybrid semantic naming.
    assert!(out.contains("[Filter_C3_N_6c65c9e6]\nmatch_format = BC7_UNORM\nmatch_dhash = 6c65c9e69684a58d"));
    assert!(out.contains("        run = CommandListOverrideSharedResources\n        if $variant == 0\n            ps-t[Filter_C3_N_6c65c9e6] = ref ResourceNormA\n        else\n            ps-t[Filter_C3_N_6c65c9e6] = ref ResourceNormB\n        endif\n        if $show_c3"));
    assert!(out.contains("run = SnapshotInitialTextures"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));
    assert!(out.contains("CheckTextureOverride = vs-cb4"));
    assert!(!out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    assert!(out.contains("run = RestoreInitialTextures"));

    let modified2 = convert_document(&mut doc, &cfg, &shared, &HashSet::new());
    assert!(!modified2, "second pass must not mutate converted document");
    assert_eq!(doc.to_string(), out);
}

#[test]
fn test_pattern_a_side_effect_protection_and_state_variants() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent3]
hash = 91cff509
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 200, 100, 0
run = CommandListCleanupSharedResources

[TextureOverrideLightBody]
hash = fc6b51c6
match_priority = 0
$body = 1
if $object_detected
    this = ResourceC0Light
endif

[TextureOverrideDiffuseC3]
hash = 1cf10f04
match_priority = 0
if $object_detected
    this = ResourceC3Diff
endif

[ResourceC0Light]
filename = Textures/C0L.dds

[ResourceC3Diff]
filename = Textures/C3D.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("[TextureOverrideLightBody]"));
    assert!(out.contains("$body = 1"));
    assert!(!out.contains("this = ResourceC0Light"));
    assert!(out.contains("ps-t[FilterC0Light] = ref ResourceC0Light"));
    assert!(out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    assert!(!out.contains("CheckTextureOverride = ps-t3"));

    assert!(out.contains("ps-t[FilterC3Diff] = ref ResourceC3Diff"));
    assert!(out.contains("ps-t[FilterC3Diff_2] = ref ResourceC3Diff"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn test_pattern_a_multi_dh_and_claimed_state_guard() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[TextureOverrideComponent0]
hash = 91cff509
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0

[TextureOverrideComponent3]
hash = 91cff509
run = CommandListOverrideSharedResources
drawindexed = 200, 100, 0

[TextureOverrideDiff0]
hash = 5e804060
this = ResourceMultiDh

[TextureOverrideDiff3Base]
hash = 1cf10f04
this = ResourceBaseC3

[TextureOverrideDiff3Charged]
hash = c0ffee01
this = ResourceChargedC3
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterMultiDh] = ref ResourceMultiDh"));
    assert!(out.contains("ps-t[FilterMultiDh_2] = ref ResourceMultiDh"));
    assert!(out.contains("ps-t[FilterBaseC3] = ref ResourceBaseC3"));
    assert!(out.contains("ps-t[FilterChargedC3] = ref ResourceChargedC3"));
    assert!(!out.contains("ps-t[FilterChargedC3] = ref ResourceBaseC3"));
    assert!(out.contains("run = SnapshotInitialTextures"));
    assert!(out.contains("run = RestoreInitialTextures"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn test_split_hash_sections_nested_endif_and_indent_normalization() {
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
            derive: HashMap::from([("LOD".to_string(), vec!["ef5289ff".to_string()])]),
            dh: vec![DHashEntry::parse("d5fc34e5d5b2a5a5:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "e856d57c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("d4f834ed6dad89bd:7s").unwrap()],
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

[TextureOverrideComponent4]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTexture43]
hash = e856d57c
if $siwa != 5
if $object_detected
if $siwa == 0 || $siwa == 4
if $color1 == 0
    this = ResourceTexture43
elif $color1 == 2
    this = ResourceTexture43_H
endif
endif
if $siwa == 1
    this = ResourceTexture43B
endif
endif
endif

[TextureOverrideTexture39]
hash = 320d17d8
if $siwa != 5
if $siwa == 0 || $siwa == 2
if $color2 == 0
if $object_detected
    this = ResourceTexture39
endif
endif
endif
endif

[TextureOverrideTexture39_LOD]
hash = ef5289ff
if $siwa != 5
if $siwa == 0 || $siwa == 2
if $color2 == 0
if $object_detected
    this = ResourceTexture39
endif
endif
endif
endif

[TextureOverrideTexture39A]
hash = 320d17d8
if $siwa != 5
if $siwa == 0 || $siwa == 2
if $color2 == 1
if $object_detected
    this = ResourceTexture39A
endif
endif
endif
endif

[TextureOverrideTexture39AA]
hash = 320d17d8
if $siwa != 5
if $siwa == 1 || $siwa == 3
if $color2 == 0
if $object_detected
    this = ResourceTexture39AA
endif
endif
endif
endif

[ResourceTexture43]
filename = Textures/43.dds

[ResourceTexture39]
filename = Textures/39.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert_eq!(
        out.matches("ps-t[Filter_C4_D_d5fc34e5] = ref ResourceTexture39\n")
            .count(),
        1
    );
    assert!(out.contains("ps-t[Filter_C4_D_d5fc34e5] = ref ResourceTexture39A"));
    assert!(out.contains("ps-t[Filter_C4_D_d5fc34e5] = ref ResourceTexture39AA"));
    assert!(!out.contains("[TextureOverrideTexture39A]"));
    assert!(!out.contains("[TextureOverrideTexture39AA]"));
    assert!(!out.contains("[TextureOverrideTexture39_LOD]"));

    assert!(out.contains(
        "\
    if $siwa != 5
        if $siwa == 0 || $siwa == 4
            if $color1 == 0
                ps-t[Filter_C4_D_d4f834ed] = ref ResourceTexture43
            elif $color1 == 2
                ps-t[Filter_C4_D_d4f834ed] = ref ResourceTexture43_H
            endif
        endif
        if $siwa == 1
            ps-t[Filter_C4_D_d4f834ed] = ref ResourceTexture43B
        endif
    endif"
    ));

    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn explicit_no_dhash_stays_legacy_while_normal_high_slot_converts() {
    let mut cfg = CharacterConfig::default();
    cfg.textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry {
                dhash: "13932b368e83b422".to_string(),
                format: "7s".to_string(),
                confidence_bps: None,
            }],
            ..Default::default()
        },
    );
    cfg.textures.insert(
        "aa112233".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "N".to_string(),
                slot: Some(vec![11]),
                ..Default::default()
            }),
            dh: vec![DHashEntry {
                dhash: "0011223344556677".to_string(),
                format: "7u".to_string(),
                confidence_bps: None,
            }],
            ..Default::default()
        },
    );
    let mut binds = HashMap::new();
    binds.insert(3, vec![8]);
    binds.insert(4, vec![11]);
    cfg.textures.insert(
        "2f9c1d22".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: String::new(),
                slot: Some(vec![10]),
                no_dhash: true,
                legacy_slots: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry {
                dhash: "404040d604000000".to_string(),
                format: "7s".to_string(),
                confidence_bps: None,
            }],
            ..Default::default()
        },
    );
    cfg.textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: Vec::new(),
                type_: String::new(),
                slot: None,
                binds: Some(binds),
                mc: None,
                no_dhash: true,
                legacy_slots: Some(vec![8]),
            }),
            dh: vec![DHashEntry {
                dhash: "fb78746151495a7a".to_string(),
                format: "3u".to_string(),
                confidence_bps: None,
            }],
            ..Default::default()
        },
    );

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t3
CheckTextureOverride = ps-t8
CheckTextureOverride = ps-t10
CheckTextureOverride = ps-t11

[TextureOverrideComponent4]
hash = c1234567
match_priority = 0

[TextureOverrideTextureDiff4]
hash = 1cf10f04
match_priority = 0
if $object_detected
    this = ResourceDiff4
endif

[TextureOverrideNormalHighSlot]
hash = aa112233
match_priority = 0
if $object_detected
    this = ResourceNormalHighSlot
endif

[TextureOverrideTexture42A]
hash = 2f9c1d22
match_priority = 0
if $texiao == 1
if $object_detected
    this = ResourceTexture42A
endif
endif

[TextureOverrideTexture12A]
hash = 5d109d68
match_priority = 0
if $texiao == 1
if $object_detected
    this = ResourceTexture12A
endif
endif

[ResourceDiff4]
filename = Textures/diff4.dds

[ResourceNormalHighSlot]
filename = Textures/high11.dds

[ResourceTexture42A]
filename = Textures/42A.dds

[ResourceTexture12A]
filename = Textures/12A.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterDiff4] = ref ResourceDiff4"));
    assert!(out.contains("ps-t[FilterNormalHighSlot] = ref ResourceNormalHighSlot"));
    assert!(!out.contains("CheckTextureOverride = ps-t3"));
    assert!(!out.contains("CheckTextureOverride = ps-t11"));

    assert!(!out.contains("ps-t[FilterTexture42A]"));
    assert!(!out.contains("ps-t[FilterTexture12A]"));
    assert!(out.contains("[TextureOverrideTexture42A]"));
    assert!(out.contains("[TextureOverrideTexture12A]"));

    assert!(out.contains("CheckTextureOverride = ps-t0"));
    assert!(out.contains("CheckTextureOverride = ps-t8"));
    assert!(!out.contains("CheckTextureOverride = ps-t10"));
}

#[test]
fn empty_unbacked_resource_section_skips_filter_conversion_in_mod_dir() {
    let dir = std::env::temp_dir().join("wmf_empty_res_modular");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("valid.dds"), b"DDS ").unwrap();

    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[TextureOverrideComponent3]
hash = c3333333
match_priority = 0

[TextureOverrideTextureEmpty]
hash = af2d362b
match_priority = 0
if $object_detected
    this = ResourceEmptyStub
endif

[TextureOverrideTextureValid]
hash = 1cf10f04
match_priority = 0
if $object_detected
    this = ResourceValidFile
endif

[ResourceEmptyStub]

[ResourceValidFile]
filename = valid.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();
    assert!(!out.contains("ps-t[FilterEmptyStub]"));
    assert!(out.contains("[TextureOverrideTextureEmpty]"));
    assert!(out.contains("ps-t[FilterValidFile] = ref ResourceValidFile"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_lod_overrides_referencing_converted_resources_are_pruned() {
    let mut cfg = CharacterConfig::default();
    cfg.textures.insert(
        "e6652153".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            replace: vec!["4b9655be".to_string()],
            dh: vec![DHashEntry::parse("b39e149525324bb0:3u").unwrap()],
            ..Default::default()
        },
    );
    let mut binds = HashMap::new();
    binds.insert(3, vec![8]);
    binds.insert(4, vec![11]);
    cfg.textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                binds: Some(binds),
                no_dhash: true,
                legacy_slots: Some(vec![8]),
                ..Default::default()
            }),
            derive: HashMap::from([("LOD".to_string(), vec!["b522140b".to_string()])]),
            dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
            ..Default::default()
        },
    );

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t8
CheckTextureOverride = vs-cb3

[TextureOverrideComponent3]
hash = c3333333
match_priority = 0

[TextureOverrideTexture7]
hash = 5d109d68
match_priority = 0
if $object_detected
    this = ResourceTexture7
endif

[TextureOverrideTexture7_LOD]
hash = b522140b
match_priority = 0
if $object_detected
    this = ResourceTexture7
endif

[TextureOverrideTexture9]
hash = e6652153
match_priority = 0
if $object_detected
    this = ResourceTexture9
endif

[TextureOverrideTexture9_LOD]
hash = 2cb29905
match_priority = 0
if $object_detected
    this = ResourceTexture9
endif

[TextureOverrideTexture9_LOD_0]
hash = 838434ee
match_priority = 0
if $object_detected
    this = ResourceTexture9
endif

[ResourceTexture7]
filename = Textures/7.dds

[ResourceTexture9]
filename = Textures/9.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(!out.contains("[TextureOverrideTexture9]"));
    assert!(!out.contains("[TextureOverrideTexture9_LOD]"));
    assert!(!out.contains("[TextureOverrideTexture9_LOD_0]"));
    assert!(out.contains("ps-t[FilterTexture9] = ref ResourceTexture9"));

    assert!(out.contains("[TextureOverrideTexture7]"));
    assert!(out.contains("[TextureOverrideTexture7_LOD]"));
    assert!(!out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    assert!(!out.contains("CheckTextureOverride = ps-t2"));
    assert!(out.contains("CheckTextureOverride = ps-t8"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));

    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn object_detected_stubs_main_hashes_and_converted_twins_do_not_preserve_ps_t() {
    let mut cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["14d6362b".to_string()],
            new: "91cff509".to_string(),
        }],
        ..Default::default()
    };
    cfg.textures.insert(
        "00ad3de9".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![1],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("ac4ead2bcabbefa2:7s").unwrap()],
            ..Default::default()
        },
    );
    cfg.textures.insert(
        "44f6cee1".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: String::new(),
                slot: Some(vec![7]),
                ..Default::default()
            }),
            replace: vec!["97f11e2e".to_string()],
            dh: vec![DHashEntry::parse("0000200000000000:7s").unwrap()],
            ..Default::default()
        },
    );

    let ini = "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t7
CheckTextureOverride = vs-cb3

[TextureOverrideComponent1]
hash = 91cff509
match_priority = 0

[TextureOverrideComponent3]
hash = 91cff509
match_priority = 0
$object_detected = 1
if $mod_enabled
    ps-t[FilterAT6] = ref ResourceAA1
endif

[TextureOverrideCheckHash]
hash = 91cff509
$active = 1

[TextureOverrideTexture1]
hash = 00ad3de9
match_priority = 0
$object_detected = 1
if $object_detected
    this = ResourceTexture1
endif

[TextureOverrideTexture1Residual]
hash = 00ad3de9
match_priority = 0
$object_detected = 1

[TextureOverrideTexture12a]
hash = c49e1d23
match_priority = 0
if $object_detected
    this = ResourceAA1
endif

[ResourceTexture1]
filename = Textures/1.dds

[ResourceAA1]
filename = Textures/AA1.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("ps-t[FilterTexture1] = ref ResourceTexture1"));
    assert!(!out.contains("[TextureOverrideTexture1]"));
    assert!(!out.contains("[TextureOverrideTexture1Residual]"));
    assert!(!out.contains("[TextureOverrideTexture12a]"));
    assert!(out.contains("[TextureOverrideCheckHash]"));
    assert!(out.contains("    $object_detected = 1"));

    assert!(!out.contains("CheckTextureOverride = ps-t"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));

    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn dead_missing_file_pure_this_pattern_a_is_pruned_while_stubs_and_pattern_b_stay() {
    let dir = std::env::temp_dir().join("wmf_test_prune_dead_missing_file");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/ExistC3.dds"), 99);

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
        "22f7e214".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("43c7ad9a2bae2f1e:7s").unwrap()],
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
    ps-t0 = ref ResourceMissingPatternB
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent5]
hash = 91cff509
drawindexed = 100, 100, 0

[TextureOverrideDeadMissingFile]
hash = 22f7e214
if $object_detected
    this = ResourceDeadFile
endif

[TextureOverrideDynamicStub]
hash = af2d362b
if $object_detected
    this = ResourceEmptyStub
endif

[TextureOverrideValid]
hash = 1cf10f04
if $object_detected
    this = ResourceExistC3
endif

[ResourceMissingPatternB]
filename = Textures/MissingB.dds

[ResourceDeadFile]
filename = Textures/DeadFile.dds

[ResourceEmptyStub]

[ResourceExistC3]
filename = Textures/ExistC3.dds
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

    assert!(!out.contains("[TextureOverrideDeadMissingFile]"));
    assert!(out.contains("[TextureOverrideDynamicStub]"));
    assert!(out.contains("ps-t0 = ref ResourceMissingPatternB"));
    assert!(out.contains("ps-t[FilterExistC3] = ref ResourceExistC3"));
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
fn active_flag_residual_stubs_are_migrated_and_pruned() {
    let mut textures = HashMap::new();
    textures.insert(
        "0e13b9ce".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("33aaaaf0e0b2f080:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[TextureOverrideComponent2]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideFace]
hash = 0e13b9ce
$active = 1
if $object_detected
    this = ResourceFace
endif

[ResourceFace0]
filename = Textures/Face0.dds

[ResourceFace]
filename = Textures/Face.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(!out.contains("[TextureOverrideFace]"));
    assert!(out.contains("    $active = 1"));
    assert!(out.contains("ps-t[FilterFace] = ref ResourceFace"));
    assert!(!out.contains("CheckTextureOverride = ps-t1"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

#[test]
fn hybrid_naming_distinguishes_single_and_shared_resources_idempotently() {
    let mut textures = HashMap::new();
    // Single-component target with type -> `Filter_C3_D_<dh8>` when shared by 2 resources.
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
    // Multi-component target with type -> `Filter_L_<dh8>` when shared by 2 resources.
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                type_: "L".to_string(),
                binds: Some(HashMap::from([(3, vec![8]), (5, vec![8])])),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
            ..Default::default()
        },
    );
    // Single-resource target -> retains `FilterTexture*` naming.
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
if $mod_enabled
    if $form == 1
        ps-t8 = ref ResourceJSPA
    else
        ps-t8 = ref ResourceJSPB
    endif
    ps-t0 = ref ResourceTextureN
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent5]
hash = 91cff509
drawindexed = 100, 100, 0

[TextureOverrideDiff]
hash = 1cf10f04
if $variant == 0
    this = ResourceDiffA
else
    this = ResourceDiffB
endif

[ResourceTextureN]
filename = Textures/N.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
    let out = doc.to_string();

    assert!(out.contains("[FilterTextureN]"));
    assert!(out.contains("ps-t[FilterTextureN] = ref ResourceTextureN"));
    assert!(out.contains("[Filter_C3_D_13932b36]"));
    assert!(out.contains("ps-t[Filter_C3_D_13932b36] = ref ResourceDiffA"));
    assert!(out.contains("ps-t[Filter_C3_D_13932b36] = ref ResourceDiffB"));
    assert!(out.contains("[Filter_L_fb787461]"));
    assert!(out.contains("ps-t[Filter_L_fb787461] = ref ResourceJSPA"));
    assert!(out.contains("ps-t[Filter_L_fb787461] = ref ResourceJSPB"));
    assert!(!convert_document(&mut doc, &cfg, &HashMap::new(), &HashSet::new()));
}

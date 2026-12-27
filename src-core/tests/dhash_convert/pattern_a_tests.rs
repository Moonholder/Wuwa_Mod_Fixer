use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, Replacement, SharedTextureNode, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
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
                state: None,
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
    assert!(out.contains("ps-t[FilterEmptyStub] = null"), "{out}");
    assert!(!out.contains("ref ResourceEmptyStub"), "{out}");
    assert!(!out.contains("[TextureOverrideTextureEmpty]"), "{out}");
    assert!(out.contains("ps-t[FilterValidFile] = ref ResourceValidFile"), "{out}");
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));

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
    assert!(out.contains("ps-t[FilterEmptyStub] = null"), "{out}");
    assert!(!out.contains("[TextureOverrideDynamicStub]"));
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

#[test]
fn character_without_dh_is_untouched_even_with_shared_textures_and_missing_files() {
    let dir = std::env::temp_dir().join("wmf_test_non_dh_char_untouched");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Character has only LOD derives and zero `dh` entries; shared_textures has valid `dh`.
    let cfg = CharacterConfig {
        textures: HashMap::from([
            (
                "ce89633a".to_string(),
                TextureNode {
                    derive: HashMap::from([("LOD".to_string(), vec!["81b34ff0".to_string()])]),
                    ..Default::default()
                },
            ),
            (
                "d6875a80".to_string(),
                TextureNode {
                    derive: HashMap::from([("LOD".to_string(), vec!["9c61f188".to_string()])]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };
    let shared = HashMap::from([(
        "3e171584".to_string(),
        SharedTextureNode {
            replace: vec!["c27adc04".to_string()],
            dh: vec![DHashEntry::parse("83c242a080908080:b8").unwrap()],
        },
    )]);

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 6e36f8c7
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 3, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideUnknownMissing]
hash = 076aff05
if $object_detected
    this = ResourceUnknownMissing
endif

[TextureOverrideSharedMissing]
hash = 3e171584
if $object_detected
    this = ResourceSharedMissing
endif

[TextureOverrideCharNonDhMissing]
hash = ce89633a
if $object_detected
    this = ResourceCharNonDhMissing
endif

[ResourceUnknownMissing]
filename = Textures/Unknown.dds

[ResourceSharedMissing]
filename = Textures/Shared.dds

[ResourceCharNonDhMissing]
filename = Textures/CharNonDh.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    assert_eq!(doc.to_string(), ini);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dead_missing_file_pruning_scopes_to_character_dh_targets_and_skips_lifecycle_when_filterless() {
    let dir = std::env::temp_dir().join("wmf_test_dead_missing_scope");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let cfg = CharacterConfig {
        textures: HashMap::from([(
            "22f7e214".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("43c7ad9a2bae2f1e:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let shared = HashMap::from([(
        "3e171584".to_string(),
        SharedTextureNode {
            replace: vec!["c27adc04".to_string()],
            dh: vec![DHashEntry::parse("83c242a080908080:b8").unwrap()],
        },
    )]);

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideCharMissing]
hash = 22f7e214
if $object_detected
    this = ResourceCharMissing
endif

[TextureOverrideSharedMissing]
hash = 3e171584
if $object_detected
    this = ResourceSharedMissing
endif

[TextureOverrideUnknownMissing]
hash = 076aff05
if $object_detected
    this = ResourceUnknownMissing
endif

[ResourceCharMissing]
filename = Textures/CharMissing.dds
[ResourceSharedMissing]
filename = Textures/SharedMissing.dds
[ResourceUnknownMissing]
filename = Textures/UnknownMissing.dds
";
    let mut doc = IniCstDocument::parse(ini);
    // Prunes only the character `dh` dead override (`22f7e214`).
    assert!(convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    let out = doc.to_string();

    assert!(!out.contains("[TextureOverrideCharMissing]"));
    assert!(out.contains("[TextureOverrideSharedMissing]"));
    assert!(out.contains("[TextureOverrideUnknownMissing]"));
    assert!(out.contains("CheckTextureOverride = ps-t0"));
    assert!(!out.contains("SnapshotInitialTextures"));
    assert!(!out.contains("RestoreInitialTextures"));

    let report = InvariantVerifier::verify(&doc);
    assert!(
        report.is_clean(),
        "unexpected invariant violations: {}",
        report.format_summary()
    );
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_stub_materialmap_with_lod_converts_once_to_null_and_prunes_lod_clones() {
    let dir = std::env::temp_dir().join("wmf_empty_stub_materialmap_lod");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut textures = HashMap::new();
    textures.insert(
        "1944212c".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            derive: HashMap::from([("LOD".to_string(), vec!["c41bbf0b".to_string(), "c5673dfc".to_string()])]),
            dh: vec![DHashEntry::parse("82041294a750214b:r8").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t2
CheckTextureOverride = vs-cb3

[TextureOverrideComponent3]
hash = 8d8097bc
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[ResourceTexture32]

[TextureOverrideTexture32]
hash = 1944212c
match_priority = 0
if $object_detected
    this = ResourceTexture32
endif

[TextureOverrideTexture32_LOD]
hash = c41bbf0b
match_priority = 0
if $object_detected
    this = ResourceTexture32
endif

[TextureOverrideTexture32_LOD_1]
hash = c5673dfc
match_priority = 0
if $object_detected
    this = ResourceTexture32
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

    assert_eq!(out.matches("ps-t[FilterTexture32] = null").count(), 1, "{out}");
    assert!(!out.contains("[TextureOverrideTexture32"), "{out}");
    assert!(out.contains("[FilterTexture32]"), "{out}");
    assert!(!out.contains("CheckTextureOverride = ps-t2"), "{out}");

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
fn canonical_and_lod_pattern_a_overrides_deduplicate_component_filter_binding() {
    let dir = std::env::temp_dir().join("wmf_pattern_a_lod_dedup");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    std::fs::write(dir.join("Textures/m1.jpg"), b"jpg1").unwrap();
    std::fs::write(dir.join("Textures/m2.jpg"), b"jpg2").unwrap();

    let mut textures = HashMap::new();
    textures.insert(
        "548c9e3d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            derive: HashMap::from([("LOD".to_string(), vec!["89d3001a".to_string()])]),
            dh: vec![DHashEntry::parse("4080000000404040:r8").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 8287b2f2
$object_detected = 1
if $mod_enabled
    handling = skip
    drawindexed = 100, 0, 0
endif

[ResourceTexLod]
filename = Textures/m2.jpg

[TextureOverrideTexLod]
hash = 89d3001a
match_priority = 0
if $object_detected
    this = ResourceTexLod
endif

[ResourceTexCanon]
filename = Textures/m1.jpg

[TextureOverrideTexCanon]
hash = 548c9e3d
match_priority = 0
if $object_detected
    this = ResourceTexCanon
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

    assert_eq!(
        out.matches("ps-t[Filter_C3_M_40800000] = ref ResourceTexCanon").count(),
        1,
        "{out}"
    );
    assert!(!out.contains("ref ResourceTexLod"), "{out}");
    assert!(!out.contains("[TextureOverrideTexLod]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexCanon]"), "{out}");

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
fn missing_file_pattern_a_emits_null_filter_when_active_filters_exist() {
    let dir = std::env::temp_dir().join("wmf_test_missing_file_null_fallback");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    std::fs::write(dir.join("Textures/Diffuse.dds"), b"DDS ").unwrap();

    let cfg = CharacterConfig {
        textures: HashMap::from([
            (
                "3da8e9c1".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![3],
                        type_: "D".to_string(),
                        slot: Some(vec![0]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("5b7a0a72694a6ba2:7s").unwrap()],
                    ..Default::default()
                },
            ),
            (
                "96f6b7ee".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![3],
                        type_: "M".to_string(),
                        slot: Some(vec![7]),
                        ..Default::default()
                    }),
                    replace: vec!["06d7f634".to_string()],
                    dh: vec![DHashEntry::parse("6b2baea4e4bd983b:7s").unwrap()],
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = 8287b2f2
$object_detected = 1
if $mod_enabled
    handling = skip
    drawindexed = 100, 0, 0
endif

[TextureOverrideDiffuse]
hash = 3da8e9c1
if $object_detected
    this = ResourceDiffuse
endif

[TextureOverrideTexture19]
hash = 06d7f634
if $object_detected
    this = ResourceTexture19
endif

[ResourceDiffuse]
filename = Textures/Diffuse.dds

[ResourceTexture19]
filename = Textures/Components-3 t=06d7f634.dds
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

    assert!(!out.contains("[TextureOverrideTexture19]"), "{out}");
    assert!(out.contains("match_dhash = 6b2baea4e4bd983b"), "{out}");
    assert!(out.contains("ps-t[FilterTexture19] = null"), "{out}");
    assert!(out.contains("ps-t[FilterDiffuse] = ref ResourceDiffuse"), "{out}");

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
fn surviving_legacy_override_with_declared_resource_preserves_ps_t_checks() {
    let dir = std::env::temp_dir().join("wmf_test_keep_legacy_declared_resource_ps_t");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/C0L.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/CustomSkin.dds"), 99);

    let (cfg, shared) = make_test_config_and_shared();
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
hash = 91cff509
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideKnown]
hash = fc6b51c6
if $object_detected
    this = ResourceKnown
endif

[TextureOverrideLegacyCustom]
hash = ddddeeee
match_priority = 0
if $object_detected
    this = ResourceLegacyCustom
endif

[ResourceKnown]
filename = Textures/C0L.dds

[ResourceLegacyCustom]
filename = Textures/CustomSkin.dds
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

    assert!(out.contains("ps-t[FilterKnown] = ref ResourceKnown"), "{out}");
    assert!(out.contains("[TextureOverrideLegacyCustom]"), "{out}");
    assert!(out.contains("CheckTextureOverride = ps-t0"), "{out}");
    assert!(out.contains("CheckTextureOverride = ps-t3"), "{out}");
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn variable_only_check_and_unclosed_same_var_if_convert_cleanly() {
    let dir = std::env::temp_dir().join("wmf_test_var_check_and_unclosed_if");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Body.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/BodyAlt.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Shared.dds"), 99);

    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[TextureOverrideCheck]
hash = 036f29a3
$tex = 1

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideKnown]
hash = fc6b51c6
if $black == 0
    this = ResourceBody
if $black == 1
    this = ResourceBodyAlt
endif

[TextureOverrideShared]
hash = e5df00a8
this = ResourceShared

[ResourceBody]
filename = Textures/Body.dds

[ResourceBodyAlt]
filename = Textures/BodyAlt.dds

[ResourceShared]
filename = Textures/Shared.dds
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

    assert!(out.contains("[TextureOverrideCheck]"), "{out}");
    assert!(!out.contains("CheckTextureOverride = ps-t"), "{out}");
    assert!(out.contains("CheckTextureOverride = vs-cb3"), "{out}");
    assert!(
        out.contains("if $black == 0\n    ps-t[Filter_C0_L_e5a4d607] = ref ResourceBody\nelif $black == 1\n    ps-t[Filter_C0_L_e5a4d607] = ref ResourceBodyAlt\nendif"),
        "{out}"
    );
    assert!(InvariantVerifier::verify(&doc).is_clean());
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn later_and_higher_priority_duplicate_override_beats_earlier_canonical_override() {
    let (cfg, shared) = make_test_config_and_shared();
    let dir = std::env::temp_dir().join(format!(
        "dup_priority_order_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Vanilla.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Custom.dds"), 77);

    // Case 1: equal priority -> later section wins (`Custom` over `Vanilla`).
    let ini_equal = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
run = CommandListTriggerResourceOverrides
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideVanilla]
hash = fc6b51c6
match_priority = 0
this = ResourceVanilla

[TextureOverrideCustom]
hash = fc6b51c6
match_priority = 0
this = ResourceCustom

[ResourceVanilla]
filename = Textures/Vanilla.dds

[ResourceCustom]
filename = Textures/Custom.dds
";
    let mut doc1 = IniCstDocument::parse(ini_equal);
    assert!(convert_document_with_dir(
        &mut doc1,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    let out1 = doc1.to_string();
    assert!(out1.contains("= ref ResourceCustom"), "{out1}");
    assert!(!out1.contains("= ref ResourceVanilla"), "{out1}");
    assert!(!out1.contains("[TextureOverrideVanilla]"), "{out1}");
    assert!(!out1.contains("[TextureOverrideCustom]"), "{out1}");
    assert!(InvariantVerifier::verify(&doc1).is_clean());

    // Case 2: higher match_priority earlier beats lower match_priority later.
    let ini_prio = ini_equal
        .replace(
            "[TextureOverrideVanilla]\nhash = fc6b51c6\nmatch_priority = 0\nthis = ResourceVanilla",
            "[TextureOverrideCustomFirst]\nhash = fc6b51c6\nmatch_priority = 2\nthis = ResourceCustom",
        )
        .replace(
            "[TextureOverrideCustom]\nhash = fc6b51c6\nmatch_priority = 0\nthis = ResourceCustom",
            "[TextureOverrideVanillaLater]\nhash = fc6b51c6\nmatch_priority = 1\nthis = ResourceVanilla",
        );
    let mut doc2 = IniCstDocument::parse(&ini_prio);
    assert!(convert_document_with_dir(
        &mut doc2,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir)
    ));
    let out2 = doc2.to_string();
    assert!(out2.contains("= ref ResourceCustom"), "{out2}");
    assert!(!out2.contains("= ref ResourceVanilla"), "{out2}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_trigger_subpass_component_injects_filters_at_each_trigger_site() {
    let (cfg, shared) = make_test_config_and_shared();
    let dir = std::env::temp_dir().join(format!(
        "wmf_multi_trigger_subpass_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Clothes.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Body.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Stockings.dds"), 77);

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $texture_id = 0

[CommandListBackupTexture]
ResourceBackup_ps-t0 = ref ps-t0

[CommandListRestoreTexture]
ps-t0 = ref ResourceBackup_ps-t0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0

[CommandListOverrideSharedResources]
ib = ref ResourceIB

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListOverrideSharedResources
$texture_id = 1
run = CommandListBackupTexture
run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
run = CommandListRestoreTexture
$texture_id = 0
run = CommandListBackupTexture
run = CommandListTriggerResourceOverrides
    drawindexed = 200, 100, 0
run = CommandListRestoreTexture
$texture_id = 2
run = CommandListBackupTexture
run = CommandListTriggerResourceOverrides
    drawindexed = 300, 300, 0
run = CommandListRestoreTexture
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTex0]
hash = fc6b51c6
match_priority = 0
if $object_detected
    if $texture_id == 0
        this = ResourceClothes
    elif $texture_id == 1
        this = ResourceBody
    elif $texture_id == 2
        this = ResourceStockings
    endif
endif

[ResourceClothes]
filename = Textures/Clothes.dds

[ResourceBody]
filename = Textures/Body.dds

[ResourceStockings]
filename = Textures/Stockings.dds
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

    // Plan A: extracts the `$texture_id`-guarded Filter block ONCE into `[CommandListDHashComponent0]`
    // and wires `run = CommandListDHashComponent0` right after EACH of the 3 trigger sites.
    assert!(out.contains("[CommandListDHashComponent0]"), "{out}");
    assert_eq!(out.matches("= ref ResourceBody").count(), 1, "{out}");
    assert_eq!(out.matches("= ref ResourceClothes").count(), 1, "{out}");
    assert_eq!(out.matches("= ref ResourceStockings").count(), 1, "{out}");
    assert_eq!(
        out.matches("run = CommandListTriggerResourceOverrides").count(),
        3,
        "{out}"
    );
    assert_eq!(out.matches("run = CommandListDHashComponent0").count(), 3, "{out}");
    let comp_start = out.find("[TextureOverrideComponent0]").unwrap();
    let comp_end = out[comp_start + 1..]
        .find("\n[")
        .map(|o| comp_start + 1 + o)
        .unwrap_or(out.len());
    let comp_body = &out[comp_start..comp_end];
    // Because `CommandListRestoreTexture` is already present between sub-passes, no redundant
    // `run = RestoreInitialTextures` should be injected inside the component body.
    assert!(
        !comp_body.contains("RestoreInitialTextures"),
        "should not insert redundant RestoreInitialTextures when CommandListRestoreTexture is present:\n{comp_body}"
    );
    let pos_snap = comp_body.find("run = SnapshotInitialTextures").unwrap();
    let pos_ovr = comp_body.find("run = CommandListOverrideSharedResources").unwrap();
    let pos_tid1 = comp_body.find("$texture_id = 1").unwrap();
    let pos_bkp1 = comp_body.find("run = CommandListBackupTexture").unwrap();
    let pos_trig1 = comp_body.find("run = CommandListTriggerResourceOverrides").unwrap();
    let pos_helper1 = comp_body.find("run = CommandListDHashComponent0").unwrap();
    let pos_draw1 = comp_body.find("drawindexed = 100, 0, 0").unwrap();
    assert!(
        pos_snap < pos_ovr
            && pos_ovr < pos_tid1
            && pos_tid1 < pos_bkp1
            && pos_bkp1 < pos_trig1
            && pos_trig1 < pos_helper1
            && pos_helper1 < pos_draw1,
        "unexpected execution order in multi-trigger component:\n{comp_body}"
    );

    // Strictly idempotent on a second run.
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_trigger_without_restore_inserts_restore_initial_textures_between_passes() {
    let (cfg, shared) = make_test_config_and_shared();
    let dir = std::env::temp_dir().join(format!(
        "wmf_multi_trigger_missing_restore_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Clothes.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Body.dds"), 77);

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $texture_id = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0

[CommandListOverrideSharedResources]
ib = ref ResourceIB

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListOverrideSharedResources
$texture_id = 1
run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
$texture_id = 0
run = CommandListTriggerResourceOverrides
    drawindexed = 200, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTex0]
hash = fc6b51c6
match_priority = 0
if $object_detected
    if $texture_id == 0
        this = ResourceClothes
    elif $texture_id == 1
        this = ResourceBody
    endif
endif

[ResourceClothes]
filename = Textures/Clothes.dds

[ResourceBody]
filename = Textures/Body.dds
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
    let comp_start = out.find("[TextureOverrideComponent0]").unwrap();
    let comp_end = out[comp_start + 1..]
        .find("\n[")
        .map(|o| comp_start + 1 + o)
        .unwrap_or(out.len());
    let comp_body = &out[comp_start..comp_end];

    // Pass 2 had no CommandListRestoreTexture between triggers, so `run = RestoreInitialTextures`
    // must be inserted right before the 2nd Trigger so original game ps-t* are restored for dHash.
    assert_eq!(
        comp_body.matches("run = RestoreInitialTextures").count(),
        1,
        "{comp_body}"
    );
    assert_eq!(
        comp_body.matches("run = CommandListDHashComponent0").count(),
        2,
        "{comp_body}"
    );
    let draw1 = comp_body.find("drawindexed = 100, 0, 0").unwrap();
    let restore = comp_body.find("run = RestoreInitialTextures").unwrap();
    let trig2 = comp_body.rfind("run = CommandListTriggerResourceOverrides").unwrap();
    assert!(draw1 < restore && restore < trig2, "{comp_body}");

    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_trigger_with_filter_guard_var_and_pre_trigger_rabbitfx_does_not_hoist_trigger() {
    let (cfg, shared) = make_test_config_and_shared();
    let dir = std::env::temp_dir().join(format!(
        "wmf_single_trigger_filter_guard_var_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Clothes.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Body.dds"), 77);

    let ini = "\
[Constants]
global $mod_enabled = 1
global $object_detected = 0
global $texture_id = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0

[CommandListOverrideSharedResources]
ib = ref ResourceIB

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListOverrideSharedResources
    Resource\\RabbitFX\\FXMap = ref resourceCutoutMask
    run = CommandList\\RabbitFX\\Run
    $texture_id = 1
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideTex0]
hash = fc6b51c6
match_priority = 0
if $object_detected
    if $texture_id == 0
        this = ResourceClothes
    elif $texture_id == 1
        this = ResourceBody
    endif
endif

[ResourceClothes]
filename = Textures/Clothes.dds

[ResourceBody]
filename = Textures/Body.dds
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
    let comp_start = out.find("[TextureOverrideComponent0]").unwrap();
    let comp_end = out[comp_start + 1..]
        .find("\n[")
        .map(|o| comp_start + 1 + o)
        .unwrap_or(out.len());
    let comp_body = &out[comp_start..comp_end];

    let pos_tid = comp_body.find("$texture_id = 1").unwrap();
    let pos_trig = comp_body.find("run = CommandListTriggerResourceOverrides").unwrap();
    let pos_filt = comp_body.find("ps-t[Filter_C0_L_e5a4d607]").unwrap();
    assert!(
        pos_tid < pos_trig && pos_trig < pos_filt,
        "Trigger must not be hoisted above `$texture_id = 1`:\n{comp_body}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_file_duplicate_override_never_clobbers_live_pattern_a_filter() {
    let (cfg, shared) = make_test_config_and_shared();
    let dir = std::env::temp_dir().join(format!(
        "wmf_missing_dup_override_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/LiveA.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/LiveB.dds"), 99);

    // Case 1: missing-file override BEFORE live conditional override (same hash).
    // Case 2: live unconditional override BEFORE missing-file override (same hash).
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
run = CommandListTriggerResourceOverrides
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent3]
hash = 91cff509
run = CommandListTriggerResourceOverrides
drawindexed = 100, 100, 0
run = CommandListCleanupSharedResources

[ResourceMissing0]
filename = Textures/Missing0.dds

[TextureOverrideMissingBeforeLive]
hash = fc6b51c6
match_priority = 0
this = ResourceMissing0

[ResourceLiveA]
filename = Textures/LiveA.dds

[ResourceLiveB]
filename = Textures/LiveB.dds

[TextureOverrideLiveConditional]
hash = fc6b51c6
match_priority = 0
if $color == 0
    this = ResourceLiveA
else
    this = ResourceLiveB
endif

[TextureOverrideLiveBeforeMissing]
hash = af2d362b
match_priority = 0
this = ResourceLiveA

[ResourceMissing3]
filename = Textures/Missing3.dds

[TextureOverrideMissingAfterLive]
hash = af2d362b
match_priority = 0
this = ResourceMissing3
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

    assert!(
        !out.contains("= null"),
        "dead missing-file duplicate must not emit null:\n{out}"
    );
    assert!(out.contains("ps-t[Filter_C0_L_e5a4d607] = ref ResourceLiveA"), "{out}");
    assert!(out.contains("ps-t[Filter_C0_L_e5a4d607] = ref ResourceLiveB"), "{out}");
    assert!(out.contains("ps-t[FilterLiveA] = ref ResourceLiveA"), "{out}");
    assert!(!out.contains("[TextureOverrideMissingBeforeLive]"), "{out}");
    assert!(!out.contains("[TextureOverrideMissingAfterLive]"), "{out}");
    assert!(InvariantVerifier::verify(&doc).is_clean());
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &shared,
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merged_mod_redundant_enclosing_guards_are_stripped_on_injection() {
    let cfg = CharacterConfig {
        textures: HashMap::from([
            (
                "fc6b51c6".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![0],
                        type_: "D".to_string(),
                        slot: Some(vec![0]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("e5a4d60731b89012:7s").unwrap()],
                    ..Default::default()
                },
            ),
            (
                "af2d362b".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![0],
                        type_: "N".to_string(),
                        slot: Some(vec![1]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };
    let dir = std::env::temp_dir().join(format!(
        "wmf_redundant_enclosing_guards_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Tex0.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Tex1.dds"), 99);

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
if $\\baizhi_nude_7in1\\Master\\swapvar==1
    if $\\]\\Master\\swapvar==0
        $object_detected = 1
        if $mod_enabled
            handling = skip
            run = CommandListTriggerResourceOverrides
            if ResourceMergedSkeleton !== null
                drawindexed = 100, 0, 0
            endif
            run = CommandListCleanupSharedResources
        endif
    endif
endif

[TextureOverrideTex0]
hash = fc6b51c6
match_priority = 0
if $\\baizhi_nude_7in1\\Master\\swapvar==1
    if $\\]\\Master\\swapvar==0
        if $object_detected
            this = ResourceTex0
        endif
    endif
endif

[TextureOverrideTex1]
hash = af2d362b
match_priority = 0
if $\\baizhi_nude_7in1\\Master\\swapvar==1
    if $\\]\\Master\\swapvar==0
        if $object_detected
            this = ResourceTex1
        endif
    endif
endif

[ResourceTex0]
filename = Textures/Tex0.dds

[ResourceTex1]
filename = Textures/Tex1.dds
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
    let comp_start = out.find("[TextureOverrideComponent0]").unwrap();
    let comp_end = out[comp_start + 1..]
        .find("\n[")
        .map(|o| comp_start + 1 + o)
        .unwrap_or(out.len());
    let comp_body = &out[comp_start..comp_end];

    // Outer enclosing guards must appear only once (the original wrapper), never duplicated before drawindexed.
    assert_eq!(
        comp_body.matches("if $\\baizhi_nude_7in1\\Master\\swapvar==1").count(),
        1,
        "{comp_body}"
    );
    assert_eq!(
        comp_body.matches("if $\\]\\Master\\swapvar==0").count(),
        1,
        "{comp_body}"
    );
    assert!(comp_body.contains("ps-t[FilterTex0] = ref ResourceTex0"), "{comp_body}");
    assert!(comp_body.contains("ps-t[FilterTex1] = ref ResourceTex1"), "{comp_body}");
    assert!(InvariantVerifier::verify(&doc).is_clean());

    // Pass 2 must be strictly idempotent against the stripped bare bindings.
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

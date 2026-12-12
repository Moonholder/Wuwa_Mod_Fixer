use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::{convert_document, convert_document_with_dir},
};

use super::{make_test_config_and_shared, write_test_dx10_dds};

#[test]
fn universal_snapshot_migrates_from_trigger_and_precedes_early_mutations() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3
run = SnapshotInitialTextures

[TextureOverrideComponent0]
hash = 91cff509
if $mod_enabled
    Resource\\RabbitFX\\Diffuse = ref ResourceFace
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
endif

[TextureOverrideDiff1]
hash = fc6b51c6
this = ResourceDiff1

[ResourceDiff1]
filename = Textures/Diff1.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    let comp0_pos = out.find("[TextureOverrideComponent0]").unwrap();
    assert!(!out[..comp0_pos].contains("run = SnapshotInitialTextures"));
    let comp0_body = &out[comp0_pos..];
    let snap_pos = comp0_body.find("run = SnapshotInitialTextures").unwrap();
    let rfx_filter_pos = comp0_body.find("ps-t[FilterFace] = ref ResourceFace").unwrap();
    assert!(snap_pos < rfx_filter_pos);
    assert!(!comp0_body.contains("Commandlist\\RabbitFX\\SetTextures"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn unmanaged_branched_draw_component_uses_top_level_post_restore() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[TextureOverrideComponent0]
hash = 91cff509
if $toggle == 1
    drawindexed = 100, 0, 0
else
    drawindexed = 50, 0, 0
endif

[TextureOverrideDiff1]
hash = fc6b51c6
this = ResourceDiff1

[ResourceDiff1]
filename = Textures/Diff1.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    let comp0_pos = out.find("[TextureOverrideComponent0]").unwrap();
    let diff_if_pos = out.find("if $toggle == 1").unwrap();
    let snap_pos = out.find("run = SnapshotInitialTextures").unwrap();
    assert!(snap_pos > comp0_pos && snap_pos < diff_if_pos);
    assert_eq!(out.matches("post run = RestoreInitialTextures").count(), 1);
    assert!(!out.contains("\nrun = RestoreInitialTextures"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn cleanup_calling_component_without_filters_gets_balanced_snapshot() {
    let (cfg, shared) = make_test_config_and_shared();
    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 91cff509
if $mod_enabled
    Resource\\RabbitFX\\Diffuse = ref ResourceFace
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideDiff3]
hash = 1cf10f04
this = ResourceDiff3

[ResourceDiff3]
filename = Textures/Diff3.dds
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
    let out = doc.to_string();

    let c2 = out.find("[TextureOverrideComponent2]").unwrap();
    let c3 = out.find("[TextureOverrideComponent3]").unwrap();
    let c2_body = &out[c2..c3];
    let snap_pos = c2_body.find("run = SnapshotInitialTextures").unwrap();
    let rfx_pos = c2_body.find("Resource\\RabbitFX\\Diffuse").unwrap();
    assert!(snap_pos < rfx_pos);
    assert!(out.contains("run = RestoreInitialTextures"));
    assert!(!convert_document(&mut doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn adaptive_3a_snapshot_places_in_trigger_or_falls_back_to_component() {
    let (cfg, shared) = make_test_config_and_shared();

    // Clean WWMI template: every component calls Trigger once before mutations -> Snapshot inside Trigger.
    let clean_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideDiff]
hash = fc6b51c6
this = ResourceDiff

[ResourceDiff]
filename = Textures/Diff.dds
";
    let mut clean_doc = IniCstDocument::parse(clean_ini);
    assert!(convert_document(&mut clean_doc, &cfg, &shared, &HashSet::new()));
    let clean_out = clean_doc.to_string();
    let comp0_pos = clean_out.find("[TextureOverrideComponent0]").unwrap();
    assert!(clean_out[..comp0_pos].contains("run = SnapshotInitialTextures"));
    assert!(!clean_out[comp0_pos..].contains("run = SnapshotInitialTextures"));
    assert!(!convert_document(&mut clean_doc, &cfg, &shared, &HashSet::new()));

    // Pre-Trigger texture mutation inside a nested branch (different depth from `handling = skip`)
    // cannot hoist Trigger, so 3A falls back to per-component `SnapshotInitialTextures`.
    let fallback_ini = "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures
CheckTextureOverride = vs-cb3

[TextureOverrideComponent0]
hash = 91cff509
if $mod_enabled
    handling = skip
    if $var == 1
        Resource\\RabbitFX\\GlowMap = ref ResourceGlow
        run = CommandList\\RabbitFX\\Run
        run = CommandListTriggerResourceOverrides
        drawindexed = 100, 0, 0
    endif
endif

[TextureOverrideDiff]
hash = fc6b51c6
this = ResourceDiff

[ResourceDiff]
filename = Textures/Diff.dds
";
    let mut fb_doc = IniCstDocument::parse(fallback_ini);
    assert!(convert_document(&mut fb_doc, &cfg, &shared, &HashSet::new()));
    let fb_out = fb_doc.to_string();
    let fb_comp0 = fb_out.find("[TextureOverrideComponent0]").unwrap();
    assert!(!fb_out[..fb_comp0].contains("run = SnapshotInitialTextures"));
    assert!(fb_out[fb_comp0..].contains("run = SnapshotInitialTextures"));
    assert!(!convert_document(&mut fb_doc, &cfg, &shared, &HashSet::new()));
}

#[test]
fn rabbitfx_tsr_converts_while_preserving_run_glowmap_and_cutoutmap() {
    let dir = std::env::temp_dir().join("wmf_test_rabbitfx_tsr_convert");
    let _ = std::fs::remove_dir_all(&dir);
    for name in [
        "D1.dds",
        "D2.dds",
        "L.dds",
        "N.dds",
        "M.dds",
        "Glow.dds",
        "Face0.dds",
        "Face.dds",
        "Cutout.dds",
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), 98);
    }

    let mut textures = HashMap::new();
    for (h, dh) in [("22f7e214", "43c7ad9a2bae2f1e:7s"), ("4aa60446", "f313e9aa2eae2916:7s")] {
        textures.insert(
            h.to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![5],
                    type_: "D".to_string(),
                    slot: Some(vec![3]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse(dh).unwrap()],
                ..Default::default()
            },
        );
    }
    textures.insert(
        "349e8273".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("292d4b2baca6b5a1:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "11d33f73".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("3255c8e9d2d96a0a:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "d74a92b4".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("2a305126a223a028:r8").unwrap()],
            ..Default::default()
        },
    );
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
    textures.insert(
        "fc6b51c6".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("e5a4d6076808698b:7s").unwrap()],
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

[TextureOverrideComponent0]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    Resource\\RabbitFX\\Diffuse = ref ResourceFace0
    Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout
    run = Commandlist\\RabbitFX\\SetTextures
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent2]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $glow == 1
        $\\RabbitFX\\brightness = 50
        Resource\\RabbitFX\\GlowMap = ref ResourceGlow
        run = CommandList\\RabbitFX\\Run
    endif
    Resource\\RabbitFX\\Diffuse = ref ResourceFace
    run = Commandlist\\RabbitFX\\SetTextures
    drawindexed = 100, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $dresscolor == 0
        Resource\\RabbitFX\\Diffuse = ref ResourceD1
    else
        Resource\\RabbitFX\\Diffuse = ref ResourceD2
    endif
    Resource\\RabbitFX\\Lightmap = ref ResourceL
    Resource\\RabbitFX\\Normalmap = ref ResourceN
    Resource\\RabbitFX\\Materialmap = ref ResourceM
    run = Commandlist\\RabbitFX\\SetTextures
    ps-t1 = ResourceL
    ps-t2 = ResourceM
    drawindexed = 200, 200, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideC5NormA]
hash = 11d33f73
this = ResourceN

[ResourceD1]
filename = Textures/D1.dds

[ResourceD2]
filename = Textures/D2.dds

[ResourceL]
filename = Textures/L.dds

[ResourceN]
filename = Textures/N.dds

[ResourceM]
filename = Textures/M.dds

[ResourceGlow]
filename = Textures/Glow.dds

[ResourceFace0]
filename = Textures/Face0.dds

[ResourceFace]
filename = Textures/Face.dds

[ResourceCutout]
filename = Textures/Cutout.dds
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

    let c0 = out.find("[TextureOverrideComponent0]").unwrap();
    let c2 = out.find("[TextureOverrideComponent2]").unwrap();
    let c5 = out.find("[TextureOverrideComponent5]").unwrap();

    // C0 uses Cutoutmap -> converts Diffuse AND keeps SetTextures for Cutoutmap.
    assert!(out[c0..c2].contains("ps-t[FilterFace0] = ref ResourceFace0"));
    assert!(out[c0..c2].contains("Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout"));
    assert!(out[c0..c2].contains("run = Commandlist\\RabbitFX\\SetTextures"));

    // C2 has GlowMap + Run AND Diffuse -> converts Diffuse, drops SetTextures, preserves GlowMap + Run.
    assert!(out[c2..c5].contains("Resource\\RabbitFX\\GlowMap = ref ResourceGlow"));
    assert!(out[c2..c5].contains("run = CommandList\\RabbitFX\\Run"));
    assert!(out[c2..c5].contains("ps-t[FilterFace] = ref ResourceFace"));
    assert!(!out[c2..c5].contains("Commandlist\\RabbitFX\\SetTextures"));

    // C5 converts D/L/N/M with hybrid semantic names for multi-resource D, drops SetTextures,
    // drops duplicate unconditional `ps-t1 = ResourceL` & `ps-t2 = ResourceM`, and suppresses C5NormA.
    assert!(out[c5..].contains("ps-t[Filter_C5_D_43c7ad9a] = ref ResourceD1"));
    assert!(out[c5..].contains("ps-t[Filter_C5_D_f313e9aa] = ref ResourceD1"));
    assert!(out[c5..].contains("ps-t[Filter_C5_D_43c7ad9a] = ref ResourceD2"));
    assert!(out[c5..].contains("ps-t[Filter_C5_D_f313e9aa] = ref ResourceD2"));
    assert!(out[c5..].contains("ps-t[FilterL] = ref ResourceL"));
    assert!(out[c5..].contains("ps-t[FilterN] = ref ResourceN"));
    assert!(out[c5..].contains("ps-t[FilterM] = ref ResourceM"));
    assert!(!out[c5..].contains("ps-t1 = ResourceL"));
    assert!(!out[c5..].contains("ps-t2 = ResourceM"));
    assert!(!out[c5..].contains("Commandlist\\RabbitFX\\SetTextures"));
    assert!(!out.contains("[TextureOverrideC5NormA]"));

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
fn rabbitfx_tsr_prunes_conditional_shadowed_ps_t_blocks_and_preserves_live_branches() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_cond_shadow");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/D1.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/D2.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/L.dds"), 77);
    write_test_dx10_dds(&dir.join("Textures/Alt.dds"), 99);

    let mut textures = HashMap::new();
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
        "4aa60446".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("f313e9aa2eae2916:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "349e8273".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![5],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("292d4b2baca6b5a1:3u").unwrap()],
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

[TextureOverrideComponent5]
hash = 91cff509
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $dresscolor == 0
        Resource\\RabbitFX\\Diffuse = ref ResourceD1
    elif $dresscolor == 1
        Resource\\RabbitFX\\Diffuse = ref ResourceD2
    endif
    Resource\\RabbitFX\\Lightmap = ref ResourceL
    run = Commandlist\\RabbitFX\\SetTextures
    run = CommandListOverrideSharedResources

ps-t1 = ResourceL
if $dresscolor == 0
ps-t3 = ResourceD1
elif $dresscolor == 1
ps-t3 = ResourceD2
endif

if $keep_branch == 0
    ps-t3 = ResourceD1
    $kept_flag = 1
elif $keep_branch == 1
    ps-t3 = ResourceD2
endif

if $invert_guard == 0
    ps-t3 = ResourceD1
else
    $else_only = 1
endif

if $distinct_res == 0
    ps-t3 = ResourceAlt
endif

    drawindexed = 200, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceD1]
filename = Textures/D1.dds

[ResourceD2]
filename = Textures/D2.dds

[ResourceL]
filename = Textures/L.dds

[ResourceAlt]
filename = Textures/Alt.dds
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

    // Converted RabbitFX Diffuse + Lightmap bindings present, SetTextures removed.
    assert!(out.contains("ps-t[Filter_C5_D_43c7ad9a] = ref ResourceD1"));
    assert!(out.contains("ps-t[Filter_C5_D_f313e9aa] = ref ResourceD2"));
    assert!(out.contains("ps-t[FilterL] = ref ResourceL"));
    assert!(!out.contains("Commandlist\\RabbitFX\\SetTextures"));

    // Entire shadowed `if $dresscolor == 0 ... elif $dresscolor == 1 ... endif` block (and ps-t1) removed.
    assert!(!out.contains("ps-t1 = ResourceL"));
    assert!(!out.contains("ps-t3 = ResourceD1"));
    assert!(!out.contains("ps-t3 = ResourceD2"));
    assert_eq!(out.matches("if $dresscolor == 0").count(), 1);
    assert_eq!(out.matches("elif $dresscolor == 1").count(), 1);

    // Mixed branch retains `$kept_flag = 1` and prunes only the emptied trailing `elif $keep_branch == 1`.
    assert!(out.contains("if $keep_branch == 0"));
    assert!(out.contains("$kept_flag = 1"));
    assert!(!out.contains("elif $keep_branch == 1"));

    // Leading emptied branch before live `else` retains its `if` header to preserve negation semantics.
    assert!(out.contains("if $invert_guard == 0"));
    assert!(out.contains("$else_only = 1"));

    // Distinct non-RabbitFX resource on the same slot is NOT dropped.
    assert!(out.contains("ps-t3 = ResourceAlt"));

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
fn rabbitfx_before_handling_skip_relocates_into_guarded_draw_block_with_balanced_snapshot() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_before_skip");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Face0.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Face1.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/C3Slot7.dds"), 99);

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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
$active = 1
hash = 91cff509
match_first_index = 62082
match_index_count = 13404
if $body == 1
Resource\\RabbitFX\\Diffuse = ref ResourceFace0
else
Resource\\RabbitFX\\Diffuse = ref ResourceFace1
endif
run = Commandlist\\RabbitFX\\SetTextures
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    drawindexed = 13404, 62082, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3]
$active = 1
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    ps-t7 = ResourceC3Slot7
    drawindexed = 100, 75486, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideFaceA]
hash = 0e13b9ce
this = ResourceFace0

[ResourceFace0]
filename = Textures/Face0.dds

[ResourceFace1]
filename = Textures/Face1.dds

[ResourceC3Slot7]
filename = Textures/C3Slot7.dds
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

    let trig_start = out.find("[CommandListTriggerResourceOverrides]").unwrap();
    let cleanup_start = out.find("[CommandListCleanupSharedResources]").unwrap();
    let c2_start = out.find("[TextureOverrideComponent2]").unwrap();
    let c3_start = out.find("[TextureOverrideComponent3]").unwrap();
    let c2_body = &out[c2_start..c3_start];

    // Pre-skip RabbitFX lines and `SetTextures` are removed from outside the guard.
    let c2_skip = c2_body.find("handling = skip").unwrap();
    let c2_ovr = c2_body.find("run = CommandListOverrideSharedResources").unwrap();
    let c2_draw = c2_body.find("drawindexed = 13404, 62082, 0").unwrap();
    assert!(!c2_body[..c2_skip].contains("Resource\\RabbitFX\\Diffuse"));
    assert!(!c2_body[..c2_skip].contains("if $body == 1"));
    assert!(!c2_body.contains("Commandlist\\RabbitFX\\SetTextures"));

    // Converted `if $body == 1 ... else ... endif` filter block lands inside `if $mod_enabled`
    // right after `CommandListOverrideSharedResources` and before `drawindexed`.
    let reloc_if = c2_body.find("if $body == 1").unwrap();
    let filter0 = c2_body.find("ps-t[Filter_C2_D_33aaaaf0] = ref ResourceFace0").unwrap();
    let filter1 = c2_body.find("ps-t[Filter_C2_D_33aaaaf0] = ref ResourceFace1").unwrap();
    assert!(c2_ovr < reloc_if && reloc_if < filter0 && filter0 < filter1 && filter1 < c2_draw);
    assert!(!out.contains("[TextureOverrideFaceA]"));

    // 3A keeps `SnapshotInitialTextures` inside `[CommandListTriggerResourceOverrides]` (1:1 paired
    // with `Cleanup` inside `if $mod_enabled`, never leaked before `hash = 91cff509` or `handling = skip`).
    assert!(out[trig_start..cleanup_start].contains("run = SnapshotInitialTextures"));
    assert!(!c2_body.contains("SnapshotInitialTextures"));

    // C3 converts cleanly while C2 keeps balanced snapshot/restore and passes all invariants.
    assert!(out[c3_start..].contains("ps-t[FilterC3Slot7] = ref ResourceC3Slot7"));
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
fn pre_guard_null_slot_unbind_keeps_snapshot_paired_inside_trigger() {
    let dir = std::env::temp_dir().join("wmf_test_pre_guard_null_unbind");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Diff3.dds"), 99);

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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t3
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
ps-t8 = null
if $mod_enabled
    if ResourceMergedSkeleton !== null
        handling = skip
        run = CommandListTriggerResourceOverrides
        run = CommandListOverrideSharedResources
        drawindexed = 100, 75486, 0
        run = CommandListCleanupSharedResources
    endif
endif

[TextureOverrideDiff3]
hash = 1cf10f04
if $object_detected
    this = ResourceDiff3
endif

[ResourceDiff3]
filename = Textures/Diff3.dds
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

    let trig_start = out.find("[CommandListTriggerResourceOverrides]").unwrap();
    let cleanup_start = out.find("[CommandListCleanupSharedResources]").unwrap();
    let c3_start = out.find("[TextureOverrideComponent3]").unwrap();

    // Pre-guard `ps-t8 = null` does not leak `SnapshotInitialTextures` outside `if $mod_enabled`;
    // 3A keeps `run = SnapshotInitialTextures` inside `[CommandListTriggerResourceOverrides]`.
    assert!(out[trig_start..cleanup_start].contains("run = SnapshotInitialTextures"));
    assert!(!out[c3_start..].contains("run = SnapshotInitialTextures"));
    assert!(out[c3_start..].contains("ps-t[FilterDiff3] = ref ResourceDiff3"));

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
fn rabbitfx_tsr_expands_unclaimed_state_variants_and_stays_idempotent() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_state_variants");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/D.dds"), 99);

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
            derive: HashMap::from([("wet".to_string(), vec!["86c4b5fd".to_string()])]),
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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 8d8097bc
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    Resource\\RabbitFX\\Diffuse = ref ResourceD
    run = Commandlist\\RabbitFX\\SetTextures
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceD]
filename = Textures/D.dds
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
    assert!(out.contains("match_dhash = 1111222233334444"));
    assert!(out.contains("match_dhash = 5555666677778888"));
    assert!(!out.contains("Commandlist\\RabbitFX\\SetTextures"));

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
fn rabbitfx_before_skip_full_wwmi_template_and_mixed_cutout_relocate_cleanly() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_pre_skip_hiyuki");
    let _ = std::fs::remove_dir_all(&dir);
    for name in ["Tex0.dds", "Tex1.dds", "Cutout.dds"] {
        write_test_dx10_dds(&dir.join("Textures").join(name), 99);
    }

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
    textures.insert(
        "d4c3878d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![2],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("338eaaf0e0b2f080:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "fc6b51c6".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("e5a4d6076808698b:7s").unwrap()],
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

[TextureOverrideComponent2]
$active = 1
hash = 91cff509
match_first_index = 62082
match_index_count = 13404
if $body == 1
Resource\\RabbitFX\\Diffuse = ref ResourceTexture0
else
Resource\\RabbitFX\\Diffuse = ref ResourceTexture1
endif
run = Commandlist\\RabbitFX\\SetTextures
$object_detected = 1
if $mod_enabled
    if $merge_status_id_2 != 2
        $\\WWMIv1\\vg_offset = 56
        $\\WWMIv1\\vg_count = 21
\t\t$merge_status_id = $merge_status_id_2
\t\trun = CommandListMergeSkeleton
\t\t$merge_status_id_2 = $merge_status_id
\tendif
    if ResourceMergedSkeleton !== null
        handling = skip
        run = CommandListTriggerResourceOverrides
        run = CommandListOverrideSharedResources
        ; Draw Component 2
        drawindexed = 13404, 62082, 0
        run = CommandListCleanupSharedResources
    endif
endif

[TextureOverrideComponent0]
hash = 91cff509
if $mixed == 1
    $mixed_flag = 1
    Resource\\RabbitFX\\Diffuse = ref ResourceTexture0
else
    Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout
endif
run = Commandlist\\RabbitFX\\SetTextures
if $mod_enabled
    handling = skip
    drawindexed = 100, 0, 0
endif

[ResourceTexture0]
filename = Textures/Tex0.dds

[ResourceTexture1]
filename = Textures/Tex1.dds

[ResourceCutout]
filename = Textures/Cutout.dds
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

    let c2_start = out.find("[TextureOverrideComponent2]").unwrap();
    let c0_start = out.find("[TextureOverrideComponent0]").unwrap();
    let res_start = out.find("[ResourceTexture0]").unwrap();
    let c2_body = &out[c2_start..c0_start];
    let c0_body = &out[c0_start..res_start];

    // Component2: pre-skip RabbitFX + `if $body == 1` removed, dual-form filters relocated cleanly
    // inside `if ResourceMergedSkeleton !== null` after OverrideSharedResources and before `; Draw`.
    assert!(!c2_body.contains("Resource\\RabbitFX\\Diffuse"));
    assert!(!c2_body.contains("Commandlist\\RabbitFX\\SetTextures"));
    let ovr_pos = c2_body.find("run = CommandListOverrideSharedResources").unwrap();
    let reloc_pos = c2_body.find("if $body == 1").unwrap();
    let draw_comment_pos = c2_body.find("; Draw Component 2").unwrap();
    assert!(ovr_pos < reloc_pos && reloc_pos < draw_comment_pos);
    assert!(c2_body.contains("ps-t[Filter_C2_D_33aaaaf0] = ref ResourceTexture0"));
    assert!(c2_body.contains("ps-t[Filter_C2_D_338eaaf0] = ref ResourceTexture0"));
    assert!(c2_body.contains("ps-t[Filter_C2_D_33aaaaf0] = ref ResourceTexture1"));
    assert!(c2_body.contains("ps-t[Filter_C2_D_338eaaf0] = ref ResourceTexture1"));

    // Component0: mixed branch retains `$mixed_flag = 1`, `Cutoutmap`, and pre-skip `SetTextures`,
    // while relocating Diffuse after `handling = skip` (right before `drawindexed`, NOT after pre-skip SetTextures).
    assert!(c0_body.contains("$mixed_flag = 1"));
    assert!(c0_body.contains("Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout"));
    assert!(c0_body.contains("run = Commandlist\\RabbitFX\\SetTextures"));
    let c0_skip = c0_body.find("handling = skip").unwrap();
    let c0_flt = c0_body.find("ps-t[FilterTexture0] = ref ResourceTexture0").unwrap();
    let c0_draw = c0_body.find("drawindexed = 100, 0, 0").unwrap();
    assert!(c0_skip < c0_flt && c0_flt < c0_draw);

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

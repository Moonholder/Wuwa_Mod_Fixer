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

#[test]
fn orphan_rabbitfx_set_textures_is_pruned_when_component_uses_dhash_filters() {
    let dir = std::env::temp_dir().join("wmf_test_orphan_rabbitfx_set_textures");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Face.dds"), 99);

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
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    if $key_2 == 1
        ps-t1 = ref ResourceFace
        run = Commandlist\\RabbitFX\\SetTextures
    endif
    drawindexed = 14256, 75027, 0
    run = CommandListCleanupSharedResources
endif

[ResourceFace]
filename = Textures/Face.dds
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

    assert!(out.contains("ps-t[FilterFace] = ref ResourceFace"), "{out}");
    assert!(!out.contains("Commandlist\\RabbitFX\\SetTextures"), "{out}");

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
fn rabbitfx_mutually_exclusive_else_and_multi_submesh_ps_t_branches_convert_instead_of_dropping() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_mutually_exclusive_else_submesh");
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("3_0.dds", 98u32),
        ("3_1.dds", 77u32),
        ("3_2.dds", 61u32),
        ("3_3.dds", 99u32),
        ("3_0_1.dds", 98u32),
        ("3_1_1.dds", 77u32),
        ("3_1_2.dds", 77u32),
        ("3_2_1.dds", 61u32),
        ("3_3_1.dds", 99u32),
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
    let cfg = CharacterConfig {
        textures,
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t6
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideTextureX]
hash = 7a96109f
match_priority = 1
$check_val = 2

[TextureOverrideComponent3]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources

    if $check_val < 0
        Resource\\RabbitFX\\Diffuse = ref ResourceTexture3_3
        Resource\\RabbitFX\\Lightmap = ref ResourceTexture3_1
        Resource\\RabbitFX\\Normalmap = ref ResourceTexture3_0
        Resource\\RabbitFX\\Materialmap = ref ResourceTexture3_2
        run = Commandlist\\RabbitFX\\SetTextures
    else
        ps-t9 = ref ResourceTexture3_3
    endif
    drawindexed = 100, 0, 0

    if $check_val < 0
        Resource\\RabbitFX\\Diffuse = ref ResourceTexture3_3_1
        Resource\\RabbitFX\\Lightmap = ref ResourceTexture3_1_1
        Resource\\RabbitFX\\Normalmap = ref ResourceTexture3_0_1
        Resource\\RabbitFX\\Materialmap = ref ResourceTexture3_2_1
        run = Commandlist\\RabbitFX\\SetTextures
    else
        ps-t5 = ref ResourceTexture3_3_1
        ps-t7 = ref ResourceTexture3_1_1
        ps-t8 = ref ResourceTexture3_0_1
        ps-t13 = ref ResourceTexture3_2_1
        ps-t9 = ref ResourceTexture3_3_1
    endif
    drawindexed = 200, 100, 0

    if $check_val < 0
        Resource\\RabbitFX\\Diffuse = ref ResourceTexture3_3_1
        Resource\\RabbitFX\\Lightmap = ref ResourceTexture3_1_2
        Resource\\RabbitFX\\Normalmap = ref ResourceTexture3_0_1
        Resource\\RabbitFX\\Materialmap = ref ResourceTexture3_2_1
        run = Commandlist\\RabbitFX\\SetTextures
    else
        ps-t7 = ref ResourceTexture3_1_2
    endif
    drawindexed = 50, 300, 0

    run = CommandListCleanupSharedResources
endif

[ResourceTexture3_0]
filename = Textures/3_0.dds
[ResourceTexture3_1]
filename = Textures/3_1.dds
[ResourceTexture3_2]
filename = Textures/3_2.dds
[ResourceTexture3_3]
filename = Textures/3_3.dds
[ResourceTexture3_0_1]
filename = Textures/3_0_1.dds
[ResourceTexture3_1_1]
filename = Textures/3_1_1.dds
[ResourceTexture3_1_2]
filename = Textures/3_1_2.dds
[ResourceTexture3_2_1]
filename = Textures/3_2_1.dds
[ResourceTexture3_3_1]
filename = Textures/3_3_1.dds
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

    assert!(!out.contains("Commandlist\\RabbitFX\\SetTextures"), "{out}");
    assert!(out.contains("CheckTextureOverride = ps-t1"), "{out}");
    assert!(out.contains("CheckTextureOverride = ps-t6"), "{out}");

    let c3_start = out.find("[TextureOverrideComponent3]").unwrap();
    let res_start = out.find("[ResourceTexture3_0]").unwrap();
    let c3 = &out[c3_start..res_start];
    assert_eq!(c3.matches("else").count(), 3, "{c3}");

    // All three `else` branches retain and convert their fallback `ps-t7`/`ps-t8`/`ps-t9` bindings.
    assert!(!c3.contains("ps-t7 ="), "{c3}");
    assert!(!c3.contains("ps-t8 ="), "{c3}");
    assert!(!c3.contains("ps-t9 ="), "{c3}");
    assert!(c3.contains("ps-t5 = ref ResourceTexture3_3_1"), "{c3}");
    assert!(c3.contains("ps-t13 = ref ResourceTexture3_2_1"), "{c3}");
    assert_eq!(
        c3.matches("ps-t[Filter_C3_D_9ad19ad2] = ref ResourceTexture3_3\n")
            .count(),
        2,
        "{c3}"
    );
    assert_eq!(
        c3.matches("ps-t[Filter_C3_D_9ad19ad2] = ref ResourceTexture3_3_1")
            .count(),
        3,
        "{c3}"
    );
    assert_eq!(
        c3.matches("ps-t[Filter_C3_L_2237378c] = ref ResourceTexture3_1_1")
            .count(),
        2,
        "{c3}"
    );
    assert_eq!(
        c3.matches("ps-t[Filter_C3_N_8e959ad5] = ref ResourceTexture3_0_1")
            .count(),
        3,
        "{c3}"
    );
    assert_eq!(
        c3.matches("ps-t[Filter_C3_L_2237378c] = ref ResourceTexture3_1_2")
            .count(),
        2,
        "{c3}"
    );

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
fn rabbitfx_shadowmap_and_claimed_charged_state_both_convert_cleanly() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_shadowmap_charged");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Diff3.dds"), 99);
    std::fs::write(dir.join("Textures/Mat3.jpg"), b"jpg").unwrap();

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
            dh: vec![DHashEntry::parse("75794dab59eca8ab:7s").unwrap()],
            derive: HashMap::from([("Charged".to_string(), vec!["86c4b5fd".to_string()])]),
            ..Default::default()
        },
    );
    textures.insert(
        "86c4b5fd".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                slot: Some(vec![3]),
                ..Default::default()
            }),
            replace: vec!["f857b2b4".to_string()],
            dh: vec![DHashEntry::parse("75794dab79eca8ab:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "548c9e3d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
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
hash = 8d8097bc
$object_detected = 1
if $mod_enabled
    handling = skip
    Resource\\RabbitFX\\Diffuse = ref ResourceDiff3
    Resource\\RabbitFX\\Shadowmap = ref ResourceMat3
    run = Commandlist\\RabbitFX\\SetTextures
    drawindexed = 100, 0, 0
endif

[ResourceDiff3]
filename = Textures/Diff3.dds

[ResourceMat3]
filename = Textures/Mat3.jpg

[TextureOverrideDiff3Charged]
hash = f857b2b4
if $object_detected
    this = ResourceDiff3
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

    assert!(out.contains("match_dhash = 75794dab59eca8ab"), "{out}");
    assert!(out.contains("match_dhash = 75794dab79eca8ab"), "{out}");
    assert!(out.contains("match_dhash = 4080000000404040"), "{out}");
    assert!(!out.contains("Resource\\RabbitFX\\Shadowmap"), "{out}");
    assert!(!out.contains("Commandlist\\RabbitFX\\SetTextures"), "{out}");
    assert!(!out.contains("[TextureOverrideDiff3Charged]"), "{out}");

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
fn duplicate_component_section_headers_convert_independently_by_index() {
    let dir = std::env::temp_dir().join("wmf_test_dup_component_sec_idx");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/DiffA.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/DiffB.dds"), 99);

    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["8287b2f2".to_string()],
            new: "8287b2f2".to_string(),
        }],
        textures: HashMap::from([(
            "3da8e9c1".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "D".to_string(),
                    slot: Some(vec![2]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("3b3c3c3c3c3c3c3c:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t2
CheckTextureOverride = vs-cb3

[TextureOverrideComponent3]
hash = 8287b2f2
match_first_index = 0
match_index_count = 300
$object_detected = 1
if $toggle == 0
    ps-t2 = ref ResourceDiffA
else
    ps-t2 = ref ResourceDiffB
endif
drawindexed = 300, 0, 0

[TextureOverrideComponent3]
hash = 8287b2f2
match_first_index = 300
match_index_count = 600
$object_detected = 1
if $toggle == 0
    ps-t2 = ref ResourceDiffB
else
    ps-t2 = ref ResourceDiffA
endif
drawindexed = 600, 300, 0

[ResourceDiffA]
filename = Textures/DiffA.dds

[ResourceDiffB]
filename = Textures/DiffB.dds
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

    assert_eq!(out.matches("[TextureOverrideComponent3]").count(), 2, "{out}");
    assert_eq!(out.matches("if $toggle == 0").count(), 2, "{out}");
    assert_eq!(out.matches("else").count(), 2, "{out}");
    assert_eq!(
        out.matches("ps-t[Filter_C3_D_3b3c3c3c] = ref ResourceDiffA").count(),
        2,
        "{out}"
    );
    assert_eq!(
        out.matches("ps-t[Filter_C3_D_3b3c3c3c] = ref ResourceDiffB").count(),
        2,
        "{out}"
    );

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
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
fn rabbitfx_suffixed_lod0_components_convert_without_touching_unowned_lod1() {
    let mut textures = HashMap::new();
    textures.insert(
        "e8349ade".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("288839655351e5e4:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "39067860".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![1],
                type_: "L".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("80404c0000000000:3u").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["3b64306a".to_string()],
            new: "3b64306a".to_string(),
        }],
        textures,
        ..Default::default()
    };

    let dir = std::env::temp_dir().join(format!(
        "rabbitfx_lod0_suffix_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Hair_Diffuse.png"), 99);
    write_test_dx10_dds(&dir.join("Textures/Face_LM.dds"), 77);

    let ini = "\
[TextureOverrideComponent0_LOD0]
hash = 3b64306a
match_first_index = 0
match_index_count = 20601
match_priority = -1
$object_detected = 1
    Resource\\RabbitFX\\Diffuse = ref ResourceDiffuse0
    run = CommandList\\RabbitFX\\SetTextures

[TextureOverrideComponent0_LOD1]
hash = cc6a8cda
match_first_index = 0
match_index_count = 30189
match_priority = -1
$object_detected = 1
    Resource\\RabbitFX\\Diffuse = ref ResourceDiffuse0
    run = CommandList\\RabbitFX\\SetTextures

[TextureOverrideComponent1_LOD0]
hash = 3b64306a
match_first_index = 20601
match_index_count = 14754
match_priority = -1
    Resource\\RabbitFX\\Lightmap = ref ResourceLightmap1
    run = CommandList\\RabbitFX\\SetTextures

[ResourceDiffuse0]
filename = Textures/Hair_Diffuse.png

[ResourceLightmap1]
filename = Textures/Face_LM.dds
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

    assert!(out.contains("match_dhash = 288839655351e5e4"), "{out}");
    assert!(out.contains("match_dhash = 80404c0000000000"), "{out}");
    assert!(out.contains("ps-t[FilterDiffuse0] = ref ResourceDiffuse0"), "{out}");
    assert!(out.contains("ps-t[FilterLightmap1] = ref ResourceLightmap1"), "{out}");

    let lod1_start = out.find("[TextureOverrideComponent0_LOD1]").unwrap();
    let c1_start = out.find("[TextureOverrideComponent1_LOD0]").unwrap();
    let lod1_body = &out[lod1_start..c1_start];
    assert!(
        lod1_body.contains("Resource\\RabbitFX\\Diffuse = ref ResourceDiffuse0"),
        "{lod1_body}"
    );
    assert!(!lod1_body.contains("ps-t[Filter"), "{lod1_body}");
    assert!(!lod1_body.contains("SnapshotInitialTextures"), "{lod1_body}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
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
fn early_character_bone_cb_components_convert_to_dhash() {
    use wuwa_mod_core::config::Replacement;

    let dir = std::env::temp_dir().join("wmf_test_early_bone_cb_dhash");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Comp0_D.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "f53d53ca".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            replace: vec!["7404e947".to_string()],
            dh: vec![DHashEntry::parse("2b0e82edd58d8e4e:7s").unwrap()],
            ..Default::default()
        },
    );
    let baizhi_cfg = CharacterConfig {
        main_hashes: vec![
            Replacement {
                old: vec!["4a2b2eca".to_string()],
                new: "3cb91e7f".to_string(),
            },
            Replacement {
                old: vec!["d8d2286b".to_string()],
                new: "d8d2286b".to_string(),
            },
        ],
        textures,
        ..Default::default()
    };
    let unrelated_cfg = CharacterConfig {
        main_hashes: vec![
            Replacement {
                old: vec!["11111111".to_string()],
                new: "22222222".to_string(),
            },
            Replacement {
                old: vec!["33333333".to_string()],
                new: "44444444".to_string(),
            },
        ],
        ..Default::default()
    };

    let ini = "\
[CommandListOverrideTextures]
checktextureoverride = ps-t0
checktextureoverride = ps-t1

[TextureOverrideComponent0]
hash = f02baf77
match_first_index = 0
match_index_count = 10371
if $mod_enabled
    handling = skip
    run = CommandListOverrideTextures
    drawindexed = 10371, 0, 0
endif

[TextureOverrideTexture0]
hash = f53d53ca
match_priority = 0
this = ResourceTexture0

[ResourceTexture0]
filename = Textures/Comp0_D.dds

[TextureOverrideVertexLimitRaiseShapeKeyOffsets]
hash = d8d2286b
match_priority = 0
";
    let mut doc = IniCstDocument::parse(ini);
    assert!(!wuwa_mod_core::domain::asset_inventory::ini_uses_early_bone_cb_components(&doc, &unrelated_cfg));
    assert!(wuwa_mod_core::domain::asset_inventory::ini_uses_early_bone_cb_components(&doc, &baizhi_cfg));
    assert!(convert_document_with_dir(
        &mut doc,
        &baizhi_cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));
    let out = doc.to_string();
    assert!(out.contains("match_dhash = 2b0e82edd58d8e4e"), "{out}");
    assert!(out.contains("ps-t[FilterTexture0] = ref ResourceTexture0"), "{out}");
    assert!(out.contains("run = SnapshotInitialTextures"), "{out}");
    assert!(out.contains("post run = RestoreInitialTextures"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
    assert!(!convert_document_with_dir(
        &mut doc,
        &baizhi_cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_package_dhash_lifecycle_skips_unowned_lod_components() {
    use wuwa_mod_core::config::Replacement;
    use wuwa_mod_core::domain::dhash_lifecycle::finalize_pipeline_dhash_lifecycle_with_context;

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["3b64306a".to_string()],
            new: "3b64306a".to_string(),
        }],
        ..Default::default()
    };
    let ini = "\
[TextureOverrideComponent0_LOD0]
hash = 3b64306a
match_first_index = 0
match_index_count = 100
if $mod_enabled
    ps-t[FilterDiffuse0] = ref ResourceDiffuse0
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent0_LOD1]
hash = cc6a8cda
match_first_index = 0
match_index_count = 50
if $mod_enabled
    drawindexed = 50, 0, 0
endif

[TextureOverrideComponent0_LOD2]
hash = 2257688d
match_first_index = 0
match_index_count = 20
if $mod_enabled
    drawindexed = 20, 0, 0
endif

[FilterDiffuse0]
match_format = BC7_UNORM_SRGB
match_dhash = 1122334455667788

[ResourceDiffuse0]
filename = Textures/Diffuse0.dds
";
    let mut doc = IniCstDocument::parse(ini);
    let configs = vec![("RoverMale", &cfg)];
    let dhash_indices = HashMap::new();
    let modified = finalize_pipeline_dhash_lifecycle_with_context(
        &mut doc,
        &configs,
        &dhash_indices,
        &HashSet::new(),
        None,
        None,
        None,
        None,
    );
    assert!(modified);
    let out = doc.to_string();

    let lod0_start = out.find("[TextureOverrideComponent0_LOD0]").unwrap();
    let lod1_start = out.find("[TextureOverrideComponent0_LOD1]").unwrap();
    let lod2_start = out.find("[TextureOverrideComponent0_LOD2]").unwrap();
    let filter_start = out.find("\n[FilterDiffuse0]").unwrap();

    let lod0 = &out[lod0_start..lod1_start];
    let lod1 = &out[lod1_start..lod2_start];
    let lod2 = &out[lod2_start..filter_start];

    assert!(lod0.contains("run = SnapshotInitialTextures"), "{lod0}");
    assert!(lod0.contains("post run = RestoreInitialTextures"), "{lod0}");
    assert!(!lod1.contains("SnapshotInitialTextures"), "{lod1}");
    assert!(!lod1.contains("RestoreInitialTextures"), "{lod1}");
    assert!(!lod2.contains("SnapshotInitialTextures"), "{lod2}");
    assert!(!lod2.contains("RestoreInitialTextures"), "{lod2}");
}

#[test]
fn rabbitfx_null_clears_and_single_owner_chained_helper_convert_cleanly() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_null_clear_chained_helper");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/EyeA.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/EyeB.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Glow.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "89905b77".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![6],
                type_: "D".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("0c3270b6b2713000:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["efd45ce3".to_string()],
            new: "efd45ce3".to_string(),
        }],
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent6]
hash = efd45ce3
match_first_index = 262077
match_index_count = 2040
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListEyeEmission
    run = CommandListBindEyeTSR
    drawindexed = 2040, 935040, 0
endif

[CommandListEyeEmission]
Resource\\RabbitFX\\GlowMap = ref ResourceGlow
Resource\\RabbitFX\\FXMap = null
run = CommandList\\RabbitFX\\Run

[CommandListBindEyeTSR]
if $eye_style == 0
    Resource\\RabbitFX\\Diffuse = ref ResourceEyeA
else
    Resource\\RabbitFX\\Diffuse = ref ResourceEyeB
endif
run = CommandListBindDiffuseTSR

[CommandListBindDiffuseTSR]
Resource\\RabbitFX\\Lightmap = null
Resource\\RabbitFX\\Normalmap = null
Resource\\RabbitFX\\Materialmap = null
Resource\\RabbitFX\\Cutoutmap = null
Resource\\RabbitFX\\Specialmap = null
run = CommandList\\RabbitFX\\SetTextures

[ResourceEyeA]
filename = Textures/EyeA.dds

[ResourceEyeB]
filename = Textures/EyeB.dds

[ResourceGlow]
filename = Textures/Glow.dds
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

    assert!(out.contains("match_dhash = 0c3270b6b2713000"), "{out}");
    assert!(out.contains("ps-t[Filter_C6_D_0c3270b6] = ref ResourceEyeA"), "{out}");
    assert!(out.contains("ps-t[Filter_C6_D_0c3270b6] = ref ResourceEyeB"), "{out}");
    assert!(!out.contains("CommandList\\RabbitFX\\SetTextures"), "{out}");
    assert!(!out.contains("Resource\\RabbitFX\\Cutoutmap = null"), "{out}");
    assert!(!out.contains("Resource\\RabbitFX\\Specialmap = null"), "{out}");
    assert!(!out.contains("run = CommandListBindDiffuseTSR"), "{out}");
    // Non-TSR Run + GlowMap + FXMap = null must stay untouched.
    assert!(out.contains("Resource\\RabbitFX\\GlowMap = ref ResourceGlow"), "{out}");
    assert!(out.contains("Resource\\RabbitFX\\FXMap = null"), "{out}");
    assert!(out.contains("run = CommandList\\RabbitFX\\Run"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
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
fn rabbitfx_preserves_null_clears_with_cutout_and_skips_shared_or_customshader_helpers() {
    let dir = std::env::temp_dir().join("wmf_test_rfx_strict_helper_boundaries");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Diff3.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Cutout.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "b5a883f0".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("168f4e33275f36b3:7s").unwrap()],
            ..Default::default()
        },
    );
    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["efd45ce3".to_string()],
            new: "efd45ce3".to_string(),
        }],
        textures,
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent3]
hash = efd45ce3
match_first_index = 0
match_index_count = 300
$object_detected = 1
if $mod_enabled
    handling = skip
    Resource\\RabbitFX\\Diffuse = ref ResourceDiff3
    Resource\\RabbitFX\\Lightmap = null
    Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout
    run = CommandList\\RabbitFX\\SetTextures
    run = CommandListSharedWithCustomShader
    drawindexed = 300, 0, 0
endif

[CustomShaderAlpha]
blend = ADD BLEND_FACTOR INV_BLEND_FACTOR
run = CommandListSharedWithCustomShader
drawindexed = 100, 0, 0

[CommandListSharedWithCustomShader]
Resource\\RabbitFX\\Diffuse = ref ResourceDiff3
Resource\\RabbitFX\\Lightmap = null
run = CommandList\\RabbitFX\\SetTextures

[ResourceDiff3]
filename = Textures/Diff3.dds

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

    // Component 3 converted Diffuse, but because Cutoutmap is non-null it MUST keep Lightmap = null and SetTextures.
    let c3_end = out.find("[CustomShaderAlpha]").unwrap();
    let c3_body = &out[..c3_end];
    assert!(c3_body.contains("ps-t[FilterDiff3] = ref ResourceDiff3"), "{c3_body}");
    assert!(c3_body.contains("Resource\\RabbitFX\\Lightmap = null"), "{c3_body}");
    assert!(
        c3_body.contains("Resource\\RabbitFX\\Cutoutmap = ref ResourceCutout"),
        "{c3_body}"
    );
    assert!(
        c3_body.contains("run = CommandList\\RabbitFX\\SetTextures"),
        "{c3_body}"
    );

    // Helper also called by CustomShaderAlpha MUST stay untouched.
    let helper_start = out.find("[CommandListSharedWithCustomShader]").unwrap();
    let helper_end = out.find("[ResourceDiff3]").unwrap();
    let helper_body = &out[helper_start..helper_end];
    assert!(
        helper_body.contains("Resource\\RabbitFX\\Diffuse = ref ResourceDiff3"),
        "{helper_body}"
    );
    assert!(
        helper_body.contains("Resource\\RabbitFX\\Lightmap = null"),
        "{helper_body}"
    );
    assert!(
        helper_body.contains("run = CommandList\\RabbitFX\\SetTextures"),
        "{helper_body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn alpha_suffixed_component_section_like_component1damage_converts_and_gets_lifecycle() {
    let dir = std::env::temp_dir().join("wmf_test_component1damage_suffix");
    let _ = std::fs::remove_dir_all(&dir);
    write_test_dx10_dds(&dir.join("Textures/Comp1_D.dds"), 99);

    let cfg = CharacterConfig {
        main_hashes: vec![wuwa_mod_core::config::Replacement {
            old: vec!["12b90236".to_string()],
            new: "c99c5635".to_string(),
        }],
        textures: HashMap::from([(
            "988c2332".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![1],
                    type_: "D".to_string(),
                    slot: Some(vec![2]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("89b3999596954f95:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let ini = "\
[TextureOverrideComponent1]
hash = c99c5635
match_first_index = 11400
match_index_count = 29532
$object_detected = 1
if $mod_enabled
    handling = skip
    drawindexed = 14112, 0, 0
endif

[TextureOverrideComponent1damage]
hash = c99c5635
match_first_index = 11400
match_index_count = 29532
$object_detected = 1
if $mod_enabled
    handling = skip
    drawindexed = 14112, 0, 0
endif

[TextureOverrideTexture8]
hash = 988c2332
match_priority = 0
this = ResourceTexture8

[ResourceTexture8]
filename = Textures/Comp1_D.dds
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

    let c1_start = out.find("[TextureOverrideComponent1]\n").unwrap();
    let dmg_start = out.find("[TextureOverrideComponent1damage]\n").unwrap();
    let filter_start = out.find("\n[FilterTexture8]").unwrap();
    let c1_body = &out[c1_start..dmg_start];
    let dmg_body = &out[dmg_start..filter_start];

    assert!(
        c1_body.contains("ps-t[FilterTexture8] = ref ResourceTexture8"),
        "{c1_body}"
    );
    assert!(
        dmg_body.contains("ps-t[FilterTexture8] = ref ResourceTexture8"),
        "{dmg_body}"
    );
    assert!(c1_body.contains("run = SnapshotInitialTextures"), "{c1_body}");
    assert!(c1_body.contains("post run = RestoreInitialTextures"), "{c1_body}");
    assert!(dmg_body.contains("run = SnapshotInitialTextures"), "{dmg_body}");
    assert!(dmg_body.contains("post run = RestoreInitialTextures"), "{dmg_body}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
    assert!(!convert_document_with_dir(
        &mut doc,
        &cfg,
        &HashMap::new(),
        &HashSet::new(),
        Some(&dir),
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

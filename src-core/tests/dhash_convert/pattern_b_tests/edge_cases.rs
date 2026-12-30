use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::{convert_document, convert_document_with_dir},
};

use crate::write_test_dx10_dds;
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

#[test]
fn standalone_null_unbind_converts_to_dhash_filter_without_sibling_propagation() {
    let dir = std::env::temp_dir().join(format!("wmf_standalone_null_unbind_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/A1U.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "0b71b442".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("152747b686823422:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "5d109d68".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3, 5],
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
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t8
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    ; @wmf(rule=hiyuki_slot_fix,rev=1,base_rev=0,orig=ps-t7,sig=13ae4be5)
    ps-t8 = null
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 50, 100, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideA1U]
hash = 0b71b442
if $object_detected
    this = ResourceA1U
endif

[ResourceA1U]
filename = Textures/A1U.dds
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

    // Standalone `ps-t8 = null` converts to dHash-filtered null unbind so ult close-up shaders
    // that bind ult Diffuse on ps-t8 are never wiped to black.
    assert!(out.contains("ps-t[Filter_fb78746151495a7a] = null"), "{out}");
    assert!(!out.contains("ps-t8 = null"), "{out}");
    assert!(!out.contains("@wmf(rule=hiyuki_slot_fix"), "{out}");
    assert!(out.contains("[Filter_fb78746151495a7a]"), "{out}");
    assert!(out.contains("match_format = BC3_UNORM"), "{out}");
    assert!(out.contains("match_dhash = fb78746151495a7a"), "{out}");

    // Must not propagate `= null` to sibling Component5.
    let c5_start = out.find("[TextureOverrideComponent5]").unwrap();
    let c5_end = out[c5_start..].find("\n[").map(|o| c5_start + o).unwrap_or(out.len());
    assert!(
        !out[c5_start..c5_end].contains("= null"),
        "null unbind must not propagate to sibling Component5:\n{}",
        &out[c5_start..c5_end]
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
fn sequential_filter_commandlists_shadowed_default_and_embedded_state_peers() {
    let dir = std::env::temp_dir().join(format!("wmf_hiyuki_three_bugs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    write_test_dx10_dds(&dir.join("Textures/c3_m.dds"), 61);
    write_test_dx10_dds(&dir.join("Textures/c3_m_alt.dds"), 61);
    write_test_dx10_dds(&dir.join("Textures/c5_d_a.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/c5_d_b.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/c5_d_shoes.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "88cf890d".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                state: Some("normal".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("3808129524204198:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "d835bd5b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("380c089564204158:r8").unwrap()],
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
                state: Some("normal".to_string()),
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
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("f313e9aa2eae2916:7s").unwrap()],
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
global $key_5 = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListSetTexturesComponent3
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent5]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListSetTexturesComponent5
    drawindexed = 100, 0, 0
    run = CommandListSetTexturesComponent5_2
    drawindexed = 50, 100, 0
    run = CommandListSetTexturesComponent5_Shoes
    drawindexed = 40, 150, 0
    run = CommandListCleanupSharedResources
endif

[CommandListSetTexturesComponent3]
if $object_detected == 1
    ps-t2 = ref ResourceTexture_88cf890d
    if $key_5 == 2
        ps-t2 = ref ResourceTexture_88cf890d_alt
    endif
endif

[CommandListSetTexturesComponent5]
if $object_detected == 1
    ps-t3 = ref ResourceTexture_22f7e214_a
endif

[CommandListSetTexturesComponent5_2]
if $object_detected == 1
    ps-t3 = ref ResourceTexture_22f7e214_b
endif

[CommandListSetTexturesComponent5_Shoes]
if $object_detected == 1
    ps-t3 = ref ResourceTexture_22f7e214_shoes
endif

[ResourceTexture_88cf890d]
filename = Textures/c3_m.dds
[ResourceTexture_88cf890d_alt]
filename = Textures/c3_m_alt.dds
[ResourceTexture_22f7e214_a]
filename = Textures/c5_d_a.dds
[ResourceTexture_22f7e214_b]
filename = Textures/c5_d_b.dds
[ResourceTexture_22f7e214_shoes]
filename = Textures/c5_d_shoes.dds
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

    // 1. Sequential filter-binding CommandList passes in Component5 get `RestoreInitialTextures` between them.
    let c5_start = out.find("[TextureOverrideComponent5]").unwrap();
    let c5_end = out[c5_start..].find("\n[").map(|o| c5_start + o).unwrap_or(out.len());
    let c5_body = &out[c5_start..c5_end];
    assert!(
        c5_body.contains("run = RestoreInitialTextures\n    run = CommandListSetTexturesComponent5_2"),
        "{c5_body}"
    );
    assert!(
        c5_body.contains("run = RestoreInitialTextures\n    run = CommandListSetTexturesComponent5_Shoes"),
        "{c5_body}"
    );

    // 2. Dominating default in Component3 is deferred after `endif` so `$key_5 == 2` matches first.
    let cl3_start = out.find("[CommandListSetTexturesComponent3]").unwrap();
    let cl3_end = out[cl3_start..].find("\n[").map(|o| cl3_start + o).unwrap_or(out.len());
    let cl3_body = &out[cl3_start..cl3_end];
    let alt_pos = cl3_body.find("ResourceTexture_88cf890d_alt").unwrap();
    let def_pos = cl3_body.find("ResourceTexture_88cf890d\n").unwrap();
    let endif_pos = cl3_body.find("    endif").unwrap();
    assert!(alt_pos < endif_pos && endif_pos < def_pos, "{cl3_body}");

    // 3. Embedded normal-hash resources expand to both `normal` and `ult` peer filters without inflated confidence.
    assert!(out.contains("match_dhash = 3808129524204198"), "{out}");
    assert!(out.contains("match_dhash = 380c089564204158"), "{out}");
    assert!(out.contains("match_dhash = 43c7ad9a2bae2f1e"), "{out}");
    assert!(out.contains("match_dhash = f313e9aa2eae2916"), "{out}");
    assert!(!out.contains("match_confidence ="), "{out}");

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
fn unwraps_nested_native_format_guard_and_converts_instance_valid_slots() {
    let dir = std::env::temp_dir().join(format!(
        "wmf_nested_fmt_guard_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/c3_d_a.dds"), 99); // BC7_UNORM_SRGB
    write_test_dx10_dds(&dir.join("Textures/c3_d_b.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/c3_fx.dds"), 98); // BC7_UNORM (against 7s target)

    let mut textures = HashMap::new();
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                state: Some("normal".to_string()),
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
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("152747b686823422:7s").unwrap()],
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
[Constants]
global $mod_enabled = 1
global $instance_valid = 1
global $object_detected = 0
global $key_5 = 0
global $slot_original_format_t3 = 0
global $slot_original_format_t5 = 0

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled && $instance_valid
    if ResourceMergedSkeleton !== null
        handling = skip
        $slot_original_format_t3 = ps-t3->Format
        $slot_original_format_t5 = ps-t5->Format
        run = CommandListSetTexturesComponent3
        ps-t7 = ref ResourceTexture_3_6
        ps-t8 = null
        drawindexed = 100, 0, 0
    endif
endif

[CommandListSetTexturesComponent3]
if $object_detected == 1
    if $slot_original_format_t3 == DXGI_FORMAT_BC7_UNORM_SRGB
        if $key_5 == 2
            ps-t3 = ref ResourceTexture_1cf10f04_a
        else if $key_5 == 4
            ps-t3 = ref ResourceTexture_1cf10f04_a
        else
            ps-t3 = ref ResourceTexture_1cf10f04_b
        endif
    endif
    if $slot_original_format_t5 == DXGI_FORMAT_BC7_UNORM
        if $key_5 == 1
            ps-t5 = ref ResourceTexture_missing_fx
        endif
    endif
endif

[ResourceTexture_1cf10f04_a]
filename = Textures/c3_d_a.dds
[ResourceTexture_1cf10f04_b]
filename = Textures/c3_d_b.dds
[ResourceTexture_3_6]
filename = Textures/c3_fx.dds
[ResourceTexture_missing_fx]
filename = Textures/does_not_exist.dds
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

    // 1. Fully converted nested-if format guard on t3 is unwrapped while preserving inner `if $key_5` branches.
    let cl3_start = out.find("[CommandListSetTexturesComponent3]").unwrap();
    let cl3_end = out[cl3_start..].find("\n[").map(|o| cl3_start + o).unwrap_or(out.len());
    let cl3_body = &out[cl3_start..cl3_end];
    assert!(
        !cl3_body.contains("if $slot_original_format_t3"),
        "expected converted nested format guard on t3 to unwrap:\n{cl3_body}"
    );
    assert_eq!(
        cl3_body.matches("ResourceTexture_1cf10f04_a").count(),
        4,
        "both `$key_5 == 2` and `$key_5 == 4` branches must retain their normal+ult filter binds:\n{cl3_body}"
    );
    // 2. Unconverted nested-if format guard on t5 (missing resource) stays intact.
    assert!(
        cl3_body.contains("if $slot_original_format_t5 == DXGI_FORMAT_BC7_UNORM"),
        "unconverted nested guard on t5 must remain:\n{cl3_body}"
    );

    // 3. `$instance_valid` is treated as boilerplate, so BC7_UNORM on slot 7 and `ps-t8 = null` both convert.
    let c3_start = out.find("[TextureOverrideComponent3]").unwrap();
    let c3_end = out[c3_start..].find("\n[").map(|o| c3_start + o).unwrap_or(out.len());
    let c3_body = &out[c3_start..c3_end];
    assert!(
        !c3_body.contains("ps-t7 = ref ResourceTexture_3_6"),
        "slot 7 BC7_UNORM under $instance_valid should convert:\n{c3_body}"
    );
    assert!(
        !c3_body.contains("ps-t8 = null"),
        "slot 8 null unbind should convert:\n{c3_body}"
    );
    assert!(c3_body.contains("] = ref ResourceTexture_3_6"), "{c3_body}");
    assert!(c3_body.contains("] = null"), "{c3_body}");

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
fn local_slot_save_restore_bracket_and_post_draw_override_preserve_pattern_a() {
    let dir = std::env::temp_dir().join(format!(
        "wmf_local_bracket_preserve_pa_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_test_dx10_dds(&dir.join("Textures/Components-3 t=5d60bf24.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Components-3 t=5d60bf24_HH.dds"), 99);
    write_test_dx10_dds(&dir.join("Textures/Components-3 t=ef4a0b26.dds"), 99);

    let mut textures = HashMap::new();
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                state: Some("normal".to_string()),
                ..Default::default()
            }),
            replace: vec!["5d60bf24".to_string()],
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
                state: Some("ult".to_string()),
                ..Default::default()
            }),
            replace: vec!["ef4a0b26".to_string()],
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
global $object_detected = 0
global $color1 = 0
global $color2 = 0
global $toushi = 0

[TextureOverrideComponent3]
hash = 91cff509
$object_detected = 1
if $mod_enabled
    handling = skip
    drawindexed = 20460, 104790, 0
    if $toushi == 0
        ResourceMaskDiffuseRef = ref ps-t3
        if $color1 == 3
            ps-t3 = ResourceTexture11
        endif
        drawindexed = 6504, 258141, 0
        ps-t3 = ResourceMaskDiffuseRef
    endif
endif

[TextureOverrideTexture11]
hash = 1cf10f04
if $object_detected
    if $color1 == 0
        this = ResourceTexture11
    elif $color1 == 3
        this = ResourceTexture11_HH
    endif
endif

[TextureOverrideTexture36]
hash = 0b71b442
if $object_detected
    if $color2 == 0
        this = ResourceTexture36
    endif
endif

[ResourceMaskDiffuseRef]
[ResourceTexture11]
filename = Textures/Components-3 t=5d60bf24.dds
[ResourceTexture11_HH]
filename = Textures/Components-3 t=5d60bf24_HH.dds
[ResourceTexture36]
filename = Textures/Components-3 t=ef4a0b26.dds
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

    let c3_start = out.find("[TextureOverrideComponent3]").unwrap();
    let c3_end = out[c3_start..].find("\n[").map(|o| c3_start + o).unwrap_or(out.len());
    let c3_body = &out[c3_start..c3_end];

    assert!(
        c3_body.contains("= ref ResourceTexture11_HH"),
        "normal Pattern A diffuse was suppressed:\n{c3_body}"
    );
    assert!(
        c3_body.contains("= ref ResourceTexture36"),
        "ult Pattern A diffuse was suppressed:\n{c3_body}"
    );
    assert!(
        c3_body.contains("ResourceMaskDiffuseRef = ref ps-t3")
            && c3_body.contains("ps-t3 = ResourceTexture11")
            && c3_body.contains("ps-t3 = ResourceMaskDiffuseRef"),
        "local save/override/restore bracket should stay intact:\n{c3_body}"
    );
    assert!(!out.contains("[TextureOverrideTexture11]"), "{out}");
    assert!(!out.contains("[TextureOverrideTexture36]"), "{out}");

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

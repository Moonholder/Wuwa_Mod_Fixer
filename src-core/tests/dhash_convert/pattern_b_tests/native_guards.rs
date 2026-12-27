use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::convert_document_with_dir,
};

use crate::write_test_dx10_dds;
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
fn pattern_b_resolves_cross_component_embedded_hash_in_elif_guard_without_clobbering_primary_component() {
    let dir = std::env::temp_dir().join(format!("wmf_cross_comp_elif_embed_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("Components-3 t=1835d89c1.dds", 98u32),
        ("Components-3 t=5ac6e32b1.dds", 77u32),
        ("Components-3 t=e04710281.dds", 61u32),
        ("Components-3 t=90d785421.dds", 99u32),
        ("Components-3 t=742c5c7b.dds", 99u32),
        ("Components-0-1-2-3-4-5 t=400e5c69.dds", 77u32),
        ("Components-0-1-2-3-4-5 t=65b7922a.dds", 61u32),
        ("Components-0-1-2-3-4-5 t=faa42634.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut shared = HashMap::new();
    shared.insert(
        "742c5c7b".to_string(),
        wuwa_mod_core::config::SharedTextureNode {
            dh: vec![DHashEntry::parse("0010101010101000:7s").unwrap()],
            ..Default::default()
        },
    );

    let mut textures = HashMap::new();
    for (h, id, typ, slot, dh) in [
        ("1835d89c", 3, "N", 0, "6dc94a11eba5486d:7u"),
        ("5ac6e32b", 3, "L", 1, "a86d4d75b55a4222:3u"),
        ("e0471028", 3, "M", 2, "a62d0a7589444000:r8"),
        ("90d78542", 3, "D", 3, "13aaaa2555faf802:7s"),
        ("400e5c69", 4, "L", 1, "7a6a186a6a1a5472:3u"),
        ("65b7922a", 4, "M", 2, "4362282a28101494:r8"),
        ("faa42634", 4, "D", 3, "6acbc65914ea4a4a:7s"),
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

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = ps-t3
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 79d7f632
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if ps-t0->format == 98 && ps-t1->format == 77 && ps-t2->format == 61
        ps-t0 = ref ResourceTexture17.1
        ps-t1 = ref ResourceTexture18.1
        ps-t2 = ref ResourceTexture21.1
        ps-t3 = ref ResourceTexture20.1
        ps-t4 = ref ResourceTexture19
    elif ps-t0->format == 99 && ps-t1->format == 77 && ps-t2->format == 61
        ps-t1 = ref ResourceTexture4
        ps-t2 = ref ResourceTexture5
        ps-t3 = ref ResourceTexture6
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceTexture4]
filename = Textures/Components-0-1-2-3-4-5 t=400e5c69.dds
[TextureOverrideTexture4]
hash = 400e5c69
if $object_detected
    this = ResourceTexture4
endif

[ResourceTexture5]
filename = Textures/Components-0-1-2-3-4-5 t=65b7922a.dds
[TextureOverrideTexture5]
hash = 65b7922a
if $object_detected
    this = ResourceTexture5
endif

[ResourceTexture6]
filename = Textures/Components-0-1-2-3-4-5 t=faa42634.dds
[TextureOverrideTexture6]
hash = faa42634
if $object_detected
    this = ResourceTexture6
endif

[ResourceTexture17.1]
filename = Textures/Components-3 t=1835d89c1.dds
[ResourceTexture18.1]
filename = Textures/Components-3 t=5ac6e32b1.dds
[ResourceTexture19]
filename = Textures/Components-3 t=742c5c7b.dds
[ResourceTexture20.1]
filename = Textures/Components-3 t=90d785421.dds
[ResourceTexture21.1]
filename = Textures/Components-3 t=e04710281.dds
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

    let comp3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let res_pos = out.find("[ResourceTexture4]").unwrap();
    let comp3_body = &out[comp3_pos..res_pos];

    // Primary Component 3 textures must stay bound to C3 filters (never clobbered by C4).
    assert!(
        comp3_body.contains("ps-t[FilterTexture17.1] = ref ResourceTexture17.1"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[FilterTexture18.1] = ref ResourceTexture18.1"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[FilterTexture21.1] = ref ResourceTexture21.1"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[FilterTexture20.1] = ref ResourceTexture20.1"),
        "{comp3_body}"
    );
    // Cross-component `elif` textures resolve to their own C4 filters via embedded `t=<hash>`.
    assert!(
        comp3_body.contains("ps-t[FilterTexture4] = ref ResourceTexture4"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[FilterTexture5] = ref ResourceTexture5"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[FilterTexture6] = ref ResourceTexture6"),
        "{comp3_body}"
    );
    assert!(
        !comp3_body.contains("ps-t[FilterTexture18.1] = ref ResourceTexture4"),
        "{comp3_body}"
    );
    for dh in [
        "6dc94a11eba5486d",
        "a86d4d75b55a4222",
        "a62d0a7589444000",
        "13aaaa2555faf802",
        "7a6a186a6a1a5472",
        "4362282a28101494",
        "6acbc65914ea4a4a",
    ] {
        assert!(out.contains(dh), "missing dHash {dh} in:\n{out}");
    }
    // Shared texture `742c5c7b` must NOT convert via embedded hash.
    assert!(comp3_body.contains("ps-t4 = ref ResourceTexture19"), "{comp3_body}");
    assert!(!out.contains("0010101010101000"), "{out}");

    let report = InvariantVerifier::verify(&doc);
    assert!(report.is_clean(), "{}", report.format_summary());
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
fn pattern_b_preserves_native_format_guard_when_elif_branches_conflict_on_same_filter() {
    let dir = std::env::temp_dir().join(format!("wmf_elif_filter_conflict_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (name, fmt) in [
        ("c3_n.dds", 98u32),
        ("c3_l_a.dds", 77u32),
        ("c3_l_b.dds", 77u32),
        ("c3_d.dds", 99u32),
    ] {
        write_test_dx10_dds(&dir.join("Textures").join(name), fmt);
    }

    let mut textures = HashMap::new();
    for (h, typ, slot, dh) in [
        ("1835d89c", "N", 0, "6dc94a11eba5486d:7u"),
        ("5ac6e32b", "L", 1, "a86d4d75b55a4222:3u"),
        ("90d78542", "D", 3, "13aaaa2555faf802:7s"),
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

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 79d7f632
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if ps-t0->format == 98 && ps-t1->format == 77
        ps-t0 = ref ResourceC3_N
        ps-t1 = ref ResourceC3_L_A
    elif ps-t0->format == 99 && ps-t1->format == 77
        ps-t1 = ref ResourceC3_L_B
    endif
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceC3_N]
filename = Textures/c3_n.dds
[ResourceC3_L_A]
filename = Textures/c3_l_a.dds
[ResourceC3_L_B]
filename = Textures/c3_l_b.dds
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

    let comp3_pos = out.find("[TextureOverrideComponent3]").unwrap();
    let res_pos = out.find("[ResourceC3_N]").unwrap();
    let comp3_body = &out[comp3_pos..res_pos];

    // Branches bind different resources to the same Lightmap filter, so the `if/elif/endif` guard must stay intact.
    assert!(
        comp3_body.contains("if ps-t0->format == 98 && ps-t1->format == 77"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("elif ps-t0->format == 99 && ps-t1->format == 77"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[Filter_C3_L_a86d4d75] = ref ResourceC3_L_A"),
        "{comp3_body}"
    );
    assert!(
        comp3_body.contains("ps-t[Filter_C3_L_a86d4d75] = ref ResourceC3_L_B"),
        "{comp3_body}"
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

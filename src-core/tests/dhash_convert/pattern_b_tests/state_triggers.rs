use std::collections::{HashMap, HashSet};

use wuwa_mod_core::{
    config::{CharacterConfig, DHashEntry, TextureMeta, TextureNode},
    domain::{cst::IniCstDocument, invariant_verifier::InvariantVerifier},
    fixers::dhash_convert::{convert_document, convert_document_with_dir},
};

use crate::write_test_dx10_dds;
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

    // Both lightmap filters are co-bound to the exact same resource set ({ResourceP, ResourceP_A}),
    // so they must not inflate each other's match_confidence.
    assert!(!out.contains("match_confidence = 0.95"), "{out}");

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

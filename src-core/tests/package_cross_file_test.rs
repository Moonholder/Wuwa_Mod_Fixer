// src-core/tests/package_cross_file_test.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use wuwa_mod_core::{
    FixApplicationService, FixRequest, FixerOptions, ModFixer, ModPackageStatus,
    config::{
        CharacterConfig, DHashEntry, FallbackMaskRule, HairFixConfig, MaterialmapAdaptRule, Replacement, TextureMeta,
        TextureNode,
    },
    domain::{InvariantVerifier, package::group_into_packages, symbol_graph::SymbolGraph},
    events::NullEventSink,
    infra::dds::read_dds_rgba,
    rollback::execute_package_rollback,
};

const SAMPLE_DDS_BYTES: &[u8] = include_bytes!("../src/resources/FRoverHair_C0D.dds");

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_pkg_cross_{tag}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_dx10_dds_header(path: &Path, dxgi_format: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&dxgi_format.to_le_bytes());
    std::fs::write(path, &hdr).unwrap();
}

/// Builds a valid 4x4 BC7_UNORM_SRGB DDS with mode-6 transparent alpha so `make_bc7_opaque_bytes` mutates it.
fn write_transparent_bc7_dds(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let mut bytes = Vec::with_capacity(148 + 16);
    bytes.extend_from_slice(b"DDS ");
    let mut hdr = [0u32; 31];
    hdr[0] = 124; // dwSize
    hdr[1] = 0x1 | 0x2 | 0x4 | 0x1000; // CAPS | HEIGHT | WIDTH | PIXELFORMAT
    hdr[2] = 4; // dwHeight
    hdr[3] = 4; // dwWidth
    hdr[4] = 16; // pitchOrLinearSize
    hdr[6] = 1; // mipMapCount
    hdr[18] = 32; // ddspf.dwSize
    hdr[19] = 0x4; // DDPF_FOURCC
    hdr[20] = u32::from_le_bytes(*b"DX10");
    for word in hdr {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    // DDS_HEADER_DXT10: dxgiFormat=99 (BC7_UNORM_SRGB), dimension=3 (2D), misc=0, arraySize=1, alphaMode=0
    for word in [99u32, 3u32, 0u32, 1u32, 0u32] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    // BC7 mode 6 block (bit 6 = 1) with p-bits set (bits 63..64) and alpha endpoints = 0 -> near-zero alpha (1).
    let block: u128 = (1u128 << 6) | (1u128 << 63) | (1u128 << 64);
    bytes.extend_from_slice(&block.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
}

fn verify_dir_clean(service: &FixApplicationService, dir: &Path) {
    let report = service.verify_directory(dir);
    assert_eq!(
        report.files_with_errors, 0,
        "unexpected verify_directory errors: {:#?}",
        report.files
    );
}

#[test]
fn companion_texture_ini_pattern_a_hoisting_namespaced_and_mirrored() {
    let dir = temp_dir("companion_hoist");
    let pkg_a = dir.join("ModA");
    let pkg_b = dir.join("ModB");
    write_dx10_dds_header(&pkg_a.join("Textures/BodyD.dds"), 99);
    write_dx10_dds_header(&pkg_b.join("Textures/BodyD.dds"), 99);

    let mod_a_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = aaaa1111
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources
";
    let skin_a_ini = "\
namespace = ModA\\Skin

[TextureOverrideBodyD]
hash = 2222bbbb
if $object_detected
    this = ResourceBodyD
endif

[ResourceBodyD]
filename = BodyD.dds
";
    let mod_b_ini = mod_a_ini;
    let dds_b_ini = "\
[TextureOverrideBodyD]
hash = 2222bbbb
this = ResourceBodyD

[ResourceBodyD]
filename = BodyD.dds
";

    std::fs::write(pkg_a.join("mod.ini"), mod_a_ini).unwrap();
    std::fs::write(pkg_a.join("Textures/skin.ini"), skin_a_ini).unwrap();
    std::fs::write(pkg_b.join("mod.ini"), mod_b_ini).unwrap();
    std::fs::write(pkg_b.join("Textures/dds.ini"), dds_b_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["00001111".to_string()],
            new: "aaaa1111".to_string(),
        }],
        textures: HashMap::from([(
            "2222bbbb".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("ac4ead2bcabbefa2:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let configs = HashMap::from([("TestChar".to_string(), cfg)]);
    let service = FixApplicationService::new(configs);
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));

    let report = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(report.summary.failure_count, 0);
    assert_eq!(report.summary.success_count, 4);

    // ModA: namespaced companion qualifies `Resource\ModA\Skin\BodyD` without duplicating [ResourceBodyD].
    let mod_a_out = std::fs::read_to_string(pkg_a.join("mod.ini")).unwrap();
    let skin_a_out = std::fs::read_to_string(pkg_a.join("Textures/skin.ini")).unwrap();
    assert!(mod_a_out.contains("ps-t[FilterBodyD] = ref Resource\\ModA\\Skin\\BodyD"));
    assert!(mod_a_out.contains("run = SnapshotInitialTextures"));
    assert!(mod_a_out.contains("run = RestoreInitialTextures"));
    assert!(!mod_a_out.contains("CheckTextureOverride = ps-t1"));
    assert!(!mod_a_out.contains("[ResourceBodyD]"));
    assert!(!skin_a_out.contains("[TextureOverrideBodyD]"));
    assert!(skin_a_out.contains("[ResourceBodyD]"));

    // ModB: un-namespaced companion mirrors [ResourceBodyD] with rebased relative path `Textures/BodyD.dds`.
    let mod_b_out = std::fs::read_to_string(pkg_b.join("mod.ini")).unwrap();
    let dds_b_out = std::fs::read_to_string(pkg_b.join("Textures/dds.ini")).unwrap();
    assert!(mod_b_out.contains("ps-t[FilterBodyD] = ref ResourceBodyD"));
    assert!(mod_b_out.contains("[ResourceBodyD]"));
    assert!(mod_b_out.contains("filename = Textures/BodyD.dds"));
    assert!(!dds_b_out.contains("[TextureOverrideBodyD]"));

    verify_dir_clean(&service, &dir);

    // Second pass must be 100% idempotent.
    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);
    assert_eq!(pass2.summary.skipped_count, 4);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unnamespaced_companion_with_local_variable_stays_legacy_and_preserves_trigger_slot() {
    let dir = temp_dir("companion_var_guard");
    let pkg = dir.join("ModGuard");
    write_dx10_dds_header(&pkg.join("Textures/AltD.dds"), 99);

    let mod_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = aaaa1111
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources
";
    // Un-namespaced companion uses local `$toggle` -> must NOT be hoisted, and mod.ini must keep `ps-t1` trigger.
    let dds_ini = "\
[Constants]
global $toggle = 0

[TextureOverrideAltD]
hash = 2222bbbb
if $toggle == 1
    this = ResourceAltD
endif

[ResourceAltD]
filename = AltD.dds
";
    std::fs::write(pkg.join("mod.ini"), mod_ini).unwrap();
    std::fs::write(pkg.join("Textures/dds.ini"), dds_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["00001111".to_string()],
            new: "aaaa1111".to_string(),
        }],
        textures: HashMap::from([(
            "2222bbbb".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("ac4ead2bcabbefa2:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("TestChar".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default());
    let _ = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));

    let mod_out = std::fs::read_to_string(pkg.join("mod.ini")).unwrap();
    let dds_out = std::fs::read_to_string(pkg.join("Textures/dds.ini")).unwrap();
    assert!(dds_out.contains("[TextureOverrideAltD]"));
    assert!(mod_out.contains("CheckTextureOverride = ps-t1"));
    assert!(!mod_out.contains("ps-t[Filter"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cross_file_commandlist_pattern_b_with_transitive_lifecycle_and_declaring_dir_hair_fix() {
    let dir = temp_dir("cl_pattern_b_hair");
    let pkg = dir.join("ModC");
    let hair_dds = pkg.join("skin/Textures/Hair.dds");
    write_transparent_bc7_dds(&hair_dds);

    let mod_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent0]
hash = aaaa1111
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
run = CommandList\\ModC\\Skin\\Apply
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources
";
    let skin_ini = "\
namespace = ModC\\Skin

[CommandListApply]
ps-t1 = ResourceHair

[ResourceHair]
filename = Textures/Hair.dds
";
    std::fs::write(pkg.join("mod.ini"), mod_ini).unwrap();
    std::fs::write(pkg.join("skin/skin.ini"), skin_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["00001111".to_string()],
            new: "aaaa1111".to_string(),
        }],
        hair_fix: Some(HairFixConfig {
            trigger_hash: vec!["2222bbbb".to_string()],
            source_component: 0,
            ..Default::default()
        }),
        textures: HashMap::from([(
            "2222bbbb".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("ac4ead2bcabbefa2:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("TestChar".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));

    let report = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(report.summary.failure_count, 0);
    assert_eq!(report.summary.success_count, 2);

    let skin_out = std::fs::read_to_string(pkg.join("skin/skin.ini")).unwrap();
    let mod_out = std::fs::read_to_string(pkg.join("mod.ini")).unwrap();

    assert!(skin_out.contains("[FilterHair]"));
    assert!(skin_out.contains("ps-t[FilterHair] = ref ResourceHair"));
    assert!(mod_out.contains("run = SnapshotInitialTextures"));
    assert!(mod_out.contains("run = RestoreInitialTextures"));
    assert!(!mod_out.contains("CheckTextureOverride = ps-t1"));

    // HairFixer must resolve `Textures/Hair.dds` relative to `ModC/skin/` and make BC7 opaque.
    let img = read_dds_rgba(&hair_dds).unwrap();
    assert_eq!(img.get_pixel(0, 0)[3], 255);

    verify_dir_clean(&service, &dir);

    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);
    assert_eq!(pass2.summary.skipped_count, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cross_file_cutout_dedup_and_cross_file_lightmap_to_materialmap() {
    let dir = temp_dir("cutout_materialmap");
    let pkg = dir.join("ModD");
    std::fs::create_dir_all(pkg.join("Textures")).unwrap();
    write_dx10_dds_header(&pkg.join("Textures/Cutout.dds"), 99);
    std::fs::write(pkg.join("Textures/BodyLight.dds"), SAMPLE_DDS_BYTES).unwrap();

    let mod_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent4]
hash = aaaa4444
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources
";
    // Sibling INI holds valid cutout override (with local toggle so it stays legacy) AND lightmap override.
    let tex_ini = "\
[Constants]
global $keep_legacy = 1

[TextureOverrideCutout]
hash = cccc4444
if $keep_legacy == 1
    this = ResourceCutout
endif

[TextureOverrideLightmap4]
hash = 11114444
this = ResourceBodyLight

[ResourceCutout]
filename = Textures/Cutout.dds

[ResourceBodyLight]
filename = Textures/BodyLight.dds
";
    std::fs::write(pkg.join("mod.ini"), mod_ini).unwrap();
    std::fs::write(pkg.join("textures.ini"), tex_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["00004444".to_string()],
            new: "aaaa4444".to_string(),
        }],
        fallback_masks: Some(vec![FallbackMaskRule {
            hash: "cccc4444".to_string(),
            resource_name: "ResourceWhiteMask".to_string(),
            filename: "Textures/White.png".to_string(),
            asset_id: "mask_white".to_string(),
        }]),
        materialmap_adapt: Some(vec![MaterialmapAdaptRule {
            material_hash: "22224444".to_string(),
            component_id: 4,
            skin_value: Some(128),
            clothing_value: Some(255),
            source_lightmap_hash: Some("11114444".to_string()),
        }]),
        textures: HashMap::from([
            (
                "11114444".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![4],
                        type_: "L".to_string(),
                        slot: Some(vec![1]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("e5a4d6076808698b:3u").unwrap()],
                    ..Default::default()
                },
            ),
            (
                "22224444".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![4],
                        type_: "M".to_string(),
                        slot: Some(vec![2]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("3808129524204198:r8").unwrap()],
                    ..Default::default()
                },
            ),
            (
                "cccc4444".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![4],
                        type_: "C".to_string(),
                        slot: Some(vec![5]),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("TestChar".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let report = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(report.summary.failure_count, 0);

    let mod_out = std::fs::read_to_string(pkg.join("mod.ini")).unwrap();
    // CutoutMaskFixer must NOT duplicate a white mask because textures.ini already overrides cccc4444.
    assert!(!mod_out.contains("ResourceWhiteMask"));
    assert!(!pkg.join("Textures/White.png").exists());

    // MaterialmapFixer must synthesize the L8 PNG from textures.ini's lightmap and bind dHash in mod.ini.
    assert!(pkg.join("Textures/BodyLight_c4_r8.png").exists());
    assert!(mod_out.contains("ResourceTexture_Replace_22224444"));
    assert!(mod_out.contains("match_dhash = 3808129524204198"));

    verify_dir_clean(&service, &dir);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_character_isolation_dry_run_and_package_rollback() {
    let dir = temp_dir("multi_char_isolation");
    let mod_a_ini = "\
[TextureOverrideComponent0]
hash = 1111aaaa
ps-t0 = ResourceA
drawindexed = 100, 0, 0

[ResourceA]
filename = Textures/A.dds
";
    let mod_b_ini = "\
[TextureOverrideComponent0]
hash = 2222bbbb
ps-t0 = ResourceB
drawindexed = 100, 0, 0

[ResourceB]
filename = Textures/B.dds
";
    write_dx10_dds_header(&dir.join("Textures/A.dds"), 99);
    write_dx10_dds_header(&dir.join("Textures/B.dds"), 99);
    std::fs::write(dir.join("CharA.ini"), mod_a_ini).unwrap();
    std::fs::write(dir.join("CharB.ini"), mod_b_ini).unwrap();

    let cfg_a = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["1111aaaa".to_string()],
            new: "9999aaaa".to_string(),
        }],
        fallback_masks: Some(vec![FallbackMaskRule {
            hash: "aaaa0001".to_string(),
            resource_name: "ResourceMaskA".to_string(),
            filename: "Textures/MaskA.png".to_string(),
            asset_id: "mask_white".to_string(),
        }]),
        ..Default::default()
    };
    let cfg_b = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["2222bbbb".to_string()],
            new: "9999bbbb".to_string(),
        }],
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([
        ("CharA".to_string(), cfg_a),
        ("CharB".to_string(), cfg_b),
    ]));
    let req = FixRequest::new(&dir, FixerOptions::default());

    // Dry-run must preview modifications without creating files or backups.
    let preview = service.preview(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(preview.packages.len(), 1);
    assert_eq!(preview.packages[0].status, ModPackageStatus::PreviewModified);
    assert!(!dir.join("Textures/MaskA.png").exists());
    assert_eq!(std::fs::read_to_string(dir.join("CharA.ini")).unwrap(), mod_a_ini);
    assert_eq!(std::fs::read_to_string(dir.join("CharB.ini")).unwrap(), mod_b_ini);

    // Real execution updates each character independently without cross-contamination.
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.success_count, 2);
    let out_a = std::fs::read_to_string(dir.join("CharA.ini")).unwrap();
    let out_b = std::fs::read_to_string(dir.join("CharB.ini")).unwrap();
    assert!(out_a.contains("hash = 9999aaaa"));
    assert!(out_a.contains("ResourceMaskA"));
    assert!(out_b.contains("hash = 9999bbbb"));
    assert!(!out_b.contains("ResourceMaskA"));
    assert!(!out_b.contains("9999aaaa"));

    // Package rollback restores both INIs and removes created MaskA.png.
    let ts = exec.summary.session_ts.expect("session_ts present");
    execute_package_rollback(&dir, &dir, &ts).unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("CharA.ini")).unwrap(), mod_a_ini);
    assert_eq!(std::fs::read_to_string(dir.join("CharB.ini")).unwrap(), mod_b_ini);
    assert!(!dir.join("Textures/MaskA.png").exists());

    // Keep unused imports clean for package/verifier API assertions.
    let _ = (
        group_into_packages,
        SymbolGraph::default(),
        InvariantVerifier::verify,
        ModFixer::is_target_file,
        HashSet::<String>::new(),
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_ini_package_with_sibling_legacy_slot_and_shared_hash_is_strictly_idempotent() {
    let dir = temp_dir("idempotent_legacy_slot_sibling");
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    write_dx10_dds_header(&dir.join("Textures/Diff0.dds"), 99);
    write_dx10_dds_header(&dir.join("Textures/Legacy4.dds"), 99);
    write_dx10_dds_header(&dir.join("Textures/Shared.dds"), 99);

    let ini_0 = "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures
CheckTextureOverride = vs-cb3
CheckTextureOverride = ps-t0

[TextureOverrideComponent0]
hash = 91cff509
match_first_index = 0
match_index_count = 100
$object_detected = 1
run = CommandListTriggerResourceOverrides
ps-t[FilterDiff0] = ref ResourceDiff0
post run = RestoreInitialTextures

[FilterDiff0]
match_format = BC7_UNORM_SRGB
match_dhash = 31a856ca3a9999f2

[ResourceDiff0]
filename = Textures/Diff0.dds
";

    let ini_1 = "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures
CheckTextureOverride = vs-cb3
CheckTextureOverride = ps-t0

[TextureOverrideComponent0]
hash = 91cff509
match_first_index = 0
match_index_count = 100
$object_detected = 1
run = CommandListTriggerResourceOverrides
ps-t[FilterDiff1] = ref ResourceDiff1
post run = RestoreInitialTextures

[FilterDiff1]
match_format = BC7_UNORM_SRGB
match_dhash = 31a856ca3a9999f2

[ResourceDiff1]
filename = Textures/Diff1.dds

[TextureOverrideLegacy4]
hash = 2f9c1d22
if $object_detected
    this = ResourceLegacy4
endif

[ResourceLegacy4]
filename = Textures/Legacy4.dds

[TextureOverrideShared]
hash = 4bee4070
if $object_detected
    this = ResourceShared
endif

[ResourceShared]
filename = Textures/Shared.dds
";

    std::fs::write(dir.join("0.ini"), ini_0).unwrap();
    std::fs::write(dir.join("1.ini"), ini_1).unwrap();

    let mut hiyuki_cfg = CharacterConfig::default();
    hiyuki_cfg.main_hashes.push(Replacement {
        old: vec!["14d6362b".to_string()],
        new: "91cff509".to_string(),
    });
    hiyuki_cfg.textures.insert(
        "5e804060".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("31a856ca3a9999f2:7s").unwrap()],
            ..Default::default()
        },
    );
    hiyuki_cfg.textures.insert(
        "2f9c1d22".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                slot: Some(vec![10]),
                no_dhash: true,
                legacy_slots: Some(vec![0]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("404040d604000000:7s").unwrap()],
            ..Default::default()
        },
    );

    let mut sigrika_cfg = CharacterConfig::default();
    sigrika_cfg.main_hashes.push(Replacement {
        old: vec!["77cbdd03".to_string()],
        new: "3ddf792b".to_string(),
    });
    sigrika_cfg.textures.insert(
        "4bee4070".to_string(),
        TextureNode {
            replace: vec!["e5df00a8".to_string()],
            ..Default::default()
        },
    );

    let mut configs = HashMap::new();
    configs.insert("Hiyuki".to_string(), hiyuki_cfg);
    configs.insert("Sigrika".to_string(), sigrika_cfg);

    let service = FixApplicationService::new(configs);
    let opts = FixerOptions::default().with_dhash_convert(true);

    let pass1 = service.execute(
        &FixRequest::new(&dir, opts),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(pass1.summary.success_count, 0, "pass 1 must be a strict no-op");
    assert_eq!(pass1.summary.failure_count, 0);

    let pass2 = service.execute(
        &FixRequest::new(&dir, opts),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(pass2.summary.success_count, 0, "pass 2 must be a strict no-op");
    assert_eq!(pass2.summary.failure_count, 0);

    let bak_count = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|ext| ext.eq_ignore_ascii_case("bak")))
        .count();
    assert_eq!(
        bak_count, 0,
        "zero .BAK backups should be created on already-converted package"
    );
    assert_eq!(std::fs::read_to_string(dir.join("0.ini")).unwrap(), ini_0);
    assert_eq!(std::fs::read_to_string(dir.join("1.ini")).unwrap(), ini_1);

    let _ = std::fs::remove_dir_all(&dir);
}

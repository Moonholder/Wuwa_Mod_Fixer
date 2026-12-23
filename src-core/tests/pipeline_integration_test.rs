// src-core/tests/pipeline_integration_test.rs

use std::{collections::HashSet, path::Path};

use wuwa_mod_core::{
    domain::{context::ModContext, cst::IniCstDocument, options::FixerOptions, pipeline::PipelineFixer},
    fixers::{
        cutout_mask::CutoutMaskFixer, derive_redirect::DeriveRedirectFixer, resource_override::ResourceOverrideFixer,
        traits::FixerContext,
    },
};

#[tokio::test]
async fn test_resource_override_fixer_slots() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let lynae_cfg = &global_config.characters_ref()["Lynae"];

    let ini_content = r#"
[TextureOverrideComponent4]
hash = 7e400733
match_first_index = 173856
match_index_count = 100314

[CommandListTriggerResourceOverrides]
    CheckTextureOverride = ps-t0
    CheckTextureOverride = ps-t1
    CheckTextureOverride = ps-t2
    CheckTextureOverride = ps-t3
    CheckTextureOverride = ps-t4
    CheckTextureOverride = ps-t5
    CheckTextureOverride = ps-t6
    CheckTextureOverride = ps-t7

[TextureOverrideTexture3]
hash = c3375aee
match_priority = 0
if $object_detected
    this = ResourceTEX
endif
"#;

    let dummy_path = Path::new("dummy_test_dir/mod.ini");
    let mut original_hashes = HashSet::new();
    original_hashes.insert("c3375aee".to_string());

    let mut mod_ctx = ModContext::with_options(
        dummy_path,
        ini_content.to_string(),
        original_hashes,
        FixerOptions::new(true, true, false, false, 0).with_dhash_convert(false),
    );

    let mut ctx = FixerContext::new(&mut mod_ctx, lynae_cfg, "Lynae");

    let res_fixer = ResourceOverrideFixer;
    let modified = res_fixer.run(&mut ctx).unwrap();
    assert!(modified);

    let cmd_sec = ctx.ini().get_section("CommandListTriggerResourceOverrides").unwrap();
    assert!(
        cmd_sec
            .get_all_values("CheckTextureOverride")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("ps-t9")),
        "ps-t9 must be in CheckTextureOverride"
    );
}

#[tokio::test]
async fn test_resource_override_fixer_excludes_hiyuki_high_main_slots() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let hiyuki_cfg = &global_config.characters_ref()["Hiyuki"];

    let ini_content = r#"
[CommandListTriggerResourceOverrides]
    CheckTextureOverride = ps-t0
    CheckTextureOverride = ps-t1
    CheckTextureOverride = vs-cb3

[TextureOverrideTexture42A]
hash = 2f9c1d22
match_priority = 0
if $texiao == 1
    this = ResourceTexture42A
endif

[TextureOverrideTexture12A]
hash = 5d109d68
match_priority = 0
if $texiao == 1
    this = ResourceTexture12A
endif
"#;
    let mut mod_ctx = ModContext::with_options(
        std::path::Path::new("dummy.ini"),
        ini_content.to_string(),
        HashSet::new(),
        FixerOptions::new(true, true, false, false, 0),
    );
    let mut ctx = FixerContext::new(&mut mod_ctx, hiyuki_cfg, "Hiyuki");

    let modified = ResourceOverrideFixer.run(&mut ctx).unwrap();
    assert!(modified);

    let cmd_sec = ctx.ini().get_section("CommandListTriggerResourceOverrides").unwrap();
    // Explicit `legacy_slots: [0]` on `2f9c1d22` keeps ps-t0 and excludes ps-t10;
    // normal multi-slot `5d109d68` retains its configured `all_slots()` (ps-t8 and ps-t11).
    let slots = cmd_sec.get_all_values("CheckTextureOverride");
    assert!(slots.iter().any(|v| v.eq_ignore_ascii_case("ps-t0")));
    assert!(slots.iter().any(|v| v.eq_ignore_ascii_case("ps-t8")));
    assert!(!slots.iter().any(|v| v.eq_ignore_ascii_case("ps-t10")));
    assert!(slots.iter().any(|v| v.eq_ignore_ascii_case("ps-t11")));
}

#[tokio::test]
async fn test_cutout_mask_fixer_and_pipeline() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let lynae_cfg = &global_config.characters_ref()["Lynae"];

    let ini_content = r#"
[TextureOverrideComponent4]
hash = 7e400733
match_first_index = 173856
match_index_count = 100314

[CommandListTriggerResourceOverrides]
    CheckTextureOverride = ps-t0
    CheckTextureOverride = ps-t1
    CheckTextureOverride = ps-t2
    CheckTextureOverride = ps-t3
    CheckTextureOverride = ps-t4
    CheckTextureOverride = ps-t5
    CheckTextureOverride = ps-t6
    CheckTextureOverride = ps-t7
"#;

    let dummy_path = Path::new("dummy_test_dir/mod.ini");
    let mut original_hashes = HashSet::new();
    original_hashes.insert("7e400733".to_string());

    let mut mod_ctx = ModContext::with_options(
        dummy_path,
        ini_content.to_string(),
        original_hashes,
        FixerOptions::new(true, true, false, false, 0).with_dhash_convert(false),
    );

    let mut ctx = FixerContext::new(&mut mod_ctx, lynae_cfg, "Lynae");

    // 1. Run CutoutMaskFixer
    let cutout_fixer = CutoutMaskFixer;
    let mod1 = cutout_fixer.run(&mut ctx).unwrap();
    assert!(mod1, "CutoutMaskFixer must inject missing cutout mask");

    assert!(ctx.ini().has_section("TextureOverride_Replace_b14d9c17"));
    assert!(ctx.ini().has_section("Resource_Mask_White"));

    // 2. Run ResourceOverrideFixer
    let res_fixer = ResourceOverrideFixer;
    let mod2 = res_fixer.run(&mut ctx).unwrap();
    assert!(mod2, "ResourceOverrideFixer must register ps-t8");

    let cmd_sec = ctx.ini().get_section("CommandListTriggerResourceOverrides").unwrap();
    assert!(
        cmd_sec
            .get_all_values("CheckTextureOverride")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("ps-t8")),
        "ps-t8 must be added to CheckTextureOverride"
    );

    // 3. Run DeriveRedirectFixer
    let mod3 = DeriveRedirectFixer::run_multi(ctx.ini_mut(), &[lynae_cfg]).unwrap();
    assert!(mod3, "DeriveRedirectFixer must derive 994322a0");

    let has_994 = ctx.ini().sections.iter().any(|s| {
        s.get_value("hash")
            .map_or(false, |h| h.eq_ignore_ascii_case("994322a0"))
    });
    assert!(
        has_994,
        "994322a0 LOD override must be automatically generated from injected d63a624a"
    );
}

#[tokio::test]
async fn test_cutout_mask_fixer_handles_null_resource() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let lynae_cfg = &global_config.characters_ref()["Lynae"];

    let ini_content = r#"
[ResourceTexture4]
filename = Textures/Components-0-1-2-3-4-5 t=7f91ca3e.dds

[TextureOverrideTexture4]
hash = d63a624a
this = null
"#;

    let temp_dir = std::env::temp_dir().join("wwmi_test_cutout_null_pipe");
    let _ = std::fs::create_dir_all(&temp_dir);
    let temp_ini = temp_dir.join("mod.ini");

    let mut original_hashes = HashSet::new();
    original_hashes.insert("d63a624a".to_string());

    let mut mod_ctx = ModContext::with_options(
        &temp_ini,
        ini_content.to_string(),
        original_hashes,
        FixerOptions::new(true, true, false, false, 0),
    );

    let mut ctx = FixerContext::new(&mut mod_ctx, lynae_cfg, "Lynae");

    let cutout_fixer = CutoutMaskFixer;
    let modified = cutout_fixer.run(&mut ctx).unwrap();
    assert!(modified, "CutoutMaskFixer must fix this = null");

    let sec = ctx.ini().get_section("TextureOverrideTexture4").unwrap();
    assert_eq!(
        sec.get_value("this").unwrap(),
        "Resource_Mask_White",
        "this = null must be corrected to Resource_Mask_White"
    );
    assert!(ctx.ini().has_section("Resource_Mask_White"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_rover_rabbitfx_and_materialmap_injection_clean() {
    let ini_txt = r#"[TextureOverrideComponent0]
hash = c698c02f
match_first_index = 0
match_index_count = 53259
"#;
    let doc = IniCstDocument::parse(ini_txt);

    if let Some(comp0) = doc.get_section("TextureOverrideComponent0") {
        let hash_count = comp0.lines.iter().filter(|l| l.trim().starts_with("hash")).count();
        let priority_count = comp0
            .lines
            .iter()
            .filter(|l| l.trim().starts_with("match_priority"))
            .count();
        assert!(hash_count <= 1, "TextureOverrideComponent0 must have at most 1 hash");
        assert_eq!(
            priority_count, 0,
            "TextureOverrideComponent0 must NOT contain 'match_priority'"
        );
    }
}

#[tokio::test]
async fn test_hiyuki_dhash_convert_preprocess_and_opt_out() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let hiyuki_cfg = &global_config.characters_ref()["Hiyuki"];
    let pipeline = wuwa_mod_core::domain::pipeline::FixerPipeline::production();

    let ini_content = r#"[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t3
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 14d6362b
match_first_index = 75486
match_index_count = 115707
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 115707, 75486, 0
run = CommandListCleanupSharedResources

[TextureOverrideForm2]
hash = 4aa60446
match_priority = 0
if $mod_enabled
    $form2Check = 1
endif

[TextureOverrideNormal3]
hash = bf052424
match_priority = 0
if $object_detected
    this = ResourceNorm3
endif

[ResourceNorm3]
filename = Textures/Norm3.dds
"#;

    let dummy_path = Path::new("dummy_hiyuki_dhash/mod.ini");
    let orig_hashes = HashSet::from(["14d6362b".to_string(), "bf052424".to_string(), "4aa60446".to_string()]);

    // Default enabled: PreProcess runs HashReplace -> SlotFix -> DHashConvert,
    // and PostProcess DeriveRedirect still expands LODs for active `[TextureOverrideForm2]`.
    let default_opts = FixerOptions::new(true, true, false, false, 0);
    assert!(default_opts.enable_dhash_convert, "dhash convert must default to true");
    let mut mod_ctx = ModContext::with_options(dummy_path, ini_content.to_string(), orig_hashes.clone(), default_opts);
    assert!(
        mod_ctx.options.enable_dhash_convert,
        "dhash convert must default to true"
    );
    let chars = vec!["Hiyuki".to_string()];
    let res = pipeline
        .execute(&mut mod_ctx, global_config.characters_ref(), &chars, false)
        .unwrap();
    assert!(res.modified);

    let out = mod_ctx.ini.to_string();
    assert!(out.contains("hash = 91cff509"));
    assert!(out.contains("[FilterNorm3]\nmatch_format = BC7_UNORM\nmatch_dhash = 6c65c9e69684a58d"));
    assert!(out.contains("ps-t[FilterNorm3] = ref ResourceNorm3"));
    assert!(!out.contains("[TextureOverrideNormal3]"));
    assert!(out.contains("run = SnapshotInitialTextures"));
    assert!(out.contains("run = RestoreInitialTextures"));
    // ps-t3 stays in Trigger list and Form2 gets LOD clones so `$form2Check` works across LODs.
    assert!(!out.contains("CheckTextureOverride = ps-t0"));
    assert!(out.contains("CheckTextureOverride = ps-t3"));
    assert!(out.contains("CheckTextureOverride = vs-cb3"));
    assert!(out.contains("[TextureOverrideForm2_LOD]"));
    assert!(out.contains("hash = 97f99a61"));
    assert!(out.contains("hash = 7d99ed6f"));
    let report = wuwa_mod_core::domain::InvariantVerifier::verify(&mod_ctx.ini);
    assert!(!report.has_errors(), "invariant errors: {}", report.format_summary());

    // Opt-out via `.with_dhash_convert(false)` must preserve legacy TextureOverride sections.
    let mut mod_ctx_off = ModContext::with_options(
        dummy_path,
        ini_content.to_string(),
        orig_hashes,
        FixerOptions::new(true, true, false, false, 0).with_dhash_convert(false),
    );
    let mut ctx_off = FixerContext::new(&mut mod_ctx_off, hiyuki_cfg, "Hiyuki");
    let _ = pipeline
        .execute_stage(wuwa_mod_core::domain::pipeline::PipelineStage::PreProcess, &mut ctx_off)
        .unwrap();
    let out_off = ctx_off.ini().to_string();
    assert!(out_off.contains("[TextureOverrideNormal3]"));
    assert!(!out_off.contains("[Filter"));
    assert!(!out_off.contains("SnapshotInitialTextures"));
}

#[test]
fn test_phase3_joint_dhash_pipeline_and_rollback() {
    use std::{
        collections::HashMap,
        sync::{Arc, atomic::AtomicBool},
    };
    use wuwa_mod_core::{
        ModFixer,
        config::{
            CharacterConfig, DHashEntry, FallbackMaskRule, MaterialmapAdaptRule, Replacement, TextureMeta, TextureNode,
        },
        domain::options::FixerOptions,
        events::NullEventSink,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_phase3_joint_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    std::fs::write(
        tex_dir.join("BodyLight.dds"),
        include_bytes!("../src/resources/FRoverHair_C0D.dds"),
    )
    .unwrap();

    let original_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t1
CheckTextureOverride = vs-cb3
CheckTextureOverride = vs-cb4

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent4]
hash = aaaabbbb
match_first_index = 1000
match_index_count = 2000
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 2000, 1000, 0
run = CommandListCleanupSharedResources

[TextureOverrideLightMap4]
hash = 11112222
match_priority = 0
if $object_detected
    this = ResourceBodyLight
endif

[TextureOverrideBrokenMask]
hash = 33334444
match_priority = 0
this = null

[ResourceBodyLight]
filename = Textures/BodyLight.dds
";
    let ini_path = dir.join("mod.ini");
    std::fs::write(&ini_path, original_ini).unwrap();

    let mut textures = HashMap::new();
    textures.insert(
        "11112222".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "L".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            derive: HashMap::from([("LOD".to_string(), vec!["11119999".to_string()])]),
            dh: vec![DHashEntry::parse("aaaa111122223333:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "55556666".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "M".to_string(),
                slot: Some(vec![2]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("bbbb444455556666:r8").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "33334444".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "C".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("cccc777788889999:7u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "77778888".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![4],
                type_: "C".to_string(),
                slot: Some(vec![4]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("dddd000011112222:7u").unwrap()],
            ..Default::default()
        },
    );

    let char_cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["aaaabbbb".to_string()],
            new: "ccccdddd".to_string(),
        }],
        textures,
        materialmap_adapt: Some(vec![MaterialmapAdaptRule {
            component_id: 4,
            material_hash: "55556666".to_string(),
            source_lightmap_hash: Some("11112222".to_string()),
            skin_value: None,
            clothing_value: Some(4),
        }]),
        fallback_masks: Some(vec![
            FallbackMaskRule {
                hash: "33334444".to_string(),
                resource_name: "Resource_Mask_White".to_string(),
                filename: "Textures/White.png".to_string(),
                ..Default::default()
            },
            FallbackMaskRule {
                hash: "77778888".to_string(),
                resource_name: "Resource_Mask_White".to_string(),
                filename: "Textures/White.png".to_string(),
                ..Default::default()
            },
        ]),
        ..Default::default()
    };

    let configs = HashMap::from([("Phase3Hero".to_string(), char_cfg)]);
    let fixer = ModFixer::from_options(
        &configs,
        FixerOptions::new(true, true, false, false, 0).with_dhash_convert(true),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );

    let summary = fixer.process_directory(&dir);
    assert_eq!(summary.success_count, 1);
    assert_eq!(summary.failure_count, 0);
    let session_ts = summary.session_ts.expect("must record session timestamp");

    let converted = std::fs::read_to_string(&ini_path).unwrap();
    // 1. DHashConvert converted Lightmap + repaired/converted CutoutMask override.
    assert!(converted.contains("hash = ccccdddd"));
    assert!(converted.contains("[FilterBodyLight]\nmatch_format = BC3_UNORM\nmatch_dhash = aaaa111122223333"));
    assert!(converted.contains("ps-t[FilterBodyLight] = ref ResourceBodyLight"));
    // 2. MaterialmapFixer read converted Lightmap filter and emitted dhash Materialmap filter + PNG.
    assert!(
        converted.contains("[FilterTexture_Replace_55556666]\nmatch_format = R8_UNORM\nmatch_dhash = bbbb444455556666")
    );
    assert!(converted.contains("ps-t[FilterTexture_Replace_55556666] = ref ResourceTexture_Replace_55556666"));
    assert!(!converted.contains("[TextureOverride_Replace_55556666]"));
    assert!(tex_dir.join("BodyLight_c4_r8.png").exists());
    // 3. CutoutMaskFixer repaired invalid broken mask binding (`this = null` -> Filter_cccc...) and
    // injected missing mask filter (`Filter_Mask_White`) named from `Resource_Mask_White`.
    assert!(converted.contains("ps-t[Filter_cccc777788889999] = ref Resource_Mask_White"));
    assert!(converted.contains("ps-t[Filter_Mask_White] = ref Resource_Mask_White"));
    assert!(!converted.contains("[TextureOverride_Replace_77778888]"));
    assert!(tex_dir.join("White.png").exists());
    // 4. DeriveRedirect & ResourceOverride did not emit dead LOD overrides or ps-t* triggers.
    assert!(!converted.contains("_LOD]"));
    assert!(!converted.contains("CheckTextureOverride = ps-t"));
    assert!(converted.contains("run = SnapshotInitialTextures"));
    assert!(converted.contains("run = RestoreInitialTextures"));
    assert!(converted.contains("CheckTextureOverride = vs-cb3"));

    let doc = wuwa_mod_core::domain::cst::IniCstDocument::parse(&converted);
    let report = wuwa_mod_core::domain::InvariantVerifier::verify(&doc);
    assert!(!report.has_errors(), "invariant errors: {}", report.format_summary());

    // Strictly idempotent on re-run.
    let second = fixer.process_directory(&dir);
    assert_eq!(second.success_count, 0, "second full run must be no-op");
    assert_eq!(std::fs::read_to_string(&ini_path).unwrap(), converted);

    // One rollback reverts INI and deletes newly created PNG artifacts.
    wuwa_mod_core::rollback::execute_rollback(&dir, &session_ts).unwrap();
    assert_eq!(std::fs::read_to_string(&ini_path).unwrap(), original_ini);
    assert!(!tex_dir.join("BodyLight_c4_r8.png").exists());
    assert!(!tex_dir.join("White.png").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_phase3_hair_and_aero_dhash_modes() {
    use std::collections::HashMap;
    use wuwa_mod_core::{
        config::{CharacterConfig, DHashEntry, HairFixConfig, TextureMeta, TextureNode},
        domain::pipeline::PipelineFixer,
        fixers::{aero_fix::AeroFixer, hair_fix::HairFixer, traits::FixerContext},
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_phase3_ha_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    let hair_dds = tex_dir.join("HairDiff.dds");
    std::fs::write(&hair_dds, include_bytes!("../src/resources/FRoverHair_C0D.dds")).unwrap();

    // 1. HairFixer reads Component0 `ps-t[Filter_*]` binding, fixes BC7 alpha, and avoids fallback on C6 split.
    let hair_ini = "\
[Constants]
global $merge_status_id_0 = 0

[TextureOverrideComponent0]
hash = 12345678
match_first_index = 1000
match_index_count = 500
$\\WWMIv1\\vg_offset = 10
$\\WWMIv1\\vg_count = 5
$merge_status_id_0 = 1
handling = skip
ps-t[Filter_eeee111122223333] = ref ResourceHairDiff
drawindexed = 500, 1000, 0

[Filter_eeee111122223333]
match_format = BC7_UNORM_SRGB
match_dhash = eeee111122223333

[ResourceHairDiff]
filename = Textures/HairDiff.dds
";
    let hair_cfg = CharacterConfig {
        textures: HashMap::from([(
            "e8349ade".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("eeee111122223333:7s").unwrap()],
                ..Default::default()
            },
        )]),
        hair_fix: Some(HairFixConfig {
            trigger_hash: vec!["e8349ade".to_string()],
            match_first_index: "144738".to_string(),
            match_index_count: "32112".to_string(),
            vg_offset: 139,
            vg_count: 24,
            ..Default::default()
        }),
        ..Default::default()
    };

    let ini_path = dir.join("hair.ini");
    let mut mod_ctx = ModContext::with_options(
        &ini_path,
        hair_ini.to_string(),
        HashSet::new(),
        FixerOptions::new(true, true, false, false, 0).with_dhash_convert(true),
    );
    let mut ctx = FixerContext::new(&mut mod_ctx, &hair_cfg, "RoverMale");
    assert!(HairFixer.run(&mut ctx).unwrap());
    let hair_out = ctx.ini().to_string();
    assert!(hair_out.contains("[TextureOverrideComponent6]"));
    assert!(hair_out.contains("ps-t[Filter_eeee111122223333] = ref ResourceHairDiff"));
    assert!(!hair_out.contains("ResourceTextureRoverMaleHair"));
    assert!(!dir.join("Textures/RoverMaleHair_D.dds").exists());

    // 2. AeroFixer mode 2 emits dhash Filter + Component5 binding when `a856c4f2` carries `dh`.
    let aero_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent5]
hash = c698c02f
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 500, 0, 0
run = CommandListCleanupSharedResources
";
    let aero_cfg = CharacterConfig {
        textures: HashMap::from([(
            "a856c4f2".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![5],
                    type_: "D".to_string(),
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("ffff111122223333:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let aero_path = dir.join("aero.ini");
    std::fs::write(&aero_path, aero_ini).unwrap();
    let mut aero_mod_ctx = ModContext::with_options(
        &aero_path,
        aero_ini.to_string(),
        HashSet::new(),
        FixerOptions::new(true, true, false, false, 2).with_dhash_convert(true),
    );
    let mut aero_ctx = FixerContext::new(&mut aero_mod_ctx, &aero_cfg, "RoverFemale");
    assert!(AeroFixer.run(&mut aero_ctx).unwrap());
    let aero_out = aero_ctx.ini().to_string();
    assert!(
        aero_out
            .contains("[FilterTextureFRoverAeroEyes]\nmatch_format = BC7_UNORM_SRGB\nmatch_dhash = ffff111122223333")
    );
    assert!(aero_out.contains("ps-t[FilterTextureFRoverAeroEyes] = ref ResourceTextureFRoverAeroEyes"));
    assert!(!aero_out.contains("[TextureOverrideTextureFRoverAeroEyes]"));
    assert!(!tex_dir.join("FRoverAeroEyes.dds").exists());
    assert!(aero_mod_ctx.commit().unwrap());
    assert!(tex_dir.join("FRoverAeroEyes.dds").exists());
    // Idempotent on second run.
    let mut aero_ctx2 = FixerContext::new(&mut aero_mod_ctx, &aero_cfg, "RoverFemale");
    assert!(!AeroFixer.run(&mut aero_ctx2).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_resource_override_fixer_skips_unreferenced_companion_ini() {
    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let hiyuki_cfg = &global_config.characters_ref()["Hiyuki"];

    let main_ini = "\
namespace = HiyukiMain

[TextureOverrideFace_BLUE]
hash = d4c3878d
match_priority = 0
if $\\Hiyuki2\\object_detected
    $inUL = 1
endif

[TextureOverrideFrontHair]
hash = 5e804060
match_priority = 0
if $\\Hiyuki2\\object_detected
    this = ResourceFrontHairBlended
endif
";

    let mut mod_ctx = ModContext::with_options(
        Path::new("dummy_hiyuki/Main.ini"),
        main_ini.to_string(),
        HashSet::from(["d4c3878d".to_string(), "5e804060".to_string()]),
        FixerOptions::new(true, true, false, false, 0),
    );
    let mut ctx = FixerContext::new(&mut mod_ctx, hiyuki_cfg, "Hiyuki");

    let modified = ResourceOverrideFixer.run(&mut ctx).unwrap();
    assert!(
        !modified,
        "companion ini without CommandListTriggerResourceOverrides must not get an orphaned trigger section"
    );
    assert!(
        !ctx.ini().has_section("CommandListTriggerResourceOverrides"),
        "CommandListTriggerResourceOverrides must not be appended"
    );
}

#[test]
fn test_slot_fix_skip_all_protects_ambiguous_slot_while_shift_all_propagates() {
    use std::collections::HashMap;
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{
        ModFixer,
        config::{CharacterConfig, CompiledSlotRule, DHashEntry, Replacement, TextureMeta, TextureNode},
        domain::options::FixerOptions,
        events::NullEventSink,
        fixers::slot_fix::OverlapPolicy,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_skip_vs_shift_prop_{nanos}"));
    let tex_dir = dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();

    // Minimal 132-byte DX10 DDS header with BC3_UNORM (DXGI_FORMAT_BC3_UNORM = 77).
    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&77u32.to_le_bytes());
    std::fs::write(tex_dir.join("JSP.dds"), &hdr).unwrap();

    let original_ini = "\
[TextureOverrideComponent3]
hash = 91cff509
if $mod_enabled
    handling = skip
    drawindexed = 100, 0, 0
endif

[TextureOverrideComponent5]
hash = 91cff509
if $mod_enabled
    handling = skip
    ps-t7 = ResourceTexture35
    drawindexed = 100, 100, 0
endif

[ResourceTexture35]
filename = Textures/JSP.dds
";

    let char_cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["14d6362b".to_string()],
            new: "91cff509".to_string(),
        }],
        slot_fix: Some(CompiledSlotRule {
            rule_id: "hiyuki_slot_fix".to_string(),
            character: "HiyukiTest".to_string(),
            latest_rev: 1,
            hashes: vec!["91cff509".to_string()],
            match_first_index: Vec::new(),
            closures: HashMap::from([
                (0, HashMap::from([("ps-t7".to_string(), "ps-t8".to_string())])),
                (1, HashMap::from([("ps-t7".to_string(), "ps-t7".to_string())])),
            ]),
            valid_epochs: HashMap::from([("ps-t7".to_string(), vec![0, 1])]),
        }),
        textures: HashMap::from([
            (
                "5d109d68".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![],
                        type_: String::new(),
                        slot: None,
                        binds: Some(HashMap::from([(3, vec![8]), (4, vec![11]), (5, vec![8])])),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
                    ..Default::default()
                },
            ),
            (
                "77bceda6".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![5],
                        type_: String::new(),
                        slot: Some(vec![7]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("0000004100000000:7s").unwrap()],
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };
    let configs = HashMap::from([("HiyukiTest".to_string(), char_cfg)]);

    // 1. OverlapPolicy::SkipAll leaves ambiguous `ps-t7 = ResourceTexture35` unconverted (not 77bceda6).
    let skip_dir = dir.join("skip_case");
    std::fs::create_dir_all(skip_dir.join("Textures")).unwrap();
    std::fs::write(skip_dir.join("Textures/JSP.dds"), &hdr).unwrap();
    let skip_ini = skip_dir.join("mod.ini");
    std::fs::write(&skip_ini, original_ini).unwrap();

    let skip_fixer = ModFixer::from_options(
        &configs,
        FixerOptions::new(true, false, false, false, 0)
            .with_dhash_convert(true)
            .with_slot_overlap_policy(OverlapPolicy::SkipAll),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );
    let skip_summary = skip_fixer.process_directory(&skip_dir);
    assert_eq!(skip_summary.failure_count, 0);
    let skip_out = std::fs::read_to_string(&skip_ini).unwrap();
    assert!(skip_out.contains("ps-t7 = ResourceTexture35"));
    assert!(!skip_out.contains("FilterTexture35"));
    assert!(!skip_out.contains("0000004100000000"));

    // 2. OverlapPolicy::ShiftAll shifts `ps-t7 -> ps-t8`, emits `FilterTexture35` (5d109d68),
    // and propagates `ps-t[FilterTexture35] = ref ResourceTexture35` into drawn Component3.
    let shift_dir = dir.join("shift_case");
    std::fs::create_dir_all(shift_dir.join("Textures")).unwrap();
    std::fs::write(shift_dir.join("Textures/JSP.dds"), &hdr).unwrap();
    let shift_ini = shift_dir.join("mod.ini");
    std::fs::write(&shift_ini, original_ini).unwrap();

    let shift_fixer = ModFixer::from_options(
        &configs,
        FixerOptions::new(true, false, false, false, 0)
            .with_dhash_convert(true)
            .with_slot_overlap_policy(OverlapPolicy::ShiftAll),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );
    let shift_summary = shift_fixer.process_directory(&shift_dir);
    assert_eq!(shift_summary.success_count, 1);
    assert_eq!(shift_summary.failure_count, 0);

    let shift_out = std::fs::read_to_string(&shift_ini).unwrap();
    assert!(shift_out.contains("[FilterTexture35]\nmatch_format = BC3_UNORM\nmatch_dhash = fb78746151495a7a"));
    let c3 = shift_out.find("[TextureOverrideComponent3]").unwrap();
    let c5 = shift_out.find("[TextureOverrideComponent5]").unwrap();
    assert!(shift_out[c3..c5].contains("ps-t[FilterTexture35] = ref ResourceTexture35"));
    assert!(shift_out[c5..].contains("ps-t[FilterTexture35] = ref ResourceTexture35"));

    // Second run under ShiftAll must be strictly idempotent.
    let shift_second = shift_fixer.process_directory(&shift_dir);
    assert_eq!(shift_second.success_count, 0);
    assert_eq!(std::fs::read_to_string(&shift_ini).unwrap(), shift_out);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_derive_redirect_skips_missing_file_pure_this_while_preserving_side_effect_lod() {
    use std::collections::{HashMap, HashSet};
    use wuwa_mod_core::{
        config::{CharacterConfig, TextureNode},
        domain::pipeline::PipelineFixer,
        fixers::{derive_redirect::DeriveRedirectFixer, traits::FixerContext},
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_derive_dead_guard_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();

    let ini = "\
[TextureOverrideForm2]
hash = 4aa60446
match_priority = 0
if $mod_enabled
    $form2Check = 1
endif

[TextureOverrideDeadTexture]
hash = 22f7e214
match_priority = 0
if $object_detected
    this = ResourceDeadTex
endif

[ResourceDeadTex]
filename = Textures/NotOnDisk.dds
";
    let ini_path = dir.join("mod.ini");
    std::fs::write(&ini_path, ini).unwrap();

    let char_cfg = CharacterConfig {
        textures: HashMap::from([
            (
                "4aa60446".to_string(),
                TextureNode {
                    derive: HashMap::from([("LOD".to_string(), vec!["7d99ed6f".to_string(), "97f99a61".to_string()])]),
                    ..Default::default()
                },
            ),
            (
                "22f7e214".to_string(),
                TextureNode {
                    derive: HashMap::from([("LOD".to_string(), vec!["ffa87c33".to_string()])]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };

    let mut mod_ctx = ModContext::with_options(
        &ini_path,
        ini.to_string(),
        HashSet::new(),
        FixerOptions::new(true, false, false, false, 0),
    );
    let mut ctx = FixerContext::new(&mut mod_ctx, &char_cfg, "Hiyuki");
    assert!(DeriveRedirectFixer.run(&mut ctx).unwrap());
    let out = ctx.ini().to_string();

    // Side-effect trigger receives its LOD sections, whereas missing-file pure-this does not.
    assert!(out.contains("[TextureOverrideForm2_LOD]"));
    assert!(out.contains("[TextureOverrideForm2_LOD_1]"));
    assert!(!out.contains("[TextureOverrideDeadTexture_LOD]"));
    assert!(!out.contains("ffa87c33"));
    assert!(!DeriveRedirectFixer.run(&mut ctx).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_package_multi_ini_execution_and_dry_run_mode() {
    wuwa_mod_core::config::init_config().await;
    let global_cfg = wuwa_mod_core::config::config();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_pkg_dry_run_{nanos}"));
    let pkg_dir = dir.join("SampleHiyukiMod");
    std::fs::create_dir_all(&pkg_dir).unwrap();

    // Two INIs inside one package share component & fallback mask asset generation.
    let main_ini = "\
[TextureOverrideComponent4]
hash = 7e400733
match_first_index = 173856
drawindexed = 100, 0, 0

[TextureOverrideMaskBroken]
hash = d63a624a
this = ResourceMissingMask
";
    let alt_ini = "\
[TextureOverrideComponent4]
hash = 7e400733
match_first_index = 173856
drawindexed = 50, 0, 0

[TextureOverrideMaskBrokenAlt]
hash = d63a624a
this = null
";
    let main_path = pkg_dir.join("mod.ini");
    let alt_path = pkg_dir.join("alt.ini");
    std::fs::write(&main_path, main_ini).unwrap();
    std::fs::write(&alt_path, alt_ini).unwrap();

    // 1. Dry-run pass: detects required fixes while leaving disk 100% untouched.
    let dry_fixer = wuwa_mod_core::ModFixer::from_options(
        global_cfg.characters_ref(),
        FixerOptions::default().with_dry_run(true),
        std::sync::Arc::new(wuwa_mod_core::events::NullEventSink),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );

    let dry_summary = dry_fixer.process_directory(&dir);
    assert_eq!(dry_summary.total_files, 2);
    assert_eq!(dry_summary.success_count, 2);
    assert_eq!(dry_summary.failure_count, 0);
    assert_eq!(std::fs::read_to_string(&main_path).unwrap(), main_ini);
    assert_eq!(std::fs::read_to_string(&alt_path).unwrap(), alt_ini);
    assert!(
        !pkg_dir.join("Textures/mask_white.png").exists(),
        "dry-run must not write staged textures to disk"
    );
    let has_any_bak_after_dry = std::fs::read_dir(&pkg_dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".BAK"));
    assert!(!has_any_bak_after_dry, "dry-run must not create .BAK backups");

    // 2. Real execution pass: executes package INIs sequentially with shared backup tracking.
    let real_fixer = wuwa_mod_core::ModFixer::from_options(
        global_cfg.characters_ref(),
        FixerOptions::default(),
        std::sync::Arc::new(wuwa_mod_core::events::NullEventSink),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );

    let real_summary = real_fixer.process_directory(&dir);
    assert_eq!(real_summary.total_files, 2);
    assert_eq!(real_summary.success_count, 2);
    assert_eq!(real_summary.failure_count, 0);
    assert!(pkg_dir.join("Textures/mask_white.png").exists());

    let tex_bak_count = std::fs::read_dir(pkg_dir.join("Textures"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".BAK"))
        .count();
    assert_eq!(
        tex_bak_count, 1,
        "shared asset created across sequential INIs in one package must yield exactly one 0-byte .BAK"
    );

    // 3. Re-running real pass must be idempotent (0 modified files).
    let rerun_summary = real_fixer.process_directory(&dir);
    assert_eq!(rerun_summary.success_count, 0);
    assert_eq!(rerun_summary.skipped_count, 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_declarative_custom_character_hair_and_aero_rules_with_invariants() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use wuwa_mod_core::{
        ModFixer,
        config::{
            AeroFixConfig, CharacterConfig, DHashEntry, FallbackTextureAssetRule, HairFixConfig, Replacement,
            TextureMeta, TextureNode,
        },
        domain::{InvariantVerifier, cst::IniCstDocument, options::FixerOptions},
        events::NullEventSink,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_declarative_custom_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();

    let ini_content = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent1]
hash = 00112233
match_first_index = 0
match_index_count = 300
$\\WWMIv1\\vg_offset = 0
$\\WWMIv1\\vg_count = 10
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 300, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideComponent2]
hash = 11223344
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
drawindexed = 200, 300, 0
run = CommandListCleanupSharedResources
";
    let ini_path = dir.join("mod.ini");
    std::fs::write(&ini_path, ini_content).unwrap();

    let custom_cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["00112233".to_string()],
            new: "11223344".to_string(),
        }],
        hair_fix: Some(HairFixConfig {
            trigger_hash: vec!["dead0001".to_string()],
            match_first_index: "100".to_string(),
            match_index_count: "200".to_string(),
            vg_offset: 20,
            vg_count: 10,
            source_component: 1,
            target_component: 7,
            fallback_texture: Some(FallbackTextureAssetRule {
                asset_id: "mrover_hair_c6d".to_string(),
                filename: "Textures/CustomHeroHair.dds".to_string(),
                resource_name: "ResourceCustomHair".to_string(),
                override_name: "TextureOverrideCustomHair".to_string(),
                base_hash: "dead0001".to_string(),
            }),
        }),
        aero_fix: Some(AeroFixConfig {
            component_id: 2,
            target_hash: "dead0002".to_string(),
            resource_name: "ResourceCustomEyes".to_string(),
            override_name: "TextureOverrideCustomEyes".to_string(),
            texture_filename: "Textures/CustomHeroEyes.dds".to_string(),
            texture_asset_id: "frover_aero_eyes_dds".to_string(),
            texcoord_asset_id: "frover_c5_texcoord_buf".to_string(),
        }),
        textures: HashMap::from([(
            "dead0002".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![2],
                    type_: "D".to_string(),
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("aabbccdd11223344:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let configs = HashMap::from([("CustomHero".to_string(), custom_cfg)]);
    let fixer = ModFixer::from_options(
        &configs,
        FixerOptions::new(true, false, false, false, 2).with_dhash_convert(true),
        Arc::new(NullEventSink),
        Arc::new(AtomicBool::new(false)),
    );

    let summary = fixer.process_directory(&dir);
    assert_eq!(summary.success_count, 1);
    assert_eq!(summary.failure_count, 0);

    assert!(dir.join("Textures/CustomHeroHair.dds").exists());
    assert!(dir.join("Textures/CustomHeroEyes.dds").exists());

    let out = std::fs::read_to_string(&ini_path).unwrap();
    assert!(out.contains("[TextureOverrideComponent7]"));
    assert!(out.contains("ps-t1 = ResourceCustomHair"));
    assert!(out.contains("[FilterCustomEyes]"));
    assert!(out.contains("ps-t[FilterCustomEyes] = ref ResourceCustomEyes"));

    let doc = IniCstDocument::parse(&out);
    let report = InvariantVerifier::verify(&doc);
    assert!(!report.has_errors(), "invariant errors: {}", report.format_summary());

    // Idempotent second pass.
    let second = fixer.process_directory(&dir);
    assert_eq!(second.success_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_app_service_preview_execute_verify_and_package_rollback() {
    use std::collections::HashMap;
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{
        FixApplicationService, FixRequest, FixerOptions, ModPackageStatus,
        config::{CharacterConfig, DHashEntry, Replacement, TextureMeta, TextureNode},
        events::NullEventSink,
        rollback::execute_package_rollback,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_app_service_e2e_{nanos}"));
    let pkg_alpha = dir.join("PkgAlpha");
    let pkg_beta = dir.join("PkgBeta");
    std::fs::create_dir_all(pkg_alpha.join("Textures")).unwrap();
    std::fs::create_dir_all(&pkg_beta).unwrap();

    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&77u32.to_le_bytes());
    std::fs::write(pkg_alpha.join("Textures/Alpha.dds"), &hdr).unwrap();

    let alpha_orig = "\
[TextureOverrideComponent0]
hash = 14d6362b
ps-t0 = ResourceTex0
drawindexed = 100, 0, 0

[ResourceTex0]
filename = Textures/Alpha.dds
";
    let beta_orig = "\
[TextureOverrideOther]
hash = deadbeef
drawindexed = 50, 0, 0
";
    let alpha_ini = pkg_alpha.join("mod.ini");
    let beta_ini = pkg_beta.join("other.ini");
    std::fs::write(&alpha_ini, alpha_orig).unwrap();
    std::fs::write(&beta_ini, beta_orig).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["14d6362b".to_string()],
            new: "91cff509".to_string(),
        }],
        textures: HashMap::from([(
            "11223344".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("fb78746151495a7a:3u").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("AlphaHero".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));

    // 1. Preview (dry_run) reports pending edits without modifying disk or creating backups.
    let preview = service.preview(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert!(preview.dry_run);
    assert_eq!(preview.packages.len(), 2);
    let alpha_prev = preview.packages.iter().find(|p| p.display_name == "PkgAlpha").unwrap();
    let beta_prev = preview.packages.iter().find(|p| p.display_name == "PkgBeta").unwrap();
    assert_eq!(alpha_prev.status, ModPackageStatus::PreviewModified);
    assert!(!alpha_prev.applied_fixers.is_empty());
    assert_eq!(beta_prev.status, ModPackageStatus::PreviewClean);
    assert_eq!(std::fs::read_to_string(&alpha_ini).unwrap(), alpha_orig);
    assert!(wuwa_mod_core::rollback::scan_backups(&dir).unwrap().is_empty());

    // 2. Execute writes edits + backups and returns structured FixReport.
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert!(!exec.dry_run);
    assert_eq!(exec.summary.success_count, 1);
    let alpha_exec = exec.packages.iter().find(|p| p.display_name == "PkgAlpha").unwrap();
    assert_eq!(alpha_exec.status, ModPackageStatus::Fixed);
    let alpha_out = std::fs::read_to_string(&alpha_ini).unwrap();
    assert!(alpha_out.contains("hash = 91cff509"));
    assert!(alpha_out.contains("match_dhash = fb78746151495a7a"));

    // 3. Static verify confirms zero invariant errors.
    let verify = service.verify_directory(&dir);
    assert_eq!(verify.total_files, 2);
    assert_eq!(verify.files_with_errors, 0);

    // 4. Package rollback restores PkgAlpha cleanly while keeping PkgBeta isolated.
    let session_ts = exec.summary.session_ts.expect("session_ts present");
    execute_package_rollback(&dir, &pkg_alpha, &session_ts).unwrap();
    assert_eq!(std::fs::read_to_string(&alpha_ini).unwrap(), alpha_orig);
    assert_eq!(std::fs::read_to_string(&beta_ini).unwrap(), beta_orig);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_companion_constants_without_initializer_and_namespace_var_hoist() {
    use std::collections::HashMap;
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{
        FixApplicationService, FixRequest, FixerOptions,
        config::{CharacterConfig, DHashEntry, Replacement, TextureMeta, TextureNode},
        events::NullEventSink,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_companion_no_init_ns_{nanos}"));
    let host_dir = dir.join("BaseBody");
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    std::fs::create_dir_all(&host_dir).unwrap();

    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&77u32.to_le_bytes());
    std::fs::write(dir.join("Textures/CompTex.dds"), &hdr).unwrap();

    let companion_ini = "\
namespace = BunnyComp

[Constants]
global $mod_enabled
global $object_detected
global persist $top = 1

[TextureOverrideHostDetector]
hash = 89d30421
$object_detected = 1

[Present]
post $object_detected = 0
$mod_enabled = $object_detected

[ResourceCompTex]
filename = Textures/CompTex.dds

[TextureOverrideTexture9]
hash = 4a6f7e7e
match_priority = 0
if $mod_enabled
    this = ResourceCompTex
endif
";
    let host_ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 1

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent2]
hash = 89d30421
match_first_index = 100
match_index_count = 300
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    if $\\BunnyComp\\top == 1
        drawindexed = 300, 100, 0
    endif
    run = CommandListCleanupSharedResources
endif
";
    std::fs::write(dir.join("mod.ini"), companion_ini).unwrap();
    std::fs::write(host_dir.join("mod.ini"), host_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["89d30421".to_string()],
            new: "89d30421".to_string(),
        }],
        textures: HashMap::from([(
            "4a6f7e7e".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![2],
                    type_: "M".to_string(),
                    slot: Some(vec![3]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("5090111204404242:r8").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("TestHero".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.failure_count, 0);

    let comp_out = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    let host_out = std::fs::read_to_string(host_dir.join("mod.ini")).unwrap();
    assert!(!comp_out.contains("[TextureOverrideTexture9]"));
    assert!(host_out.contains("if $\\BunnyComp\\mod_enabled"));
    assert!(host_out.contains("ps-t[FilterCompTex] = ref Resource\\BunnyComp\\CompTex"));
    assert!(host_out.contains("run = SnapshotInitialTextures"));
    assert!(host_out.contains("run = RestoreInitialTextures"));

    let verify = service.verify_directory(&dir);
    assert_eq!(verify.files_with_errors, 0);
    assert_eq!(verify.files_with_warnings, 0);

    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_prefixed_merged_ini_components_lifecycle_and_derive_isolation() {
    use std::collections::HashMap;
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{
        FixApplicationService, FixRequest, FixerOptions,
        config::{CharacterConfig, DHashEntry, Replacement, TextureMeta, TextureNode},
        events::NullEventSink,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_prefixed_merged_{nanos}"));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();

    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&77u32.to_le_bytes());
    std::fs::write(dir.join("Textures/A1.dds"), &hdr).unwrap();
    std::fs::write(dir.join("Textures/B1.dds"), &hdr).unwrap();
    std::fs::write(dir.join("Textures/B2.dds"), &hdr).unwrap();

    let merged_ini = "\
[Constants]
global $object_detected_A = 0
global $object_detected_B = 0
global $mod_enabled_A = 1
global $mod_enabled_B = 1
global $gate_A = 0
global $gate_B = 0

[Present]
if $object_detected_A
    post $object_detected_A = 0
endif
if $object_detected_B
    post $object_detected_B = 0
endif

[CommandList_A_TriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1

[CommandList_A_OverrideSharedResources]
ib = ResourceA_IB

[CommandList_A_CleanupSharedResources]
vb0 = ref ResourceA_Bypass

[TextureOverride_A_Component2]
hash = aaaa1111
match_first_index = 0
match_index_count = 100
$object_detected_A = 1
if $mod_enabled_A
    handling = skip
    run = CommandList_A_TriggerResourceOverrides
    run = CommandList_A_OverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandList_A_CleanupSharedResources
endif

[Resource_A_Tex]
filename = Textures/A1.dds

[TextureOverride_A_TextureGate]
hash = a2220001
$gate_A = 1
if $object_detected_A
    this = Resource_A_Tex
endif

[CommandList_B_TriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1

[CommandList_B_OverrideSharedResources]
ib = ResourceB_IB

[CommandList_B_CleanupSharedResources]
vb0 = ref ResourceB_Bypass

[TextureOverride_B_Component3]
hash = bbbb2222
match_first_index = 0
match_index_count = 100
$object_detected_B = 1
if $mod_enabled_B
    handling = skip
    run = CommandList_B_TriggerResourceOverrides
    run = CommandList_B_OverrideSharedResources
    drawindexed = 100, 0, 0
    run = CommandList_B_CleanupSharedResources
endif

[Resource_B_Tex1]
filename = Textures/B1.dds

[Resource_B_Tex2]
filename = Textures/B2.dds

[TextureOverride_B_TextureForeign]
hash = a2220001
$gate_B = 1
if $object_detected_B
    this = Resource_B_Tex2
endif

[TextureOverride_B_TextureLocal]
hash = b2220002
if $object_detected_B
    this = Resource_B_Tex1
endif

[ResourceA_IB]
[ResourceA_Bypass]
[ResourceB_IB]
[ResourceB_Bypass]
";
    std::fs::write(dir.join("mod.ini"), merged_ini).unwrap();

    let cfg_alpha = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["aaaa1111".to_string()],
            new: "aaaa1111".to_string(),
        }],
        textures: HashMap::from([(
            "a2220001".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![2],
                    type_: "L".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                derive: HashMap::from([("Field".to_string(), vec!["b2220002".to_string()])]),
                dh: vec![DHashEntry::parse("d09455160dc0c24a:3u").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let cfg_beta = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["bbbb2222".to_string()],
            new: "bbbb2222".to_string(),
        }],
        textures: HashMap::from([(
            "b2220002".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "L".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("c18440000dc0c048:3u").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([
        ("AlphaForm".to_string(), cfg_alpha),
        ("BetaForm".to_string(), cfg_beta),
    ]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.failure_count, 0);

    let out = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    assert!(!out.contains("[CommandListTriggerResourceOverrides]"));
    assert!(!out.contains("[CommandListCleanupSharedResources]"));
    assert!(out.contains("[TextureOverride_A_TextureGate_Field]"));
    assert!(!out.contains("[TextureOverride_B_TextureForeign_Field]"));
    assert!(!out.contains("[TextureOverride_B_TextureLocal]"));
    assert!(out.contains("ps-t[Filter_A_Tex] = ref Resource_A_Tex"));
    assert!(out.contains("ps-t[Filter_B_Tex1] = ref Resource_B_Tex1"));
    assert!(!out.contains("ps-t[Filter_B_Tex1] = ref Resource_B_Tex2"));

    let verify = service.verify_directory(&dir);
    assert_eq!(verify.files_with_errors, 0);
    assert_eq!(verify.files_with_warnings, 0);

    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cantarella_wet_and_dry_overrides_preserve_distinct_filters() {
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{FixApplicationService, FixRequest, FixerOptions, events::NullEventSink};

    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let cantarella = global_config
        .characters_ref()
        .get("Cantarella")
        .expect("Cantarella exists")
        .clone();

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_cantarella_wet_dry_{nanos}"));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();

    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&99u32.to_le_bytes());
    std::fs::write(dir.join("Textures/Dry3.dds"), &hdr).unwrap();
    std::fs::write(dir.join("Textures/Wet3.dds"), &hdr).unwrap();

    let mod_ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 1

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1
CheckTextureOverride = ps-t2

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = 5432f939
match_first_index = 61314
match_index_count = 82620
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 82620, 61314, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent4]
hash = 5432f939
match_first_index = 143934
match_index_count = 33396
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 33396, 143934, 0
    run = CommandListCleanupSharedResources
endif

[ResourceDry]
filename = Textures/Dry3.dds

[ResourceWet]
filename = Textures/Wet3.dds

[TextureOverrideDryC3]
hash = 787c92b8
if $object_detected
    this = ResourceDry
endif

[TextureOverrideWetC3]
hash = 8f3ebd32
if $object_detected
    this = ResourceWet
endif

[TextureOverrideDryC4]
hash = 35c01267
if $object_detected
    this = ResourceDry
endif

[TextureOverrideWetC4]
hash = 354e8743
if $object_detected
    this = ResourceWet
endif
";
    std::fs::write(dir.join("mod.ini"), mod_ini).unwrap();

    let service = FixApplicationService::new(std::collections::HashMap::from([(
        "Cantarella".to_string(),
        cantarella,
    )]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.failure_count, 0);

    let out = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    assert!(out.contains("match_dhash = ab95a9b757d7aed1"));
    assert!(out.contains("match_dhash = ab25a9b757d6aed1"));
    assert!(out.contains("match_dhash = ab85a99757d68ed1"));
    assert!(out.contains("match_dhash = 5b687abc79dc8d49"));
    assert!(out.contains("match_dhash = 5b6a7afc78d68d4b"));
    assert!(out.contains("match_dhash = 596af8fc70de9d4d"));
    assert!(out.contains("= ref ResourceDry"));
    assert!(out.contains("= ref ResourceWet"));

    let verify = service.verify_directory(&dir);
    assert_eq!(verify.files_with_errors, 0);
    assert_eq!(verify.files_with_warnings, 0);

    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_sibling_conditional_blocks_under_object_detected_stay_unwrapped() {
    use std::collections::HashMap;
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{
        FixApplicationService, FixRequest, FixerOptions,
        config::{CharacterConfig, DHashEntry, Replacement, TextureMeta, TextureNode},
        events::NullEventSink,
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_sibling_if_blocks_{nanos}"));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();

    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&99u32.to_le_bytes());
    std::fs::write(dir.join("Textures/A.dds"), &hdr).unwrap();
    std::fs::write(dir.join("Textures/B.dds"), &hdr).unwrap();

    let mod_ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 1
global $Toufa = 0
global $Toufa_color = 0
global $Siwa_color = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t2

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent3]
hash = c7aae00c
match_first_index = 69408
match_index_count = 99186
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 99186, 69408, 0
    run = CommandListCleanupSharedResources
endif

[ResourceA]
filename = Textures/A.dds

[ResourceB]
filename = Textures/B.dds

[TextureOverrideTexture22]
hash = d7d7a406
match_priority = 0
if $object_detected
     if $Toufa == 1
        if $Toufa_color == 0
            this = ResourceA
        elif $Toufa_color == 1
            this = ResourceB
        endif
    endif
    if $Siwa_color == 0
        this = ResourceA
    elif $Siwa_color == 1
        this = ResourceB
    endif
endif
";
    std::fs::write(dir.join("mod.ini"), mod_ini).unwrap();

    let cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["c7aae00c".to_string()],
            new: "c7aae00c".to_string(),
        }],
        textures: HashMap::from([(
            "fd68a837".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "D".to_string(),
                    slot: Some(vec![2]),
                    ..Default::default()
                }),
                replace: vec!["d7d7a406".to_string()],
                dh: vec![DHashEntry::parse("5b7a0a72694a6ba2:7s").unwrap()],
                ..Default::default()
            },
        )]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("Augusta".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.failure_count, 0);

    let out = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    let doc = IniCstDocument::parse(&out);
    let comp3 = doc.get_section("TextureOverrideComponent3").unwrap();
    let comp3_text = comp3.lines.join("\n");
    // Confirm `$Toufa == 1` closes cleanly before sibling `if $Siwa_color == 0`.
    let toufa_pos = comp3_text.find("if $Toufa == 1").unwrap();
    let siwa_pos = comp3_text.find("if $Siwa_color == 0").unwrap();
    assert!(comp3_text[toufa_pos..siwa_pos].contains("endif"));

    let verify = service.verify_directory(&dir);
    assert_eq!(verify.files_with_errors, 0);
    assert_eq!(verify.files_with_warnings, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_lynae_b14d9c17_converts_to_dhash_filter() {
    use std::sync::{Arc, atomic::AtomicBool};
    use wuwa_mod_core::{FixApplicationService, FixRequest, FixerOptions, events::NullEventSink};

    wuwa_mod_core::config::init_config().await;
    let global_config = wuwa_mod_core::config::config();
    let lynae = global_config
        .characters_ref()
        .get("Lynae")
        .expect("Lynae exists")
        .clone();

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("wmf_lynae_b14d9c17_{nanos}"));
    std::fs::create_dir_all(dir.join("Textures")).unwrap();
    std::fs::write(dir.join("Textures/mask_white.png"), b"\x89PNG\r\n\x1a\n").unwrap();

    let mod_ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 1

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t8
CheckTextureOverride = ps-t9

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[TextureOverrideComponent4]
hash = 7e400733
match_first_index = 173856
match_index_count = 100314
$object_detected = 1
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100314, 173856, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverride_Replace_d63a624a]
hash = b14d9c17
match_priority = 0
if $object_detected
    this = Resource_Mask_White
endif

[TextureOverride_Replace_d63a624a_LOD]
hash = 241abdb6
match_priority = 0
if $object_detected
    this = Resource_Mask_White
endif

[Resource_Mask_White]
filename = Textures/mask_white.png
";
    std::fs::write(dir.join("mod.ini"), mod_ini).unwrap();

    let service = FixApplicationService::new(std::collections::HashMap::from([("Lynae".to_string(), lynae)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(true));
    let exec = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(exec.summary.failure_count, 0);

    let out = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    assert!(out.contains("match_dhash = 0000020000000000"), "{out}");
    assert!(out.contains("= ref Resource_Mask_White"), "{out}");
    assert!(!out.contains("[TextureOverride_Replace_d63a624a]"), "{out}");
    assert!(!out.contains("[TextureOverride_Replace_d63a624a_LOD]"), "{out}");

    let verify = service.verify_directory(&dir);
    assert_eq!(verify.files_with_errors, 0);
    assert_eq!(verify.files_with_warnings, 0);

    let pass2 = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(pass2.summary.success_count, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vertex_remap_derives_vg_map_from_pre_rule_vg_offsets() {
    use std::{
        collections::HashMap,
        sync::{Arc, atomic::AtomicBool},
    };
    use wuwa_mod_core::{
        FixApplicationService, FixRequest,
        config::{ComponentRemapRegion, Replacement, ReplacementRule, VertexRemapConfig},
        events::NullEventSink,
    };

    let dir = std::env::temp_dir().join(format!(
        "wwmf_vg_before_rule_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("Meshes")).unwrap();

    // Stride 8 Blend.buf: 4 VG index bytes + 4 weight bytes per vertex.
    // Global index 76 = C2 pre-rule 47 + local 29 -> 77 (47 + 30).
    // Global index 131 = C3 pre-rule 124 + local 7 -> 136 (124 + 12).
    std::fs::write(
        dir.join("Meshes/Blend.buf"),
        vec![
            76u8, 131, 0, 0, 255, 255, 0, 0, //
            29u8, 7, 0, 0, 255, 255, 0, 0,
        ],
    )
    .unwrap();

    let ini = "\
[ResourceMergedSkeleton]

[ResourceBlendBuffer]
type = Buffer
stride = 8
filename = Meshes/Blend.buf

[TextureOverrideComponent2]
hash = 3b64306a
match_first_index = 35355
match_index_count = 55329
$\\WWMIv1\\vg_offset = 47

[TextureOverrideComponent3]
hash = 3b64306a
match_first_index = 90684
match_index_count = 52452
$\\WWMIv1\\vg_offset = 124
";
    std::fs::write(dir.join("mod.ini"), ini).unwrap();

    let cfg = wuwa_mod_core::config::CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["d53c2cc7".to_string()],
            new: "3b64306a".to_string(),
        }],
        rules: Some(vec![ReplacementRule {
            line_prefix: r"$\WWMIv1\vg_offset".to_string(),
            replacements: vec![
                Replacement {
                    old: vec!["47".to_string()],
                    new: "24".to_string(),
                },
                Replacement {
                    old: vec!["124".to_string()],
                    new: "101".to_string(),
                },
            ],
        }]),
        vg_remaps: Some(vec![VertexRemapConfig {
            trigger_hash: vec!["d53c2cc7".to_string(), "3b64306a".to_string()],
            vertex_groups: None,
            component_remap: Some(vec![
                ComponentRemapRegion {
                    component_index: 2,
                    indices: HashMap::from([(29, 30)]),
                },
                ComponentRemapRegion {
                    component_index: 3,
                    indices: HashMap::from([(7, 12)]),
                },
            ]),
        }]),
        ..Default::default()
    };

    let service = FixApplicationService::new(HashMap::from([("RoverMale".to_string(), cfg)]));
    let req = FixRequest::new(&dir, FixerOptions::default().with_dhash_convert(false));
    let report = service.execute(&req, Arc::new(NullEventSink), Arc::new(AtomicBool::new(false)));
    assert_eq!(report.summary.failure_count, 0);

    let out_ini = std::fs::read_to_string(dir.join("mod.ini")).unwrap();
    assert!(out_ini.contains(r"$\WWMIv1\vg_offset = 24"), "{out_ini}");
    assert!(out_ini.contains(r"$\WWMIv1\vg_offset = 101"), "{out_ini}");

    let out_blend = std::fs::read(dir.join("Meshes/Blend.buf")).unwrap();
    assert_eq!(
        &out_blend[0..2],
        &[77, 136],
        "must remap using pre-rule offsets 47 & 124"
    );
    assert_eq!(
        &out_blend[8..10],
        &[29, 7],
        "local indices not matching 47+29 / 124+7 stay untouched"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

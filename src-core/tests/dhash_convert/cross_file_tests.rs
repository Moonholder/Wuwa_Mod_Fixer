use std::collections::HashMap;
use std::sync::Arc;

use wuwa_mod_core::{
    config::{CharacterConfig, CharacterDHashIndex, DHashEntry, Replacement, TextureMeta, TextureNode},
    domain::{
        invariant_verifier::InvariantVerifier,
        options::FixerOptions,
        package::{group_into_packages, merge_sibling_namespace_packages},
        package_workspace::PackageWorkspace,
        pipeline::FixerPipeline,
    },
    fixers::slot_fix::SlotFixSession,
};

use super::write_test_dx10_dds;

fn make_hiyuki_time_latch_config() -> (HashMap<String, CharacterConfig>, HashMap<String, Vec<String>>) {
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
            derive: HashMap::from([("LOD".to_string(), vec!["ccbf81cf".to_string(), "5012612e".to_string()])]),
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

    let char_cfg = CharacterConfig {
        main_hashes: vec![Replacement {
            old: vec!["91cff509".to_string()],
            new: "91cff509".to_string(),
        }],
        textures,
        ..Default::default()
    };
    let configs = HashMap::from([("Hiyuki".to_string(), char_cfg)]);
    let hash_to_chars = HashMap::from([
        ("91cff509".to_string(), vec!["Hiyuki".to_string()]),
        ("11e01fe8".to_string(), vec!["Hiyuki".to_string()]),
        ("5012612e".to_string(), vec!["Hiyuki".to_string()]),
        ("af2d362b".to_string(), vec!["Hiyuki".to_string()]),
    ]);
    (configs, hash_to_chars)
}

fn run_package_once(
    tmp: &std::path::Path,
    ini_paths: &[std::path::PathBuf],
    configs: &HashMap<String, CharacterConfig>,
    hash_to_chars: &HashMap<String, Vec<String>>,
) -> PackageWorkspace {
    let packages = merge_sibling_namespace_packages(group_into_packages(tmp, ini_paths));
    assert_eq!(packages.len(), 1, "sibling namespace packages should merge");
    let shared = Arc::new(HashMap::new());
    let dhash_indices = Arc::new(
        configs
            .iter()
            .map(|(k, v)| (k.clone(), Arc::new(CharacterDHashIndex::build(v, &shared))))
            .collect(),
    );
    let opts = FixerOptions::new(true, true, false, false, 0).with_dhash_convert(true);
    let slot_session = SlotFixSession::default();
    let mut ws = PackageWorkspace::load(&packages[0], opts, None, &slot_session, shared, dhash_indices);
    FixerPipeline::production()
        .execute_package(&mut ws, configs, hash_to_chars, false)
        .unwrap();
    ws.commit().unwrap();
    ws
}

#[test]
fn cross_file_time_latch_migrates_to_host_dhash_pointer_probe_and_is_idempotent() {
    let tmp = std::env::temp_dir().join(format!("wmf_cf_time_latch_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let main_dir = tmp.join("main");
    let acc_dir = tmp.join("acc");
    std::fs::create_dir_all(&main_dir).unwrap();
    std::fs::create_dir_all(&acc_dir).unwrap();

    write_test_dx10_dds(&main_dir.join("Textures/n_ult.dds"), 98);
    write_test_dx10_dds(&main_dir.join("Textures/n_ult_alt.dds"), 98);
    write_test_dx10_dds(&main_dir.join("Textures/n_norm.dds"), 98);

    let main_ini = "\
namespace = hiyuki\\main

[Constants]
global $object_detected = 0
global $mod_enabled = 0
global $color2 = 0
global $lowerWaterState = 0

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
if $mod_enabled
    handling = skip
    if $color2 == 0
        ps-t[Filter_C3_N_6c53d6a5] = ref ResourceTexture31
    elif $color2 == 1
        ps-t[Filter_C3_N_6c53d6a5] = ref ResourceTexture31A
    endif
    ps-t[Filter_C3_N_6c65c9e6] = ref ResourceTexture34
    drawindexed = 100, 0, 0
endif

[ResourceTexture31]
filename = Textures/n_ult.dds

[Filter_C3_N_6c53d6a5]
match_format = BC7_UNORM
match_dhash = 6c53d6a51315f5c7

[ResourceTexture31A]
filename = Textures/n_ult_alt.dds

[ResourceTexture34]
filename = Textures/n_norm.dds

[Filter_C3_N_6c65c9e6]
match_format = BC7_UNORM
match_dhash = 6c65c9e69684a58d
";

    // Mirror Hiyuki accessory layout: has Component3 overlay with match_priority = -1 and no namespace.
    let acc_ini = "\
[Constants]
global $object_detected = 0
global $activeD = 0
global $activeDSeen = -1
global $pressR = 0

[Present]
if $object_detected
    if $pressR == 2
        $activeD = 2
    elif $activeDSeen != -1 && time - $activeDSeen <= 0.25
        $activeD = 1
    else
        $activeD = 0
    endif
    $\\hiyuki\\main\\lowerWaterState = $activeD
endif

[TextureOverrideComponent3]
hash = 91cff509
match_priority = -1
match_first_index = 75486
match_index_count = 115707
if $activeD == 0
    ps-t0 = Resource\\hiyuki\\main\\Texture34
    drawindexed = 10, 0, 0
endif

[TextureOverrideTexture31]
hash = 11e01fe8
match_priority = -1
$activeDSeen = time
if $pressR != 2
$activeD = 1
$\\hiyuki\\main\\lowerWaterState = 1
endif

[TextureOverrideTexture31_LOD]
hash = 5012612e
match_priority = 0
$activeDSeen = time
if $pressR != 2
$activeD = 1
$\\hiyuki\\main\\lowerWaterState = 1
endif
";

    let main_path = main_dir.join("mod.ini");
    let acc_path = acc_dir.join("mod.ini");
    std::fs::write(&main_path, main_ini).unwrap();
    std::fs::write(&acc_path, acc_ini).unwrap();

    let (configs, hash_to_chars) = make_hiyuki_time_latch_config();
    let ini_paths = vec![main_path.clone(), acc_path.clone()];

    let ws1 = run_package_once(&tmp, &ini_paths, &configs, &hash_to_chars);
    assert!(ws1.docs.iter().all(|d| d.ini_modified), "expected both docs modified");

    let host_after = std::fs::read_to_string(&main_path).unwrap();
    let acc_after = std::fs::read_to_string(&acc_path).unwrap();

    assert!(host_after.contains("global $wmf_seen_11e01fe8 = -1"), "{host_after}");
    assert!(
        host_after.contains("if @ResourceTexture31 != 0 && @ps-t0 == @ResourceTexture31"),
        "{host_after}"
    );
    assert!(
        host_after.contains("if @ResourceTexture31A != 0 && @ps-t0 == @ResourceTexture31A"),
        "{host_after}"
    );
    assert_eq!(
        host_after.matches("$wmf_seen_11e01fe8 = time").count(),
        2,
        "{host_after}"
    );
    assert_eq!(
        host_after.matches("if $lowerWaterState != 2").count(),
        2,
        "{host_after}"
    );
    assert_eq!(host_after.matches("$lowerWaterState = 1").count(), 2, "{host_after}");

    assert!(!acc_after.contains("[TextureOverrideTexture31]"), "{acc_after}");
    assert!(!acc_after.contains("[TextureOverrideTexture31_LOD]"), "{acc_after}");
    assert!(
        acc_after.contains("$activeDSeen = $\\hiyuki\\main\\wmf_seen_11e01fe8"),
        "{acc_after}"
    );
    assert!(
        acc_after
            .find("$activeDSeen = $\\hiyuki\\main\\wmf_seen_11e01fe8")
            .unwrap()
            < acc_after.find("if $pressR == 2").unwrap(),
        "{acc_after}"
    );
    let comp3_start = acc_after.find("[TextureOverrideComponent3]").unwrap();
    let comp3_body = &acc_after[comp3_start..];
    let sync_pos = comp3_body
        .find("if $\\hiyuki\\main\\wmf_seen_11e01fe8 != -1 && $\\hiyuki\\main\\wmf_seen_11e01fe8 == time")
        .expect("companion Component3 must sync latched state before branching");
    let read_pos = comp3_body.find("if $activeD == 0").unwrap();
    assert!(sync_pos < read_pos, "{comp3_body}");
    assert!(
        comp3_body[sync_pos..read_pos].contains("if $pressR != 2"),
        "{comp3_body}"
    );
    assert!(comp3_body[sync_pos..read_pos].contains("$activeD = 1"), "{comp3_body}");
    assert!(
        acc_after.contains("ps-t0 = Resource\\hiyuki\\main\\Texture34"),
        "explicit shader input must remain untouched: {acc_after}"
    );

    let ws2 = run_package_once(&tmp, &ini_paths, &configs, &hash_to_chars);
    assert!(
        ws2.docs.iter().all(|d| !d.ini_modified),
        "second pass must be idempotent"
    );
    assert_eq!(std::fs::read_to_string(&main_path).unwrap(), host_after);
    assert_eq!(std::fs::read_to_string(&acc_path).unwrap(), acc_after);

    for doc in &ws2.docs {
        let report = InvariantVerifier::verify(&doc.ini);
        assert!(report.is_clean(), "{}", report.format_summary());
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cross_file_time_latch_skips_non_texture_or_impure_triggers() {
    let tmp = std::env::temp_dir().join(format!("wmf_cf_time_latch_skip_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let main_dir = tmp.join("main");
    let acc_dir = tmp.join("acc");
    std::fs::create_dir_all(&main_dir).unwrap();
    std::fs::create_dir_all(&acc_dir).unwrap();

    write_test_dx10_dds(&main_dir.join("Textures/n_ult.dds"), 98);

    let main_ini = "\
namespace = hiyuki\\main

[Constants]
global $object_detected = 0
global $mod_enabled = 0
global $lowerWaterState = 0

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
if $mod_enabled
    handling = skip
    ps-t[Filter_C3_N_6c53d6a5] = ref ResourceTexture31
    drawindexed = 100, 0, 0
endif

[ResourceTexture31]
filename = Textures/n_ult.dds

[Filter_C3_N_6c53d6a5]
match_format = BC7_UNORM
match_dhash = 6c53d6a51315f5c7
";

    let acc_ini = "\
[Constants]
global $object_detected = 0
global $activeD = 0
global $activeDSeen = -1
global $otherSeen = -1

[Present]
if $object_detected
    if $activeDSeen != -1 && time - $activeDSeen <= 0.25
        $activeD = 1
    elif $otherSeen != -1 && time - $otherSeen <= 0.25
        $activeD = 1
    else
        $activeD = 0
    endif
    $\\hiyuki\\main\\lowerWaterState = $activeD
endif

[TextureOverrideMeshTrigger]
hash = 8dcd3fef
match_priority = 0
$activeDSeen = time

[TextureOverrideImpureTextureTrigger]
hash = 11e01fe8
match_priority = -1
$otherSeen = time
run = CommandListSideEffect

[CommandListSideEffect]
$activeD = 2
";

    let main_path = main_dir.join("mod.ini");
    let acc_path = acc_dir.join("mod.ini");
    std::fs::write(&main_path, main_ini).unwrap();
    std::fs::write(&acc_path, acc_ini).unwrap();

    let (configs, hash_to_chars) = make_hiyuki_time_latch_config();
    let ini_paths = vec![main_path.clone(), acc_path.clone()];

    let _ = run_package_once(&tmp, &ini_paths, &configs, &hash_to_chars);
    let host_after = std::fs::read_to_string(&main_path).unwrap();
    let acc_after = std::fs::read_to_string(&acc_path).unwrap();

    assert!(!host_after.contains("$wmf_seen_"), "{host_after}");
    assert!(acc_after.contains("[TextureOverrideMeshTrigger]"), "{acc_after}");
    assert!(
        acc_after.contains("[TextureOverrideImpureTextureTrigger]"),
        "{acc_after}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn companion_component_overlay_inherits_host_filters_and_lifecycle_is_idempotent() {
    let tmp = std::env::temp_dir().join(format!("wmf_cf_comp_inherit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let main_dir = tmp.join("main");
    let acc_dir = tmp.join("acc");
    std::fs::create_dir_all(&main_dir).unwrap();
    std::fs::create_dir_all(&acc_dir).unwrap();

    write_test_dx10_dds(&main_dir.join("Textures/n_ult.dds"), 98);
    write_test_dx10_dds(&main_dir.join("Textures/n_ult_alt.dds"), 98);
    write_test_dx10_dds(&main_dir.join("Textures/n_norm.dds"), 98);

    let main_ini = "\
namespace = hiyuki\\main

[Constants]
global $object_detected = 0
global $mod_enabled = 0
global $color2 = 0
global $lowerWaterState = 0
global $wmf_seen_11e01fe8 = -1

[TextureOverrideComponent3]
hash = 91cff509
match_first_index = 75486
match_index_count = 115707
$object_detected = 1
if $mod_enabled
    handling = skip
    if $color2 == 0
        ps-t[Filter_C3_N_6c53d6a5] = ref ResourceTexture31
        if @ResourceTexture31 != 0 && @ps-t0 == @ResourceTexture31
            $wmf_seen_11e01fe8 = time
            if $lowerWaterState != 2
                $lowerWaterState = 1
            endif
        endif
    elif $color2 == 1
        ps-t[Filter_C3_N_6c53d6a5] = ref ResourceTexture31A
    endif
    ps-t[Filter_C3_N_6c65c9e6] = ref ResourceTexture34
    drawindexed = 100, 0, 0
endif

[ResourceTexture31]
filename = Textures/n_ult.dds

[Filter_C3_N_6c53d6a5]
match_format = BC7_UNORM
match_dhash = 6c53d6a51315f5c7

[ResourceTexture31A]
filename = Textures/n_ult_alt.dds

[ResourceTexture34]
filename = Textures/n_norm.dds

[Filter_C3_N_6c65c9e6]
match_format = BC7_UNORM
match_dhash = 6c65c9e69684a58d
";

    let acc_ini = "\
[Constants]
global $object_detected = 0
global $mod_enabled = 0
global $activeD = 0

[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
CheckTextureOverride = ps-t1

[CommandListOverrideSharedResources]
ResourceBypassVB0 = ref vb0

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0

[ResourcePST0Ref]

[TextureOverrideComponent0]
hash = 91cff509
match_priority = -1
match_first_index = 0
match_index_count = 31245
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    ;drawindexed = 31245, 0, 0
    run = CommandListCleanupSharedResources
endif

[TextureOverrideComponent3]
hash = 91cff509
match_priority = -1
match_first_index = 75486
match_index_count = 115707
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    run = CommandListOverrideSharedResources
    ResourcePST0Ref = ref ps-t0
    if $activeD == 0
        ps-t0 = Resource\\hiyuki\\main\\Texture34
        drawindexed = 27684, 191193, 0
    elif $activeD == 2
        drawindexed = 27684, 191193, 0
    endif
    ps-t0 = ResourcePST0Ref
    run = CommandListCleanupSharedResources
endif

[ResourceBypassVB0]

; SHA256 CHECKSUM: keep-at-eof
";

    let main_path = main_dir.join("mod.ini");
    let acc_path = acc_dir.join("mod.ini");
    std::fs::write(&main_path, main_ini).unwrap();
    std::fs::write(&acc_path, acc_ini).unwrap();

    let (configs, hash_to_chars) = make_hiyuki_time_latch_config();
    let ini_paths = vec![main_path.clone(), acc_path.clone()];

    let _ws1 = run_package_once(&tmp, &ini_paths, &configs, &hash_to_chars);
    let acc_after = std::fs::read_to_string(&acc_path).unwrap();

    let c0_start = acc_after.find("[TextureOverrideComponent0]").unwrap();
    let c3_start = acc_after.find("[TextureOverrideComponent3]").unwrap();
    let c0_body = &acc_after[c0_start..c3_start];
    let c3_body = &acc_after[c3_start..];
    assert!(
        !c0_body.contains("ps-t[Filter_"),
        "drawless Component0 must not inherit filters: {c0_body}"
    );

    let filter_pos = c3_body
        .find("if $\\hiyuki\\main\\color2 == 0")
        .expect("qualified guard missing");
    let save_pos = c3_body.find("ResourcePST0Ref = ref ps-t0").unwrap();
    assert!(
        filter_pos < save_pos,
        "inherited filters must run before saving caller slots: {c3_body}"
    );
    assert!(
        c3_body.contains("ps-t[Filter_C3_N_6c53d6a5] = ref Resource\\hiyuki\\main\\Texture31"),
        "{c3_body}"
    );
    assert!(c3_body.contains("elif $\\hiyuki\\main\\color2 == 1"), "{c3_body}");
    assert!(
        c3_body.contains("ps-t[Filter_C3_N_6c53d6a5] = ref Resource\\hiyuki\\main\\Texture31A"),
        "{c3_body}"
    );
    assert!(
        c3_body.contains("ps-t[Filter_C3_N_6c65c9e6] = ref Resource\\hiyuki\\main\\Texture34"),
        "{c3_body}"
    );
    assert!(
        !c3_body.contains("@ResourceTexture31"),
        "host pointer probe must not propagate: {c3_body}"
    );
    assert!(
        !c3_body.contains("$wmf_seen_"),
        "host probe write must not propagate: {c3_body}"
    );

    assert!(acc_after.contains("[Filter_C3_N_6c53d6a5]"), "{acc_after}");
    assert!(acc_after.contains("[Filter_C3_N_6c65c9e6]"), "{acc_after}");
    assert!(acc_after.contains("run = SnapshotInitialTextures"), "{acc_after}");
    assert!(acc_after.contains("run = RestoreInitialTextures"), "{acc_after}");
    assert!(
        acc_after.trim_end().ends_with("; SHA256 CHECKSUM: keep-at-eof"),
        "{acc_after}"
    );

    let ws2 = run_package_once(&tmp, &ini_paths, &configs, &hash_to_chars);
    assert!(
        ws2.docs.iter().all(|d| !d.ini_modified),
        "second pass must be idempotent"
    );
    assert_eq!(std::fs::read_to_string(&acc_path).unwrap(), acc_after);
    for doc in &ws2.docs {
        let report = InvariantVerifier::verify(&doc.ini);
        assert!(report.is_clean(), "{}", report.format_summary());
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

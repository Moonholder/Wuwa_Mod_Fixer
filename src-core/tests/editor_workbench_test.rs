// src-core/tests/editor_workbench_test.rs

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use wuwa_mod_core::{
    FixApplicationService,
    app::{
        DiagnosticSeverity,
        editor_service::{
            DiffIniRequest, EditorError, EditorService, SaveIniRequest, SaveStructuredPatchesRequest,
            StructuredPatchFileInput,
        },
        rollback::{execute_package_rollback, scan_backups_by_package},
    },
    config::{CharacterConfig, Replacement},
    domain::editor::{
        IniDiffMode, KeyBindPatch, PersistVarPatch, ResourceAssetKind, ResourceAssetStatus, apply_text_edits,
    },
};

const SAMPLE_DDS_BYTES: &[u8] = include_bytes!("../src/resources/FRoverHair_C0D.dds");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let idx = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wmf_editor_wb_{tag}_{}_{idx}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_editor_sandbox_blocks_traversal_bak_and_non_ini() {
    let outside = TempDirGuard::new("outside");
    let root = TempDirGuard::new("root");

    let secret_ini = outside.path().join("outside.ini");
    std::fs::write(&secret_ini, "[Constants]\n").unwrap();

    let pkg_dir = root.path().join("MyMod");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    let normal_ini = pkg_dir.join("mod.ini");
    let bak_ini = pkg_dir.join("mod.ini_2026-01-01 00-00-00.BAK");
    let non_ini = pkg_dir.join("notes.txt");
    std::fs::write(&normal_ini, "[Constants]\n").unwrap();
    std::fs::write(&bak_ini, "[Constants]\n").unwrap();
    std::fs::write(&non_ini, "hello").unwrap();

    let traversal_path = pkg_dir
        .join("..")
        .join("..")
        .join(outside.path().file_name().unwrap())
        .join("outside.ini");
    assert!(matches!(
        EditorService::read_ini(root.path(), &traversal_path),
        Err(EditorError::SandboxViolation(_))
    ));
    assert!(matches!(
        EditorService::read_ini(root.path(), &bak_ini),
        Err(EditorError::SandboxViolation(_))
    ));
    assert!(matches!(
        EditorService::read_ini(root.path(), &non_ini),
        Err(EditorError::InvalidInput(_))
    ));
    assert!(matches!(
        EditorService::preview_texture(root.path(), &normal_ini, 128),
        Err(EditorError::InvalidInput(_))
    ));
}

#[test]
fn test_editor_structured_keybind_and_persist_batch_backup_and_rollback() {
    let root = TempDirGuard::new("batch_patch");
    let mod_dir = root.path().join("SkinMod");
    std::fs::create_dir_all(&mod_dir).unwrap();

    let mod_ini_path = mod_dir.join("mod.ini");
    let helper_ini_path = mod_dir.join("Keys.ini");

    let orig_mod = "[Constants]\r\nglobal persist $outfit = 0 ; active skin\r\n\r\n[KeyOutfit]\r\nkey = k\r\ntype = cycle\r\n$outfit = 0, 1, 2\r\n";
    let orig_keys = "[KeyToggle]\r\nkey = j\r\ntype = toggle\r\n$toggle = 0, 1\r\n";

    std::fs::write(&mod_ini_path, orig_mod).unwrap();
    std::fs::write(&helper_ini_path, orig_keys).unwrap();

    let snap = EditorService::inspect_package(root.path(), &mod_dir).unwrap();
    assert_eq!(snap.ini_files.len(), 2);
    assert_eq!(snap.keybinds.len(), 2);
    assert!(
        snap.persist_vars
            .iter()
            .any(|v| v.var_name == "$outfit" && v.is_persist)
    );

    let mod_rev = snap
        .ini_files
        .iter()
        .find(|f| f.rel_path.ends_with("mod.ini"))
        .unwrap()
        .revision_hash
        .clone();
    let keys_rev = snap
        .ini_files
        .iter()
        .find(|f| f.rel_path.ends_with("Keys.ini"))
        .unwrap()
        .revision_hash
        .clone();

    let save_res = EditorService::save_structured_patches(&SaveStructuredPatchesRequest {
        root_dir: root.path().to_string_lossy().to_string(),
        package_root: mod_dir.to_string_lossy().to_string(),
        patches: vec![
            StructuredPatchFileInput {
                file_path: mod_ini_path.to_string_lossy().to_string(),
                expected_revision: mod_rev,
                key_patches: vec![KeyBindPatch {
                    section_name: "KeyOutfit".to_string(),
                    new_key: "ctrl k".to_string(),
                    new_back: None,
                }],
                var_patches: vec![PersistVarPatch {
                    var_name: "$outfit".to_string(),
                    new_value: "2".to_string(),
                }],
            },
            StructuredPatchFileInput {
                file_path: helper_ini_path.to_string_lossy().to_string(),
                expected_revision: keys_rev,
                key_patches: vec![KeyBindPatch {
                    section_name: "KeyToggle".to_string(),
                    new_key: "alt j".to_string(),
                    new_back: None,
                }],
                var_patches: vec![],
            },
        ],
        create_backup: true,
    })
    .unwrap();

    let session_ts = save_res.session_ts.expect("Expected shared backup session timestamp");
    assert!(save_res.saved_files.iter().all(|f| f.backup_created));

    let updated_mod = std::fs::read_to_string(&mod_ini_path).unwrap();
    let updated_keys = std::fs::read_to_string(&helper_ini_path).unwrap();
    assert!(updated_mod.contains("\r\n"), "Must preserve CRLF line endings");
    assert!(updated_mod.contains("global persist $outfit = 2 ; active skin"));
    assert!(updated_mod.contains("key = ctrl k"));
    assert!(updated_keys.contains("key = alt j"));

    // Verify zero net-diff creates zero extra backups
    let new_mod_rev = save_res
        .snapshot
        .ini_files
        .iter()
        .find(|f| f.rel_path.ends_with("mod.ini"))
        .unwrap()
        .revision_hash
        .clone();
    let noop_res = EditorService::save_structured_patches(&SaveStructuredPatchesRequest {
        root_dir: root.path().to_string_lossy().to_string(),
        package_root: mod_dir.to_string_lossy().to_string(),
        patches: vec![StructuredPatchFileInput {
            file_path: mod_ini_path.to_string_lossy().to_string(),
            expected_revision: new_mod_rev,
            key_patches: vec![KeyBindPatch {
                section_name: "KeyOutfit".to_string(),
                new_key: "ctrl k".to_string(),
                new_back: None,
            }],
            var_patches: vec![],
        }],
        create_backup: true,
    })
    .unwrap();
    assert!(
        noop_res.session_ts.is_none(),
        "No-op structured save must not create backup"
    );

    // Verify package-scoped rollback restores both files back to original bytes
    let pkg_backups = scan_backups_by_package(root.path()).unwrap();
    assert_eq!(pkg_backups.len(), 1);
    assert_eq!(pkg_backups[0].groups.len(), 1);
    assert_eq!(pkg_backups[0].groups[0].group_key, session_ts);
    assert_eq!(pkg_backups[0].groups[0].files.len(), 2);

    execute_package_rollback(root.path(), &pkg_backups[0].package_root, &session_ts).unwrap();
    assert_eq!(std::fs::read_to_string(&mod_ini_path).unwrap(), orig_mod);
    assert_eq!(std::fs::read_to_string(&helper_ini_path).unwrap(), orig_keys);
}

#[test]
fn test_editor_optimistic_revision_conflict_rejects_stale_save() {
    let root = TempDirGuard::new("rev_conflict");
    let mod_dir = root.path().join("RevMod");
    std::fs::create_dir_all(&mod_dir).unwrap();
    let ini_path = mod_dir.join("mod.ini");
    std::fs::write(&ini_path, "[Constants]\nglobal $v = 1\n").unwrap();

    let read_res = EditorService::read_ini(root.path(), &ini_path).unwrap();
    std::fs::write(&ini_path, "[Constants]\nglobal $v = 99\n").unwrap();

    let err = EditorService::save_ini(&SaveIniRequest {
        root_dir: root.path().to_string_lossy().to_string(),
        file_path: ini_path.to_string_lossy().to_string(),
        new_content: "[Constants]\nglobal $v = 2\n".to_string(),
        expected_revision: read_res.revision_hash,
        create_backup: true,
    })
    .unwrap_err();

    assert!(matches!(err, EditorError::RevisionConflict { .. }));
    assert_eq!(
        std::fs::read_to_string(&ini_path).unwrap(),
        "[Constants]\nglobal $v = 99\n"
    );
}

#[test]
fn test_editor_missing_resource_quick_fix_and_diff_modes() {
    let root = TempDirGuard::new("quickfix_diff");
    let mod_dir = root.path().join("HairMod");
    let tex_dir = mod_dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();

    let real_dds = tex_dir.join("Hair_Diff.dds");
    std::fs::write(&real_dds, SAMPLE_DDS_BYTES).unwrap();

    let ini_path = mod_dir.join("mod.ini");
    let orig_ini = "[TextureOverrideComponent0]\nhash = dead0001\nrun = CommandListHair\n\n[CommandListHair]\nps-t0 = ResourceHairDiff\n\n[ResourceHairDiff]\nfilename = Textures/Hair_Diff.jpg\n";
    std::fs::write(&ini_path, orig_ini).unwrap();

    let snap = EditorService::inspect_package(root.path(), &mod_dir).unwrap();
    assert_eq!(snap.resources.len(), 1);
    assert_eq!(snap.resources[0].status, ResourceAssetStatus::MissingFile);
    assert_eq!(
        snap.resources[0].suggested_matches.first().map(String::as_str),
        Some("Textures/Hair_Diff.dds")
    );

    let qf = snap
        .quick_fixes
        .iter()
        .find(|q| q.code == "missing_resource_file")
        .expect("Expected quick fix for missing resource file");
    let fixed_text = apply_text_edits(orig_ini, &qf.edits);
    assert!(fixed_text.contains("filename = Textures/Hair_Diff.dds"));

    let read_before = EditorService::read_ini(root.path(), &ini_path).unwrap();
    let save_res = EditorService::save_ini(&SaveIniRequest {
        root_dir: root.path().to_string_lossy().to_string(),
        file_path: ini_path.to_string_lossy().to_string(),
        new_content: fixed_text,
        expected_revision: read_before.revision_hash,
        create_backup: true,
    })
    .unwrap();
    assert!(save_res.saved);
    assert!(save_res.backup_created);

    let snap_after = EditorService::inspect_package(root.path(), &mod_dir).unwrap();
    assert_eq!(snap_after.resources[0].status, ResourceAssetStatus::Ok);
    assert!(snap_after.resources[0].width.unwrap_or(0) > 0);

    // LatestBackup diff should show .jpg -> .dds
    let bak_diff = EditorService::diff_ini(&DiffIniRequest {
        root_dir: root.path().to_string_lossy().to_string(),
        file_path: ini_path.to_string_lossy().to_string(),
        mode: IniDiffMode::LatestBackup,
        draft_content: None,
        dhash_convert: None,
        backup_group_key: None,
        options: None,
    })
    .unwrap();
    assert!(bak_diff.has_changes);
    assert_eq!(bak_diff.removed_lines, 1);
    assert_eq!(bak_diff.added_lines, 1);

    // DryRunPreview with synthetic config should simulate hash upgrade without touching disk
    let mut configs = HashMap::new();
    configs.insert(
        "TestChar".to_string(),
        CharacterConfig {
            main_hashes: vec![Replacement {
                old: vec!["dead0001".to_string()],
                new: "beef0002".to_string(),
            }],
            ..Default::default()
        },
    );
    let sim_diff = EditorService::diff_ini_with_configs(
        &DiffIniRequest {
            root_dir: root.path().to_string_lossy().to_string(),
            file_path: ini_path.to_string_lossy().to_string(),
            mode: IniDiffMode::DryRunPreview,
            draft_content: None,
            dhash_convert: Some(false),
            backup_group_key: None,
            options: None,
        },
        &configs,
        Arc::new(HashMap::new()),
    )
    .unwrap();
    assert!(
        sim_diff.has_changes,
        "Expected simulated hash replacement in DryRunPreview"
    );
    assert!(
        std::fs::read_to_string(&ini_path).unwrap().contains("hash = dead0001"),
        "DryRunPreview must never mutate disk file"
    );
}

#[test]
fn test_editor_preview_texture_decodes_real_dds_to_base64_png() {
    let root = TempDirGuard::new("tex_preview");
    let mod_dir = root.path().join("TexMod");
    std::fs::create_dir_all(&mod_dir).unwrap();
    let dds_path = mod_dir.join("FRoverHair_C0D.dds");
    std::fs::write(&dds_path, SAMPLE_DDS_BYTES).unwrap();

    let preview = EditorService::preview_texture(root.path(), &dds_path, 96).unwrap();
    assert!(
        preview.decode_error.is_none(),
        "Unexpected DDS decode error: {:?}",
        preview.decode_error
    );
    assert!(preview.width > 0 && preview.height > 0);
    assert!(preview.preview_width <= 96 && preview.preview_height <= 96);
    assert!(preview.data_url.starts_with("data:image/png;base64,"));
    assert!(preview.format_name.is_some());
}

#[test]
fn test_editor_ignores_wwmi_external_vars_resources_and_bypass_builtins() {
    let root = TempDirGuard::new("wwmi_false_positives");
    let mod_dir = root.path().join("WWMIMod");
    let tex_dir = mod_dir.join("Textures");
    std::fs::create_dir_all(&tex_dir).unwrap();
    std::fs::write(tex_dir.join("BodyD.dds"), SAMPLE_DDS_BYTES).unwrap();

    let ini_path = mod_dir.join("mod.ini");
    let ini_content = r#"namespace = Custom\HiyukiMod

[Constants]
global $required_wwmi_version = 0.90
global $object_guid = 230000
global $object_detected = 0
global persist $swapvar = 0

[KeySwap]
key = k
type = cycle
$swapvar = 0, 1

[Present]
if $object_detected
    post $\WWMIv1\required_wwmi_version = $required_wwmi_version
endif

[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0
post run = RestoreInitialTextures

[TextureOverrideComponent0]
hash = 12345678
$\WWMIv1\vg_offset = 0
$\WWMIv1\vg_count = 35
run = CommandListTriggerResourceOverrides
run = CommandList\WWMIv1\TriggerResourceOverrides
ps-t0 = $\WWMIv1\resource_tex
ps-t1 = Resource\WWMIv1\SharedDiffuse
ps-t2 = ref Resource\ExternalLib\GlobalLut
ps-t3 = ref ResourceBodyD
ps-t[Filter\WWMIv1\ExternalFilter] = ref ResourceBodyD
run = CommandListMissingLocal
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[ResourceMergedSkeleton]
stride = 64

[ResourceBackup]

[ResourceBodyD]
filename = Textures/BodyD.dds
"#;
    std::fs::write(&ini_path, ini_content).unwrap();

    let snap = EditorService::inspect_package(root.path(), &mod_dir).unwrap();

    // Only intentional local typo `CommandListMissingLocal` should warn
    assert_eq!(
        snap.diagnostics.len(),
        1,
        "Expected zero false positives on WWMI vars/resources, got diagnostics: {:#?}",
        snap.diagnostics
    );
    assert_eq!(snap.diagnostics[0].code, "dangling_commandlist_ref");
    assert!(snap.diagnostics[0].message.contains("CommandListMissingLocal"));

    // Runtime buffers without `filename` must not be flagged as MissingFile
    let skel = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourceMergedSkeleton")
        .unwrap();
    assert_eq!(skel.kind, ResourceAssetKind::Buffer);
    assert_eq!(skel.status, ResourceAssetStatus::Inline);

    let backup_rt = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourceBackup")
        .unwrap();
    assert_eq!(backup_rt.status, ResourceAssetStatus::Inline);

    // Tweakable $swapvar is extracted while internal WWMI vars stay hidden
    assert_eq!(snap.persist_vars.len(), 1);
    assert_eq!(snap.persist_vars[0].var_name, "$swapvar");
}

#[test]
fn test_editor_distinguishes_buffers_from_textures_and_isolates_suggestions() {
    let root = TempDirGuard::new("buffer_vs_texture");
    let mod_dir = root.path().join("MeshMod");
    let mesh_dir = mod_dir.join("Meshes");
    let tex_dir = mod_dir.join("Textures");
    std::fs::create_dir_all(&mesh_dir).unwrap();
    std::fs::create_dir_all(&tex_dir).unwrap();

    std::fs::write(mesh_dir.join("Blend.buf"), vec![0u8; 256]).unwrap();
    std::fs::write(mesh_dir.join("Pos.ib"), vec![0u8; 128]).unwrap();
    std::fs::write(mesh_dir.join("BlendMissing.buf"), vec![0u8; 64]).unwrap();
    // Same stem DDS placed intentionally to verify buffer matching ignores textures
    std::fs::write(mesh_dir.join("BlendMissing.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(tex_dir.join("BodyDiff.dds"), SAMPLE_DDS_BYTES).unwrap();

    let ini_path = mod_dir.join("mod.ini");
    let ini_content = r#"
[TextureOverrideComponent0]
vb0 = ResourceBlendBuffer
ib = ResourcePositionBuffer
ps-t0 = ResourceBodyDiff

[ResourceBlendBuffer]
type = Buffer
stride = 32
filename = Meshes/Blend.buf

[ResourcePositionBuffer]
filename = Meshes/Pos.ib

[ResourceBlendMissingBuffer]
stride = 32
filename = Meshes/BlendMissing.dat

[ResourceBodyDiff]
filename = Textures/BodyDiff.dds
"#;
    std::fs::write(&ini_path, ini_content).unwrap();

    let snap = EditorService::inspect_package(root.path(), &mod_dir).unwrap();

    let blend = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourceBlendBuffer")
        .unwrap();
    assert_eq!(blend.kind, ResourceAssetKind::Buffer);
    assert_eq!(blend.status, ResourceAssetStatus::Ok);
    assert_eq!(blend.stride, Some(32));
    assert_eq!(blend.file_size, Some(256));
    assert_eq!(blend.width, None);

    let pos = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourcePositionBuffer")
        .unwrap();
    assert_eq!(pos.kind, ResourceAssetKind::Buffer);
    assert_eq!(pos.file_size, Some(128));

    let missing_buf = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourceBlendMissingBuffer")
        .unwrap();
    assert_eq!(missing_buf.kind, ResourceAssetKind::Buffer);
    assert_eq!(missing_buf.status, ResourceAssetStatus::MissingFile);
    assert_eq!(
        missing_buf.suggested_matches.first().map(String::as_str),
        Some("Meshes/BlendMissing.buf")
    );
    assert!(
        missing_buf
            .suggested_matches
            .iter()
            .all(|m| !m.to_ascii_lowercase().ends_with(".dds")),
        "Buffer missing match must never suggest DDS image files, got {:?}",
        missing_buf.suggested_matches
    );

    let tex = snap
        .resources
        .iter()
        .find(|r| r.section_name == "ResourceBodyDiff")
        .unwrap();
    assert_eq!(tex.kind, ResourceAssetKind::Texture);
    assert!(tex.width.unwrap_or(0) > 0);
}

#[test]
fn test_editor_handles_multibyte_utf8_mod_names_and_resource_strings_without_panic() {
    let root = TempDirGuard::new("utf8_suisui");
    let mod_dir = root.path().join("DISABLED_수수_Night Enchantress_개조");
    std::fs::create_dir_all(&mod_dir).unwrap();

    let ini_path = mod_dir.join("mod.ini");
    let ini_content = r#"; Draw Component 3.11 花蝴蝶结
[ResourceModName]
type = Buffer
data = "穗穗-夜魅"

[ResourceModAuthor]
type = Buffer
data = "辉映星辰"

[CommandListHeader]
Resource\WWMIv1\ModName = ref ResourceModName
ps-t0 = "穗穗-夜魅"
vb0 = ref ResourceBypassVB0
"#;
    std::fs::write(&ini_path, ini_content).unwrap();

    let snap = EditorService::inspect_package(root.path(), &ini_path).unwrap();
    assert_eq!(snap.ini_files.len(), 1);

    let verify_rep = FixApplicationService::new(HashMap::new()).verify_directory(root.path());
    assert_eq!(verify_rep.files_with_errors, 0);
}

#[test]
fn test_editor_missing_resource_precision_avoids_ui_icons_channel_mismatch_and_unused_noise() {
    let root = TempDirGuard::new("hiyuki_missing_res");
    let mod_dir = root.path().join("HiyukiMod");
    std::fs::create_dir_all(mod_dir.join("Basic")).unwrap();
    std::fs::create_dir_all(mod_dir.join("C4")).unwrap();
    std::fs::create_dir_all(mod_dir.join("UI")).unwrap();

    std::fs::write(mod_dir.join("Basic/Hair_Diff.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("Basic/Gloves_Normal.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("Basic/Bra_Light.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("Basic/Stocking.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("C4/Skirt.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("UI/Gloves.dds"), SAMPLE_DDS_BYTES).unwrap();
    std::fs::write(mod_dir.join("UI/Stocking.dds"), SAMPLE_DDS_BYTES).unwrap();

    let main_ini = mod_dir.join("Main.ini");
    let ini_content = r#"namespace = HiyukiMain

[ResourceFur]
filename = Fur.dds

[ResourceFur_Light]
filename = Fur_Light.dds

[ResourceSkirt_Light_C4]
filename = C4\Skirt_Light.dds

[ResourceGloves]
filename = Basic\Gloves.dds

[ResourceStocking_Light]
filename = Basic\Stocking_Light.dds

[ResourceHair]
filename = Basic\Hair_Diff.jpg

[ResourceActiveBroken]
filename = Basic\MissingActive.dds

[CommandListTest]
ps-t0 = ref ResourceHair
ps-t1 = ResourceActiveBroken
"#;
    std::fs::write(&main_ini, ini_content).unwrap();

    let snap = EditorService::inspect_package(root.path(), &main_ini).unwrap();

    // Unrelated channel maps and UI overlay icons must NEVER be suggested for model textures
    for name in [
        "ResourceFur",
        "ResourceFur_Light",
        "ResourceSkirt_Light_C4",
        "ResourceGloves",
        "ResourceStocking_Light",
        "ResourceActiveBroken",
    ] {
        let entry = snap.resources.iter().find(|r| r.section_name == name).unwrap();
        assert!(
            entry.suggested_matches.is_empty(),
            "Section [{name}] should not suggest wrong-channel or UI icon files: {:?}",
            entry.suggested_matches
        );
        assert!(
            !snap
                .quick_fixes
                .iter()
                .any(|qf| qf.code == "missing_resource_file" && qf.section.as_deref() == Some(name)),
            "Section [{name}] must not receive a low-confidence file replacement quick fix"
        );
    }

    // Actively referenced missing file with an exact extension match MUST be Warning + Quick Fix
    let hair_diag = snap
        .diagnostics
        .iter()
        .find(|d| d.section.as_deref() == Some("ResourceHair"))
        .unwrap();
    assert_eq!(hair_diag.severity, DiagnosticSeverity::Warning);
    assert_eq!(hair_diag.code, "missing_resource_file");

    let hair_qf = snap
        .quick_fixes
        .iter()
        .find(|qf| qf.section.as_deref() == Some("ResourceHair") && qf.code == "missing_resource_file")
        .expect("Expected high-confidence Quick Fix for Basic\\Hair_Diff.jpg -> Basic\\Hair_Diff.dds");
    let after_hair_fix = apply_text_edits(ini_content, &hair_qf.edits);
    assert!(after_hair_fix.contains("filename = Basic\\Hair_Diff.dds"));

    // Referenced broken asset with no disk candidate stays Warning with NO bogus replacement quick fix
    let active_broken = snap
        .diagnostics
        .iter()
        .find(|d| d.section.as_deref() == Some("ResourceActiveBroken"))
        .unwrap();
    assert_eq!(active_broken.severity, DiagnosticSeverity::Warning);
    assert_eq!(active_broken.code, "missing_resource_file");

    // Unused dead resource declarations downgrade to Info + offer reversible comment-out Quick Fix
    let gloves_diag = snap
        .diagnostics
        .iter()
        .find(|d| d.section.as_deref() == Some("ResourceGloves"))
        .unwrap();
    assert_eq!(gloves_diag.severity, DiagnosticSeverity::Info);
    assert_eq!(gloves_diag.code, "unused_missing_resource");

    let gloves_qf = snap
        .quick_fixes
        .iter()
        .find(|qf| qf.section.as_deref() == Some("ResourceGloves") && qf.code == "unused_missing_resource")
        .expect("Expected reversible comment-out Quick Fix for unused [ResourceGloves]");
    let after_comment = apply_text_edits(ini_content, &gloves_qf.edits);
    assert!(after_comment.contains("; [ResourceGloves]"));
    assert!(after_comment.contains("; filename = Basic\\Gloves.dds"));
}

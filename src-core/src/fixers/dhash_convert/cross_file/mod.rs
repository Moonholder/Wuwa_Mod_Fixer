mod commandlists;
mod hoist_overrides;
mod host_propagation;
mod ini_eval;
mod section_slice;
mod sibling_propagation;
mod time_latches;

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use crate::{
    config::CharacterConfig,
    domain::{cst::IniCstDocument, package_workspace::PackageWorkspace},
    infra::{
        fs as fs_utils,
        ini_syntax::parse_line_ref,
        path::{canonical_match_key, relative_forward_path},
    },
};

pub(crate) use commandlists::convert_cross_file_commandlists_in_package;
pub(crate) use hoist_overrides::hoist_companion_overrides_in_package;
pub(crate) use host_propagation::propagate_host_filters_to_companion_components_in_package;
pub(crate) use sibling_propagation::propagate_sibling_dhash_filters_to_textureless_components_in_package;
pub(crate) use time_latches::migrate_cross_file_time_latches_in_package;

pub(super) fn extract_raw_namespace(doc: &IniCstDocument) -> Option<String> {
    for line in &doc.pre_lines {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if k.eq_ignore_ascii_case("namespace") {
            let ns = v.trim().trim_matches('"').replace('/', "\\");
            if !ns.is_empty() {
                return Some(ns);
            }
        }
    }
    None
}

pub(super) fn collect_constants_vars(doc: &IniCstDocument) -> HashSet<String> {
    let mut vars = HashSet::new();
    let Some(consts) = doc.get_section("Constants") else {
        return vars;
    };
    for line in &consts.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let mut lhs = parse_line_ref(code).0.map(str::trim).unwrap_or(code);
        loop {
            let mut stripped_any = false;
            for prefix in ["global", "persist"] {
                if let Some(after) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(lhs, prefix) {
                    if after.starts_with(char::is_whitespace) {
                        lhs = after.trim_start();
                        stripped_any = true;
                        break;
                    }
                }
            }
            if !stripped_any {
                break;
            }
        }
        if lhs.starts_with('$') {
            if let Some(tok) = lhs.split_whitespace().next() {
                vars.insert(tok.to_ascii_lowercase());
            }
        }
    }
    vars
}

pub(super) fn qualify_namespaced_resource_name(ns: &str, local_res: &str) -> String {
    let stripped = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(local_res, "Resource")
        .filter(|rest| !rest.is_empty())
        .unwrap_or(local_res);
    let clean_rest = stripped.trim_start_matches(['\\', '/']);
    format!("Resource\\{}\\{}", ns, clean_rest)
}

pub(super) fn ensure_mirrored_resource_in_host(
    host_doc: &mut IniCstDocument,
    host_dir: &Path,
    comp_doc: &IniCstDocument,
    comp_dir: &Path,
    local_res_name: &str,
) -> Option<String> {
    let comp_sec = comp_doc.get_section(local_res_name)?;
    let comp_fname = comp_sec.get_unquoted_value("filename")?;
    let comp_disk = fs_utils::resolve_relative_path(comp_dir, &comp_fname);
    let rebased = comp_disk
        .as_deref()
        .map(|disk| relative_forward_path(host_dir, disk))
        .unwrap_or_else(|| comp_fname.replace('\\', "/"));

    let mut candidate_name = comp_sec.name.clone();
    let mut suffix_idx = 0usize;
    loop {
        if let Some(existing) = host_doc.get_section(&candidate_name) {
            let existing_fname = existing.get_unquoted_value("filename");
            let same_target = match (&comp_disk, existing_fname.as_deref()) {
                (Some(cd), Some(ef)) => fs_utils::resolve_relative_path(host_dir, ef)
                    .is_some_and(|ed| canonical_match_key(&ed) == canonical_match_key(cd)),
                (None, Some(ef)) => ef.replace('\\', "/").eq_ignore_ascii_case(&rebased),
                _ => false,
            };
            if same_target {
                return Some(existing.name.clone());
            }
            suffix_idx += 1;
            let stem = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(local_res_name, "Resource")
                .filter(|rest| !rest.is_empty())
                .unwrap_or(local_res_name);
            candidate_name = if suffix_idx == 1 {
                format!("ResourceCompanion_{}", stem)
            } else {
                format!("ResourceCompanion_{}_{}", stem, suffix_idx)
            };
        } else {
            let mut new_sec = comp_sec.clone();
            new_sec.name = candidate_name.clone();
            new_sec.as_resource_view_mut().set_filename(&rebased);
            host_doc.sections.push(new_sec);
            return Some(candidate_name);
        }
    }
}

pub(super) fn collect_component_filter_keys_in_doc(doc: &IniCstDocument) -> HashSet<(u32, String, String)> {
    let mut filter_specs: HashMap<String, (String, String)> = HashMap::new();
    for sec in doc.iter_filters() {
        if let (Some(fmt), Some(dh)) = (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) {
            filter_specs.insert(
                sec.name.trim().to_ascii_lowercase(),
                (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()),
            );
        }
    }
    let mut out = HashSet::new();
    for sec in &doc.sections {
        let Some(cid) = sec.component_id() else {
            continue;
        };
        for line in &sec.lines {
            let (Some(k), _, _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            if let Some(fname) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                if let Some((fmt_upper, dh_low)) = filter_specs.get(fname.trim()) {
                    out.insert((cid, fmt_upper.clone(), dh_low.clone()));
                }
            }
        }
    }
    out
}

/// Runs all package-wide cross-file dHash conversion passes in sequence.
pub(crate) fn run_package_cross_file_dhash_passes(
    workspace: &mut PackageWorkspace,
    configs: &HashMap<String, CharacterConfig>,
    doc_chars: &[Vec<String>],
) -> bool {
    let hoisted = hoist_companion_overrides_in_package(workspace, configs, doc_chars);
    let converted_cls = convert_cross_file_commandlists_in_package(workspace, configs, doc_chars);
    let migrated_latches = migrate_cross_file_time_latches_in_package(workspace, configs, doc_chars);
    let propagated = propagate_host_filters_to_companion_components_in_package(workspace, doc_chars);
    let sibling_propagated =
        propagate_sibling_dhash_filters_to_textureless_components_in_package(workspace, configs, doc_chars);
    // Sibling propagation may synthesize a deterministic `namespace = ...` on a previously
    // un-namespaced INI, unlocking companion override hoisting/deduplication in the same pass
    // so Pass 1 converges without requiring a second fixer run.
    let rehoisted = if sibling_propagated {
        hoist_companion_overrides_in_package(workspace, configs, doc_chars)
    } else {
        false
    };
    let mut reconciled = false;
    for (doc_idx, chars) in doc_chars.iter().enumerate() {
        if doc_idx >= workspace.docs.len() {
            continue;
        }
        let mut doc_changed = false;
        for char_name in chars {
            let Some(dh_idx) = workspace.dhash_indices.get(char_name) else {
                continue;
            };
            if super::reconcile_co_bound_filter_confidences(&mut workspace.docs[doc_idx].ini, dh_idx) {
                doc_changed = true;
            }
        }
        if doc_changed {
            workspace.docs[doc_idx].mark_ini_modified();
            reconciled = true;
        }
    }
    hoisted || converted_cls || migrated_latches || propagated || sibling_propagated || rehoisted || reconciled
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::config::{CharacterDHashIndex, DHashEntry};

    use super::{ini_eval::eval_simple_ini_cond, section_slice::slice_section_for_dhash, *};

    #[test]
    fn eval_simple_ini_cond_handles_negation_and_malformed_parens_without_stack_overflow() {
        let vars = HashMap::from([("$a".to_string(), 1.0), ("$b".to_string(), 2.0)]);

        assert_eq!(eval_simple_ini_cond("!($a == 1 && $b == 2)", &vars), Some(false));
        assert_eq!(eval_simple_ini_cond("!($a == 1 && $b == 3)", &vars), Some(true));
        assert_eq!(eval_simple_ini_cond("($a == 1 && $b == 2", &vars), None);
        assert_eq!(eval_simple_ini_cond("$a == 1) && $b == 2", &vars), None);
        assert_eq!(eval_simple_ini_cond("($a == 1 && $b == 2) == 1", &vars), None);
        assert_eq!(
            eval_simple_ini_cond("($a == 1 || $b == 9) && ($b == 2)", &vars),
            Some(true)
        );
    }

    #[test]
    fn slice_section_for_dhash_preserves_else_if_and_unwraps_boilerplate() {
        let ini_text = "\
[TextureOverrideComponent2]
hash = 89d30421
if $mod_enabled
    handling = skip
    if $H == 0
        ps-t[Filter_H] = ref ResH0
    endif
    if $H == -1
        ps-t[Filter_H] = ref ResH1
    endif
    if $swapvar_A == 0
        ps-t[Filter_Other] = ref ResOther
    else if $swapvar_A == 1
        ps-t[Filter_Body] = ref ResBody1
    else
        ps-t[Filter_Body] = ref ResBody2
    endif
    drawindexed = 100, 0, 0
endif

[Filter_H]
match_format = BC7_TYPELESS
match_dhash = 57eaedb200000001

[Filter_Body]
match_format = BC7_TYPELESS
match_dhash = 11e425eeb56874ec

[Filter_Other]
match_format = BC3_TYPELESS
match_dhash = c18440000dc0c048
";
        let doc = IniCstDocument::parse(ini_text);

        let sliced_h = slice_section_for_dhash(&doc, 0, "BC7_TYPELESS", "57eaedb200000001");
        assert_eq!(
            sliced_h,
            vec![
                "if $H == 0",
                "    ps-t[Filter_H] = ref ResH0",
                "endif",
                "if $H == -1",
                "    ps-t[Filter_H] = ref ResH1",
                "endif",
            ]
        );

        let sliced_body = slice_section_for_dhash(&doc, 0, "BC7_TYPELESS", "11e425eeb56874ec");
        assert_eq!(
            sliced_body,
            vec![
                "if $swapvar_A == 0",
                "else if $swapvar_A == 1",
                "    ps-t[Filter_Body] = ref ResBody1",
                "else",
                "    ps-t[Filter_Body] = ref ResBody2",
                "endif",
            ]
        );
    }

    #[test]
    fn propagate_sibling_dhash_hybrid_static_dynamic_conflict_and_idempotency() {
        use crate::config::{Replacement, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::domain::package_workspace::PackageWorkspace;
        use crate::fixers::slot_fix::SlotFixSession;

        let base = std::env::temp_dir().join(format!(
            "wuwa_hybrid_sibling_dhash_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let body_c_dir = base.join("Body_C");
        let body_1_dir = base.join("Body_1");
        let body_2_dir = base.join("Body_2");
        std::fs::create_dir_all(body_1_dir.join("Textures")).unwrap();
        std::fs::create_dir_all(body_2_dir.join("Textures")).unwrap();
        std::fs::create_dir_all(&body_c_dir).unwrap();

        // Create real dummy DDS files so `abs_file.is_file()` succeeds.
        std::fs::write(body_1_dir.join("Textures/static.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/dyn0.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/dyn1.dds"), b"DDS ").unwrap();
        std::fs::write(body_1_dir.join("Textures/conflict_a.dds"), b"DDS ").unwrap();
        std::fs::write(body_2_dir.join("Textures/conflict_b.dds"), b"DDS ").unwrap();

        let body_c_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0

[CommandListCleanupSharedResources]
post ps-t0 = null

[TextureOverrideComponent0]
hash = 8287b2f2
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif
";
        let body_1_ini = "\
; WWMI BETA-8 INI
[Constants]
global persist $swapvar_A = 0

[TextureOverrideComponent0]
hash = 89d30421
if $mod_enabled
    handling = skip
    ps-t[FilterStatic] = ref ResStatic
    if $swapvar_A == 0
        ps-t[FilterDyn] = ref ResDyn0
    else if $swapvar_A == 1
        ps-t[FilterDyn] = ref ResDyn1
    endif
    ps-t[FilterConflict] = ref ResConflictA
    drawindexed = 100, 0, 0
endif

[FilterStatic]
match_format = BC7_UNORM_SRGB
match_dhash = aaaa1111bbbb2222

[FilterDyn]
match_format = BC7_UNORM_SRGB
match_dhash = 11e425eeb56874ec

[FilterConflict]
match_format = BC3_UNORM
match_dhash = cccc3333dddd4444

[ResStatic]
filename = Textures/static.dds

[ResDyn0]
filename = Textures/dyn0.dds

[ResDyn1]
filename = Textures/dyn1.dds

[ResConflictA]
filename = Textures/conflict_a.dds
";
        let body_2_ini = "\
[TextureOverrideComponent0]
hash = 6b2be47e
if $mod_enabled
    handling = skip
    ps-t[FilterConflictB] = ref ResConflictB
    drawindexed = 100, 0, 0
endif

[FilterConflictB]
match_format = BC3_UNORM
match_dhash = cccc3333dddd4444

[ResConflictB]
filename = Textures/conflict_b.dds
";
        let p_c = body_c_dir.join("mod.ini");
        let p_1 = body_1_dir.join("mod.ini");
        let p_2 = body_2_dir.join("mod.ini");
        std::fs::write(&p_c, body_c_ini).unwrap();
        std::fs::write(&p_1, body_1_ini).unwrap();
        std::fs::write(&p_2, body_2_ini).unwrap();

        let configs = HashMap::from([(
            "Denia".to_string(),
            CharacterConfig {
                main_hashes: vec![Replacement {
                    old: vec!["8287b2f2".to_string()],
                    new: "8287b2f2".to_string(),
                }],
                textures: HashMap::from([
                    (
                        "11111111".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("aaaa1111bbbb2222:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "22222222".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("11e425eeb56874ec:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "33333333".to_string(),
                        TextureNode {
                            meta: Some(crate::config::TextureMeta {
                                id: vec![0],
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("cccc3333dddd4444:3u").unwrap()],
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        )]);

        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_c.clone(), p_1.clone(), p_2.clone()],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([(
            "Denia".to_string(),
            Arc::new(CharacterDHashIndex::build(configs.get("Denia").unwrap(), &shared)),
        )]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![
            vec!["Denia".to_string()],
            vec!["Denia".to_string()],
            vec!["Denia".to_string()],
        ];

        // First pass: Mode A (static), Mode B (dynamic), and conflict skip.
        let modified =
            propagate_sibling_dhash_filters_to_textureless_components_in_package(&mut ws, &configs, &doc_chars);
        assert!(
            modified,
            "first pass must propagate static and dynamic sibling bindings"
        );

        let target_text = ws.docs[0].ini.to_string();
        let src1_text = ws.docs[1].ini.to_string();
        let src2_text = ws.docs[2].ini.to_string();

        // Mode A: static texture emitted directly on target via FilterSibling_ / ResourceSiblingTexture0.
        assert!(target_text.contains("[FilterSibling_aaaa1111]"));
        assert!(target_text.contains("ps-t[FilterSibling_aaaa1111] = ref ResourceSiblingTexture0"));
        assert!(!src1_text.contains("CommandListSiblingDHash_aaaa1111"));

        // Mode B: dynamic toggle delegated via source-side CommandListSiblingDHash_11e425ee + namespace.
        assert!(src1_text.contains("namespace = SiblingDHash\\Body_1_"));
        assert!(src1_text.contains("[CommandListSiblingDHash_11e425ee]"));
        assert!(src1_text.contains("else if $swapvar_A == 1"));
        assert!(target_text.contains("run = CommandList\\SiblingDHash\\Body_1_"));
        assert!(target_text.contains("\\SiblingDHash_11e425ee"));
        assert!(
            !target_text.contains("dyn0.dds"),
            "Mode B must not duplicate dynamic textures"
        );

        // Multi-source conflict (`cccc3333dddd4444` in both Body_1 and Body_2): skipped cleanly.
        assert!(!target_text.contains("cccc3333"));
        assert!(!src1_text.contains("CommandListSiblingDHash_cccc3333"));
        assert_eq!(src2_text, body_2_ini, "untouched sibling doc must not be modified");

        // Second pass: strict idempotency (no-op).
        let modified_again =
            propagate_sibling_dhash_filters_to_textureless_components_in_package(&mut ws, &configs, &doc_chars);
        assert!(!modified_again, "second pass must be strictly idempotent");
        assert_eq!(ws.docs[0].ini.to_string(), target_text);
        assert_eq!(ws.docs[1].ini.to_string(), src1_text);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hoist_companion_with_foreign_skip_components_and_duplicate_override_names() {
        use crate::config::{Replacement, TextureMeta, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::fixers::slot_fix::SlotFixSession;

        let base = std::env::temp_dir().join(format!("wmf_hoist_foreign_skip_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("Textures")).unwrap();
        std::fs::write(base.join("Textures/Diffuse.dds"), b"DDS ").unwrap();
        std::fs::write(base.join("Textures/Normal.dds"), b"DDS ").unwrap();

        let host_ini = r#"[Constants]
global $object_detected = 0

[TextureOverrideComponent3]
hash = 7e400733
match_first_index = 75930
match_index_count = 97926
$object_detected = 1
drawindexed = 100, 0, 0

[TextureOverrideComponent6]
hash = 7e400733
match_first_index = 301470
match_index_count = 7344
$object_detected = 1
drawindexed = 200, 0, 0
"#;

        let comp_ini = r#"[TextureOverrideComponent0.A]
hash = 34c0d81d
handling = skip

[ResourceDiffuse]
filename = Textures/Diffuse.dds

[ResourceNormal]
filename = Textures/Normal.dds

[TextureOverrideTexture1]
hash = 179ec8b9
if $object_detected
    this = ResourceDiffuse
endif

[TextureOverrideTexture1]
hash = deadbeef
if $object_detected
    this = ResourceNormal
endif

[TextureOverrideTexture17]
hash = cecc13eb
if $object_detected
    this = ResourceNormal
endif
"#;

        let p_host = base.join("mod.ini");
        let p_comp = base.join("1.ini");
        std::fs::write(&p_host, host_ini).unwrap();
        std::fs::write(&p_comp, comp_ini).unwrap();

        let configs = HashMap::from([(
            "Lynae".to_string(),
            CharacterConfig {
                main_hashes: vec![Replacement {
                    old: vec!["0c33d628".to_string()],
                    new: "7e400733".to_string(),
                }],
                textures: HashMap::from([
                    (
                        "179ec8b9".to_string(),
                        TextureNode {
                            meta: Some(TextureMeta {
                                id: vec![3],
                                slot: Some(vec![3]),
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("6dd796f6ac4a4e6a:7s").unwrap()],
                            ..Default::default()
                        },
                    ),
                    (
                        "cecc13eb".to_string(),
                        TextureNode {
                            meta: Some(TextureMeta {
                                id: vec![6],
                                slot: Some(vec![0, 4]),
                                ..Default::default()
                            }),
                            dh: vec![DHashEntry::parse("d4a6c2d672dbc84a:7u").unwrap()],
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        )]);

        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_host.clone(), p_comp.clone()],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([(
            "Lynae".to_string(),
            Arc::new(CharacterDHashIndex::build(configs.get("Lynae").unwrap(), &shared)),
        )]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![vec!["Lynae".to_string()], vec!["Lynae".to_string()]];

        assert!(
            hoist_companion_overrides_in_package(&mut ws, &configs, &doc_chars),
            "companion INI with foreign skip-only component headers must still hoist character overrides"
        );

        let host_out = ws.docs[0].ini.to_string();
        let comp_out = ws.docs[1].ini.to_string();
        assert!(host_out.contains("6dd796f6ac4a4e6a"));
        assert!(host_out.contains("d4a6c2d672dbc84a"));
        assert!(host_out.contains("Textures/Diffuse.dds"));
        assert!(host_out.contains("Textures/Normal.dds"));

        // Foreign skip component and unconvertible duplicate [TextureOverrideTexture1] must stay intact.
        assert!(comp_out.contains("[TextureOverrideComponent0.A]"));
        assert!(comp_out.contains("hash = deadbeef"));
        assert!(!comp_out.contains("hash = 179ec8b9"));
        assert!(!comp_out.contains("hash = cecc13eb"));

        // Pass 2 must be strictly idempotent.
        assert!(!hoist_companion_overrides_in_package(&mut ws, &configs, &doc_chars));
        assert_eq!(ws.docs[0].ini.to_string(), host_out);
        assert_eq!(ws.docs[1].ini.to_string(), comp_out);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn propagate_sibling_inherits_parent_for_missing_state_variant_and_relaxes_confidence() {
        use crate::config::{Replacement, TextureMeta, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::domain::package_workspace::PackageWorkspace;
        use crate::fixers::slot_fix::SlotFixSession;

        let base = std::env::temp_dir().join(format!(
            "wuwa_sibling_state_variant_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("Textures")).unwrap();
        std::fs::write(base.join("Textures/lightmap.dds"), b"DDS ").unwrap();

        // Simulate an already-converted host INI that previously only received Normal `bf997bb0`
        // with auto-inflated `match_confidence = 0.95` and missed Charged `0c9de429`.
        let host_ini = "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures

[CommandListCleanupSharedResources]
run = RestoreInitialTextures

[TextureOverrideComponent3]
hash = 46159a16
if $mod_enabled
    handling = skip
    run = CommandListTriggerResourceOverrides
    ps-t[FilterSibling_2235378c] = ref ResourceSiblingTexture0
    drawindexed = 100, 0, 0
    run = CommandListCleanupSharedResources
endif

[ResourceSiblingTexture0]
filename = Textures/lightmap.dds

[FilterSibling_2235378c]
match_format = BC3_UNORM
match_dhash = 2235378c2bac7532
match_confidence = 0.95
";
        let pin_ini = "\
[TextureOverrideComponent0]
hash = 6929dc64
if $mod_enabled
    handling = skip
    ps-t[FilterP] = ref ResourceP
    drawindexed = 50, 0, 0
endif

[ResourceP]
filename = Textures/lightmap.dds

[FilterP]
match_format = BC3_UNORM
match_dhash = 2235378c2bac7532
";
        let p_host = base.join("mod.ini");
        let p_pin = base.join("modPin.ini");
        std::fs::write(&p_host, host_ini).unwrap();
        std::fs::write(&p_pin, pin_ini).unwrap();

        let suisui_cfg = CharacterConfig {
            main_hashes: vec![Replacement {
                old: vec!["46159a16".to_string()],
                new: "46159a16".to_string(),
            }],
            textures: HashMap::from([
                (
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
                ),
                (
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
                ),
            ]),
            ..Default::default()
        };
        let pin_cfg = CharacterConfig {
            main_hashes: vec![Replacement {
                old: vec!["6929dc64".to_string()],
                new: "6929dc64".to_string(),
            }],
            textures: HashMap::from([(
                "bf997bb0".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![0],
                        type_: "L".to_string(),
                        slot: Some(vec![1]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("2235378c2bac7532:3u").unwrap()],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };
        let configs = HashMap::from([
            ("Suisui".to_string(), suisui_cfg),
            ("SuisuiHairpin".to_string(), pin_cfg),
        ]);

        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_host.clone(), p_pin.clone()],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([
            (
                "Suisui".to_string(),
                Arc::new(CharacterDHashIndex::build(configs.get("Suisui").unwrap(), &shared)),
            ),
            (
                "SuisuiHairpin".to_string(),
                Arc::new(CharacterDHashIndex::build(
                    configs.get("SuisuiHairpin").unwrap(),
                    &shared,
                )),
            ),
        ]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![vec!["Suisui".to_string()], vec!["SuisuiHairpin".to_string()]];

        assert!(run_package_cross_file_dhash_passes(&mut ws, &configs, &doc_chars));
        let host_out = ws.docs[0].ini.to_string();
        assert!(
            host_out.contains("ps-t[FilterSibling_2237378c] = ref ResourceSiblingTexture0"),
            "missing Charged state variant must inherit parent sibling resource: {host_out}"
        );
        assert!(
            host_out.contains("[FilterSibling_2237378c]"),
            "missing Charged state variant filter section: {host_out}"
        );
        assert!(
            !host_out.contains("match_confidence"),
            "co-bound Normal + Charged sibling filters must drop auto-inflated 0.95 confidence: {host_out}"
        );

        // Pass 2 must be strictly idempotent.
        assert!(!run_package_cross_file_dhash_passes(&mut ws, &configs, &doc_chars));
        assert_eq!(ws.docs[0].ini.to_string(), host_out);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sibling_namespace_injection_rehoists_duplicate_companion_overrides_in_single_pass() {
        use crate::config::{CharacterConfig, Replacement, TextureMeta, TextureNode};
        use crate::domain::options::FixerOptions;
        use crate::domain::package::ModPackage;
        use crate::domain::package_workspace::PackageWorkspace;
        use crate::slot_fix::SlotFixSession;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("wuwa_rehoist_idempotent_{}_{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let zani_ini = "\
[Constants]
global persist $t = 1

[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures

[CommandListCleanupSharedResources]
run = RestoreInitialTextures

[TextureOverrideComponent2]
hash = 11111111
handling = skip
run = CommandListTriggerResourceOverrides
if $t == 0
    ps-t[Filter_C2_D_aaaa1111] = ref ResourceBodyA
else if $t == 1
    ps-t[Filter_C2_D_aaaa1111] = ref ResourceBodyB
endif
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[TextureOverrideTextureBodyULTDiff]
hash = 4b6a79a3
if $t == 0
    this = ResourceULTDiffA
else if $t == 1
    this = ResourceULTDiffB
endif

[ResourceBodyA]
filename = BodyA.dds
[ResourceBodyB]
filename = BodyB.dds
[ResourceULTDiffA]
filename = ULTA.dds
[ResourceULTDiffB]
filename = ULTB.dds

[Filter_C2_D_aaaa1111]
match_format = BC7_UNORM_SRGB
match_dhash = aaaa111122223333
";
        let pants_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t2

[CommandListCleanupSharedResources]

[TextureOverrideComponent2]
hash = 33333333
handling = skip
run = CommandListTriggerResourceOverrides
drawindexed = 50, 0, 0
run = CommandListCleanupSharedResources
";
        let ult_ini = "\
[Constants]
global persist $t = 1

[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures

[CommandListCleanupSharedResources]
run = RestoreInitialTextures

[TextureOverrideComponent2]
hash = dbc0a3d1
handling = skip
run = CommandListTriggerResourceOverrides
if $t == 0
    ps-t[Filter_C2_D_8ce44a1a] = ref ResourceULTDiffA
else if $t == 1
    ps-t[Filter_C2_D_8ce44a1a] = ref ResourceULTDiffB
endif
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[ResourceULTDiffA]
filename = ULTA.dds
[ResourceULTDiffB]
filename = ULTB.dds

[Filter_C2_D_8ce44a1a]
match_format = BC7_UNORM_SRGB
match_dhash = 8ce44a1a9d8a9246
";

        let p_zani = base.join("Zani.ini");
        let p_pants = base.join("ZaniPants.ini");
        let p_ult = base.join("ZaniULT.ini");
        std::fs::write(&p_zani, zani_ini).unwrap();
        std::fs::write(&p_pants, pants_ini).unwrap();
        std::fs::write(&p_ult, ult_ini).unwrap();
        for f in ["BodyA.dds", "BodyB.dds", "ULTA.dds", "ULTB.dds"] {
            std::fs::write(base.join(f), b"DDS ").unwrap();
        }

        let zani_cfg = CharacterConfig {
            main_hashes: vec![
                Replacement {
                    old: vec!["11111111".to_string()],
                    new: "11111111".to_string(),
                },
                Replacement {
                    old: vec!["33333333".to_string()],
                    new: "33333333".to_string(),
                },
            ],
            textures: HashMap::from([(
                "22222222".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![2],
                        type_: "D".to_string(),
                        slot: Some(vec![2]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("aaaa111122223333:7s").unwrap()],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let ult_cfg = CharacterConfig {
            main_hashes: vec![Replacement {
                old: vec!["dbc0a3d1".to_string()],
                new: "dbc0a3d1".to_string(),
            }],
            textures: HashMap::from([(
                "4b6a79a3".to_string(),
                TextureNode {
                    meta: Some(TextureMeta {
                        id: vec![2],
                        type_: "D".to_string(),
                        slot: Some(vec![2]),
                        ..Default::default()
                    }),
                    dh: vec![DHashEntry::parse("8ce44a1a9d8a9246:7s").unwrap()],
                    ..Default::default()
                },
            )]),
            ..Default::default()
        };

        let configs = HashMap::from([("Zani".to_string(), zani_cfg), ("ZaniULT".to_string(), ult_cfg)]);
        let pkg = ModPackage {
            root_dir: base.clone(),
            ini_files: vec![p_zani, p_pants, p_ult],
        };
        let mut opts = FixerOptions::default();
        opts.enable_dhash_convert = true;
        let shared = Arc::new(HashMap::new());
        let dhash_indices = Arc::new(HashMap::from([
            (
                "Zani".to_string(),
                Arc::new(CharacterDHashIndex::build(configs.get("Zani").unwrap(), &shared)),
            ),
            (
                "ZaniULT".to_string(),
                Arc::new(CharacterDHashIndex::build(configs.get("ZaniULT").unwrap(), &shared)),
            ),
        ]));
        let slot_session = SlotFixSession::default();
        let mut ws = PackageWorkspace::load(&pkg, opts, None, &slot_session, shared, dhash_indices);
        let doc_chars = vec![
            vec!["Zani".to_string(), "ZaniULT".to_string()],
            vec!["Zani".to_string()],
            vec!["ZaniULT".to_string()],
        ];

        assert!(run_package_cross_file_dhash_passes(&mut ws, &configs, &doc_chars));
        let zani_after_p1 = ws.docs[0].ini.to_string();
        assert!(
            !zani_after_p1.contains("[TextureOverrideTextureBodyULTDiff]"),
            "duplicate ZaniULT override must be pruned in Pass 1 once sibling namespace is injected: {zani_after_p1}"
        );
        // Pass 2 must be strictly idempotent.
        assert!(!run_package_cross_file_dhash_passes(&mut ws, &configs, &doc_chars));
        assert_eq!(ws.docs[0].ini.to_string(), zani_after_p1);

        let _ = std::fs::remove_dir_all(&base);
    }
}

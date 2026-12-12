// src-core/src/domain/texture_binding/mod.rs

pub mod query;
pub mod service;
pub mod target;

use crate::config::DHashEntry;

pub use query::TextureBindingQuery;
pub use service::{BindOutcome, BindTargetRequest, TextureBindingService};
pub use target::TextureTarget;

pub fn expand_dh_specs(entries: &[DHashEntry]) -> Vec<(String, String)> {
    crate::domain::sections::expand_dh_specs(entries)
}

pub(super) fn rabbitfx_channel_for_role(role: &str) -> Option<&'static str> {
    match role.trim().to_ascii_uppercase().as_str() {
        "D" => Some("resource\\rabbitfx\\diffuse"),
        "L" => Some("resource\\rabbitfx\\lightmap"),
        "N" => Some("resource\\rabbitfx\\normalmap"),
        "M" => Some("resource\\rabbitfx\\materialmap"),
        "C" => Some("resource\\rabbitfx\\cutoutmap"),
        "S" => Some("resource\\rabbitfx\\specialmap"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{
        config::{CharacterConfig, DHashEntry, SharedTextureNode, TextureMeta, TextureNode},
        domain::{
            asset_inventory::ResourceInventory, control_flow::ControlFlowBlock, cst::IniCstDocument,
            options::FixerOptions, symbol_graph::SymbolGraph,
        },
    };

    fn make_sample_config_and_shared() -> (CharacterConfig, HashMap<String, SharedTextureNode>) {
        let mut textures = HashMap::new();
        textures.insert(
            "00ad3de9".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    type_: "D".to_string(),
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                replace: vec!["bf508060".to_string()],
                derive: HashMap::from([("LOD".to_string(), vec!["ddf2a3ce".to_string()])]),
                dh: vec![DHashEntry::parse("ac4ead2bcabbefa2:7s").unwrap()],
                ..Default::default()
            },
        );
        textures.insert(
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
        );
        let shared = HashMap::from([(
            "deadbeef".to_string(),
            SharedTextureNode {
                replace: vec!["feedbeef".to_string()],
                dh: vec![DHashEntry::parse("1234567890abcdef:7s").unwrap()],
            },
        )]);
        (
            CharacterConfig {
                textures,
                ..Default::default()
            },
            shared,
        )
    }

    #[test]
    fn texture_target_resolves_character_and_shared_hashes_and_roles() {
        let (cfg, shared) = make_sample_config_and_shared();

        let t_char = TextureTarget::from_hash(&cfg, &shared, "bf508060");
        assert_eq!(t_char.canonical_hash.as_deref(), Some("00ad3de9"));
        assert!(t_char.all_hashes.contains("00ad3de9"));
        assert!(t_char.all_hashes.contains("bf508060"));
        assert!(t_char.all_hashes.contains("ddf2a3ce"));
        assert_eq!(t_char.component_ids, vec![0]);
        assert_eq!(t_char.slots_by_component.get(&0), Some(&vec![1]));
        assert_eq!(t_char.dh.len(), 1);

        let t_shared = TextureTarget::from_hash(&cfg, &shared, "feedbeef");
        assert_eq!(t_shared.canonical_hash.as_deref(), Some("deadbeef"));
        assert_eq!(t_shared.dh.len(), 1);

        let t_role = TextureTarget::from_role(&cfg, 0, "D");
        assert!(t_role.all_hashes.contains("00ad3de9"));
        assert!(!t_role.all_hashes.contains("a856c4f2"));
        assert_eq!(
            TextureTarget::find_hash_by_role(&cfg, 5, "D").as_deref(),
            Some("a856c4f2")
        );
    }

    #[test]
    fn query_collects_bound_resources_across_legacy_slot_dhash_and_rabbitfx() {
        let (cfg, _) = make_sample_config_and_shared();
        let target = TextureTarget::from_role(&cfg, 0, "D");

        let ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 91cff509
ps-t1 = ref ResourceSlotTex
ps-t[FilterHairD] = ref ResourceFilterTex
Resource\\RabbitFX\\Diffuse = ref ResourceRfxTex

[TextureOverrideHairCustom]
hash = bf508060
this = ResourceLegacyTex

[FilterHairD]
match_format = BC7_UNORM_SRGB
match_dhash = ac4ead2bcabbefa2

[ResourceSlotTex]
filename = Textures/slot.dds

[ResourceFilterTex]
filename = Textures/filter.dds

[ResourceRfxTex]
filename = Textures/rfx.dds

[ResourceLegacyTex]
filename = Textures/legacy.dds
",
        );

        let query = TextureBindingQuery::new(&ini);
        let names = query.collect_bound_resource_names(&target, Some(0), None);
        assert!(names.contains("resourceslottex"));
        assert!(names.contains("resourcefiltertex"));
        assert!(names.contains("resourcerfxtex"));
        assert!(names.contains("resourcelegacytex"));

        let files = query.resolve_resource_filenames(&names);
        assert_eq!(
            files,
            vec![
                "Textures/slot.dds",
                "Textures/filter.dds",
                "Textures/rfx.dds",
                "Textures/legacy.dds"
            ]
        );
    }

    #[test]
    fn service_bind_target_dispatches_dhash_and_legacy_idempotently() {
        let (cfg, shared) = make_sample_config_and_shared();
        let target = TextureTarget::from_hash(&cfg, &shared, "a856c4f2");

        let mut dhash_ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent5]
hash = 91cff509
handling = skip
drawindexed = 100, 0, 0
",
        );
        let opts_dhash = FixerOptions::default().with_dhash_convert(true);
        let req = BindTargetRequest {
            template_cf: ControlFlowBlock::parse(&["this = ResourceEyes".to_string()]),
            target_cids: vec![5],
            anchor_res: Some("ResourceEyes".to_string()),
            legacy_section_name: "TextureOverrideEyes".to_string(),
            legacy_anchor_section: Some("TextureOverrideComponent5".to_string()),
            wrap_object_detected_in_legacy: true,
            ensure_object_detected_global_in_legacy: true,
        };

        {
            let mut svc = TextureBindingService::new(&mut dhash_ini, &cfg, &opts_dhash);
            assert!(svc.ensure_resource_section(
                "ResourceEyes",
                "Textures/eyes.dds",
                Some("TextureOverrideComponent5")
            ));
            assert_eq!(svc.bind_target(&target, req.clone()), BindOutcome::BoundDHash);
            assert!(!svc.ensure_resource_section(
                "ResourceEyes",
                "Textures/eyes.dds",
                Some("TextureOverrideComponent5")
            ));
            assert_eq!(svc.bind_target(&target, req.clone()), BindOutcome::Unchanged);
        }
        let dhash_out = dhash_ini.to_string();
        assert!(dhash_out.contains("ps-t[FilterEyes] = ref ResourceEyes"));
        assert!(!dhash_out.contains("[TextureOverrideEyes]"));

        let mut legacy_ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent5]
hash = 91cff509
drawindexed = 100, 0, 0
",
        );
        let opts_legacy = FixerOptions::default().with_dhash_convert(false);
        {
            let mut svc = TextureBindingService::new(&mut legacy_ini, &cfg, &opts_legacy);
            assert_eq!(svc.bind_target(&target, req.clone()), BindOutcome::BoundLegacy);
            assert_eq!(svc.bind_target(&target, req), BindOutcome::Unchanged);
        }
        let legacy_out = legacy_ini.to_string();
        assert!(legacy_out.contains("global $object_detected = 0"));
        assert!(legacy_out.contains("$object_detected = 1"));
        assert!(legacy_out.contains("[TextureOverrideEyes]\nhash = a856c4f2\nmatch_priority = 0\nif $object_detected\n    this = ResourceEyes\nendif"));
    }

    #[test]
    fn service_repair_invalid_references_fixes_both_legacy_and_dhash_bindings() {
        let (cfg, shared) = make_sample_config_and_shared();
        let target = TextureTarget::from_hash(&cfg, &shared, "00ad3de9");
        let opts = FixerOptions::default();

        let mut ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 91cff509
ps-t[FilterBad] = null

[TextureOverrideBadLegacy]
hash = 00ad3de9
this = ResourceMissing

[FilterBad]
match_format = BC7_UNORM_SRGB
match_dhash = ac4ead2bcabbefa2

[ResourceWhite]
filename = Textures/White.png
",
        );

        let mut inv = ResourceInventory::default();
        inv.mark_valid("ResourceWhite");

        let mut svc = TextureBindingService::new(&mut ini, &cfg, &opts);
        assert!(svc.query().needs_invalid_reference_repair(&target, &inv));
        assert!(svc.repair_invalid_references(&target, &inv, "ResourceWhite"));
        assert!(!svc.query().needs_invalid_reference_repair(&target, &inv));

        let out = ini.to_string();
        assert!(out.contains("ps-t[FilterBad] = ref ResourceWhite"));
        assert!(out.contains("this = ResourceWhite"));
    }

    #[test]
    fn query_follows_local_commandlist_and_cross_file_namespace_resource() {
        let (cfg, _shared) = make_sample_config_and_shared();
        let target = TextureTarget::from_role(&cfg, 0, "D");

        let main_ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 91cff509
run = CommandListHairHelper
run = CommandList\\Char\\Hair\\SetAltHair
run = SnapshotInitialTextures

[CommandListHairHelper]
ps-t1 = ResourceLocalHelperHair

[ResourceLocalHelperHair]
filename = Textures/local_helper.dds
",
        );
        let hair_ini = IniCstDocument::parse(
            "\
namespace = Char\\Hair

[CommandListSetAltHair]
ps-t1 = Resource\\Char\\Hair\\CrossFileHair

[ResourceCrossFileHair]
filename = Textures/cross_file.dds
",
        );

        let graph = SymbolGraph::from_documents(vec![
            (std::path::PathBuf::from("pkg/mod.ini"), main_ini.clone()),
            (std::path::PathBuf::from("pkg/hair.ini"), hair_ini),
        ]);

        let query = TextureBindingQuery::new(&main_ini)
            .with_symbol_graph(Some(&graph), Some(std::path::Path::new("pkg/mod.ini")));
        let names = query.collect_bound_resource_names(&target, Some(0), None);
        assert!(names.contains("resourcelocalhelperhair"));
        assert!(names.contains("resource\\char\\hair\\crossfilehair"));

        let files = query.resolve_resource_filenames(&names);
        assert_eq!(files, vec!["Textures/local_helper.dds", "Textures/cross_file.dds"]);
    }
}

mod cross_file_tests;
mod format_dispatch_tests;
mod lifecycle_and_rabbitfx_tests;
mod pattern_a_tests;
mod pattern_b_tests;

use std::collections::HashMap;
use std::path::Path;

use wuwa_mod_core::config::{CharacterConfig, DHashEntry, SharedTextureNode, TextureMeta, TextureNode};

pub(crate) fn make_test_config_and_shared() -> (CharacterConfig, HashMap<String, SharedTextureNode>) {
    let mut textures = HashMap::new();
    textures.insert(
        "af2d362b".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "N".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            replace: vec!["bf052424".to_string()],
            derive: HashMap::from([("LOD".to_string(), vec!["7272a80c".to_string()])]),
            dh: vec![DHashEntry::parse("6c65c9e69684a58d:7u").unwrap()],
        },
    );
    textures.insert(
        "fc6b51c6".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "L".to_string(),
                slot: Some(vec![0]),
                ..Default::default()
            }),
            replace: vec!["883bcfe6".to_string()],
            dh: vec![DHashEntry::parse("e5a4d6076808698b:3u").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "1cf10f04".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            derive: HashMap::from([
                ("Charged".to_string(), vec!["c0ffee01".to_string()]),
                ("LOD".to_string(), vec!["c1ae9123".to_string()]),
            ]),
            dh: vec![DHashEntry::parse("13932b368e83b422:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "c0ffee01".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![3],
                type_: "D".to_string(),
                slot: Some(vec![3]),
                ..Default::default()
            }),
            dh: vec![DHashEntry::parse("deadbeef12345678:7s").unwrap()],
            ..Default::default()
        },
    );
    textures.insert(
        "5e804060".to_string(),
        TextureNode {
            meta: Some(TextureMeta {
                id: vec![0],
                type_: "D".to_string(),
                slot: Some(vec![1]),
                ..Default::default()
            }),
            dh: vec![
                DHashEntry::parse("31a856ca3a9999f2:7s").unwrap(),
                DHashEntry::parse("4444555566667777:7s").unwrap(),
            ],
            ..Default::default()
        },
    );

    let shared = HashMap::from([(
        "4bee4070".to_string(),
        SharedTextureNode {
            dh: vec![DHashEntry::parse("1a237358dd296387:7s").unwrap()],
            replace: vec!["e5df00a8".to_string()],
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

pub(crate) fn write_test_dx10_dds(path: &Path, dxgi_format: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let mut hdr = vec![0u8; 132];
    hdr[0..4].copy_from_slice(b"DDS ");
    hdr[84..88].copy_from_slice(b"DX10");
    hdr[128..132].copy_from_slice(&dxgi_format.to_le_bytes());
    std::fs::write(path, &hdr).unwrap();
}

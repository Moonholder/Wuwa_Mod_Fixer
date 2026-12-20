// src-core/src/config/schema/mod.rs
// Config schema DTOs and cohesive submodules.

pub mod fixer_rules;
pub mod serde_helpers;
pub mod texture;

use std::collections::{HashMap, HashSet};

pub use fixer_rules::*;
use serde::{Deserialize, Serialize};
pub use serde_helpers::*;
pub use texture::*;

use crate::localization::config::LangPack;

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct VertexRemapConfig {
    pub trigger_hash: Vec<String>,
    #[serde(deserialize_with = "deserialize_option_map_or_string")]
    pub vertex_groups: Option<HashMap<u16, u16>>,
    pub component_remap: Option<Vec<ComponentRemapRegion>>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct ComponentRemapRegion {
    pub component_index: u8,
    #[serde(default, deserialize_with = "deserialize_map_or_string")]
    pub indices: HashMap<u16, u16>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct GlobalConfig {
    lang: LangPack,
    settings: SettingConfig,
    characters: HashMap<String, CharacterConfig>,
    version: VersionConfig,
}

impl GlobalConfig {
    pub fn lang_ref(&self) -> &LangPack {
        &self.lang
    }
    pub fn settings_ref(&self) -> &SettingConfig {
        &self.settings
    }
    pub fn characters_ref(&self) -> &HashMap<String, CharacterConfig> {
        &self.characters
    }
    pub fn version_ref(&self) -> &VersionConfig {
        &self.version
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct SettingConfig {
    pub state_texture_removers: Vec<String>,
    pub enable_aero_rover_fix: bool,
    #[serde(default = "default_early_characters")]
    pub early_characters: Vec<String>,
    #[serde(default)]
    pub shared_textures: HashMap<String, SharedTextureNode>,
}

/// Global texture shared across multiple characters (never modified by character mods,
/// though legacy mod folders may retain unmodified override entries).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct SharedTextureNode {
    #[serde(default, deserialize_with = "deserialize_dh_as_vec")]
    pub dh: Vec<DHashEntry>,
    pub replace: Vec<String>,
}

fn default_early_characters() -> Vec<String> {
    vec![
        "RoverFemale".into(),
        "RoverMale".into(),
        "Yangyang".into(),
        "Baizhi".into(),
        "Chixia".into(),
        "Jianxin".into(),
        "Danjin".into(),
        "Lingyang".into(),
        "Encore".into(),
        "Sanhua".into(),
        "Verina".into(),
        "Taoqi".into(),
        "Calcharo".into(),
        "Yuanwu".into(),
        "Mortefi".into(),
        "Aalto".into(),
        "Jiyan".into(),
        "Yinlin".into(),
        "Jinhsi".into(),
        "Changli".into(),
    ]
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct CharacterConfig {
    pub main_hashes: Vec<Replacement>,
    pub textures: HashMap<String, TextureNode>,
    pub checksum: Option<String>,
    pub rules: Option<Vec<ReplacementRule>>,
    pub vg_remaps: Option<Vec<VertexRemapConfig>>,
    pub stride_fix: Option<StrideFix>,
    pub shapekey_fix: Option<ShapeKeyFixConfig>,
    pub skip_components: Option<Vec<u8>>,
    pub skip_overrides: Option<Vec<String>>,
    pub materialmap_adapt: Option<Vec<MaterialmapAdaptRule>>,
    pub fallback_masks: Option<Vec<FallbackMaskRule>>,
    #[serde(alias = "rover_hair_fix")]
    pub hair_fix: Option<HairFixConfig>,
    pub aero_fix: Option<AeroFixConfig>,
    /// Statement-level resource slot shift rule, pre-digested by
    /// `scripts/compile_config.js` (see `src-core/src/fixers/slot_fix`).
    pub slot_fix: Option<CompiledSlotRule>,
}

impl CharacterConfig {
    /// Returns true when `hash` matches a character component VB/IB hash in `main_hashes`.
    pub fn is_main_mesh_hash(&self, hash: &str) -> bool {
        let hash_low = hash.trim().to_ascii_lowercase();
        self.main_hashes.iter().any(|mh| {
            mh.new.eq_ignore_ascii_case(&hash_low) || mh.old.iter().any(|o| o.eq_ignore_ascii_case(&hash_low))
        })
    }

    /// Finds the configured texture node matching `hash` across canonical, `replace`, and `derive` keys.
    pub fn find_texture_by_hash(&self, hash: &str) -> Option<(&String, &TextureNode)> {
        let hash_low = hash.trim().to_ascii_lowercase();
        self.textures.iter().find(|(k, n)| {
            k.eq_ignore_ascii_case(&hash_low)
                || n.replace.iter().any(|r| r.eq_ignore_ascii_case(&hash_low))
                || n.derive.values().flatten().any(|d| d.eq_ignore_ascii_case(&hash_low))
        })
    }
}

/// Fully derived (compile-time) slot-fix rule.
///
/// `scripts/compile_config.js` is the single authority that produces this
/// structure: it normalizes slots, enforces injectivity, aggregates anchors and
/// pre-computes the multi-epoch closures and valid_epochs below.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct CompiledSlotRule {
    pub rule_id: String,
    pub character: String,
    #[serde(alias = "rev")]
    pub latest_rev: u32,
    /// Lowercase `vb0` anchors that identify the owning component sections.
    pub hashes: Vec<String>,
    pub match_first_index: Vec<String>,
    /// Closures per epoch `e`: maps active slot at epoch `e` to destination slot at `latest_rev`.
    pub closures: HashMap<u32, HashMap<String, String>>,
    /// Active epochs for each slot across the lineage progression.
    pub valid_epochs: HashMap<String, Vec<u32>>,
}

impl CompiledSlotRule {
    /// True when the slot identifier participates in the lineage migration.
    pub fn is_affected(&self, slot: &str) -> bool {
        self.valid_epochs.contains_key(slot)
    }

    pub fn hash_set(&self) -> HashSet<String> {
        self.hashes.iter().map(|h| h.to_ascii_lowercase()).collect()
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct StrideFix {
    pub trigger_hash: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Replacement {
    pub old: Vec<String>,
    pub new: String,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct ReplacementRule {
    pub line_prefix: String,
    pub replacements: Vec<Replacement>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct VersionConfig {
    pub min_required_version: String,
    pub current_version: String,
    pub update_url: String,
    pub latest_program_version: Option<String>,
    pub support_url_cn: Option<String>,
    pub support_url_intl: Option<String>,
}

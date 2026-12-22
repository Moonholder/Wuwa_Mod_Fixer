// src-core/src/config/schema/fixer_rules.rs
// Declarative character fixer configuration schemas (hair, cutout, aero, materialmap, shapekey).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::serde_helpers::{
    deserialize_option_multimap_or_string, deserialize_u8_from_str_or_num, deserialize_u16_from_str_or_num,
};

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct FallbackTextureAssetRule {
    pub asset_id: String,
    pub filename: String,
    pub resource_name: String,
    pub override_name: String,
    pub base_hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct HairFixConfig {
    pub trigger_hash: Vec<String>,
    pub match_first_index: String,
    pub match_index_count: String,
    #[serde(deserialize_with = "deserialize_u16_from_str_or_num")]
    pub vg_offset: u16,
    #[serde(deserialize_with = "deserialize_u16_from_str_or_num")]
    pub vg_count: u16,
    #[serde(
        default = "default_hair_source_component",
        deserialize_with = "deserialize_u8_from_str_or_num"
    )]
    pub source_component: u8,
    #[serde(
        default = "default_hair_target_component",
        deserialize_with = "deserialize_u8_from_str_or_num"
    )]
    pub target_component: u8,
    #[serde(default)]
    pub fallback_texture: Option<FallbackTextureAssetRule>,
}

fn default_hair_source_component() -> u8 {
    0
}

fn default_hair_target_component() -> u8 {
    6
}

impl Default for HairFixConfig {
    fn default() -> Self {
        Self {
            trigger_hash: Vec::new(),
            match_first_index: String::new(),
            match_index_count: String::new(),
            vg_offset: 0,
            vg_count: 0,
            source_component: default_hair_source_component(),
            target_component: default_hair_target_component(),
            fallback_texture: None,
        }
    }
}

pub type RoverHairFixConfig = HairFixConfig;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct FallbackMaskRule {
    pub hash: String,
    #[serde(default = "default_mask_resource_name")]
    pub resource_name: String,
    #[serde(default = "default_mask_filename")]
    pub filename: String,
    #[serde(default = "default_mask_asset_id")]
    pub asset_id: String,
}

fn default_mask_resource_name() -> String {
    "Resource_Mask_White".to_string()
}

fn default_mask_filename() -> String {
    "Textures/mask_white.png".to_string()
}

fn default_mask_asset_id() -> String {
    "mask_white".to_string()
}

impl Default for FallbackMaskRule {
    fn default() -> Self {
        Self {
            hash: String::new(),
            resource_name: default_mask_resource_name(),
            filename: default_mask_filename(),
            asset_id: default_mask_asset_id(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct AeroFixConfig {
    #[serde(
        default = "default_aero_component",
        deserialize_with = "deserialize_u8_from_str_or_num"
    )]
    pub component_id: u8,
    pub target_hash: String,
    pub resource_name: String,
    pub override_name: String,
    pub texture_filename: String,
    pub texture_asset_id: String,
    pub texcoord_asset_id: String,
}

fn default_aero_component() -> u8 {
    5
}

impl Default for AeroFixConfig {
    fn default() -> Self {
        Self {
            component_id: default_aero_component(),
            target_hash: "a856c4f2".to_string(),
            resource_name: "ResourceTextureFRoverAeroEyes".to_string(),
            override_name: "TextureOverrideTextureFRoverAeroEyes".to_string(),
            texture_filename: "Textures/FRoverAeroEyes.dds".to_string(),
            texture_asset_id: "frover_aero_eyes_dds".to_string(),
            texcoord_asset_id: "frover_c5_texcoord_buf".to_string(),
        }
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct MaterialmapAdaptRule {
    #[serde(deserialize_with = "deserialize_u8_from_str_or_num")]
    pub component_id: u8,
    pub material_hash: String,
    pub source_lightmap_hash: Option<String>,
    pub clothing_value: Option<u8>,
    pub skin_value: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymmetryFilter {
    All,
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetShapeKey {
    pub target_channel: u16,
    pub filter: SymmetryFilter,
}

impl TargetShapeKey {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Some(num_part) = s.strip_suffix('L').or_else(|| s.strip_suffix('l')) {
            let ch = num_part
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("Invalid channel '{s}': {e}"))?;
            Ok(Self {
                target_channel: ch,
                filter: SymmetryFilter::Left,
            })
        } else if let Some(num_part) = s.strip_suffix('R').or_else(|| s.strip_suffix('r')) {
            let ch = num_part
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("Invalid channel '{s}': {e}"))?;
            Ok(Self {
                target_channel: ch,
                filter: SymmetryFilter::Right,
            })
        } else if let Some(num_part) = s.strip_suffix('A').or_else(|| s.strip_suffix('a')) {
            let ch = num_part
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("Invalid channel '{s}': {e}"))?;
            Ok(Self {
                target_channel: ch,
                filter: SymmetryFilter::All,
            })
        } else {
            let ch = s.parse::<u16>().map_err(|e| format!("Invalid channel '{s}': {e}"))?;
            Ok(Self {
                target_channel: ch,
                filter: SymmetryFilter::All,
            })
        }
    }
}

impl From<u16> for TargetShapeKey {
    fn from(ch: u16) -> Self {
        Self {
            target_channel: ch,
            filter: SymmetryFilter::All,
        }
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct ShapeKeyFixConfig {
    pub trigger_hash: Vec<String>,
    pub section_rewrites: Option<Vec<SectionRewrite>>,
    pub custom_values_array: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_option_multimap_or_string")]
    pub expression_remap: Option<HashMap<u16, Vec<TargetShapeKey>>>,
    pub offset_stride: Option<u32>,
    /// `target channel -> source channel` used to fill channels that exist in the
    /// target game build but are only 2-vertex stubs in the mod (e.g. the 3.8
    /// viseme channels 113..=116 and the strong wink 111). Derived from the
    /// target reference by vertex-set / displacement similarity.
    pub channel_substitutes: Option<HashMap<String, String>>,
    /// `resources/shapekey/*.skref` built from a default WWMI export of the target
    /// build. When set, the listed channels are transplanted from it instead of
    /// being approximated by `channel_substitutes`.
    pub reference_asset: Option<String>,
    /// Component pair `[face_component, eyes_component]` used by surface alignment and
    /// partition separation (e.g. `[2, 5]` for RoverFemale, `[1, 4]` for RoverMale).
    #[serde(default)]
    pub face_partition_components: Option<[u8; 2]>,
    /// Comma separated channel list to transplant **only where the mod has no
    /// real data** (a 2-vertex stub), e.g. `"111,113,114,115,116"`.
    pub channel_transplant: Option<String>,
    /// Same format, but these channels are transplanted even when the mod
    /// already carries data (use for channels that only ever existed as stubs
    /// in the source generation, or to upgrade earlier synthetic output).
    pub channel_transplant_force: Option<String>,
    /// Force list used only for legacy (single batch) inputs, whose slot
    /// numbering cannot be trusted. `"0-160"` rebuilds the whole table from
    /// the target build.
    pub channel_transplant_force_legacy: Option<String>,
    /// Maximum vertex-match distance for the transplant, in position units.
    pub transplant_tolerance: Option<String>,
    /// Radius used to spread a transplanted displacement onto neighbouring mod
    /// vertices that have no coincident reference vertex. `0` disables it.
    pub transplant_diffusion: Option<String>,
    /// Optional channel index of the mouth-open (AA) shapekey in the target build's
    /// numbering. Defaults to `44`; set to `45` when a preceding Batch 0 channel
    /// insertion shifts AA by +1 (e.g. RoverMale).
    #[serde(default)]
    pub mouth_open_channel: Option<usize>,
    /// Optional Batch 0 channel shift applied to pre-shift modern (multi-batch) mods
    /// identified by `trigger_hash`, before surface repair and channel transplant.
    #[serde(default)]
    pub modern_channel_shift: Option<ModernChannelShift>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct ModernChannelShift {
    pub trigger_hash: Vec<String>,
    pub from_channel: usize,
    pub to_channel: usize,
    pub delta: isize,
}

impl ShapeKeyFixConfig {
    /// Resolves `(face_component, eyes_component)` from explicit config, falling back to
    /// historical Rover component conventions when omitted in synthetic configs.
    pub fn resolve_face_partition_components(&self, char_name: &str) -> Option<(u8, u8)> {
        if let Some([face, eyes]) = self.face_partition_components {
            return Some((face, eyes));
        }
        match char_name {
            "RoverFemale" | "FRoverSkin1" => Some((2, 5)),
            "RoverMale" | "MRoverSkin1" => Some((1, 4)),
            _ => None,
        }
    }

    pub fn resolved_mouth_open_channel(&self) -> usize {
        self.mouth_open_channel.unwrap_or(44)
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct SectionRewrite {
    pub old_section: String,
    pub new_content: String,
}

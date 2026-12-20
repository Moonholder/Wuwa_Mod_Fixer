// src-core/src/config/schema/texture.rs
// Texture node metadata, DXGI format shortcode lookup, and dHash specifications.

use std::{borrow::Cow, collections::HashMap};

use serde::{Deserialize, Serialize};

use super::serde_helpers::{
    deserialize_binds_map, deserialize_dh_as_vec, deserialize_id_as_vec, deserialize_opt_u32_or_vec,
};

/// Expands a compact DXGI format shortcode (e.g. `7u`, `7s`, `r8`) into its canonical
/// `DXGI_FORMAT` view string used by XXMI `match_format`. Unrecognized full format strings
/// are uppercased verbatim as a fallback.
pub fn expand_dxgi_format_code(code: &str) -> Cow<'static, str> {
    match code.trim().to_ascii_lowercase().as_str() {
        "7u" => Cow::Borrowed("BC7_UNORM"),
        "7s" => Cow::Borrowed("BC7_UNORM_SRGB"),
        "3u" => Cow::Borrowed("BC3_UNORM"),
        "3s" => Cow::Borrowed("BC3_UNORM_SRGB"),
        "1u" => Cow::Borrowed("BC1_UNORM"),
        "1s" => Cow::Borrowed("BC1_UNORM_SRGB"),
        "5u" => Cow::Borrowed("BC5_UNORM"),
        "r8" => Cow::Borrowed("R8_UNORM"),
        "rg8" => Cow::Borrowed("R8G8_UNORM"),
        "u8" => Cow::Borrowed("R8G8B8A8_UNORM"),
        "u8s" => Cow::Borrowed("R8G8B8A8_UNORM_SRGB"),
        "b8" => Cow::Borrowed("B8G8R8A8_UNORM"),
        "b8s" => Cow::Borrowed("B8G8R8A8_UNORM_SRGB"),
        _ => Cow::Owned(code.trim().to_ascii_uppercase()),
    }
}

/// Visual fingerprint (`16-hex` dHash) paired with its canonical `DXGI_FORMAT`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DHashEntry {
    pub dhash: String,
    pub format: String,
    /// Optional match_confidence in basis points (e.g. `8500` -> `"0.85"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_bps: Option<u16>,
}

impl DHashEntry {
    /// Parses `<16hex>:<fmt_code>[@<confidence>]` into a normalized `DHashEntry`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let Some((raw_dhash, raw_rest)) = trimmed.split_once(':') else {
            return Err(format!("Invalid dh entry '{raw}': missing ':' separator"));
        };
        let dhash = raw_dhash.trim().to_ascii_lowercase();
        if dhash.len() != 16 || !dhash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("Invalid 16-hex dhash '{raw_dhash}' in '{raw}'"));
        }
        let (raw_fmt, raw_conf) = match raw_rest.split_once('@') {
            Some((f, c)) => (f, Some(c)),
            None => (raw_rest, None),
        };
        let fmt_trimmed = raw_fmt.trim();
        if fmt_trimmed.is_empty() {
            return Err(format!("Empty format code in '{raw}'"));
        }
        let confidence_bps = match raw_conf {
            Some(c) => {
                let parsed: f64 = c
                    .trim()
                    .parse()
                    .map_err(|_| format!("Invalid confidence '{c}' in '{raw}'"))?;
                if !(parsed > 0.0 && parsed <= 1.0) {
                    return Err(format!("Confidence out of range (0, 1] in '{raw}'"));
                }
                Some((parsed * 10000.0).round() as u16)
            }
            None => None,
        };
        let format = expand_dxgi_format_code(fmt_trimmed).into_owned();
        Ok(Self {
            dhash,
            format,
            confidence_bps,
        })
    }

    /// Formats `confidence_bps` as a clean decimal string (e.g. `8500` -> `"0.85"`).
    pub fn confidence_str(&self) -> Option<String> {
        let bps = self.confidence_bps?;
        let s = format!("{:.4}", bps as f64 / 10000.0);
        let trimmed = s.trim_end_matches('0');
        let min_two = if trimmed.ends_with('.') {
            format!("{trimmed}00")
        } else if trimmed.split_once('.').is_some_and(|(_, frac)| frac.len() < 2) {
            format!("{trimmed}0")
        } else {
            trimmed.to_string()
        };
        Some(min_two)
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct TextureNode {
    pub meta: Option<TextureMeta>,
    pub replace: Vec<String>,
    pub derive: HashMap<String, Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_dh_as_vec")]
    pub dh: Vec<DHashEntry>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct TextureMeta {
    #[serde(deserialize_with = "deserialize_id_as_vec", default)]
    pub id: Vec<u32>,
    #[serde(rename = "type", default)]
    pub type_: String,
    #[serde(default, deserialize_with = "deserialize_opt_u32_or_vec")]
    pub slot: Option<Vec<u32>>,
    #[serde(default, deserialize_with = "deserialize_binds_map")]
    pub binds: Option<HashMap<u32, Vec<u32>>>,
    #[serde(default)]
    pub mc: Option<f32>,
    /// Explicitly opts a texture out of `ps-t[Filter*]` conversion (e.g. multi-pass collisions or incompatible FX).
    #[serde(default)]
    pub no_dhash: bool,
    /// Explicit `CheckTextureOverride = ps-t*` slots preserved when keeping this texture in hash mode.
    #[serde(default, deserialize_with = "deserialize_opt_u32_or_vec")]
    pub legacy_slots: Option<Vec<u32>>,
    /// Optional visual/gameplay form label (e.g. `normal`, `ult`) used to disambiguate state branches.
    #[serde(default)]
    pub state: Option<String>,
}

impl TextureMeta {
    /// Returns sorted unique component IDs from `binds` (if present) merged with `id`.
    pub fn component_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.id.clone();
        if let Some(binds) = &self.binds {
            ids.extend(binds.keys().copied());
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Returns the bound `ps-t` slots for `comp_id`, preferring `binds` over flat `id`/`slot`.
    pub fn slots_for_component(&self, comp_id: u32) -> Option<Vec<u32>> {
        if let Some(binds) = &self.binds {
            if let Some(slots) = binds.get(&comp_id) {
                return Some(slots.clone());
            }
        }
        if self.id.contains(&comp_id) {
            return self.slot.clone();
        }
        None
    }

    /// Returns all unique bound `ps-t` slots across `slot` and `binds`.
    pub fn all_slots(&self) -> Vec<u32> {
        let mut slots = self.slot.clone().unwrap_or_default();
        if let Some(binds) = &self.binds {
            for vals in binds.values() {
                slots.extend(vals.iter().copied());
            }
        }
        slots.sort_unstable();
        slots.dedup();
        slots
    }

    /// Returns true when config explicitly keeps this texture on legacy hash matching.
    pub fn is_dhash_disabled(&self) -> bool {
        self.no_dhash || self.legacy_slots.is_some()
    }

    /// Legacy `CheckTextureOverride` slots required when a texture override stays hash-based.
    /// Uses explicit `legacy_slots` when configured, falling back to `all_slots()`.
    pub fn legacy_check_slots(&self) -> Vec<u32> {
        if let Some(explicit) = &self.legacy_slots {
            return explicit.clone();
        }
        self.all_slots()
    }
}

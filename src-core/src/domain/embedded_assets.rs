// src-core/src/domain/embedded_assets.rs

const MASK_WHITE_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
    0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0xF3, 0xFF, 0x61, 0x00, 0x00, 0x00, 0x1D, 0x49,
    0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xFC, 0xFF, 0xFF, 0xFF, 0x7F, 0x06, 0x0A, 0x00, 0x13, 0x25, 0x9A, 0x47, 0x0D,
    0x18, 0x35, 0x60, 0xD4, 0x80, 0xC1, 0x64, 0x00, 0x00, 0x6B, 0xCA, 0x04, 0x1C, 0xCB, 0xBA, 0x67, 0x49, 0x00, 0x00,
    0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

const MROVER_HAIR_C6D_DDS: &[u8] = include_bytes!("../resources/MRoverHair_C6D.dds");
const FROVER_AERO_EYES_DDS: &[u8] = include_bytes!("../resources/FRoverAeroEyes.dds");
const FROVER_C5_TEXCOORD_BUF: &[u8] = include_bytes!("../resources/FRoverC5_TexCoord.buf");

const REGISTERED_IDS: &[&str] = &[
    "mask_white",
    "mrover_hair_c6d",
    "frover_aero_eyes_dds",
    "frover_c5_texcoord_buf",
];

/// Resolves a built-in embedded asset byte slice by canonical identifier (case-insensitive).
pub fn resolve_embedded_asset(asset_id: &str) -> Option<&'static [u8]> {
    match asset_id.trim().to_ascii_lowercase().as_str() {
        "mask_white" => Some(MASK_WHITE_PNG),
        "mrover_hair_c6d" => Some(MROVER_HAIR_C6D_DDS),
        "frover_aero_eyes_dds" => Some(FROVER_AERO_EYES_DDS),
        "frover_c5_texcoord_buf" => Some(FROVER_C5_TEXCOORD_BUF),
        _ => None,
    }
}

/// Returns the list of all registered embedded asset identifiers.
pub fn list_embedded_asset_ids() -> &'static [&'static str] {
    REGISTERED_IDS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_registered_embedded_assets_with_valid_headers() {
        for &id in list_embedded_asset_ids() {
            let bytes = resolve_embedded_asset(&format!("  {} ", id.to_ascii_uppercase()))
                .unwrap_or_else(|| panic!("embedded asset `{}` must resolve", id));
            assert!(!bytes.is_empty(), "asset `{}` must not be empty", id);
        }

        assert!(resolve_embedded_asset("mask_white").unwrap().starts_with(b"\x89PNG"));
        assert!(resolve_embedded_asset("mrover_hair_c6d").unwrap().starts_with(b"DDS "));
        assert!(
            resolve_embedded_asset("frover_aero_eyes_dds")
                .unwrap()
                .starts_with(b"DDS ")
        );
        assert!(resolve_embedded_asset("unknown_asset_xyz").is_none());
    }
}

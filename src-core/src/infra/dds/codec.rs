// src-core/src/infra/dds/codec.rs

use std::path::Path;

use anyhow::Result;
use ddsfile::Dds;
use image_dds::image_from_dds;

/// Sets the alpha channel of in-memory BC7 DDS bytes to 255 (opaque).
/// Returns `Ok(None)` if no blocks require mutation.
pub fn make_bc7_opaque_bytes(input_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut cursor = std::io::Cursor::new(input_bytes);
    let mut dds = Dds::read(&mut cursor)?;

    let mut any_changed = false;
    for chunk in dds.data.chunks_exact_mut(16) {
        let Ok(arr) = chunk.try_into() else {
            continue;
        };
        let original = u128::from_le_bytes(arr);
        let mut bits = original;
        let mode = bits.trailing_zeros();
        match mode {
            4 => {
                let rot = (bits >> 5) & 0x03;
                let mask: u128 = match rot {
                    0 => 0xFFF << 38,
                    1 => 0x3FF << 8,
                    2 => 0x3FF << 18,
                    3 => 0x3FF << 28,
                    _ => 0,
                };
                bits |= mask;
            }
            5 => {
                let rot = (bits >> 6) & 0x03;
                let mask: u128 = match rot {
                    0 => 0xFFFF << 50,
                    1 => 0x3FFF << 8,
                    2 => 0x3FFF << 22,
                    3 => 0x3FFF << 36,
                    _ => 0,
                };
                bits |= mask;
            }
            6 => {
                bits |= 0x3FFF << 49;
            }
            7 => {
                bits |= 0xFFFFF << 74;
            }
            _ => {} // Modes 0-3 have no alpha channel (decode to 255 by GPU hardware)
        }
        if bits != original {
            chunk.copy_from_slice(&bits.to_le_bytes());
            any_changed = true;
        }
    }

    if !any_changed {
        return Ok(None);
    }

    let mut out_bytes = Vec::with_capacity(input_bytes.len());
    dds.write(&mut out_bytes)?;
    Ok(Some(out_bytes))
}

/// Decodes an in-memory DDS byte buffer as `RgbaImage`.
pub fn read_dds_rgba_bytes(input_bytes: &[u8]) -> Result<image::RgbaImage, Box<dyn std::error::Error>> {
    let mut cursor = std::io::Cursor::new(input_bytes);
    let dds = Dds::read(&mut cursor)?;

    match image_from_dds(&dds, 0) {
        Ok(img) => Ok(img),
        Err(e) => {
            if let Some(ddsfile::D3DFormat::A8B8G8R8) = dds.get_d3d_format() {
                let width = dds.get_width();
                let height = dds.get_height();
                // A8B8G8R8 memory layout is already RGBA sequential bytes — zero-copy construction
                let img = image::RgbaImage::from_raw(width, height, dds.data)
                    .ok_or_else(|| anyhow::anyhow!("Failed to construct RgbaImage from raw A8B8G8R8 data"))?;
                Ok(img)
            } else {
                Err(e.into())
            }
        }
    }
}

/// Reads DDS texture file as RgbaImage.
pub fn read_dds_rgba<P: AsRef<Path>>(path: P) -> Result<image::RgbaImage, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(path.as_ref())?;
    read_dds_rgba_bytes(&bytes)
}

/// Parsed DDS header metadata extracted in a single header read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DdsHeaderInfo {
    pub format_name: Option<&'static str>,
    pub is_srgb: Option<bool>,
}

/// Reads the DDS header bytes to determine the DXGI format name and sRGB status in one pass.
pub fn read_dds_header_info_bytes(hdr: &[u8]) -> Option<DdsHeaderInfo> {
    if hdr.len() < 128 || &hdr[0..4] != b"DDS " {
        return None;
    }
    if &hdr[84..88] == b"DX10" {
        if hdr.len() < 132 {
            return None;
        }
        let dxgi = u32::from_le_bytes([hdr[128], hdr[129], hdr[130], hdr[131]]);
        let (format_name, is_srgb) = match dxgi {
            28 => (Some("R8G8B8A8_UNORM"), Some(false)),
            29 => (Some("R8G8B8A8_UNORM_SRGB"), Some(true)),
            49 => (Some("R8G8_UNORM"), Some(false)),
            56 => (Some("R16_UNORM"), Some(false)),
            61 => (Some("R8_UNORM"), Some(false)),
            71 => (Some("BC1_UNORM"), Some(false)),
            72 => (Some("BC1_UNORM_SRGB"), Some(true)),
            74 => (Some("BC2_UNORM"), Some(false)),
            75 => (Some("BC2_UNORM_SRGB"), Some(true)),
            77 => (Some("BC3_UNORM"), Some(false)),
            78 => (Some("BC3_UNORM_SRGB"), Some(true)),
            80 => (Some("BC4_UNORM"), Some(false)),
            83 => (Some("BC5_UNORM"), Some(false)),
            87 => (Some("B8G8R8A8_UNORM"), Some(false)),
            91 => (Some("B8G8R8A8_UNORM_SRGB"), Some(true)),
            93 => (Some("B8G8R8X8_UNORM_SRGB"), Some(true)),
            98 => (Some("BC7_UNORM"), Some(false)),
            99 => (Some("BC7_UNORM_SRGB"), Some(true)),
            _ => (None, None),
        };
        return Some(DdsHeaderInfo { format_name, is_srgb });
    }
    let fourcc = &hdr[84..88];
    let pf_flags = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]);
    if pf_flags & 0x4 == 0 {
        let bpp = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);
        let r_mask = u32::from_le_bytes([hdr[92], hdr[93], hdr[94], hdr[95]]);
        let g_mask = u32::from_le_bytes([hdr[96], hdr[97], hdr[98], hdr[99]]);
        let b_mask = u32::from_le_bytes([hdr[100], hdr[101], hdr[102], hdr[103]]);
        if bpp == 8
            && ((pf_flags & 0x20000 != 0 && r_mask == 0xff)
                || (pf_flags & 0x40 != 0 && r_mask == 0xff && g_mask == 0 && b_mask == 0))
        {
            return Some(DdsHeaderInfo {
                format_name: Some("R8_UNORM"),
                is_srgb: Some(false),
            });
        }
        if bpp == 32 && (pf_flags & 0x40 != 0) {
            if r_mask == 0x00ff_0000 && g_mask == 0x0000_ff00 && b_mask == 0x0000_00ff {
                return Some(DdsHeaderInfo {
                    format_name: Some("B8G8R8A8_UNORM"),
                    is_srgb: Some(false),
                });
            }
            if r_mask == 0x0000_00ff && g_mask == 0x0000_ff00 && b_mask == 0x00ff_0000 {
                return Some(DdsHeaderInfo {
                    format_name: Some("R8G8B8A8_UNORM"),
                    is_srgb: Some(false),
                });
            }
        }
    }
    let format_name = match fourcc {
        b"DXT1" => Some("BC1_UNORM"),
        b"DXT3" => Some("BC2_UNORM"),
        b"DXT5" => Some("BC3_UNORM"),
        b"ATI2" | b"BC5U" => Some("BC5_UNORM"),
        b"ATI1" | b"BC4U" => Some("BC4_UNORM"),
        _ => None,
    };
    Some(DdsHeaderInfo {
        format_name,
        is_srgb: None,
    })
}

/// Reads only the first 132 bytes of a DDS file once to determine format name and sRGB status.
pub fn read_dds_header_info<P: AsRef<Path>>(path: P) -> Option<DdsHeaderInfo> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hdr = [0u8; 132];
    let n = file.read(&mut hdr).ok()?;
    read_dds_header_info_bytes(&hdr[..n])
}

/// Reads the DDS header bytes to determine the DXGI format name (DX10 FourCC or legacy DXTn FourCC).
pub fn read_dds_format_name_bytes(hdr: &[u8]) -> Option<&'static str> {
    read_dds_header_info_bytes(hdr).and_then(|info| info.format_name)
}

/// Reads only the DDS header to determine the DXGI format name (DX10 FourCC or legacy DXTn FourCC).
pub fn read_dds_format_name<P: AsRef<Path>>(path: P) -> Option<&'static str> {
    read_dds_header_info(path).and_then(|info| info.format_name)
}

/// Reads the DDS header bytes to determine whether its DX10 DXGI format is `_SRGB`.
pub fn read_dds_is_srgb_bytes(hdr: &[u8]) -> Option<bool> {
    read_dds_header_info_bytes(hdr).and_then(|info| info.is_srgb)
}

/// Reads only the DDS header to determine whether its DX10 DXGI format is `_SRGB`.
pub fn read_dds_is_srgb<P: AsRef<Path>>(path: P) -> Option<bool> {
    read_dds_header_info(path).and_then(|info| info.is_srgb)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use image_dds::{ImageFormat, Mipmaps, Quality, dds_from_image};

    use super::*;

    #[test]
    fn test_make_bc7_opaque_bytes() {
        // 4x4 test texture: opaque (255), semi-transparent (128), transparent (0)
        let mut img = image::RgbaImage::new(4, 4);
        img.put_pixel(0, 0, image::Rgba([100, 100, 100, 255]));
        img.put_pixel(1, 0, image::Rgba([80, 80, 80, 128]));
        img.put_pixel(2, 0, image::Rgba([0, 0, 0, 0]));
        img.put_pixel(3, 0, image::Rgba([60, 60, 60, 255]));

        let dds = dds_from_image(&img, ImageFormat::BC7Srgb, Quality::Fast, Mipmaps::Disabled).unwrap();
        let mut raw_bytes = Vec::new();
        dds.write(&mut raw_bytes).unwrap();

        // First pass: mark opaque and verify modification
        let updated_bytes = make_bc7_opaque_bytes(&raw_bytes)
            .unwrap()
            .expect("Expected BC7 alpha mutation on transparent pixels");

        // Verify decoded pixel alpha channels are 255
        let opaque_img = read_dds_rgba_bytes(&updated_bytes).unwrap();
        let p_solid = opaque_img.get_pixel(0, 0);
        assert_eq!(p_solid[3], 255, "Solid pixel alpha should be 255");
        let p_bangs = opaque_img.get_pixel(2, 0);
        assert_eq!(p_bangs[3], 255, "Bangs pixel alpha should be restored to 255");

        // Idempotence test: second pass detects no changes and short-circuits with Ok(None)
        let res_idempotent = make_bc7_opaque_bytes(&updated_bytes).unwrap();
        assert!(res_idempotent.is_none(), "Idempotent check must return Ok(None)");
    }

    #[test]
    fn test_builtin_fallback_resources_alpha() {
        let f_path = if Path::new("src/resources/FRoverHair_C0D.dds").exists() {
            PathBuf::from("src/resources/FRoverHair_C0D.dds")
        } else {
            PathBuf::from("src-core/src/resources/FRoverHair_C0D.dds")
        };
        if f_path.exists() {
            let img_f = read_dds_rgba(&f_path).unwrap();
            let p = img_f.get_pixel(0, 0);
            assert!(p[3] > 0, "Female fallback hair alpha should not be 0 (got {})", p[3]);
        }

        let m_path = if Path::new("src/resources/MRoverHair_C6D.dds").exists() {
            PathBuf::from("src/resources/MRoverHair_C6D.dds")
        } else {
            PathBuf::from("src-core/src/resources/MRoverHair_C6D.dds")
        };
        if m_path.exists() {
            let img_m = read_dds_rgba(&m_path).unwrap();
            let p = img_m.get_pixel(0, 0);
            assert!(p[3] > 0, "Male fallback hair alpha should not be 0 (got {})", p[3]);
        }
    }

    #[test]
    fn test_read_legacy_uncompressed_and_fourcc_headers() {
        let mut l8 = vec![0u8; 128];
        l8[0..4].copy_from_slice(b"DDS ");
        l8[80..84].copy_from_slice(&0x20000u32.to_le_bytes());
        l8[88..92].copy_from_slice(&8u32.to_le_bytes());
        l8[92..96].copy_from_slice(&0xffu32.to_le_bytes());
        assert_eq!(
            read_dds_header_info_bytes(&l8),
            Some(DdsHeaderInfo {
                format_name: Some("R8_UNORM"),
                is_srgb: Some(false),
            })
        );

        let mut bgra = vec![0u8; 128];
        bgra[0..4].copy_from_slice(b"DDS ");
        bgra[80..84].copy_from_slice(&0x41u32.to_le_bytes());
        bgra[88..92].copy_from_slice(&32u32.to_le_bytes());
        bgra[92..96].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
        bgra[96..100].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
        bgra[100..104].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
        assert_eq!(
            read_dds_header_info_bytes(&bgra),
            Some(DdsHeaderInfo {
                format_name: Some("B8G8R8A8_UNORM"),
                is_srgb: Some(false),
            })
        );

        let mut rgba = bgra.clone();
        rgba[92..96].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
        rgba[100..104].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
        assert_eq!(
            read_dds_header_info_bytes(&rgba),
            Some(DdsHeaderInfo {
                format_name: Some("R8G8B8A8_UNORM"),
                is_srgb: Some(false),
            })
        );

        let mut dxt5 = vec![0u8; 128];
        dxt5[0..4].copy_from_slice(b"DDS ");
        dxt5[80..84].copy_from_slice(&0x4u32.to_le_bytes());
        dxt5[84..88].copy_from_slice(b"DXT5");
        assert_eq!(
            read_dds_header_info_bytes(&dxt5),
            Some(DdsHeaderInfo {
                format_name: Some("BC3_UNORM"),
                is_srgb: None,
            })
        );
    }
}

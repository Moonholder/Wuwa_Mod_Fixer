// src-core/src/infra/dds/mod.rs

pub mod codec;
pub mod materialmap;

pub use codec::{
    DdsHeaderInfo, make_bc7_opaque_bytes, read_dds_format_name, read_dds_format_name_bytes, read_dds_header_info,
    read_dds_header_info_bytes, read_dds_is_srgb, read_dds_is_srgb_bytes, read_dds_rgba, read_dds_rgba_bytes,
};
pub use materialmap::{
    MaterialmapMode, encode_materialmap_png_bytes, export_materialmap, export_materialmap_from_img, is_blank_lightmap,
    is_fallback_skin, is_lightmap_skin,
};

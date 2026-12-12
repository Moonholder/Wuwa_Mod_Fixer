// src-core/src/domain/mesh_buffer.rs
// Mesh buffer layout descriptors and binary index/vertex range helpers.

use std::path::{Path, PathBuf};

pub const INDEX_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferType {
    Blend,
    TexCoord,
    Position,
    Index,
    BlendRemapForward,
    Color,
    Vector,
    ShapeKeyOffset,
    ShapeKeyVertexId,
    ShapeKeyVertexOffset,
}

impl std::fmt::Display for BufferType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            BufferType::Blend => write!(f, "Blend"),
            BufferType::TexCoord => write!(f, "TexCoord"),
            BufferType::Position => write!(f, "Position"),
            BufferType::Index => write!(f, "Index"),
            BufferType::BlendRemapForward => write!(f, "BlendRemapForward"),
            BufferType::Color => write!(f, "Color"),
            BufferType::Vector => write!(f, "Vector"),
            BufferType::ShapeKeyOffset => write!(f, "ShapeKeyOffset"),
            BufferType::ShapeKeyVertexId => write!(f, "ShapeKeyVertexId"),
            BufferType::ShapeKeyVertexOffset => write!(f, "ShapeKeyVertexOffset"),
        }
    }
}

pub fn get_byte_range_in_buffer(
    index_count: usize,
    index_offset: usize,
    index_buffer: &[u8],
    stride: usize,
) -> Result<(usize, usize), String> {
    let start_index = index_offset;
    let end_index = index_offset + index_count;

    if end_index > index_buffer.len() / INDEX_SIZE {
        return Err("index out of range".to_string());
    }
    if start_index >= end_index {
        return Err("empty range".to_string());
    }

    let mut min_vi = usize::MAX;
    let mut max_vi = 0;

    for i in start_index..end_index {
        let start = i * INDEX_SIZE;
        let end = start + INDEX_SIZE;
        let slice = index_buffer
            .get(start..end)
            .ok_or_else(|| "index buffer slice out of bounds".to_string())?;
        let bytes: [u8; 4] = slice
            .try_into()
            .map_err(|e| format!("failed to convert index buffer slice: {e}"))?;
        let index = u32::from_le_bytes(bytes) as usize;
        if index < min_vi {
            min_vi = index;
        }
        if index > max_vi {
            max_vi = index;
        }
    }

    if min_vi == usize::MAX {
        return Err("not found min/max vertex index".to_string());
    }

    let start_byte = min_vi * stride;
    let end_byte = (max_vi + 1) * stride;
    Ok((start_byte, end_byte))
}

pub fn get_buf_path_index(path: &Path) -> Option<&str> {
    let stem = path.file_stem()?.to_str()?;
    if stem.contains('_') {
        stem.split('_').last()
    } else {
        None
    }
}

pub fn combine_buf_path(path: &Path, buf_type: &BufferType) -> PathBuf {
    get_buf_path_index(path).map_or_else(
        || path.with_file_name(format!("{}.buf", buf_type)),
        |index| path.with_file_name(format!("{}_{}.buf", buf_type, index)),
    )
}

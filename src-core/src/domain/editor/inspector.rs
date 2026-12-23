// src-core/src/domain/editor/inspector.rs

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use super::{
    keybind::{KeyBindingEntry, PersistVarEntry, extract_keybinds_and_vars},
    quick_fix::{QuickFixAction, collect_quick_fixes},
    span_index::{SectionSpan, SymbolCategory, compute_section_spans, split_raw_lines},
};
use crate::{
    app::reports::{Diagnostic, DiagnosticSeverity, diagnostics_from_invariant_report_with_content},
    domain::{
        asset_inventory::normalize_resource_ref,
        cst::{IniCstDocument, IniCstSection},
        invariant_verifier::InvariantVerifier,
        package::ModPackage,
        symbol_graph::{SymbolGraph, is_external_framework_ref, is_ignored_helper_commandlist},
    },
    infra::{
        dds::codec::read_dds_header_info_bytes,
        fs as fs_utils,
        ini_syntax::{parse_line_ref, strip_ascii_prefix_ignore_case},
        path::canonical_match_key,
    },
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolOutlineItem {
    pub name: String,
    pub category: SymbolCategory,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFileSymbolTarget {
    pub file_path: String,
    pub rel_path: String,
    pub section_name: String,
    pub line: usize,
    pub category: SymbolCategory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceAssetStatus {
    Ok,
    Inline,
    MissingFile,
    InvalidPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceAssetKind {
    Texture,
    Buffer,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAssetEntry {
    pub ini_path: String,
    pub rel_ini_path: String,
    pub section_name: String,
    pub kind: ResourceAssetKind,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    pub status: ResourceAssetStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_srgb: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stride: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(default)]
    pub suggested_matches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IniFileDescriptor {
    pub path: String,
    pub rel_path: String,
    pub line_count: usize,
    pub revision_hash: String,
    pub symbol_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub outline: Vec<SymbolOutlineItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageEditorSnapshot {
    pub root_dir: String,
    pub display_name: String,
    pub ini_files: Vec<IniFileDescriptor>,
    pub keybinds: Vec<KeyBindingEntry>,
    pub persist_vars: Vec<PersistVarEntry>,
    pub resources: Vec<ResourceAssetEntry>,
    pub diagnostics: Vec<Diagnostic>,
    pub symbols: Vec<CrossFileSymbolTarget>,
    pub quick_fixes: Vec<QuickFixAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorValidationResult {
    pub diagnostics: Vec<Diagnostic>,
    pub outline: Vec<SymbolOutlineItem>,
    pub quick_fixes: Vec<QuickFixAction>,
    pub symbols: Vec<CrossFileSymbolTarget>,
}

#[derive(Debug, Clone)]
pub struct PackageTextDocument {
    pub path: PathBuf,
    pub content: String,
}

pub fn compute_sha256_hex(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub fn format_rel_path(root: &Path, target: &Path) -> String {
    if let Ok(rel) = target.strip_prefix(root) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() {
            return s;
        }
    }
    target
        .file_name()
        .map(|n| n.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| target.to_string_lossy().replace('\\', "/"))
}

fn outline_from_spans(spans: &[SectionSpan]) -> Vec<SymbolOutlineItem> {
    spans
        .iter()
        .map(|s| SymbolOutlineItem {
            name: s.name.clone(),
            category: s.category,
            start_line: s.header_line,
            end_line: s.end_line,
        })
        .collect()
}

fn is_image_ext(ext_low: &str) -> bool {
    matches!(
        ext_low,
        "dds" | "png" | "jpg" | "jpeg" | "tga" | "webp" | "bmp" | "tif" | "tiff"
    )
}

fn is_buffer_ext(ext_low: &str) -> bool {
    matches!(ext_low, "buf" | "ib" | "vb" | "raw" | "bin" | "dat")
}

fn path_ext_lower(raw: &str) -> String {
    let clean = raw.trim().trim_matches('"').replace('\\', "/");
    Path::new(&clean)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_buffer_section_name(sec_low: &str) -> bool {
    sec_low.starts_with("resourceblend")
        || sec_low.starts_with("resourceposition")
        || sec_low.starts_with("resourcetexcoord")
        || sec_low.starts_with("resourcenormal")
        || sec_low.starts_with("resourcetangent")
        || sec_low.starts_with("resourcecolor")
        || sec_low.starts_with("resourceindex")
        || sec_low.starts_with("resourcevector")
        || sec_low.starts_with("resourceshapekey")
        || sec_low.starts_with("resourcemergedskeleton")
        || sec_low.starts_with("resourceextramergedskeleton")
        || sec_low.starts_with("resourcebypass")
        || sec_low.ends_with("buffer")
        || sec_low.ends_with("bufferrw")
}

fn collect_resource_slot_roles(cst: &IniCstDocument) -> (HashSet<String>, HashSet<String>) {
    let mut buffer_bound = HashSet::new();
    let mut texture_bound = HashSet::new();
    for sec in &cst.sections {
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            let Some((_, raw_ref)) = normalize_resource_ref(v) else {
                continue;
            };
            let ref_low = raw_ref.replace('/', "\\").to_ascii_lowercase();
            if !ref_low.starts_with("resource") {
                continue;
            }
            if key_low.starts_with("vb")
                || key_low == "ib"
                || key_low.starts_with("cs-t")
                || key_low.starts_with("cs-u")
                || key_low.starts_with("so")
            {
                buffer_bound.insert(ref_low);
            } else if key_low == "this" || key_low.starts_with("ps-t") || key_low.starts_with("vs-t") {
                texture_bound.insert(ref_low);
            }
        }
    }
    (buffer_bound, texture_bound)
}

fn classify_resource_kind(
    sec: &IniCstSection,
    filename_raw: Option<&str>,
    bound_as_buffer: bool,
    bound_as_texture: bool,
) -> ResourceAssetKind {
    if let Some(fname) = filename_raw {
        let ext = path_ext_lower(fname);
        if is_image_ext(&ext) {
            return ResourceAssetKind::Texture;
        }
        if is_buffer_ext(&ext) {
            return ResourceAssetKind::Buffer;
        }
    }

    if let Some(ty) = sec.get_value_ref("type") {
        let ty_low = ty.trim().to_ascii_lowercase();
        if ty_low.contains("buffer") {
            return ResourceAssetKind::Buffer;
        }
        if ty_low.contains("texture") {
            return ResourceAssetKind::Texture;
        }
    }

    if sec.get_value_ref("stride").is_some() || sec.get_value_ref("max_vertex_count").is_some() {
        return ResourceAssetKind::Buffer;
    }

    let sec_low = sec.name.to_ascii_lowercase();
    if is_buffer_section_name(&sec_low) {
        return ResourceAssetKind::Buffer;
    }

    if bound_as_buffer && !bound_as_texture {
        return ResourceAssetKind::Buffer;
    }
    if bound_as_texture && !bound_as_buffer {
        return ResourceAssetKind::Texture;
    }
    if bound_as_buffer {
        return ResourceAssetKind::Buffer;
    }

    ResourceAssetKind::Other
}

fn read_texture_metadata(path: &Path) -> (Option<String>, Option<bool>, Option<u32>, Option<u32>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "dds" {
        use std::io::Read;
        let Ok(mut file) = std::fs::File::open(path) else {
            return (None, None, None, None);
        };
        let mut hdr = [0u8; 132];
        let Ok(n) = file.read(&mut hdr) else {
            return (None, None, None, None);
        };
        let (width, height) = if n >= 20 && &hdr[0..4] == b"DDS " {
            let h = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
            let w = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
            (Some(w), Some(h))
        } else {
            (None, None)
        };
        let info = read_dds_header_info_bytes(&hdr[..n]);
        return (
            info.and_then(|i| i.format_name.map(ToOwned::to_owned)),
            info.and_then(|i| i.is_srgb),
            width,
            height,
        );
    }

    if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "tga" | "bmp") {
        let dims = image::image_dimensions(path).ok();
        return (
            Some(ext.to_ascii_uppercase()),
            None,
            dims.map(|(w, _)| w),
            dims.map(|(_, h)| h),
        );
    }

    (None, None, None, None)
}

fn collect_candidate_asset_files(package_root: &Path) -> Vec<PathBuf> {
    if !package_root.is_dir() {
        return Vec::new();
    }
    const MAX_CANDIDATES: usize = 2500;
    let mut out = Vec::new();

    for entry in WalkDir::new(package_root)
        .follow_links(false)
        .max_depth(5)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            !name.starts_with('.') && name != "disabled_backup" && !name.ends_with(".bak")
        })
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "dds" | "png" | "jpg" | "jpeg" | "tga" | "webp" | "bmp" | "buf" | "ib" | "vb"
        ) {
            out.push(path.to_path_buf());
            if out.len() >= MAX_CANDIDATES {
                break;
            }
        }
    }

    out.sort();
    out
}

fn bounded_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, &ac) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[b_chars.len()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextureChannelRole {
    Diffuse,
    Normal,
    Lightmap,
    Mask,
    Emissive,
}

fn classify_texture_channel_role(stem_low: &str) -> (TextureChannelRole, String) {
    let tokens: Vec<&str> = stem_low.split(['_', '-', ' ']).filter(|t| !t.is_empty()).collect();
    let mut role = TextureChannelRole::Diffuse;
    let mut kept = Vec::with_capacity(tokens.len());

    for tok in tokens {
        let matched_role = match tok {
            "normal" | "normal2" | "norm" | "nrm" | "normalmap" => Some(TextureChannelRole::Normal),
            "light" | "lightmap" => Some(TextureChannelRole::Lightmap),
            "mask" | "mask1" | "mask2" | "alpha" | "opacity" => Some(TextureChannelRole::Mask),
            "glow" | "emissive" => Some(TextureChannelRole::Emissive),
            _ => None,
        };
        if let Some(r) = matched_role {
            if role == TextureChannelRole::Diffuse {
                role = r;
            }
        } else {
            kept.push(tok);
        }
    }

    let base = if kept.is_empty() {
        stem_low.to_string()
    } else {
        kept.join("_")
    };
    (role, base)
}

fn is_ui_asset_dir(rel_fwd_low: &str) -> bool {
    let mut parts: Vec<&str> = rel_fwd_low.split('/').filter(|p| !p.is_empty()).collect();
    if !parts.is_empty() {
        parts.pop();
    }
    parts.iter().any(|seg| {
        matches!(
            *seg,
            "ui" | "icon" | "icons" | "menu" | "thumb" | "thumbs" | "preview" | "previews"
        )
    })
}

fn parent_dir_lower(rel_fwd_low: &str) -> &str {
    rel_fwd_low.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

struct ResourceMatchResult {
    suggestions: Vec<String>,
    confident_fix: Option<String>,
}

pub fn suggest_matching_files(ini_dir: &Path, raw_ref: &str, candidate_files: &[PathBuf]) -> Vec<String> {
    let ext = path_ext_lower(raw_ref);
    let inferred_kind = if is_buffer_ext(&ext) {
        ResourceAssetKind::Buffer
    } else if is_image_ext(&ext) {
        ResourceAssetKind::Texture
    } else {
        ResourceAssetKind::Other
    };
    suggest_matching_files_detailed(ini_dir, raw_ref, candidate_files, inferred_kind).suggestions
}

fn suggest_matching_files_detailed(
    ini_dir: &Path,
    raw_ref: &str,
    candidate_files: &[PathBuf],
    kind: ResourceAssetKind,
) -> ResourceMatchResult {
    let clean_raw = raw_ref.trim().trim_matches('"').replace('\\', "/");
    if clean_raw.is_empty() || candidate_files.is_empty() {
        return ResourceMatchResult {
            suggestions: Vec::new(),
            confident_fix: None,
        };
    }
    let req_path = Path::new(&clean_raw);
    let req_name = req_path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let req_stem = req_path
        .file_stem()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if req_name.is_empty() {
        return ResourceMatchResult {
            suggestions: Vec::new(),
            confident_fix: None,
        };
    }

    let req_low = clean_raw.to_ascii_lowercase();
    let req_parent = parent_dir_lower(&req_low);
    let req_is_ui = is_ui_asset_dir(&req_low);
    let (req_role, req_base) = classify_texture_channel_role(&req_stem);
    let prefer_backslash = raw_ref.contains('\\');

    // (score, same_dir_desc, is_exact_stem, formatted_path)
    let mut scored: Vec<(usize, bool, usize, String)> = Vec::new();
    let mut exact_stem_non_ui_count = 0usize;

    for cand in candidate_files {
        let cand_ext = cand
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        match kind {
            ResourceAssetKind::Texture if !is_image_ext(&cand_ext) => continue,
            ResourceAssetKind::Buffer if !is_buffer_ext(&cand_ext) => continue,
            _ => {}
        }

        let Ok(rel_os) = cand.strip_prefix(ini_dir) else {
            continue;
        };
        let rel_fwd = rel_os.to_string_lossy().replace('\\', "/");
        if rel_fwd.is_empty() {
            continue;
        }
        let cand_low = rel_fwd.to_ascii_lowercase();
        if !req_is_ui && is_ui_asset_dir(&cand_low) {
            continue;
        }

        let cand_stem = cand
            .file_stem()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if kind == ResourceAssetKind::Texture {
            let (cand_role, _) = classify_texture_channel_role(&cand_stem);
            if cand_role != req_role {
                continue;
            }
        }

        let cand_parent = parent_dir_lower(&cand_low);
        let same_dir = cand_parent == req_parent;
        let (_, cand_base) = classify_texture_channel_role(&cand_stem);

        let exact_stem = !req_stem.is_empty() && cand_stem == req_stem;
        if exact_stem {
            exact_stem_non_ui_count += 1;
        }

        let score = if exact_stem {
            Some(if same_dir { 0 } else { 4 })
        } else if same_dir && !req_base.is_empty() && req_base.len() >= 4 && cand_base.len() >= 4 {
            let max_len = req_base.len().max(cand_base.len());
            let dist = bounded_levenshtein(&req_base, &cand_base);
            if dist <= 2 && dist * 4 <= max_len {
                Some(10 + dist * 3)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(s) = score {
            let formatted = if prefer_backslash {
                rel_fwd.replace('/', "\\")
            } else {
                rel_fwd
            };
            scored.push((s, exact_stem, formatted.len(), formatted));
        }
    }

    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)).then_with(|| a.3.cmp(&b.3)));
    scored.dedup_by(|a, b| a.3.eq_ignore_ascii_case(&b.3));

    let confident_fix = scored.first().and_then(|(score, exact_stem, _, path)| {
        let high_conf = *score == 0 || (*exact_stem && exact_stem_non_ui_count == 1) || (*score <= 13);
        high_conf.then(|| path.clone())
    });

    let suggestions = scored.into_iter().take(3).map(|(_, _, _, rel)| rel).collect();
    ResourceMatchResult {
        suggestions,
        confident_fix,
    }
}

fn find_section_line(lines: &[String], span: &SectionSpan, target_key_low: &str) -> Option<usize> {
    let start = span.body_start_line;
    let end = span.end_line.min(lines.len());
    if start > end {
        return None;
    }
    for line_no in start..=end {
        let Some(line) = lines.get(line_no - 1) else {
            continue;
        };
        if let (Some(k), Some(_), _) = parse_line_ref(line) {
            if k.trim().eq_ignore_ascii_case(target_key_low) {
                return Some(line_no);
            }
        }
    }
    None
}

fn extract_doc_namespace(cst: &IniCstDocument) -> Option<String> {
    for line in &cst.pre_lines {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("namespace") {
            let ns = v.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
            if !ns.is_empty() {
                return Some(ns);
            }
        }
    }
    None
}

fn collect_referenced_resources_for_doc(
    target_path: &Path,
    target_cst: &IniCstDocument,
    parsed_docs: &[(PathBuf, &IniCstDocument)],
) -> HashSet<String> {
    let target_key = canonical_match_key(target_path);
    let target_ns = extract_doc_namespace(target_cst);
    let ns_prefix = target_ns.as_ref().map(|ns| format!("resource\\{ns}\\"));
    let mut referenced = HashSet::new();

    for (doc_path, cst) in parsed_docs {
        let is_same_doc = canonical_match_key(doc_path) == target_key;
        let doc_ns = extract_doc_namespace(cst);

        for sec in &cst.sections {
            for line in &sec.lines {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                let key_low = k.trim().to_ascii_lowercase();
                if matches!(
                    key_low.as_str(),
                    "filename" | "data" | "type" | "format" | "stride" | "width" | "height" | "mode" | "array" | "hash"
                ) {
                    continue;
                }
                for tok in v.split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')')) {
                    let mut clean = tok.trim().trim_matches('"');
                    for pref in ["copy_desc ", "ref ", "copy "] {
                        if let Some(rest) = strip_ascii_prefix_ignore_case(clean, pref) {
                            clean = rest.trim().trim_matches('"');
                        }
                    }
                    if clean.is_empty() || clean.starts_with('$') {
                        continue;
                    }
                    let norm = clean.replace('/', "\\").to_ascii_lowercase();
                    if let Some(ref pfx) = ns_prefix {
                        if let Some(tail) = norm.strip_prefix(pfx.as_str()) {
                            referenced.insert(format!("resource{tail}"));
                            continue;
                        }
                    }
                    if (is_same_doc || (target_ns.is_none() && doc_ns.is_none())) && norm.starts_with("resource") {
                        referenced.insert(norm);
                    }
                }
            }
        }
    }

    referenced
}

fn inspect_document_resources(
    ini_path: &Path,
    rel_ini_path: &str,
    content: &str,
    cst: &IniCstDocument,
    spans: &[SectionSpan],
    candidate_files: &[PathBuf],
    referenced_resources: &HashSet<String>,
    emit_missing_diagnostics: bool,
) -> (Vec<ResourceAssetEntry>, Vec<Diagnostic>, Vec<(String, usize, String)>) {
    let (lines, _, _) = split_raw_lines(content);
    let ini_dir = ini_path.parent().unwrap_or_else(|| Path::new("."));
    let span_by_name: HashMap<&str, &SectionSpan> = spans.iter().map(|s| (s.name_lower.as_str(), s)).collect();
    let (buffer_bound, texture_bound) = collect_resource_slot_roles(cst);
    let ini_path_str = ini_path.to_string_lossy().to_string();

    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    let mut missing_suggestions = Vec::new();

    for sec in &cst.sections {
        let sec_low = sec.name.to_ascii_lowercase();
        if !sec_low.starts_with("resource") {
            continue;
        }
        let Some(span) = span_by_name.get(sec_low.as_str()).copied() else {
            continue;
        };

        let fname_raw = sec.get_value_ref("filename").map(|s| s.trim().to_string());
        let filename_line = find_section_line(&lines, span, "filename").unwrap_or(span.header_line);
        let stride = sec.get_value_ref("stride").and_then(|s| s.trim().parse::<u32>().ok());
        let declared_format = sec.get_value_ref("format").map(|s| s.trim().to_string());
        let kind = classify_resource_kind(
            sec,
            fname_raw.as_deref(),
            buffer_bound.contains(&sec_low),
            texture_bound.contains(&sec_low),
        );

        if let Some(raw) = fname_raw {
            let unquoted = raw.trim().trim_matches('"').to_string();
            if unquoted.is_empty() {
                entries.push(ResourceAssetEntry {
                    ini_path: ini_path_str.clone(),
                    rel_ini_path: rel_ini_path.to_string(),
                    section_name: sec.name.clone(),
                    kind,
                    line: filename_line,
                    filename_raw: Some(raw),
                    resolved_path: None,
                    status: ResourceAssetStatus::InvalidPath,
                    format_name: declared_format,
                    is_srgb: None,
                    width: None,
                    height: None,
                    stride,
                    file_size: None,
                    suggested_matches: Vec::new(),
                });
                continue;
            }

            let Some(full_path) = fs_utils::resolve_relative_path(ini_dir, &unquoted) else {
                entries.push(ResourceAssetEntry {
                    ini_path: ini_path_str.clone(),
                    rel_ini_path: rel_ini_path.to_string(),
                    section_name: sec.name.clone(),
                    kind,
                    line: filename_line,
                    filename_raw: Some(unquoted.clone()),
                    resolved_path: None,
                    status: ResourceAssetStatus::InvalidPath,
                    format_name: declared_format,
                    is_srgb: None,
                    width: None,
                    height: None,
                    stride,
                    file_size: None,
                    suggested_matches: Vec::new(),
                });
                if emit_missing_diagnostics {
                    diagnostics.push(Diagnostic {
                        severity: DiagnosticSeverity::Error,
                        code: "invalid_resource_path".to_string(),
                        message: format!("[{}] has invalid or unsafe resource path: {}", sec.name, unquoted),
                        path: Some(ini_path.to_path_buf()),
                        section: Some(sec.name.clone()),
                        line: Some(filename_line),
                        end_line: Some(filename_line),
                    });
                }
                continue;
            };

            if full_path.is_file() {
                let file_size = std::fs::metadata(&full_path).ok().map(|m| m.len());
                let (format_name, is_srgb, width, height) = if kind == ResourceAssetKind::Texture {
                    read_texture_metadata(&full_path)
                } else {
                    (declared_format, None, None, None)
                };
                entries.push(ResourceAssetEntry {
                    ini_path: ini_path_str.clone(),
                    rel_ini_path: rel_ini_path.to_string(),
                    section_name: sec.name.clone(),
                    kind,
                    line: filename_line,
                    filename_raw: Some(unquoted),
                    resolved_path: Some(full_path.to_string_lossy().to_string()),
                    status: ResourceAssetStatus::Ok,
                    format_name,
                    is_srgb,
                    width,
                    height,
                    stride,
                    file_size,
                    suggested_matches: Vec::new(),
                });
            } else {
                let match_res = suggest_matching_files_detailed(ini_dir, &unquoted, candidate_files, kind);
                if let Some(ref confident) = match_res.confident_fix {
                    missing_suggestions.push((sec.name.clone(), filename_line, confident.clone()));
                }
                entries.push(ResourceAssetEntry {
                    ini_path: ini_path_str.clone(),
                    rel_ini_path: rel_ini_path.to_string(),
                    section_name: sec.name.clone(),
                    kind,
                    line: filename_line,
                    filename_raw: Some(unquoted.clone()),
                    resolved_path: Some(full_path.to_string_lossy().to_string()),
                    status: ResourceAssetStatus::MissingFile,
                    format_name: declared_format,
                    is_srgb: None,
                    width: None,
                    height: None,
                    stride,
                    file_size: None,
                    suggested_matches: match_res.suggestions,
                });
                if emit_missing_diagnostics && ini_dir.is_dir() {
                    let is_used = referenced_resources.contains(&sec_low);
                    if is_used {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Warning,
                            code: "missing_resource_file".to_string(),
                            message: format!("[{}] referenced asset not found on disk: {}", sec.name, unquoted),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(sec.name.clone()),
                            line: Some(filename_line),
                            end_line: Some(filename_line),
                        });
                    } else {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Info,
                            code: "unused_missing_resource".to_string(),
                            message: format!(
                                "[{}] declares missing asset on disk (unused in package): {}",
                                sec.name, unquoted
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(sec.name.clone()),
                            line: Some(filename_line),
                            end_line: Some(filename_line),
                        });
                    }
                }
            }
        } else {
            // Runtime / inline resource definitions without `filename` never expect an external disk file.
            entries.push(ResourceAssetEntry {
                ini_path: ini_path_str.clone(),
                rel_ini_path: rel_ini_path.to_string(),
                section_name: sec.name.clone(),
                kind,
                line: span.header_line,
                filename_raw: None,
                resolved_path: None,
                status: ResourceAssetStatus::Inline,
                format_name: declared_format,
                is_srgb: None,
                width: None,
                height: None,
                stride,
                file_size: None,
                suggested_matches: Vec::new(),
            });
        }
    }

    (entries, diagnostics, missing_suggestions)
}

fn normalize_command_or_resource_rhs(raw: &str) -> Option<&str> {
    let mut s = raw.trim().trim_matches('"').trim();
    for prefix in ["copy_desc ", "reference ", "ref ", "copy "] {
        if let Some(rest) = strip_ascii_prefix_ignore_case(s, prefix) {
            s = rest.trim().trim_matches('"').trim();
            break;
        }
    }
    if s.is_empty() || s.starts_with('$') || s.contains(',') || s.contains(' ') || s.contains('(') {
        return None;
    }
    Some(s)
}

fn should_skip_namespaced_external_ref(norm_low: &str, graph: &SymbolGraph) -> bool {
    if is_external_framework_ref(norm_low) {
        return true;
    }
    if norm_low.contains('\\') && !graph.references_known_namespace(norm_low) {
        return true;
    }
    false
}

pub fn collect_dangling_ref_diagnostics(
    ini_path: &Path,
    content: &str,
    spans: &[SectionSpan],
    graph: &SymbolGraph,
) -> Vec<Diagnostic> {
    let Some(file_idx) = graph.file_index(ini_path) else {
        return Vec::new();
    };
    let (lines, _, _) = split_raw_lines(content);
    let mut diagnostics = Vec::new();
    let mut seen: HashSet<(String, usize, String)> = HashSet::new();

    for span in spans {
        let start = span.body_start_line;
        let end = span.end_line.min(lines.len());
        if start > end {
            continue;
        }
        for line_no in start..=end {
            let Some(line) = lines.get(line_no - 1) else {
                continue;
            };
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            let val_trim = v.trim();
            if val_trim.is_empty() {
                continue;
            }

            if key_low == "run" || key_low == "pre run" || key_low == "post run" {
                let Some(clean_target) = normalize_command_or_resource_rhs(val_trim) else {
                    continue;
                };
                let target_norm = clean_target.replace('/', "\\").to_ascii_lowercase();
                if is_ignored_helper_commandlist(&target_norm)
                    || should_skip_namespaced_external_ref(&target_norm, graph)
                {
                    continue;
                }
                if (target_norm.starts_with("commandlist") || target_norm.starts_with("customshader"))
                    && graph.resolve_run(file_idx, clean_target).is_none()
                    && seen.insert(("dangling_commandlist_ref".to_string(), line_no, target_norm.clone()))
                {
                    diagnostics.push(Diagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "dangling_commandlist_ref".to_string(),
                        message: format!("[{}] invokes unresolved symbol `{}`", span.name, val_trim),
                        path: Some(ini_path.to_path_buf()),
                        section: Some(span.name.clone()),
                        line: Some(line_no),
                        end_line: Some(line_no),
                    });
                }
            } else if key_low == "this"
                || key_low.starts_with("ps-t")
                || key_low.starts_with("vs-t")
                || key_low.starts_with("cs-t")
                || key_low.starts_with("cs-u")
                || key_low.starts_with("vb")
                || key_low == "ib"
            {
                let Some(clean_ref) = normalize_command_or_resource_rhs(val_trim)
                    .or_else(|| normalize_resource_ref(val_trim).map(|(_, s)| s))
                else {
                    continue;
                };
                let res_low = clean_ref.replace('/', "\\").to_ascii_lowercase();
                if res_low.starts_with('$')
                    || res_low.contains(',')
                    || res_low.contains(' ')
                    || !res_low.starts_with("resource")
                    || should_skip_namespaced_external_ref(&res_low, graph)
                {
                    continue;
                }
                if graph.resolve_resource(Some(file_idx), clean_ref).is_none()
                    && seen.insert(("dangling_resource_ref".to_string(), line_no, res_low.clone()))
                {
                    diagnostics.push(Diagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "dangling_resource_ref".to_string(),
                        message: format!("[{}] binds unresolved resource `{}`", span.name, clean_ref),
                        path: Some(ini_path.to_path_buf()),
                        section: Some(span.name.clone()),
                        line: Some(line_no),
                        end_line: Some(line_no),
                    });
                }
            }
        }
    }

    collect_commandlist_cycle_diagnostics(ini_path, spans, graph, file_idx, &mut diagnostics);
    diagnostics
}

fn find_call_cycle(
    graph: &SymbolGraph,
    start: (usize, usize),
    current: (usize, usize),
    path: &mut Vec<(usize, usize)>,
    visited: &mut HashSet<(usize, usize)>,
) -> Option<Vec<String>> {
    if path.len() > 24 {
        return None;
    }
    let node = graph.files.get(current.0)?.nodes.get(current.1)?;
    for target in &node.run_targets {
        let Some((next_f, next_s)) = graph.resolve_run(current.0, target) else {
            continue;
        };
        let next = (next_f, next_s);
        if next == start {
            let mut names: Vec<String> = path
                .iter()
                .filter_map(|&(f, s)| graph.files.get(f)?.nodes.get(s).map(|n| n.name.clone()))
                .collect();
            if let Some(start_name) = graph
                .files
                .get(start.0)
                .and_then(|f| f.nodes.get(start.1))
                .map(|n| n.name.clone())
            {
                names.push(start_name);
            }
            return Some(names);
        }
        if visited.insert(next) {
            path.push(next);
            if let Some(cycle) = find_call_cycle(graph, start, next, path, visited) {
                return Some(cycle);
            }
            path.pop();
        }
    }
    None
}

fn collect_commandlist_cycle_diagnostics(
    ini_path: &Path,
    spans: &[SectionSpan],
    graph: &SymbolGraph,
    file_idx: usize,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(file) = graph.files.get(file_idx) else {
        return;
    };
    for span in spans {
        if !span.name_lower.starts_with("commandlist") && !span.name_lower.starts_with("customshader") {
            continue;
        }
        let Some(&sec_idx) = file.node_by_lower.get(&span.name_lower) else {
            continue;
        };
        let start = (file_idx, sec_idx);
        let mut path = vec![start];
        let mut visited = HashSet::new();
        visited.insert(start);
        if let Some(cycle) = find_call_cycle(graph, start, start, &mut path, &mut visited) {
            diagnostics.push(Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "commandlist_cycle".to_string(),
                message: format!(
                    "[{}] contains a recursive `run` cycle: {}",
                    span.name,
                    cycle.join(" -> ")
                ),
                path: Some(ini_path.to_path_buf()),
                section: Some(span.name.clone()),
                line: Some(span.header_line),
                end_line: Some(span.header_line),
            });
        }
    }
}

fn strip_inline_comment(line: &str) -> &str {
    let line = line.trim_start_matches('\u{FEFF}');
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn strip_quoted_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_quotes = false;
    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            out.push(' ');
        } else if !in_quotes {
            out.push(ch);
        }
    }
    out
}

fn extract_var_name_after_dollar(s: &str) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    let mut end = 0;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'\\' {
            end += 1;
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    Some((&s[..end], end))
}

fn extract_dollar_vars(text: &str) -> Vec<String> {
    let clean = strip_quoted_strings(text);
    let mut vars = Vec::new();
    let mut i = 0;
    let bytes = clean.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if let Some((name, len)) = extract_var_name_after_dollar(&clean[i + 1..]) {
                vars.push(name.to_string());
                i += 1 + len;
                continue;
            }
        }
        i += 1;
    }
    vars
}

fn parse_global_var_declaration(line: &str) -> Option<String> {
    let code = strip_inline_comment(line).trim();
    let lhs = code.split_once('=').map_or(code, |(left, _)| left).trim();
    let tokens: Vec<&str> = lhs.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let last = *tokens.last()?;
    let after_dollar = last.strip_prefix('$')?;
    // Leading modifiers must contain `global` (tolerates modifier order or typos like `global persis $up = 0`).
    let modifiers = &tokens[..tokens.len() - 1];
    if !modifiers.iter().any(|t| t.eq_ignore_ascii_case("global")) {
        return None;
    }
    if modifiers
        .iter()
        .any(|t| t.starts_with('$') || t.eq_ignore_ascii_case("if") || t.eq_ignore_ascii_case("elif"))
    {
        return None;
    }
    let (name, len) = extract_var_name_after_dollar(after_dollar)?;
    if len != after_dollar.len() || name.contains('\\') {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// Extracts a `$var` assigned in `[Constants]` without a `global` keyword (e.g. `persist $x = 0` or `$x = 0`)
/// so that missing-`global` lines warn once in `[Constants]` instead of cascading into `undeclared_variable` errors.
fn parse_constants_fallback_var(line: &str) -> Option<String> {
    let code = strip_inline_comment(line).trim();
    let (lhs, _) = code.split_once('=')?;
    let tokens: Vec<&str> = lhs.trim().split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 2 {
        return None;
    }
    let last = *tokens.last()?;
    let after_dollar = last.strip_prefix('$')?;
    if tokens.len() == 2 && tokens[0].eq_ignore_ascii_case("local") {
        return None;
    }
    if tokens.len() == 2 && (tokens[0].eq_ignore_ascii_case("if") || tokens[0].eq_ignore_ascii_case("elif")) {
        return None;
    }
    let (name, len) = extract_var_name_after_dollar(after_dollar)?;
    if len != after_dollar.len() || name.contains('\\') {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

fn parse_local_var_declaration(line: &str) -> Option<String> {
    let code = strip_inline_comment(line).trim();
    let rest = strip_ascii_prefix_ignore_case(code, "local")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let after_dollar = rest.trim_start().strip_prefix('$')?;
    let (name, _) = extract_var_name_after_dollar(after_dollar)?;
    if name.contains('\\') {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NamespaceScope {
    /// Files that explicitly declare `namespace = ...` share that namespace scope.
    Explicit(String),
    /// Files without an explicit `namespace` have an implicit file-local namespace in 3DMigoto/WWMI.
    FileLocal(PathBuf),
}

#[derive(Debug, Default)]
pub struct NamespaceBucket {
    pub global_vars: HashSet<String>,
    pub constants_fallback_vars: HashSet<String>,
    pub global_var_defs: HashMap<String, Vec<(PathBuf, usize)>>,
    pub sections: HashMap<String, Vec<(PathBuf, usize, String)>>,
}

#[derive(Debug, Default)]
pub struct PackageSemanticIndex {
    pub buckets: HashMap<NamespaceScope, NamespaceBucket>,
    pub known_namespaces: HashSet<String>,
    pub doc_scopes: HashMap<PathBuf, NamespaceScope>,
}

fn is_external_framework_namespace(ns_low: &str) -> bool {
    ns_low.split('\\').filter(|s| !s.is_empty()).any(|seg| {
        seg.starts_with("wwmi")
            || seg.starts_with("rabbitfx")
            || matches!(
                seg,
                "texfx" | "orfix" | "gimi" | "srmi" | "zzmi" | "efmi" | "shaderfixes" | "global" | "shared"
            )
    })
}

/// 3DMigoto / XXMI built-in read-only runtime variables that do not require `[Constants]` declarations.
fn is_builtin_runtime_var(var_low: &str) -> bool {
    matches!(
        var_low,
        "window_width"
            | "window_height"
            | "rt_width"
            | "rt_height"
            | "res_width"
            | "res_height"
            | "sc_width"
            | "sc_height"
            | "bb_width"
            | "bb_height"
            | "cursor_x"
            | "cursor_y"
            | "cursor_window_x"
            | "cursor_window_y"
            | "cursor_screen_x"
            | "cursor_screen_y"
            | "cursor_showing"
            | "time"
            | "hunting"
            | "frame_analysis"
            | "stereo_available"
            | "stereo_active"
            | "separation"
            | "convergence"
            | "raw_separation"
            | "raw_convergence"
            | "eye"
            | "effective_dpi"
            | "costume_mods"
            | "active"
            | "ps"
            | "vs"
            | "gs"
            | "hs"
            | "ds"
            | "cs"
            | "ib"
            | "vb0"
            | "vb1"
            | "vb2"
            | "vb3"
            | "o0"
            | "o1"
            | "o2"
            | "o3"
            | "od"
            | "this"
    )
}

/// `[ShaderRegex*.pattern*]`, `.replace*`, and `.insertdeclarations` hold raw HLSL/ASM/regex bodies, not `key = value`.
fn is_shader_regex_raw_subsection(section_name: &str) -> bool {
    let low = section_name.trim().to_ascii_lowercase();
    low.starts_with("shaderregex")
        && (low.ends_with(".pattern")
            || low.contains(".pattern.")
            || low.ends_with(".replace")
            || low.ends_with(".insertdeclarations"))
}

fn extract_raw_key_binding_rhs(raw_line: &str) -> Option<String> {
    let trimmed = raw_line.trim_start();
    if trimmed.starts_with(';') {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    if !lhs.trim().eq_ignore_ascii_case("key") {
        return None;
    }
    let rhs_trim = rhs.trim();
    if rhs_trim.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut seen_non_modifier = false;
    for tok in rhs_trim.split_whitespace() {
        if tok.starts_with(';') {
            if !seen_non_modifier && tok == ";" {
                tokens.push(tok);
                seen_non_modifier = true;
                continue;
            }
            break;
        }
        let low = tok.to_ascii_lowercase();
        let is_mod = matches!(
            low.as_str(),
            "ctrl"
                | "alt"
                | "shift"
                | "no_ctrl"
                | "no_alt"
                | "no_shift"
                | "no_modifiers"
                | "no_windows"
                | "vk_control"
                | "vk_shift"
                | "vk_menu"
        );
        if !is_mod {
            seen_non_modifier = true;
        }
        tokens.push(tok);
    }
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" "))
    }
}

/// 3DMigoto / XXMI singleton & global hook sections that are merged automatically
/// when they appear multiple times in the same file or namespace.
fn is_mergeable_singleton_section(name_low: &str) -> bool {
    matches!(
        name_low,
        "constants"
            | "present"
            | "include"
            | "clearrendertargetview"
            | "cleardepthstencilview"
            | "clearunorderedaccessviewuint"
            | "clearunorderedaccessviewfloat"
            | "rendering"
            | "loader"
            | "logging"
            | "hunting"
            | "system"
            | "device"
            | "stereo"
            | "profile"
            | "convergence"
            | "settings"
    )
}

fn is_known_section_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if is_mergeable_singleton_section(&low) {
        return true;
    }
    matches!(
        low.as_str(),
        s if s.starts_with("textureoverride")
            || s.starts_with("shaderoverride")
            || s.starts_with("shaderregex")
            || s.starts_with("customshader")
            || s.starts_with("commandlist")
            || s.starts_with("builtincommandlist")
            || s.starts_with("builtincustomshader")
            || s.starts_with("resource")
            || s.starts_with("filter")
            || s.starts_with("key")
            || s.starts_with("preset")
            || s.starts_with("pool")
            || s.starts_with("include")
    )
}

pub fn build_package_semantic_index(
    parsed_docs: &[(PathBuf, &str, &IniCstDocument, &[SectionSpan])],
) -> PackageSemanticIndex {
    let mut index = PackageSemanticIndex::default();

    for (path, content, cst, spans) in parsed_docs {
        let doc_key = canonical_match_key(path);
        let scope = match extract_doc_namespace(cst) {
            Some(ns) => {
                index.known_namespaces.insert(ns.clone());
                NamespaceScope::Explicit(ns)
            }
            None => NamespaceScope::FileLocal(doc_key.clone()),
        };
        index.doc_scopes.insert(doc_key, scope.clone());

        let (lines, _, _) = split_raw_lines(content);

        for span in *spans {
            {
                let bucket = index.buckets.entry(scope.clone()).or_default();
                bucket.sections.entry(span.name_lower.clone()).or_default().push((
                    path.clone(),
                    span.header_line,
                    span.name.clone(),
                ));
            }

            let start = span.body_start_line;
            let end = span.end_line.min(lines.len());
            if start > end {
                continue;
            }

            if span.name.eq_ignore_ascii_case("constants") {
                let bucket = index.buckets.entry(scope.clone()).or_default();
                for line_no in start..=end {
                    if let Some(raw_line) = lines.get(line_no - 1) {
                        if let Some(var_name) = parse_global_var_declaration(raw_line) {
                            bucket.global_vars.insert(var_name.clone());
                            bucket
                                .global_var_defs
                                .entry(var_name)
                                .or_default()
                                .push((path.clone(), line_no));
                        } else if let Some(var_name) = parse_constants_fallback_var(raw_line) {
                            bucket.constants_fallback_vars.insert(var_name);
                        }
                    }
                }
            }
        }
    }

    index
}

fn classify_control_flow_keyword(code: &str) -> Option<&'static str> {
    let low = code.to_ascii_lowercase();
    let is_cond_delim = |b: &u8| b.is_ascii_whitespace() || *b == b'(';
    if low == "endif" || (low.starts_with("endif") && low.as_bytes().get(5).is_some_and(|b| b.is_ascii_whitespace())) {
        return Some("endif");
    }
    if low == "else" {
        return Some("else");
    }
    if low.starts_with("else") && low.as_bytes().get(4).is_some_and(|b| b.is_ascii_whitespace()) {
        let rest = low[4..].trim_start();
        if rest.starts_with("if") && rest.as_bytes().get(2).is_none_or(is_cond_delim) {
            return Some("else if");
        }
        return Some("else");
    }
    if low.starts_with("elif") && low.as_bytes().get(4).is_some_and(is_cond_delim) {
        return Some("elif");
    }
    if low.starts_with("if") && low.as_bytes().get(2).is_some_and(is_cond_delim) {
        return Some("if");
    }
    None
}

fn condition_has_single_assignment(code: &str, keyword: &str) -> bool {
    let rest = if keyword == "else if" {
        let after_else = strip_ascii_prefix_ignore_case(code, "else").unwrap_or("").trim_start();
        strip_ascii_prefix_ignore_case(after_else, "if").unwrap_or("")
    } else {
        strip_ascii_prefix_ignore_case(code, keyword).unwrap_or("")
    };
    let clean = strip_quoted_strings(rest);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            let is_comparison = prev == b'=' || prev == b'!' || prev == b'<' || prev == b'>' || next == b'=';
            if !is_comparison {
                return true;
            }
            if next == b'=' {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn is_bare_constants_missing_global(
    code: &str,
    current_bucket: Option<&NamespaceBucket>,
    local_vars: &HashSet<String>,
) -> bool {
    if !code.contains('=') {
        return false;
    }
    if let Some(after_persist) = strip_ascii_prefix_ignore_case(code, "persist") {
        if after_persist.starts_with(char::is_whitespace) && after_persist.trim_start().starts_with('$') {
            return true;
        }
    }
    if let Some(after_dollar) = code.strip_prefix('$') {
        if let Some((var_name, _)) = extract_var_name_after_dollar(after_dollar) {
            // Cross-namespace assignments (e.g. `$\ns\var = 1`) are never declarations.
            if var_name.contains('\\') {
                return false;
            }
            let var_low = var_name.to_ascii_lowercase();
            // `[Constants]` is also a command list that runs on init: assigning to an
            // already-declared global or local variable (e.g. inside an `if` block) is valid.
            let already_declared =
                current_bucket.is_some_and(|b| b.global_vars.contains(&var_low)) || local_vars.contains(&var_low);
            return !already_declared;
        }
    }
    false
}

fn format_other_location(current_path: &Path, other_path: &Path, other_line: usize) -> String {
    if canonical_match_key(current_path) == canonical_match_key(other_path) {
        format!("line {other_line}")
    } else {
        let fname = other_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| other_path.to_string_lossy().to_string());
        format!("{fname}:{other_line}")
    }
}

pub fn collect_syntax_and_semantic_diagnostics(
    ini_path: &Path,
    content: &str,
    spans: &[SectionSpan],
    index: &PackageSemanticIndex,
) -> Vec<Diagnostic> {
    let (lines, _, _) = split_raw_lines(content);
    let mut diagnostics = Vec::new();
    let mut seen_section = false;
    let doc_key = canonical_match_key(ini_path);
    let doc_scope = index
        .doc_scopes
        .get(&doc_key)
        .cloned()
        .unwrap_or_else(|| NamespaceScope::FileLocal(doc_key.clone()));
    let current_bucket = index.buckets.get(&doc_scope);

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let code = strip_inline_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') {
            seen_section = true;
            match code.rfind(']') {
                None => diagnostics.push(Diagnostic {
                    severity: DiagnosticSeverity::Error,
                    code: "malformed_section_header".to_string(),
                    message: format!("Malformed section header missing closing ']': `{code}`"),
                    path: Some(ini_path.to_path_buf()),
                    section: None,
                    line: Some(line_no),
                    end_line: Some(line_no),
                }),
                Some(last_close) => {
                    let trailing = code[last_close + 1..].trim();
                    if !trailing.is_empty() {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Error,
                            code: "malformed_section_header".to_string(),
                            message: format!(
                                "Malformed section header has unexpected trailing text `{trailing}`: `{code}`"
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: None,
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    } else if code[1..last_close].contains(']') {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Info,
                            code: "section_name_contains_bracket".to_string(),
                            message: format!(
                                "Section header contains extra ']' inside its name (valid in 3DMigoto, parsed up to the last ']'): `{code}`"
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(code[1..last_close].trim().to_string()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    }
                }
            }
        } else if !seen_section && !code.contains('=') {
            diagnostics.push(Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "uncommented_preamble_line".to_string(),
                message: format!("Uncommented text outside any section (missing leading ';'): `{code}`"),
                path: Some(ini_path.to_path_buf()),
                section: None,
                line: Some(line_no),
                end_line: Some(line_no),
            });
        }
    }

    for span in spans {
        if !is_known_section_name(&span.name) {
            diagnostics.push(Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "unknown_section_prefix".to_string(),
                message: format!("Unrecognized 3DMigoto section header `[{}]`", span.name),
                path: Some(ini_path.to_path_buf()),
                section: Some(span.name.clone()),
                line: Some(span.header_line),
                end_line: Some(span.header_line),
            });
        }

        // 3DMigoto merges singleton/global hook sections (`[Constants]`, `[Present]`, `[Include]`,
        // `[Clear*View]`, etc.) within a file or across a namespace, so repeated headers are valid.
        if !is_mergeable_singleton_section(&span.name_lower) {
            if let Some(bucket) = current_bucket {
                if let Some(defs) = bucket.sections.get(&span.name_lower) {
                    if defs.len() > 1 {
                        if let Some((other_path, other_line, _)) = defs
                            .iter()
                            .find(|(p, l, _)| canonical_match_key(p) != doc_key || *l != span.header_line)
                        {
                            let other_loc = format_other_location(ini_path, other_path, *other_line);
                            diagnostics.push(Diagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: "duplicate_section".to_string(),
                                message: format!("Duplicate section `[{}]` (also defined at {other_loc})", span.name),
                                path: Some(ini_path.to_path_buf()),
                                section: Some(span.name.clone()),
                                line: Some(span.header_line),
                                end_line: Some(span.header_line),
                            });
                        }
                    }
                }
            }
        }

        let start = span.body_start_line;
        let end = span.end_line.min(lines.len());
        if start > end {
            continue;
        }
        let sec_low = span.name.to_ascii_lowercase();
        if is_shader_regex_raw_subsection(&span.name) {
            continue;
        }
        let sec_is_constants = sec_low == "constants";
        let sec_is_key = sec_low.starts_with("key");
        let mut key_has_binding = false;
        let mut has_any_code_line = false;

        let mut local_vars: HashSet<String> = HashSet::new();
        for line_no in start..=end {
            if let Some(raw_line) = lines.get(line_no - 1) {
                if let Some(v) = parse_local_var_declaration(raw_line) {
                    local_vars.insert(v);
                }
            }
        }

        let mut if_depth = 0usize;
        for line_no in start..=end {
            let Some(raw_line) = lines.get(line_no - 1) else {
                continue;
            };
            let code = strip_inline_comment(raw_line).trim();
            if code.is_empty() {
                continue;
            }
            has_any_code_line = true;

            let cf = classify_control_flow_keyword(code);
            match cf {
                Some("if") => {
                    if_depth += 1;
                    if condition_has_single_assignment(code, "if") {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Warning,
                            code: "assignment_in_condition".to_string(),
                            message: format!(
                                "[{}] condition uses single '=' (did you mean '==' or '==='?): `{code}`",
                                span.name
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    }
                }
                Some("endif") => {
                    if if_depth == 0 {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Error,
                            code: "unmatched_control_flow".to_string(),
                            message: format!("[{}] has unmatched `endif` with no open `if` block", span.name),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    } else {
                        if_depth -= 1;
                    }
                }
                Some(kw @ ("else" | "else if" | "elif")) => {
                    if if_depth == 0 {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Error,
                            code: "unmatched_control_flow".to_string(),
                            message: format!("[{}] has unmatched `{kw}` with no open `if` block", span.name),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    } else if (kw == "else if" || kw == "elif") && condition_has_single_assignment(code, kw) {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Warning,
                            code: "assignment_in_condition".to_string(),
                            message: format!(
                                "[{}] condition uses single '=' (did you mean '==' or '==='?): `{code}`",
                                span.name
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    }
                }
                None => {
                    let is_bare_decl =
                        parse_global_var_declaration(code).is_some() || parse_local_var_declaration(code).is_some();
                    if !code.contains('=') && !is_bare_decl {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Error,
                            code: "invalid_section_line".to_string(),
                            message: format!("[{}] has invalid line missing '=': `{code}`", span.name),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    }
                }
                _ => {}
            }

            if sec_is_constants {
                if is_bare_constants_missing_global(code, current_bucket, &local_vars) {
                    diagnostics.push(Diagnostic {
                        severity: DiagnosticSeverity::Warning,
                        code: "constants_missing_global".to_string(),
                        message: format!(
                            "[{}] variable declaration is missing leading `global`: `{code}`",
                            span.name
                        ),
                        path: Some(ini_path.to_path_buf()),
                        section: Some(span.name.clone()),
                        line: Some(line_no),
                        end_line: Some(line_no),
                    });
                } else if let Some(var_name) = parse_global_var_declaration(raw_line) {
                    if let Some(bucket) = current_bucket {
                        if let Some(defs) = bucket.global_var_defs.get(&var_name) {
                            if defs.len() > 1 {
                                if let Some((other_path, other_line)) = defs
                                    .iter()
                                    .find(|(p, l)| canonical_match_key(p) != doc_key || *l != line_no)
                                {
                                    let other_loc = format_other_location(ini_path, other_path, *other_line);
                                    diagnostics.push(Diagnostic {
                                        severity: DiagnosticSeverity::Warning,
                                        code: "duplicate_global_var".to_string(),
                                        message: format!(
                                            "[{}] duplicate global variable `${var_name}` (also declared at {other_loc})",
                                            span.name
                                        ),
                                        path: Some(ini_path.to_path_buf()),
                                        section: Some(span.name.clone()),
                                        line: Some(line_no),
                                        end_line: Some(line_no),
                                    });
                                }
                            }
                        }
                    }
                }
            } else {
                // In 3DMigoto, `;` itself is a valid key name (e.g. `key = ;` or `key = ctrl ;`),
                // so inspect the raw RHS before `;` comment stripping.
                if sec_is_key && extract_raw_key_binding_rhs(raw_line).is_some() {
                    key_has_binding = true;
                }
                if let (Some(k), Some(v), _) = parse_line_ref(raw_line) {
                    let key_low = k.trim().to_ascii_lowercase();
                    let val_trim = v.trim().trim_matches('"');
                    if sec_is_key && key_low == "type" && !val_trim.is_empty() {
                        let type_low = val_trim.to_ascii_lowercase();
                        if !matches!(type_low.as_str(), "hold" | "toggle" | "cycle" | "trigger" | "activate") {
                            diagnostics.push(Diagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: "key_section_invalid".to_string(),
                                message: format!(
                                    "[{}] has invalid key `type = {val_trim}` (expected hold, toggle, cycle, trigger, or activate)",
                                    span.name
                                ),
                                path: Some(ini_path.to_path_buf()),
                                section: Some(span.name.clone()),
                                line: Some(line_no),
                                end_line: Some(line_no),
                            });
                        }
                    }
                    if key_low == "hash" && !val_trim.is_empty() {
                        let is_valid_hex = (val_trim.len() == 8 || val_trim.len() == 16)
                            && val_trim.bytes().all(|b| b.is_ascii_hexdigit());
                        if !is_valid_hex {
                            diagnostics.push(Diagnostic {
                                severity: DiagnosticSeverity::Warning,
                                code: "invalid_hash_format".to_string(),
                                message: format!(
                                    "[{}] has invalid `hash` format `{val_trim}` (expected 8 or 16 hex digits)",
                                    span.name
                                ),
                                path: Some(ini_path.to_path_buf()),
                                section: Some(span.name.clone()),
                                line: Some(line_no),
                                end_line: Some(line_no),
                            });
                        }
                    }
                }
            }

            if !sec_is_constants {
                let key_lhs_var = if sec_is_key && code.contains('=') {
                    code.strip_prefix('$')
                        .and_then(extract_var_name_after_dollar)
                        .map(|(n, _)| n.to_ascii_lowercase())
                } else {
                    None
                };
                let mut seen_on_line = HashSet::new();
                for var_name in extract_dollar_vars(code) {
                    if let Some((ns_part, short_var)) = var_name.rsplit_once('\\') {
                        let ns_low = ns_part.trim_start_matches('\\').replace('/', "\\").to_ascii_lowercase();
                        if ns_low.is_empty()
                            || is_external_framework_namespace(&ns_low)
                            || !index.known_namespaces.contains(&ns_low)
                        {
                            continue;
                        }
                        let short_low = short_var.to_ascii_lowercase();
                        let declared = index
                            .buckets
                            .get(&NamespaceScope::Explicit(ns_low.clone()))
                            .is_some_and(|b| b.global_vars.contains(&short_low));
                        if !declared && seen_on_line.insert(var_name.to_ascii_lowercase()) {
                            diagnostics.push(Diagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: "undeclared_variable".to_string(),
                                message: format!(
                                    "[{}] references undeclared namespaced variable `${var_name}` (not found in namespace `{ns_low}` [Constants])",
                                    span.name
                                ),
                                path: Some(ini_path.to_path_buf()),
                                section: Some(span.name.clone()),
                                line: Some(line_no),
                                end_line: Some(line_no),
                            });
                        }
                        continue;
                    }
                    let var_low = var_name.to_ascii_lowercase();
                    if is_builtin_runtime_var(&var_low) {
                        continue;
                    }
                    // In `[Key*]` sections, `$var = ...` is commonly used directly as a keybind target.
                    if key_lhs_var.as_deref() == Some(var_low.as_str()) {
                        continue;
                    }
                    let in_global = current_bucket.is_some_and(|b| {
                        b.global_vars.contains(&var_low) || b.constants_fallback_vars.contains(&var_low)
                    });
                    if !in_global && !local_vars.contains(&var_low) && seen_on_line.insert(var_low) {
                        diagnostics.push(Diagnostic {
                            severity: DiagnosticSeverity::Error,
                            code: "undeclared_variable".to_string(),
                            message: format!(
                                "[{}] references undeclared variable `${var_name}` (not found in [Constants] or local scope)",
                                span.name
                            ),
                            path: Some(ini_path.to_path_buf()),
                            section: Some(span.name.clone()),
                            line: Some(line_no),
                            end_line: Some(line_no),
                        });
                    }
                }
            }
        }

        if sec_is_key && has_any_code_line && !key_has_binding {
            diagnostics.push(Diagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "key_section_invalid".to_string(),
                message: format!("[{}] is missing a `key = ...` binding", span.name),
                path: Some(ini_path.to_path_buf()),
                section: Some(span.name.clone()),
                line: Some(span.header_line),
                end_line: Some(span.header_line),
            });
        }
    }

    diagnostics
}

fn collect_all_package_symbols(
    root_dir: &Path,
    parsed_docs: &[(PathBuf, &str, Vec<SectionSpan>)],
) -> Vec<CrossFileSymbolTarget> {
    let mut symbols = Vec::new();
    for (path, _, spans) in parsed_docs {
        let file_path = path.to_string_lossy().to_string();
        let rel_path = format_rel_path(root_dir, path);
        for span in spans {
            symbols.push(CrossFileSymbolTarget {
                file_path: file_path.clone(),
                rel_path: rel_path.clone(),
                section_name: span.name.clone(),
                line: span.header_line,
                category: span.category,
            });
        }
    }
    symbols.sort_by(|a, b| a.rel_path.cmp(&b.rel_path).then_with(|| a.line.cmp(&b.line)));
    symbols
}

/// Inspects a package already loaded into memory and returns a full workbench snapshot.
pub fn inspect_package(root_dir: &Path, display_name: &str, docs: &[PackageTextDocument]) -> PackageEditorSnapshot {
    let parsed: Vec<(PathBuf, &str, IniCstDocument, Vec<SectionSpan>)> = docs
        .iter()
        .map(|d| {
            let cst = IniCstDocument::parse(&d.content);
            let spans = compute_section_spans(&d.content);
            (d.path.clone(), d.content.as_str(), cst, spans)
        })
        .collect();

    let graph_refs: Vec<(PathBuf, &IniCstDocument)> =
        parsed.iter().map(|(path, _, cst, _)| (path.clone(), cst)).collect();
    let graph = SymbolGraph::from_doc_refs(&graph_refs);
    let semantic_docs: Vec<(PathBuf, &str, &IniCstDocument, &[SectionSpan])> = parsed
        .iter()
        .map(|(path, raw, cst, spans)| (path.clone(), *raw, cst, spans.as_slice()))
        .collect();
    let semantic_index = build_package_semantic_index(&semantic_docs);

    let span_refs: Vec<(PathBuf, &str, Vec<SectionSpan>)> = parsed
        .iter()
        .map(|(path, raw, _, spans)| (path.clone(), *raw, spans.clone()))
        .collect();
    let symbols = collect_all_package_symbols(root_dir, &span_refs);
    let candidate_files = collect_candidate_asset_files(root_dir);

    let mut ini_files = Vec::with_capacity(parsed.len());
    let mut keybinds = Vec::new();
    let mut persist_vars = Vec::new();
    let mut resources = Vec::new();
    let mut diagnostics = Vec::new();
    let mut quick_fixes = Vec::new();

    for (path, content, cst, spans) in &parsed {
        let path_str = path.to_string_lossy().to_string();
        let rel_path = format_rel_path(root_dir, path);
        let (raw_lines, _, _) = split_raw_lines(content);

        let inv_report = InvariantVerifier::verify_with_graph(cst, Some(&graph), graph.file_index(path));
        let mut file_diags = diagnostics_from_invariant_report_with_content(path, &inv_report, Some(content));

        let referenced_resources = collect_referenced_resources_for_doc(path, cst, &graph_refs);
        let (file_resources, res_diags, missing_suggestions) = inspect_document_resources(
            path,
            &rel_path,
            content,
            cst,
            spans,
            &candidate_files,
            &referenced_resources,
            true,
        );
        file_diags.extend(res_diags);
        file_diags.extend(collect_dangling_ref_diagnostics(path, content, spans, &graph));
        file_diags.extend(collect_syntax_and_semantic_diagnostics(
            path,
            content,
            spans,
            &semantic_index,
        ));

        let file_fixes = collect_quick_fixes(&path_str, content, spans, &file_diags, &missing_suggestions);

        let error_count = file_diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count();
        let warning_count = file_diags
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .count();

        let (mut doc_keys, mut doc_vars) = extract_keybinds_and_vars(&path_str, &rel_path, content, spans);
        keybinds.append(&mut doc_keys);
        persist_vars.append(&mut doc_vars);
        resources.extend(file_resources);
        diagnostics.extend(file_diags);
        quick_fixes.extend(file_fixes);

        ini_files.push(IniFileDescriptor {
            path: path_str,
            rel_path,
            line_count: raw_lines.len(),
            revision_hash: compute_sha256_hex(content),
            symbol_count: spans.len(),
            error_count,
            warning_count,
            outline: outline_from_spans(spans),
        });
    }

    PackageEditorSnapshot {
        root_dir: root_dir.to_string_lossy().to_string(),
        display_name: display_name.to_string(),
        ini_files,
        keybinds,
        persist_vars,
        resources,
        diagnostics,
        symbols,
        quick_fixes,
    }
}

/// Loads all `.ini` files belonging to `pkg` from disk and inspects the package.
pub fn inspect_package_from_disk(
    pkg: &ModPackage,
    scan_root: Option<&Path>,
) -> Result<PackageEditorSnapshot, std::io::Error> {
    let mut docs = Vec::with_capacity(pkg.ini_files.len());
    for path in &pkg.ini_files {
        let content = std::fs::read_to_string(path)?;
        docs.push(PackageTextDocument {
            path: path.clone(),
            content,
        });
    }
    let display_name = scan_root
        .map(|sr| format_rel_path(sr, &pkg.root_dir))
        .unwrap_or_else(|| {
            pkg.root_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| pkg.root_dir.to_string_lossy().to_string())
        });
    Ok(inspect_package(&pkg.root_dir, &display_name, &docs))
}

/// Validates an unsaved editor buffer against the rest of its owning package without mutating disk.
pub fn validate_draft_buffer(
    package_root: &Path,
    package_docs: &[PackageTextDocument],
    target_path: &Path,
    draft_content: &str,
) -> EditorValidationResult {
    let target_key = canonical_match_key(target_path);
    let mut parsed: Vec<(PathBuf, &str, IniCstDocument, Vec<SectionSpan>, bool)> = Vec::new();
    let mut found_target = false;

    for doc in package_docs {
        let is_target = canonical_match_key(&doc.path) == target_key;
        let text = if is_target {
            found_target = true;
            draft_content
        } else {
            doc.content.as_str()
        };
        let cst = IniCstDocument::parse(text);
        let spans = compute_section_spans(text);
        parsed.push((doc.path.clone(), text, cst, spans, is_target));
    }

    if !found_target {
        let cst = IniCstDocument::parse(draft_content);
        let spans = compute_section_spans(draft_content);
        parsed.push((target_path.to_path_buf(), draft_content, cst, spans, true));
    }

    let graph_refs: Vec<(PathBuf, &IniCstDocument)> =
        parsed.iter().map(|(path, _, cst, _, _)| (path.clone(), cst)).collect();
    let graph = SymbolGraph::from_doc_refs(&graph_refs);
    let semantic_docs: Vec<(PathBuf, &str, &IniCstDocument, &[SectionSpan])> = parsed
        .iter()
        .map(|(path, raw, cst, spans, _)| (path.clone(), *raw, cst, spans.as_slice()))
        .collect();
    let semantic_index = build_package_semantic_index(&semantic_docs);

    let span_refs: Vec<(PathBuf, &str, Vec<SectionSpan>)> = parsed
        .iter()
        .map(|(path, raw, _, spans, _)| (path.clone(), *raw, spans.clone()))
        .collect();
    let symbols = collect_all_package_symbols(package_root, &span_refs);

    let Some((path, raw, cst, spans, _)) = parsed.iter().find(|(_, _, _, _, is_t)| *is_t) else {
        return EditorValidationResult {
            diagnostics: Vec::new(),
            outline: Vec::new(),
            quick_fixes: Vec::new(),
            symbols,
        };
    };

    let inv_report = InvariantVerifier::verify_with_graph(cst, Some(&graph), graph.file_index(path));
    let mut diagnostics = diagnostics_from_invariant_report_with_content(path, &inv_report, Some(raw));

    let rel_path = format_rel_path(package_root, path);
    let candidate_files = collect_candidate_asset_files(package_root);
    let referenced_resources = collect_referenced_resources_for_doc(path, cst, &graph_refs);
    let (_, res_diags, missing_suggestions) = inspect_document_resources(
        path,
        &rel_path,
        raw,
        cst,
        spans,
        &candidate_files,
        &referenced_resources,
        true,
    );
    diagnostics.extend(res_diags);
    diagnostics.extend(collect_dangling_ref_diagnostics(path, raw, spans, &graph));
    diagnostics.extend(collect_syntax_and_semantic_diagnostics(
        path,
        raw,
        spans,
        &semantic_index,
    ));

    let path_str = path.to_string_lossy().to_string();
    let quick_fixes = collect_quick_fixes(&path_str, raw, spans, &diagnostics, &missing_suggestions);

    EditorValidationResult {
        diagnostics,
        outline: outline_from_spans(spans),
        quick_fixes,
        symbols,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("wuwa_editor_insp_{label}_{}_{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_suggest_matching_files_prefers_exact_stem_extension_fallback() {
        let temp = TempTestDir::new("suggest");
        let ini_dir = temp.path();
        std::fs::create_dir_all(ini_dir.join("Textures")).unwrap();
        let dds = ini_dir.join("Textures/JSP.dds");
        let other = ini_dir.join("Textures/Body.dds");
        std::fs::write(&dds, b"DDS ").unwrap();
        std::fs::write(&other, b"DDS ").unwrap();

        let candidates = collect_candidate_asset_files(ini_dir);
        let matches = suggest_matching_files(ini_dir, "Textures/JSP.jpg", &candidates);
        assert_eq!(matches.first().map(String::as_str), Some("Textures/JSP.dds"));
    }

    #[test]
    fn test_validate_draft_buffer_catches_cross_file_dangling_and_invariant_with_lines() {
        let temp = TempTestDir::new("validate");
        let mod_path = temp.path().join("mod.ini");
        let helper_path = temp.path().join("helper.ini");

        let helper = "[CommandListHelper]\nlocal $x = 1\n";
        let draft = "[TextureOverrideBody]\nhash = deadbeef\nrun = CommandListHelper\nrun = CommandListMissing\nif $active == 1\n    ps-t0 = ResourceMissingTex\n";
        std::fs::write(&helper_path, helper).unwrap();
        std::fs::write(&mod_path, draft).unwrap();

        let docs = vec![
            PackageTextDocument {
                path: mod_path.clone(),
                content: draft.to_string(),
            },
            PackageTextDocument {
                path: helper_path,
                content: helper.to_string(),
            },
        ];

        let result = validate_draft_buffer(temp.path(), &docs, &mod_path, draft);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "dangling_commandlist_ref" && d.line == Some(4)),
            "Expected dangling commandlist ref on line 4, got {:?}",
            result.diagnostics
        );
        assert!(
            result.diagnostics.iter().any(|d| d.code == "unbalanced_control_flow"),
            "Expected unbalanced control flow diagnostic"
        );
        assert!(
            result.quick_fixes.iter().any(|qf| qf.code == "unbalanced_control_flow"),
            "Expected auto QuickFix for unclosed if"
        );
        assert!(
            result
                .symbols
                .iter()
                .any(|s| s.section_name == "CommandListHelper" && s.rel_path == "helper.ini")
        );
    }

    #[test]
    fn test_phase1_3dmigoto_rules_and_severities() {
        let temp = TempTestDir::new("phase1");
        let mod_path = temp.path().join("mod.ini");
        let content = "\
[Constants]
$missing_global = 0
global $flag = 1
global $flag = 2

[CustomShaderTransparencyCloth1]yf]
blend = ADD SRC_ALPHA INV_SRC_ALPHA

[UnknownSectionFoo]
bar = 1

[TextureOverrideBody]
hash = not_a_hash
bad line without equals
if $flag = 1
    $sw = 1
endif
endif

[TextureOverrideBody]
hash = deadbeef

[KeyToggle]
type = invalid
";
        std::fs::write(&mod_path, content).unwrap();
        let docs = vec![PackageTextDocument {
            path: mod_path.clone(),
            content: content.to_string(),
        }];
        let snap = inspect_package(temp.path(), "phase1", &docs);

        let has_diag =
            |code: &str, sev: DiagnosticSeverity| snap.diagnostics.iter().any(|d| d.code == code && d.severity == sev);

        assert!(has_diag("section_name_contains_bracket", DiagnosticSeverity::Info));
        assert!(!has_diag("malformed_section_header", DiagnosticSeverity::Error));
        assert!(has_diag("constants_missing_global", DiagnosticSeverity::Warning));
        assert!(has_diag("duplicate_global_var", DiagnosticSeverity::Warning));
        assert!(has_diag("unknown_section_prefix", DiagnosticSeverity::Error));
        assert!(has_diag("invalid_hash_format", DiagnosticSeverity::Warning));
        assert!(has_diag("invalid_section_line", DiagnosticSeverity::Error));
        assert!(has_diag("assignment_in_condition", DiagnosticSeverity::Warning));
        assert!(has_diag("undeclared_variable", DiagnosticSeverity::Error));
        assert!(has_diag("unmatched_control_flow", DiagnosticSeverity::Error));
        assert!(has_diag("duplicate_section", DiagnosticSeverity::Error));
        assert!(has_diag("key_section_invalid", DiagnosticSeverity::Warning));
    }

    #[test]
    fn test_phase2_namespace_isolation_for_global_vars() {
        let temp = TempTestDir::new("phase2_ns");
        let a_path = temp.path().join("a.ini");
        let b_path = temp.path().join("b.ini");

        let a_content = "\
namespace = foo
[Constants]
global $x = 1
";
        let b_content = "\
[CommandListUse]
local $ok1 = $\\foo\\x
local $ok2 = $\\WWMIv1\\mod_id
local $bad1 = $x
local $bad2 = $\\foo\\missing
";
        std::fs::write(&a_path, a_content).unwrap();
        std::fs::write(&b_path, b_content).unwrap();

        let docs = vec![
            PackageTextDocument {
                path: a_path,
                content: a_content.to_string(),
            },
            PackageTextDocument {
                path: b_path.clone(),
                content: b_content.to_string(),
            },
        ];

        let result = validate_draft_buffer(temp.path(), &docs, &b_path, b_content);
        let undeclared: Vec<Option<usize>> = result
            .diagnostics
            .iter()
            .filter(|d| d.code == "undeclared_variable" && d.severity == DiagnosticSeverity::Error)
            .map(|d| d.line)
            .collect();

        assert!(
            undeclared.contains(&Some(4)),
            "Expected un-namespaced `$x` in b.ini to fail (isolated from namespace `foo`), got {:?}",
            result.diagnostics
        );
        assert!(
            undeclared.contains(&Some(5)),
            "Expected `$\\foo\\missing` to fail against package namespace `foo`, got {:?}",
            result.diagnostics
        );
        assert!(
            !undeclared.contains(&Some(2)) && !undeclared.contains(&Some(3)),
            "Did not expect `$\\foo\\x` or `$\\WWMIv1\\mod_id` to fail, got {:?}",
            result.diagnostics
        );
    }

    #[test]
    fn test_unnamespaced_files_are_file_local_and_semicolon_key_is_valid() {
        let temp = TempTestDir::new("file_local_and_semicolon");
        let a_path = temp.path().join("a.ini");
        let b_path = temp.path().join("b.ini");

        let a_content = "\
[Constants]
global $local_only = 1

[TextureOverrideSameName]
hash = deadbeef
";
        let b_content = "\
[TextureOverrideSameName]
hash = cafebabe
local $bad = $local_only

[KeyR13FaceTextureSlot]
key = ;
type = cycle
";
        std::fs::write(&a_path, a_content).unwrap();
        std::fs::write(&b_path, b_content).unwrap();

        let docs = vec![
            PackageTextDocument {
                path: a_path,
                content: a_content.to_string(),
            },
            PackageTextDocument {
                path: b_path.clone(),
                content: b_content.to_string(),
            },
        ];

        let result = validate_draft_buffer(temp.path(), &docs, &b_path, b_content);

        // Two un-namespaced files in the same package must NOT share global vars or collide on section names.
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code == "undeclared_variable" && d.line == Some(3)),
            "Expected `$local_only` from another un-namespaced file to be undeclared, got {:?}",
            result.diagnostics
        );
        assert!(
            !result.diagnostics.iter().any(|d| d.code == "duplicate_section"),
            "Did not expect duplicate_section across two un-namespaced files, got {:?}",
            result.diagnostics
        );
        // `key = ;` is a valid semicolon key binding in 3DMigoto.
        assert!(
            !result.diagnostics.iter().any(|d| d.code == "key_section_invalid"),
            "Did not expect `key = ;` to trigger key_section_invalid, got {:?}",
            result.diagnostics
        );
    }

    #[test]
    fn test_multiple_constants_sections_and_init_assignments_allowed() {
        let temp = TempTestDir::new("multi_constants");
        let mod_path = temp.path().join("mod.ini");
        let content = "\
[Constants]
global $image_widthA = 500
global $image_heightA = 720
global $is_4k
global $image_width = 500
global $image_height = 720

if res_width >= 3800 && res_width <= 3900 && res_height >= 2100 && res_height <= 2200
    $is_4k = 1
else
    $is_4k = 0
endif

if $is_4k == 1
$image_width = $image_widthA*2
$image_height = $image_heightA*2
else
$image_width = $image_widthA
$image_height = $image_heightA
endif

[Constants]
global $b = 2
";
        std::fs::write(&mod_path, content).unwrap();
        let docs = vec![PackageTextDocument {
            path: mod_path.clone(),
            content: content.to_string(),
        }];
        let snap = inspect_package(temp.path(), "multi_constants", &docs);
        assert!(
            snap.diagnostics.is_empty(),
            "Expected zero diagnostics for valid [Constants] init assignments and repeated [Constants], got {:?}",
            snap.diagnostics
        );
    }
}

// src-core/src/domain/asset_inventory.rs

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::{
    domain::{asset_store::AssetStore, cst::IniCstDocument, symbol_graph::SymbolGraph},
    infra::ini_syntax::{parse_line_ref, strip_ascii_prefix_ignore_case},
};

/// Normalizes a 3DMigoto resource reference value (`"ref ResourceFoo"`, `ResourceFoo`, etc.).
/// Returns `Some((had_ref_prefix, clean_name))`, rejecting empty/null/none/`0` sentinels.
pub fn normalize_resource_ref(raw: &str) -> Option<(bool, &str)> {
    let mut s = raw.trim().trim_matches('"').trim();
    let had_ref = if let Some(rest) = strip_ascii_prefix_ignore_case(s, "ref ") {
        s = rest.trim().trim_matches('"').trim();
        true
    } else {
        false
    };
    if s.is_empty() || s.eq_ignore_ascii_case("null") || s.eq_ignore_ascii_case("none") || s == "0" {
        return None;
    }
    Some((had_ref, s))
}

/// Returns true if a DXGI format identifier encodes an sRGB texture surface.
pub fn is_dxgi_srgb(format: &str) -> bool {
    format.trim().to_ascii_uppercase().ends_with("_SRGB")
}

fn infer_float_dxgi_format_from_filename(rel_path: &str) -> Option<&'static str> {
    let file_name = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    let stem_low = file_name
        .rsplit_once('.')
        .map_or(file_name, |(stem, _)| stem)
        .to_ascii_lowercase();
    const FLOAT_SUFFIXES: [(&str, &str); 7] = [
        ("r16g16b16a16_float", "R16G16B16A16_FLOAT"),
        ("r32g32b32a32_float", "R32G32B32A32_FLOAT"),
        ("r11g11b10_float", "R11G11B10_FLOAT"),
        ("r16g16_float", "R16G16_FLOAT"),
        ("r32g32_float", "R32G32_FLOAT"),
        ("r32_float", "R32_FLOAT"),
        ("r16_float", "R16_FLOAT"),
    ];
    FLOAT_SUFFIXES
        .iter()
        .find(|(suffix, _)| {
            stem_low
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with(['-', '_']))
        })
        .map(|(_, fmt)| *fmt)
}

/// Unified per-document resource backing and DDS format/gamma inventory.
#[derive(Debug, Default, Clone)]
pub struct ResourceInventory {
    pub valid_resources: HashSet<String>,
    pub missing_resources: HashSet<String>,
    pub missing_file_resources: HashSet<String>,
    pub empty_stub_resources: HashSet<String>,
    pub format_hints: HashMap<String, &'static str>,
    pub srgb_hints: HashMap<String, bool>,
}

fn collect_dynamically_assigned_resources(ini: &IniCstDocument) -> HashSet<String> {
    let mut assigned = HashSet::new();
    for sec in &ini.sections {
        if sec.name.to_ascii_lowercase().starts_with("resource") {
            continue;
        }
        for line in &sec.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            if !key_low.starts_with("resource") || key_low.contains('\\') || key_low.contains('/') {
                continue;
            }
            let val_low = v.trim().to_ascii_lowercase();
            if !val_low.is_empty() && val_low != "null" && val_low != "none" {
                assigned.insert(key_low);
            }
        }
    }
    assigned
}

impl ResourceInventory {
    /// Inspects resource backing on disk and in any staged [`AssetStore`], optionally reading DDS headers.
    pub fn inspect_with_store(
        ini: &IniCstDocument,
        mod_dir: Option<&Path>,
        store: Option<&AssetStore>,
        read_dds_headers: bool,
    ) -> Self {
        let mut result = Self::default();
        let disk_base = mod_dir.filter(|p| p.is_dir() || store.is_some_and(|s| s.has_staged_writes()));
        let dynamically_assigned = collect_dynamically_assigned_resources(ini);

        for sec in &ini.sections {
            let sec_key = sec.name.to_ascii_lowercase();
            let is_resource_sec = sec_key.starts_with("resource");

            if let Some(base_dir) = disk_base {
                let Some(fname) = sec.get_value_ref("filename") else {
                    if !is_resource_sec {
                        continue;
                    }
                    let has_inline_backing = sec.get_value_ref("data").is_some()
                        || sec.get_value_ref("type").is_some()
                        || sec.get_value_ref("format").is_some();
                    if has_inline_backing {
                        result.valid_resources.insert(sec_key);
                    } else {
                        result.missing_resources.insert(sec_key.clone());
                        if !dynamically_assigned.contains(&sec_key) {
                            result.empty_stub_resources.insert(sec_key);
                        }
                    }
                    continue;
                };

                let rel = fname.trim().trim_matches('"').replace('\\', "/");
                if rel.is_empty() {
                    if is_resource_sec {
                        result.missing_resources.insert(sec_key.clone());
                        result.missing_file_resources.insert(sec_key);
                    }
                    continue;
                }
                let Some(full) = crate::infra::fs::resolve_relative_path(base_dir, &rel) else {
                    if is_resource_sec {
                        result.missing_resources.insert(sec_key.clone());
                        result.missing_file_resources.insert(sec_key);
                    }
                    continue;
                };

                let staged_bytes = store.and_then(|s| s.peek_staged(&full));
                let exists = staged_bytes.is_some() || full.is_file();
                if !exists {
                    if is_resource_sec {
                        result.missing_resources.insert(sec_key.clone());
                        result.missing_file_resources.insert(sec_key);
                    }
                    continue;
                }

                result.valid_resources.insert(sec_key.clone());
                if !rel.to_ascii_lowercase().ends_with(".dds") {
                    if let Some(fmt_name) = infer_float_dxgi_format_from_filename(&rel) {
                        result.format_hints.insert(sec_key.clone(), fmt_name);
                        result.srgb_hints.insert(sec_key, false);
                    }
                    continue;
                }
                if read_dds_headers {
                    let hdr_info = if let Some(s) = store {
                        s.read_dds_header_info(&full)
                    } else {
                        crate::infra::dds::read_dds_header_info(&full)
                    };
                    if let Some(info) = hdr_info {
                        if let Some(fmt_name) = info.format_name {
                            result.format_hints.insert(sec_key.clone(), fmt_name);
                        }
                        if let Some(is_srgb) = info.is_srgb {
                            result.srgb_hints.insert(sec_key, is_srgb);
                        }
                    }
                }
            } else {
                // Synthetic / in-memory inspection skips filesystem missing-file checks so tests without
                // temporary files on disk are not treated as missing.
                let fname_opt = sec
                    .get_value_ref("filename")
                    .map(|v| v.trim().trim_matches('"').trim())
                    .filter(|v| !v.is_empty());
                let has_inline_backing = is_resource_sec
                    && (sec.get_value_ref("data").is_some()
                        || sec.get_value_ref("type").is_some()
                        || sec.get_value_ref("format").is_some());
                if fname_opt.is_some() || has_inline_backing {
                    result.valid_resources.insert(sec_key.clone());
                    if let Some(rel) = fname_opt {
                        if is_resource_sec && !rel.to_ascii_lowercase().ends_with(".dds") {
                            if let Some(fmt_name) = infer_float_dxgi_format_from_filename(rel) {
                                result.format_hints.insert(sec_key.clone(), fmt_name);
                                result.srgb_hints.insert(sec_key, false);
                            }
                        }
                    }
                } else if is_resource_sec && sec.get_value_ref("filename").is_none() {
                    result.missing_resources.insert(sec_key.clone());
                    if !dynamically_assigned.contains(&sec_key) {
                        result.empty_stub_resources.insert(sec_key);
                    }
                }
            }
        }

        result
    }

    /// Inspects resource backing on disk and in any staged [`AssetStore`], optionally reading DDS headers
    /// and resolving cross-file `[Resource*]` declarations via [`SymbolGraph`] against their declaring directory.
    pub fn inspect_with_package(
        ini: &IniCstDocument,
        mod_dir: Option<&Path>,
        store: Option<&AssetStore>,
        symbol_graph: Option<&SymbolGraph>,
        current_file: Option<&Path>,
        read_dds_headers: bool,
    ) -> Self {
        let mut result = Self::inspect_with_store(ini, mod_dir, store, read_dds_headers);
        let Some(graph) = symbol_graph else {
            return result;
        };

        let disk_base_active = mod_dir.is_some_and(|p| p.is_dir()) || store.is_some_and(|s| s.has_staged_writes());
        let dynamically_assigned = collect_dynamically_assigned_resources(ini);

        for sec in &ini.sections {
            for line in &sec.lines {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                let key_low = k.trim().to_ascii_lowercase();
                if key_low != "this" && !key_low.starts_with("ps-t") && !key_low.starts_with("resource") {
                    continue;
                }
                let Some((_, raw_ref)) = normalize_resource_ref(v) else {
                    continue;
                };
                let res_key = raw_ref.replace('/', "\\").to_ascii_lowercase();
                if !res_key.starts_with("resource") && !res_key.contains("\\resource") {
                    continue;
                }
                if result.valid_resources.contains(&res_key) || result.missing_resources.contains(&res_key) {
                    continue;
                }
                let Some(resolved) = graph.resolve_resource_info(current_file, raw_ref) else {
                    continue;
                };

                if resolved.has_inline_backing {
                    result.valid_resources.insert(res_key);
                    continue;
                }

                let has_non_empty_filename = resolved
                    .filename
                    .as_deref()
                    .is_some_and(|f| !f.trim().trim_matches('"').is_empty());
                if !has_non_empty_filename {
                    result.missing_resources.insert(res_key.clone());
                    if resolved.filename.is_none() && !dynamically_assigned.contains(&res_key) {
                        result.empty_stub_resources.insert(res_key);
                    }
                    continue;
                }

                if !disk_base_active && !resolved.declaring_dir.is_dir() {
                    result.valid_resources.insert(res_key);
                    continue;
                }

                let Some(full) = resolved.resolved_disk_path() else {
                    result.missing_resources.insert(res_key.clone());
                    result.missing_file_resources.insert(res_key);
                    continue;
                };

                let staged_bytes = store.and_then(|s| s.peek_staged(&full));
                let exists = staged_bytes.is_some() || full.is_file();
                if !exists {
                    result.missing_resources.insert(res_key.clone());
                    result.missing_file_resources.insert(res_key);
                    continue;
                }

                result.valid_resources.insert(res_key.clone());
                let Some(rel) = resolved.filename.as_deref() else {
                    continue;
                };
                if !rel.to_ascii_lowercase().ends_with(".dds") {
                    if let Some(fmt_name) = infer_float_dxgi_format_from_filename(rel) {
                        result.format_hints.insert(res_key.clone(), fmt_name);
                        result.srgb_hints.insert(res_key, false);
                    }
                    continue;
                }
                if read_dds_headers {
                    let hdr_info = if let Some(s) = store {
                        s.read_dds_header_info(&full)
                    } else {
                        crate::infra::dds::read_dds_header_info(&full)
                    };
                    if let Some(info) = hdr_info {
                        if let Some(fmt_name) = info.format_name {
                            result.format_hints.insert(res_key.clone(), fmt_name);
                        }
                        if let Some(is_srgb) = info.is_srgb {
                            result.srgb_hints.insert(res_key, is_srgb);
                        }
                    }
                }
            }
        }

        result
    }

    /// Inspects resource backing on disk (when `mod_dir` exists) and optionally reads DDS headers.
    pub fn inspect(ini: &IniCstDocument, mod_dir: Option<&Path>, read_dds_headers: bool) -> Self {
        Self::inspect_with_store(ini, mod_dir, None, read_dds_headers)
    }

    /// Returns true when `raw_ref` resolves to a valid resource in this inventory.
    pub fn is_resource_ref_valid(&self, raw_ref: &str) -> bool {
        let Some((_, name)) = normalize_resource_ref(raw_ref) else {
            return false;
        };
        self.valid_resources
            .contains(&name.replace('/', "\\").to_ascii_lowercase())
    }

    /// Marks `res_name` as valid (e.g. after a fixer synthesizes a fallback texture asset on disk).
    pub fn mark_valid(&mut self, res_name: &str) {
        let key = res_name.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.missing_resources.remove(&key);
            self.missing_file_resources.remove(&key);
            self.empty_stub_resources.remove(&key);
            self.valid_resources.insert(key);
        }
    }
}

/// Returns lowercase names of `[Resource*]` sections whose backing files/data are missing on disk.
pub fn collect_missing_resources(ini: &IniCstDocument, mod_dir: Option<&Path>) -> HashSet<String> {
    ResourceInventory::inspect(ini, mod_dir, false).missing_resources
}

/// Collects `(all_component_ids, drawn_component_ids)` in document order.
pub fn collect_host_components(ini: &IniCstDocument) -> (Vec<u32>, Vec<u32>) {
    collect_host_components_with_filter(ini, |_| true)
}

/// WWMI ALPHA-1 bone-data CB hash placed on `[TextureOverrideComponent*]` before per-mesh VB0 hashes.
pub const WWMI_BONE_DATA_CB_HASH: &str = "f02baf77";

/// Returns true if `ini` is an early WWMI ALPHA-1 document whose shape-key callback matches
/// `config.main_hashes[1]` while components use the shared bone-data CB hash (`f02baf77`)
/// instead of `config`'s VB0 hash.
pub fn ini_uses_early_bone_cb_components(ini: &IniCstDocument, config: &crate::config::CharacterConfig) -> bool {
    let Some(sk) = config.main_hashes.get(1) else {
        return false;
    };
    let has_vb0_component = ini.sections.iter().any(|sec| {
        sec.component_id().is_some() && sec.get_value_ref("hash").is_some_and(|h| config.is_main_mesh_hash(h))
    });
    if has_vb0_component {
        return false;
    }
    let has_bone_cb_component = ini.sections.iter().any(|sec| {
        sec.component_id().is_some()
            && sec
                .get_value_ref("hash")
                .is_some_and(|h| h.trim().eq_ignore_ascii_case(WWMI_BONE_DATA_CB_HASH))
    });
    if !has_bone_cb_component {
        return false;
    }
    ini.sections.iter().any(|sec| {
        sec.name.to_ascii_lowercase().contains("shapekey")
            && sec.get_value_ref("hash").is_some_and(|h| {
                let low = h.trim().to_ascii_lowercase();
                sk.new.eq_ignore_ascii_case(&low) || sk.old.iter().any(|o| o.eq_ignore_ascii_case(&low))
            })
    })
}

/// Collects `(all_component_ids, drawn_component_ids)` belonging to `config` and `prefix`,
/// excluding component sections whose explicit `hash = ...` belongs to a different mesh object.
pub fn collect_host_components_for_config_in_prefix(
    ini: &IniCstDocument,
    config: &crate::config::CharacterConfig,
    prefix: Option<&str>,
) -> (Vec<u32>, Vec<u32>) {
    let allow_early_bone_cb = ini_uses_early_bone_cb_components(ini, config);
    collect_host_components_with_filter(ini, |sec| {
        let sec_pref = sec.component_prefix();
        let pref_match = match (sec_pref, prefix) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        pref_match && component_section_belongs_to_config_with_early(sec, config, allow_early_bone_cb)
    })
}

/// Collects distinct component prefixes (in document order) belonging to `config`.
pub fn collect_host_prefixes_for_config(
    ini: &IniCstDocument,
    config: &crate::config::CharacterConfig,
) -> Vec<Option<String>> {
    let allow_early_bone_cb = ini_uses_early_bone_cb_components(ini, config);
    let mut prefixes: Vec<Option<String>> = Vec::new();
    for sec in &ini.sections {
        if sec.component_id().is_none()
            || !component_section_belongs_to_config_with_early(sec, config, allow_early_bone_cb)
        {
            continue;
        }
        let pref = sec.component_prefix().map(str::to_string);
        let already = prefixes
            .iter()
            .any(|existing| match (existing.as_deref(), pref.as_deref()) {
                (None, None) => true,
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => false,
            });
        if !already {
            prefixes.push(pref);
        }
    }
    prefixes
}

/// Collects `(all_component_ids, drawn_component_ids)` belonging to `config`, excluding
/// component sections whose explicit `hash = ...` belongs to a different mesh object.
pub fn collect_host_components_for_config(
    ini: &IniCstDocument,
    config: &crate::config::CharacterConfig,
) -> (Vec<u32>, Vec<u32>) {
    let allow_early_bone_cb = ini_uses_early_bone_cb_components(ini, config);
    collect_host_components_with_filter(ini, |sec| {
        component_section_belongs_to_config_with_early(sec, config, allow_early_bone_cb)
    })
}

/// Returns true if a component section either matches `config.main_hashes`, omits `hash`,
/// or `config.main_hashes` is empty.
pub fn component_section_belongs_to_config(
    sec: &crate::domain::cst::IniCstSection,
    config: &crate::config::CharacterConfig,
) -> bool {
    component_section_belongs_to_config_with_early(sec, config, false)
}

/// Returns true if a component section belongs to `config`, also accepting WWMI ALPHA-1
/// bone-data CB components (`f02baf77`) when `allow_early_bone_cb` is true.
pub fn component_section_belongs_to_config_with_early(
    sec: &crate::domain::cst::IniCstSection,
    config: &crate::config::CharacterConfig,
    allow_early_bone_cb: bool,
) -> bool {
    if config.main_hashes.is_empty() {
        return true;
    }
    match sec.get_value_ref("hash") {
        Some(h) => {
            config.is_main_mesh_hash(h)
                || (allow_early_bone_cb && h.trim().eq_ignore_ascii_case(WWMI_BONE_DATA_CB_HASH))
        }
        None => true,
    }
}

fn collect_host_components_with_filter<F>(ini: &IniCstDocument, mut include: F) -> (Vec<u32>, Vec<u32>)
where
    F: FnMut(&crate::domain::cst::IniCstSection) -> bool,
{
    let mut all = Vec::new();
    let mut drawn = Vec::new();
    for sec in &ini.sections {
        if let Some(cid) = sec.component_id() {
            if !include(sec) {
                continue;
            }
            if !all.contains(&cid) {
                all.push(cid);
            }
            let is_drawn = sec.lines.iter().any(|l| {
                parse_line_ref(l)
                    .0
                    .is_some_and(|k| k.eq_ignore_ascii_case("drawindexed"))
            });
            if is_drawn && !drawn.contains(&cid) {
                drawn.push(cid);
            }
        }
    }
    (all, drawn)
}

fn collect_companion_ini_paths(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name_low.starts_with("disabled") {
            continue;
        }
        if path.is_dir() {
            collect_companion_ini_paths(&path, depth + 1, out);
        } else if name_low.ends_with(".ini") && !name_low.contains("backup") {
            out.push(path);
        }
    }
}

/// Returns true if a sibling draw-less INI in `mod_dir` still declares legacy `this = ...` overrides.
pub fn detect_companion_texture_ini(mod_dir: Option<&Path>, current_ini_path: Option<&Path>) -> bool {
    let Some(base_dir) = mod_dir.filter(|p| p.is_dir()) else {
        return false;
    };
    let current_canon = current_ini_path.and_then(|p| std::fs::canonicalize(p).ok());
    let mut paths = Vec::new();
    collect_companion_ini_paths(base_dir, 0, &mut paths);

    for path in paths {
        if let Some(ref cur_c) = current_canon {
            if std::fs::canonicalize(&path).ok().as_ref() == Some(cur_c) {
                continue;
            }
        } else if current_ini_path.is_some_and(|cur| cur == path) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        if !content.to_ascii_lowercase().contains("[textureoverride") {
            continue;
        }
        let doc = IniCstDocument::parse(&content);
        let has_components = doc.sections.iter().any(|s| s.component_id().is_some());
        if has_components {
            continue;
        }
        let has_legacy_this = doc.iter_texture_overrides().any(|sec| {
            sec.lines
                .iter()
                .any(|l| parse_line_ref(l).0.is_some_and(|k| k.eq_ignore_ascii_case("this")))
        });
        if has_legacy_this {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_resource_ref_handles_case_quotes_and_sentinels() {
        assert_eq!(
            normalize_resource_ref("  ref ResourceTex  "),
            Some((true, "ResourceTex"))
        );
        assert_eq!(
            normalize_resource_ref("REF \"ResourceTex\""),
            Some((true, "ResourceTex"))
        );
        assert_eq!(normalize_resource_ref("ResourceTex"), Some((false, "ResourceTex")));
        assert_eq!(normalize_resource_ref("null"), None);
        assert_eq!(normalize_resource_ref("ref none"), None);
        assert_eq!(normalize_resource_ref("0"), None);
        assert_eq!(normalize_resource_ref("  "), None);
        // Must handle multi-byte UTF-8 CJK / Korean names without panicking at byte index 4
        assert_eq!(normalize_resource_ref("\"穗穗-夜魅\""), Some((false, "穗穗-夜魅")));
        assert_eq!(normalize_resource_ref("ref 穗"), Some((true, "穗")));
        assert_eq!(normalize_resource_ref("수수개조"), Some((false, "수수개조")));
    }

    #[test]
    fn inspect_tracks_disk_inline_missing_and_mark_valid() {
        let dir = std::env::temp_dir().join("wmf_asset_inventory_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Textures")).unwrap();
        std::fs::write(dir.join("Textures/ok.png"), b"png").unwrap();

        let ini = IniCstDocument::parse(
            "\
[ResourceOk]
filename = Textures/ok.png

[ResourceMissingFile]
filename = Textures/missing.dds

[ResourceInline]
type = Buffer
format = R32_FLOAT

[ResourceEmptyStub]
",
        );
        let mut inv = ResourceInventory::inspect(&ini, Some(&dir), false);
        assert!(inv.is_resource_ref_valid("ref ResourceOk"));
        assert!(inv.is_resource_ref_valid("REF ResourceInline"));
        assert!(!inv.is_resource_ref_valid("ResourceMissingFile"));
        assert!(!inv.is_resource_ref_valid("ResourceEmptyStub"));
        assert!(inv.missing_file_resources.contains("resourcemissingfile"));
        assert!(inv.missing_resources.contains("resourceemptystub"));

        inv.mark_valid("ResourceMissingFile");
        assert!(inv.is_resource_ref_valid("ref ResourceMissingFile"));
        assert!(!inv.missing_resources.contains("resourcemissingfile"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

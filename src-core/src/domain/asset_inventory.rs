// src-core/src/domain/asset_inventory.rs

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::{
    domain::{asset_store::AssetStore, cst::IniCstDocument, symbol_graph::SymbolGraph},
    infra::ini_syntax::parse_line_ref,
};

/// Normalizes a 3DMigoto resource reference value (`"ref ResourceFoo"`, `ResourceFoo`, etc.).
/// Returns `Some((had_ref_prefix, clean_name))`, rejecting empty/null/none/`0` sentinels.
pub fn normalize_resource_ref(raw: &str) -> Option<(bool, &str)> {
    let mut s = raw.trim().trim_matches('"').trim();
    let had_ref = if s.len() >= 4 && s[..4].eq_ignore_ascii_case("ref ") {
        s = s[4..].trim().trim_matches('"').trim();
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

/// Unified per-document resource backing and DDS format/gamma inventory.
#[derive(Debug, Default, Clone)]
pub struct ResourceInventory {
    pub valid_resources: HashSet<String>,
    pub missing_resources: HashSet<String>,
    pub missing_file_resources: HashSet<String>,
    pub format_hints: HashMap<String, &'static str>,
    pub srgb_hints: HashMap<String, bool>,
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
                        result.missing_resources.insert(sec_key);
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
                if read_dds_headers && is_resource_sec && rel.to_ascii_lowercase().ends_with(".dds") {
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
                let has_filename = sec
                    .get_value_ref("filename")
                    .is_some_and(|v| !v.trim().trim_matches('"').is_empty());
                let has_inline_backing = is_resource_sec
                    && (sec.get_value_ref("data").is_some()
                        || sec.get_value_ref("type").is_some()
                        || sec.get_value_ref("format").is_some());
                if has_filename || has_inline_backing {
                    result.valid_resources.insert(sec_key);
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
                    result.missing_resources.insert(res_key);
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
                if read_dds_headers
                    && resolved
                        .filename
                        .as_deref()
                        .is_some_and(|f| f.to_ascii_lowercase().ends_with(".dds"))
                {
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
    let mut all = Vec::new();
    let mut drawn = Vec::new();
    for sec in &ini.sections {
        if let Some(cid) = sec.component_id() {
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

// src-core/src/domain/package.rs

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
};

use crate::infra::path::canonical_match_key;

/// Logical mod package rooted at the shallowest directory owning at least one target `.ini`.
/// All `.ini` files inside one `ModPackage` are executed sequentially inside a package worker
/// so shared `.dds`/`.png`/`.BAK` writes under that directory cannot race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModPackage {
    pub root_dir: PathBuf,
    pub ini_files: Vec<PathBuf>,
}

fn norm_dir_key(path: &Path) -> PathBuf {
    canonical_match_key(path)
}

/// Groups discovered target `.ini` files into disjoint [`ModPackage`] units under `scan_root`.
/// Each `.ini` maps to the shallowest ancestor directory (stopping at `scan_root`) that directly
/// contains at least one target `.ini`.
pub fn group_into_packages(scan_root: &Path, ini_paths: &[PathBuf]) -> Vec<ModPackage> {
    if ini_paths.is_empty() {
        return Vec::new();
    }

    let scan_key = norm_dir_key(scan_root);
    let mut dirs_with_ini: HashSet<PathBuf> = HashSet::new();
    for p in ini_paths {
        if let Some(parent) = p.parent() {
            dirs_with_ini.insert(norm_dir_key(parent));
        }
    }

    let mut grouped: BTreeMap<PathBuf, (PathBuf, Vec<PathBuf>)> = BTreeMap::new();

    for ini_path in ini_paths {
        let Some(orig_parent) = ini_path.parent() else {
            continue;
        };
        let parent_key = norm_dir_key(orig_parent);
        let mut best_root = orig_parent.to_path_buf();
        let mut best_key = parent_key.clone();

        let mut cur_orig = orig_parent.to_path_buf();
        let mut cur_key = parent_key;
        while cur_key != scan_key {
            let Some(next_orig) = cur_orig.parent() else {
                break;
            };
            let next_key = norm_dir_key(next_orig);
            if !next_key.starts_with(&scan_key) {
                break;
            }
            if dirs_with_ini.contains(&next_key) {
                best_root = next_orig.to_path_buf();
                best_key = next_key.clone();
            }
            cur_orig = next_orig.to_path_buf();
            cur_key = next_key;
        }

        let entry = grouped.entry(best_key).or_insert_with(|| (best_root, Vec::new()));
        entry.1.push(ini_path.clone());
    }

    grouped
        .into_values()
        .map(|(root_dir, mut ini_files)| {
            let root_key = norm_dir_key(&root_dir);
            ini_files.sort_by(|a, b| {
                let a_depth = a
                    .parent()
                    .map(|p| {
                        norm_dir_key(p)
                            .components()
                            .count()
                            .saturating_sub(root_key.components().count())
                    })
                    .unwrap_or(0);
                let b_depth = b
                    .parent()
                    .map(|p| {
                        norm_dir_key(p)
                            .components()
                            .count()
                            .saturating_sub(root_key.components().count())
                    })
                    .unwrap_or(0);
                let a_is_mod = a
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("mod.ini"));
                let b_is_mod = b
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("mod.ini"));
                (a_depth, !a_is_mod, a.to_string_lossy().to_ascii_lowercase()).cmp(&(
                    b_depth,
                    !b_is_mod,
                    b.to_string_lossy().to_ascii_lowercase(),
                ))
            });
            ini_files.dedup();
            ModPackage { root_dir, ini_files }
        })
        .collect()
}

fn is_framework_namespace(ns_low: &str) -> bool {
    let head = ns_low.split('\\').next().unwrap_or(ns_low);
    matches!(head, "wwmiv1" | "rabbitfx" | "texfx" | "orfix" | "nnfix" | "global")
}

fn scan_file_namespaces(path: &Path, declared: &mut HashSet<String>, referenced: &mut HashSet<String>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let mut before_section = true;
    for raw_line in content.lines() {
        let code = raw_line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            before_section = false;
            continue;
        }
        if before_section {
            if let Some((k, v)) = code.split_once('=') {
                if k.trim().eq_ignore_ascii_case("namespace") {
                    let ns = v.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
                    if !ns.is_empty() && !is_framework_namespace(&ns) {
                        declared.insert(ns);
                    }
                    continue;
                }
            }
        }
        for tok in code.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '=' | ',' | '(' | ')' | '&' | '|' | '!' | '"' | '\'' | '+' | '*' | '@'
                )
        }) {
            let norm = tok.replace('/', "\\").to_ascii_lowercase();
            let ns_opt = if let Some(rest) = norm.strip_prefix("$\\") {
                rest.rsplit_once('\\').map(|(ns, _)| ns)
            } else {
                ["resource\\", "commandlist\\", "customshader\\", "textureoverride\\"]
                    .iter()
                    .find_map(|prefix| {
                        norm.strip_prefix(prefix)
                            .and_then(|rest| rest.rsplit_once('\\').map(|(ns, _)| ns))
                    })
            };
            if let Some(ns) = ns_opt {
                if !ns.is_empty() && !is_framework_namespace(ns) {
                    referenced.insert(ns.to_string());
                }
            }
        }
    }
}

fn scan_file_split_skeleton_signals(
    path: &Path,
    comp_hashes: &mut HashSet<String>,
    has_tex: &mut bool,
    has_tex_trigger: &mut bool,
) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let mut in_component = false;
    let mut in_own_resource = false;
    for raw_line in content.lines() {
        let code = raw_line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            let hdr = &code[1..code.len() - 1];
            let low = hdr.to_ascii_lowercase();
            in_component = low.starts_with("textureoverride") && low.contains("component");
            in_own_resource = low.starts_with("resource") && !low.starts_with("resourcesiblingtexture");
            if (low.starts_with("filter") && !low.starts_with("filtersibling_"))
                || low
                    .strip_prefix("textureoverride")
                    .is_some_and(|rest| rest.contains("texture"))
            {
                *has_tex = true;
            }
            continue;
        }
        let Some((k, v)) = code.split_once('=') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim().to_ascii_lowercase();
        if in_component && kl == "hash" && vl.len() == 8 && vl.bytes().all(|b| b.is_ascii_hexdigit()) {
            comp_hashes.insert(vl);
        } else if in_own_resource && kl == "filename" && (vl.ends_with(".dds") || vl.ends_with(".png")) {
            *has_tex = true;
        } else if kl.starts_with("ps-t") && !kl.starts_with("ps-t[filtersibling_") {
            *has_tex = true;
        } else if (kl == "checktextureoverride" && vl.starts_with("ps-t"))
            || (kl == "run" && vl.contains("triggerresourceoverrides"))
        {
            *has_tex_trigger = true;
        }
    }
}

/// Merges sibling packages that share the same immediate parent directory when one package
/// explicitly references a namespace uniquely declared by a sibling package, or when a
/// textureless split-skeleton sibling shares a parent with textured siblings targeting
/// disjoint component hashes.
pub fn merge_sibling_namespace_packages(packages: Vec<ModPackage>) -> Vec<ModPackage> {
    if packages.len() < 2 {
        return packages;
    }

    let mut groups: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in packages.iter().enumerate() {
        if let Some(parent) = pkg.root_dir.parent() {
            groups.entry(norm_dir_key(parent)).or_default().push(idx);
        }
    }

    let mut parent_uf: Vec<usize> = (0..packages.len()).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }

    for indices in groups.values() {
        if indices.len() < 2 {
            continue;
        }
        let mut ns_owners: HashMap<String, Vec<usize>> = HashMap::new();
        let mut pkg_refs: Vec<HashSet<String>> = Vec::with_capacity(indices.len());
        let mut pkg_comp_hashes: Vec<HashSet<String>> = Vec::with_capacity(indices.len());
        let mut pkg_has_tex: Vec<bool> = Vec::with_capacity(indices.len());
        let mut pkg_has_tex_trigger: Vec<bool> = Vec::with_capacity(indices.len());
        for &pkg_idx in indices {
            let mut declared = HashSet::new();
            let mut referenced = HashSet::new();
            let mut comp_hashes = HashSet::new();
            let mut has_tex = false;
            let mut has_tex_trigger = false;
            for ini in &packages[pkg_idx].ini_files {
                scan_file_namespaces(ini, &mut declared, &mut referenced);
                scan_file_split_skeleton_signals(ini, &mut comp_hashes, &mut has_tex, &mut has_tex_trigger);
            }
            for ns in declared {
                ns_owners.entry(ns).or_default().push(pkg_idx);
            }
            pkg_refs.push(referenced);
            pkg_comp_hashes.push(comp_hashes);
            pkg_has_tex.push(has_tex);
            pkg_has_tex_trigger.push(has_tex_trigger);
        }
        for (local_i, &pkg_idx) in indices.iter().enumerate() {
            for ns in &pkg_refs[local_i] {
                if let Some(owners) = ns_owners.get(ns) {
                    if owners.len() == 1 && owners[0] != pkg_idx {
                        let a = find(&mut parent_uf, owners[0]);
                        let b = find(&mut parent_uf, pkg_idx);
                        if a != b {
                            parent_uf[b.max(a)] = a.min(b);
                        }
                    }
                }
            }
            // Merge textureless split-skeleton siblings (e.g. `ALL/mod.ini` interface mesh with
            // zero own textures) with textured siblings under the same parent directory that target
            // disjoint component main hashes (e.g. `UP/mod.ini`, `down/mod.ini`).
            if !pkg_has_tex[local_i] && pkg_has_tex_trigger[local_i] && !pkg_comp_hashes[local_i].is_empty() {
                for (local_j, &other_idx) in indices.iter().enumerate() {
                    if local_j == local_i
                        || !pkg_has_tex[local_j]
                        || pkg_comp_hashes[local_j].is_empty()
                        || !pkg_comp_hashes[local_i].is_disjoint(&pkg_comp_hashes[local_j])
                    {
                        continue;
                    }
                    let a = find(&mut parent_uf, other_idx);
                    let b = find(&mut parent_uf, pkg_idx);
                    if a != b {
                        parent_uf[b.max(a)] = a.min(b);
                    }
                }
            }
        }
    }

    let mut merged: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..packages.len() {
        merged.entry(find(&mut parent_uf, idx)).or_default().push(idx);
    }

    let mut out = Vec::with_capacity(merged.len());
    let mut pkg_slots: Vec<Option<ModPackage>> = packages.into_iter().map(Some).collect();
    for members in merged.into_values() {
        if members.len() == 1 {
            out.push(pkg_slots[members[0]].take().unwrap());
            continue;
        }
        let first = pkg_slots[members[0]].take().unwrap();
        let root_dir = first.root_dir.parent().map(Path::to_path_buf).unwrap_or(first.root_dir);
        let mut ini_files = first.ini_files;
        for idx in &members[1..] {
            ini_files.extend(pkg_slots[*idx].take().unwrap().ini_files);
        }
        ini_files.sort_by_key(|p| p.to_string_lossy().to_ascii_lowercase());
        ini_files.dedup();
        out.push(ModPackage { root_dir, ini_files });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_multi_mod_single_root_and_nested_categories() {
        let scan = Path::new("mods/hiyuki");
        let files = vec![
            PathBuf::from("mods/hiyuki/ModA/Textures/dds.ini"),
            PathBuf::from("mods/hiyuki/ModA/custom.ini"),
            PathBuf::from("mods/hiyuki/ModA/mod.ini"),
            PathBuf::from("mods/hiyuki/Category/ModB/mod.ini"),
            PathBuf::from("mods/hiyuki/Category/ModB/sub/alt.ini"),
        ];

        let pkgs = group_into_packages(scan, &files);
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].root_dir, PathBuf::from("mods/hiyuki/Category/ModB"));
        assert_eq!(
            pkgs[0].ini_files,
            vec![
                PathBuf::from("mods/hiyuki/Category/ModB/mod.ini"),
                PathBuf::from("mods/hiyuki/Category/ModB/sub/alt.ini"),
            ]
        );
        assert_eq!(pkgs[1].root_dir, PathBuf::from("mods/hiyuki/ModA"));
        assert_eq!(
            pkgs[1].ini_files,
            vec![
                PathBuf::from("mods/hiyuki/ModA/mod.ini"),
                PathBuf::from("mods/hiyuki/ModA/custom.ini"),
                PathBuf::from("mods/hiyuki/ModA/Textures/dds.ini"),
            ]
        );

        // Single-mod scan root keeps parent + subdir INIs in one package.
        let single_root = Path::new("mods/hiyuki/ModA");
        let single_files = vec![
            PathBuf::from("mods/hiyuki/ModA/Textures/dds.ini"),
            PathBuf::from("mods/hiyuki/ModA/mod.ini"),
        ];
        let single_pkgs = group_into_packages(single_root, &single_files);
        assert_eq!(single_pkgs.len(), 1);
        assert_eq!(single_pkgs[0].root_dir, PathBuf::from("mods/hiyuki/ModA"));
    }
}

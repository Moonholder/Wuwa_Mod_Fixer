// src-core/src/domain/package.rs

use std::{
    collections::{BTreeMap, HashSet},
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

// src-core/src/domain/package.rs

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
};

use crate::{config::CharacterConfig, infra::path::canonical_match_key};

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

    let mut key_cache: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut cached_key = |p: &Path| -> PathBuf {
        if let Some(k) = key_cache.get(p) {
            return k.clone();
        }
        let k = norm_dir_key(p);
        key_cache.insert(p.to_path_buf(), k.clone());
        k
    };

    let scan_key = cached_key(scan_root);
    let mut dirs_with_ini: HashSet<PathBuf> = HashSet::new();
    for p in ini_paths {
        if let Some(parent) = p.parent() {
            dirs_with_ini.insert(cached_key(parent));
        }
    }

    let mut grouped: BTreeMap<PathBuf, (PathBuf, Vec<PathBuf>)> = BTreeMap::new();

    for ini_path in ini_paths {
        let Some(orig_parent) = ini_path.parent() else {
            continue;
        };
        let parent_key = cached_key(orig_parent);
        let mut best_root = orig_parent.to_path_buf();
        let mut best_key = parent_key.clone();

        let mut cur_orig = orig_parent.to_path_buf();
        let mut cur_key = parent_key;
        while cur_key != scan_key {
            let Some(next_orig) = cur_orig.parent() else {
                break;
            };
            let next_key = cached_key(next_orig);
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
        .map(|(root_dir, ini_files)| {
            let root_depth = cached_key(&root_dir).components().count();
            let mut keyed: Vec<(usize, bool, String, PathBuf)> = ini_files
                .into_iter()
                .map(|p| {
                    let depth = p
                        .parent()
                        .map(|parent| cached_key(parent).components().count().saturating_sub(root_depth))
                        .unwrap_or(0);
                    let is_mod = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case("mod.ini"));
                    let lower = p.to_string_lossy().to_ascii_lowercase();
                    (depth, !is_mod, lower, p)
                })
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
            let mut ini_files: Vec<PathBuf> = keyed.into_iter().map(|(_, _, _, p)| p).collect();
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

fn is_model_texture_slot_key(kl: &str) -> bool {
    if let Some(inner) = kl.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
        let inner = inner.trim();
        return !inner.is_empty() && !inner.starts_with("filtersibling_");
    }
    kl.strip_prefix("ps-t")
        .is_some_and(|slot| slot.parse::<u32>().is_ok_and(|n| n <= 15))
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
    let mut in_commandlist = false;
    let mut in_non_comp_tex_override = false;
    let mut in_own_filter = false;
    for raw_line in content.lines() {
        let code = raw_line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        if code.starts_with('[') && code.ends_with(']') {
            let hdr = &code[1..code.len() - 1];
            let low = hdr.to_ascii_lowercase();
            in_component = low.starts_with("textureoverride") && low.contains("component");
            in_commandlist = low.starts_with("commandlist") && !low.starts_with("commandlistsiblingdhash_");
            in_own_filter = low.starts_with("filter") && !low.starts_with("filtersibling_");
            in_non_comp_tex_override = low.strip_prefix("textureoverride").is_some_and(|rest| {
                !rest.contains("component")
                    && !rest.starts_with("_ib")
                    && !rest.starts_with("ib")
                    && !rest.starts_with("_vb")
                    && !rest.starts_with("vb")
                    && !rest.contains("shapekey")
            });
            if low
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
        } else if (in_own_filter && kl == "match_dhash" && !vl.is_empty())
            || (in_non_comp_tex_override && kl == "this" && !vl.is_empty())
            || ((in_component || in_commandlist) && is_model_texture_slot_key(&kl))
        {
            *has_tex = true;
        } else if (kl == "checktextureoverride" && vl.starts_with("ps-t"))
            || (kl == "run" && vl.contains("triggerresourceoverrides"))
        {
            *has_tex_trigger = true;
        }
    }
}

fn is_disabled_dir(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().starts_with("disabled"))
}

struct ConfigSplitMeta {
    main_hashes: HashSet<String>,
    dhashes: HashSet<String>,
}

fn build_config_split_meta(configs: &HashMap<String, CharacterConfig>) -> Vec<ConfigSplitMeta> {
    configs
        .values()
        .map(|cfg| {
            let mut main_hashes = HashSet::new();
            for rep in &cfg.main_hashes {
                for old in &rep.old {
                    let h = old.trim().to_ascii_lowercase();
                    if !h.is_empty() {
                        main_hashes.insert(h);
                    }
                }
                let h = rep.new.trim().to_ascii_lowercase();
                if !h.is_empty() {
                    main_hashes.insert(h);
                }
            }
            let mut dhashes = HashSet::new();
            for node in cfg.textures.values() {
                for entry in &node.dh {
                    let d = entry.dhash.trim().to_ascii_lowercase();
                    if !d.is_empty() {
                        dhashes.insert(d);
                    }
                }
            }
            ConfigSplitMeta { main_hashes, dhashes }
        })
        .filter(|m| !m.main_hashes.is_empty() && !m.dhashes.is_empty())
        .collect()
}

fn configs_share_dhash(meta: &[ConfigSplitMeta], hashes_a: &HashSet<String>, hashes_b: &HashSet<String>) -> bool {
    let mut dhashes_a: HashSet<&str> = HashSet::new();
    for m in meta {
        if !m.main_hashes.is_disjoint(hashes_a) {
            for d in &m.dhashes {
                dhashes_a.insert(d.as_str());
            }
        }
    }
    if dhashes_a.is_empty() {
        return false;
    }
    meta.iter()
        .filter(|m| !m.main_hashes.is_disjoint(hashes_b))
        .any(|m| m.dhashes.iter().any(|d| dhashes_a.contains(d.as_str())))
}

/// Merges sibling packages that share the same immediate parent directory when one package
/// explicitly references a namespace uniquely declared by a sibling package, or when a
/// textureless split-skeleton sibling shares a parent with textured siblings targeting
/// disjoint component hashes.
pub fn merge_sibling_namespace_packages(packages: Vec<ModPackage>) -> Vec<ModPackage> {
    merge_sibling_namespace_packages_with_configs(packages, None)
}

/// Same as [`merge_sibling_namespace_packages`], optionally using character `configs` to ensure
/// heuristic split-skeleton merges only join siblings whose matched character configs share at
/// least one texture dHash.
pub fn merge_sibling_namespace_packages_with_configs(
    packages: Vec<ModPackage>,
    configs: Option<&HashMap<String, CharacterConfig>>,
) -> Vec<ModPackage> {
    if packages.len() < 2 {
        return packages;
    }
    let config_meta = configs.map(build_config_split_meta);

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
        // If two or more enabled siblings in the same parent directory target the same component
        // hash, this parent is a mod collection/category folder (e.g. `character/rover/`)
        // containing competing mods for the same character, NOT a single split-skeleton mod root.
        let mut comp_hash_freq: HashMap<&str, usize> = HashMap::new();
        for (local_i, hashes) in pkg_comp_hashes.iter().enumerate() {
            if is_disabled_dir(&packages[indices[local_i]].root_dir) {
                continue;
            }
            for h in hashes {
                *comp_hash_freq.entry(h.as_str()).or_insert(0) += 1;
            }
        }
        let parent_is_collection = comp_hash_freq.values().any(|&cnt| cnt > 1);

        for (local_i, &pkg_idx) in indices.iter().enumerate() {
            for ns in &pkg_refs[local_i] {
                if let Some(owners) = ns_owners.get(ns) {
                    if owners.len() == 1
                        && owners[0] != pkg_idx
                        && is_disabled_dir(&packages[owners[0]].root_dir)
                            == is_disabled_dir(&packages[pkg_idx].root_dir)
                    {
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
            if !parent_is_collection
                && !is_disabled_dir(&packages[pkg_idx].root_dir)
                && !pkg_has_tex[local_i]
                && pkg_has_tex_trigger[local_i]
                && !pkg_comp_hashes[local_i].is_empty()
            {
                for (local_j, &other_idx) in indices.iter().enumerate() {
                    if local_j == local_i
                        || is_disabled_dir(&packages[other_idx].root_dir)
                        || !pkg_has_tex[local_j]
                        || pkg_comp_hashes[local_j].is_empty()
                        || !pkg_comp_hashes[local_i].is_disjoint(&pkg_comp_hashes[local_j])
                    {
                        continue;
                    }
                    if let Some(meta) = config_meta.as_deref() {
                        if !configs_share_dhash(meta, &pkg_comp_hashes[local_i], &pkg_comp_hashes[local_j]) {
                            continue;
                        }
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

    #[test]
    fn split_skeleton_merge_ignores_category_collections_disabled_and_unrelated_characters() {
        use crate::config::{DHashEntry, Replacement, TextureNode};

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("wmf_pkg_split_guard_{nanos}"));

        // Case 1: Category folder `rover/` with a DISABLED textureless mod and competing sibling mods.
        let rover_dir = base.join("rover");
        let disabled_mesh = rover_dir.join("DISABLED_RoverFemThiccMod2");
        let male_a = rover_dir.join("DISABLED_MaleA");
        let male_b = rover_dir.join("MaleB");
        std::fs::create_dir_all(&disabled_mesh).unwrap();
        std::fs::create_dir_all(&male_a).unwrap();
        std::fs::create_dir_all(&male_b).unwrap();

        let mesh_only_ini = "\
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
[TextureOverrideComponent0]
hash = 06fb2903
run = CommandListTriggerResourceOverrides
";
        let male_tex_ini = "\
[TextureOverrideComponent0]
hash = 11112222
[TextureOverrideTexture0]
hash = aaaa1111
this = ResourceTex
[ResourceTex]
filename = Textures/Body.dds
";
        let f1 = disabled_mesh.join("mod.ini");
        let f2 = male_a.join("mod.ini");
        let f3 = male_b.join("mod.ini");
        std::fs::write(&f1, mesh_only_ini).unwrap();
        std::fs::write(&f2, male_tex_ini).unwrap();
        std::fs::write(&f3, male_tex_ini).unwrap();

        let rover_pkgs = merge_sibling_namespace_packages(group_into_packages(&rover_dir, &[f1, f2, f3]));
        assert_eq!(
            rover_pkgs.len(),
            3,
            "category folder must not collapse into one package"
        );

        // Case 2: Small folder with 2 enabled unrelated character mods (1 textureless + 1 textured).
        let mixed_dir = base.join("mixed");
        let fem_mesh = mixed_dir.join("RoverMeshOnly");
        let cam_mod = mixed_dir.join("CamellyaDress");
        std::fs::create_dir_all(&fem_mesh).unwrap();
        std::fs::create_dir_all(&cam_mod).unwrap();
        let m1 = fem_mesh.join("mod.ini");
        let m2 = cam_mod.join("mod.ini");
        std::fs::write(&m1, mesh_only_ini).unwrap();
        std::fs::write(&m2, male_tex_ini).unwrap();

        let configs = HashMap::from([
            (
                "RoverFemale".to_string(),
                CharacterConfig {
                    main_hashes: vec![Replacement {
                        old: vec!["06fb2903".to_string()],
                        new: "06fb2903".to_string(),
                    }],
                    textures: HashMap::from([(
                        "aaaa1111".to_string(),
                        TextureNode {
                            dh: vec![DHashEntry::parse("1111111111111111:7s").unwrap()],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            (
                "Camellya".to_string(),
                CharacterConfig {
                    main_hashes: vec![Replacement {
                        old: vec!["11112222".to_string()],
                        new: "11112222".to_string(),
                    }],
                    textures: HashMap::from([(
                        "bbbb2222".to_string(),
                        TextureNode {
                            dh: vec![DHashEntry::parse("2222222222222222:7s").unwrap()],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
        ]);
        let mixed_pkgs =
            merge_sibling_namespace_packages_with_configs(group_into_packages(&mixed_dir, &[m1, m2]), Some(&configs));
        assert_eq!(
            mixed_pkgs.len(),
            2,
            "unrelated characters sharing no dHash must not merge"
        );

        // Case 3: Genuine split-skeleton mod (ALL + UP) whose matched configs share a dHash.
        let zani_dir = base.join("ZaniMod");
        let all_dir = zani_dir.join("ALL");
        let up_dir = zani_dir.join("UP");
        std::fs::create_dir_all(&all_dir).unwrap();
        std::fs::create_dir_all(&up_dir).unwrap();
        let z1 = all_dir.join("mod.ini");
        let z2 = up_dir.join("mod.ini");
        std::fs::write(&z1, mesh_only_ini).unwrap();
        std::fs::write(&z2, male_tex_ini).unwrap();

        let shared_configs = HashMap::from([
            (
                "Zani_Interface".to_string(),
                CharacterConfig {
                    main_hashes: vec![Replacement {
                        old: vec!["06fb2903".to_string()],
                        new: "06fb2903".to_string(),
                    }],
                    textures: HashMap::from([(
                        "cccc3333".to_string(),
                        TextureNode {
                            dh: vec![DHashEntry::parse("abcdef0123456789:7s").unwrap()],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            (
                "Zani_Upper".to_string(),
                CharacterConfig {
                    main_hashes: vec![Replacement {
                        old: vec!["11112222".to_string()],
                        new: "11112222".to_string(),
                    }],
                    textures: HashMap::from([(
                        "dddd4444".to_string(),
                        TextureNode {
                            dh: vec![DHashEntry::parse("abcdef0123456789:7s").unwrap()],
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
        ]);
        let zani_pkgs = merge_sibling_namespace_packages_with_configs(
            group_into_packages(&zani_dir, &[z1, z2]),
            Some(&shared_configs),
        );
        assert_eq!(zani_pkgs.len(), 1, "genuine split-skeleton mod must merge");
        assert_eq!(zani_pkgs[0].root_dir, zani_dir);

        // Case 4: Textureless sibling with orphaned `[Resource*]` (.dds/.png) and `[Present]` `ps-t100`
        // overlay (like Denia `Body_C/mod.ini`) must NOT trigger `has_tex = true` and must merge.
        let denia_dir = base.join("DeniaMod");
        let body_c = denia_dir.join("Body_C");
        let body_1 = denia_dir.join("Body_1");
        std::fs::create_dir_all(&body_c).unwrap();
        std::fs::create_dir_all(&body_1).unwrap();
        let body_c_ini = "\
[Present]
ps-t100 = ResourceHelpOverlay
[CommandListTriggerResourceOverrides]
CheckTextureOverride = ps-t0
[TextureOverrideComponent0]
hash = 06fb2903
run = CommandListTriggerResourceOverrides
[ResourceHelpOverlay]
filename = Textures/help.png
[ResourceOrphanDeadDds]
filename = Textures/dead.dds
";
        let dc = body_c.join("mod.ini");
        let d1 = body_1.join("mod.ini");
        std::fs::write(&dc, body_c_ini).unwrap();
        std::fs::write(&d1, male_tex_ini).unwrap();
        let denia_pkgs = merge_sibling_namespace_packages_with_configs(
            group_into_packages(&denia_dir, &[dc, d1]),
            Some(&shared_configs),
        );
        assert_eq!(
            denia_pkgs.len(),
            1,
            "textureless sibling with dead Resource declarations and Present ps-t100 must merge"
        );
        assert_eq!(denia_pkgs[0].root_dir, denia_dir);

        let _ = std::fs::remove_dir_all(&base);
    }
}

// src-core/src/config/dhash_index.rs
// Reverse-lookup dHash texture index and component-scoped collision confidence computation.

use std::collections::{HashMap, HashSet};

use super::schema::{CharacterConfig, DHashEntry, SharedTextureNode, TextureMeta, expand_dxgi_format_code};

/// Resolved dHash target for either a character-specific texture or a shared global texture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDHashTarget {
    pub canonical_hash: String,
    pub dh: Vec<DHashEntry>,
    pub explicit_dh_bps: Vec<Option<u16>>,
    pub meta_type: String,
    pub state: Option<String>,
    pub component_ids: Vec<u32>,
    pub is_shared: bool,
    pub no_dhash: bool,
    /// Non-LOD derived states (e.g. `Charged`, `wet`, `injured`, `Gacha`) carrying distinct dHashes.
    pub state_variants: Vec<(String, Vec<DHashEntry>)>,
    /// Canonical lowercase hashes of non-LOD state variant nodes linked into `state_variants`.
    pub state_variant_hashes: Vec<String>,
}

/// Precomputed reverse-lookup indexes for dHash conversion and downstream fixers.
#[derive(Debug, Clone, Default)]
pub struct CharacterDHashIndex {
    targets: Vec<ResolvedDHashTarget>,
    /// Any known 8-char hash (canonical, replace, or LOD derive) -> index in `targets`.
    by_hash: HashMap<String, usize>,
    /// `(component_id, ps-t slot)` -> candidate indices in `targets`.
    by_comp_slot: HashMap<(u32, u32), Vec<usize>>,
    /// `(component_id, normalized meta.type)` -> candidate indices in `targets`.
    by_comp_type: HashMap<(u32, String), Vec<usize>>,
    /// 16-char lowercase `dhash` -> index in `targets`.
    by_dhash: HashMap<String, usize>,
}

impl CharacterDHashIndex {
    /// Builds deterministic lookup tables from `char_cfg` and `settings.shared_textures`.
    pub fn build(char_cfg: &CharacterConfig, shared_textures: &HashMap<String, SharedTextureNode>) -> Self {
        let mut index = Self::default();

        // 1. Register character-owned textures in deterministic key order.
        let mut char_keys: Vec<&String> = char_cfg.textures.keys().collect();
        char_keys.sort();

        for canon_key in char_keys {
            let Some(node) = char_cfg.textures.get(canon_key) else {
                continue;
            };
            if node.dh.is_empty() {
                continue;
            }
            let canon_low = canon_key.trim().to_ascii_lowercase();
            let comp_ids = node.meta.as_ref().map(|m| m.component_ids()).unwrap_or_default();
            let meta_type = node.meta.as_ref().map(|m| m.type_.clone()).unwrap_or_default();
            let state = node
                .meta
                .as_ref()
                .and_then(|m| m.state.as_deref())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let explicit_mc_bps = node
                .meta
                .as_ref()
                .and_then(|m| m.mc)
                .filter(|&v| v > 0.0 && v <= 1.0)
                .map(|v| (v * 10000.0).round() as u16);

            let mut dh_list = node.dh.clone();
            if let Some(mc_bps) = explicit_mc_bps {
                for e in &mut dh_list {
                    e.confidence_bps = Some(e.confidence_bps.map_or(mc_bps, |prev| prev.max(mc_bps)));
                }
            }

            // Collect non-LOD state derive entries whose target nodes also possess `dh`.
            let mut state_variants: Vec<(String, Vec<DHashEntry>)> = Vec::new();
            let mut state_variant_hashes: Vec<String> = Vec::new();
            let mut derive_states: Vec<&String> = node.derive.keys().collect();
            derive_states.sort();
            for state_name in derive_states {
                if state_name.eq_ignore_ascii_case("lod") {
                    continue;
                }
                let Some(state_hashes) = node.derive.get(state_name) else {
                    continue;
                };
                for sh in state_hashes {
                    let sh_low = sh.trim().to_ascii_lowercase();
                    let found_node = char_cfg
                        .textures
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(&sh_low))
                        .map(|(_, tn)| tn)
                        .filter(|tn| !tn.dh.is_empty());
                    if let Some(state_node) = found_node {
                        if !state_variant_hashes.contains(&sh_low) {
                            state_variant_hashes.push(sh_low.clone());
                        }
                        let mut variant_dh = state_node.dh.clone();
                        let state_mc_bps = state_node
                            .meta
                            .as_ref()
                            .and_then(|m| m.mc)
                            .filter(|&v| v > 0.0 && v <= 1.0)
                            .map(|v| (v * 10000.0).round() as u16);
                        if let Some(mc_bps) = state_mc_bps {
                            for e in &mut variant_dh {
                                e.confidence_bps = Some(e.confidence_bps.map_or(mc_bps, |prev| prev.max(mc_bps)));
                            }
                        }
                        state_variants.push((state_name.clone(), variant_dh));
                    }
                }
            }

            let target_idx = index.targets.len();
            let no_dhash = node.meta.as_ref().is_some_and(TextureMeta::is_dhash_disabled);
            let explicit_dh_bps = dh_list.iter().map(|e| e.confidence_bps).collect();
            index.targets.push(ResolvedDHashTarget {
                canonical_hash: canon_low.clone(),
                dh: dh_list,
                explicit_dh_bps,
                meta_type,
                state,
                component_ids: comp_ids.clone(),
                is_shared: false,
                no_dhash,
                state_variants,
                state_variant_hashes,
            });

            index.by_hash.insert(canon_low, target_idx);
            for rep in &node.replace {
                index
                    .by_hash
                    .entry(rep.trim().to_ascii_lowercase())
                    .or_insert(target_idx);
            }
            if let Some(lod_hashes) = node
                .derive
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("lod"))
                .map(|(_, v)| v)
            {
                for lh in lod_hashes {
                    index
                        .by_hash
                        .entry(lh.trim().to_ascii_lowercase())
                        .or_insert(target_idx);
                }
            }

            if let Some(meta) = &node.meta {
                let norm_type = meta.type_.trim().to_ascii_uppercase();
                for cid in &comp_ids {
                    if let Some(slots) = meta.slots_for_component(*cid) {
                        for slot in slots {
                            index.by_comp_slot.entry((*cid, slot)).or_default().push(target_idx);
                        }
                    }
                    if !norm_type.is_empty() {
                        index
                            .by_comp_type
                            .entry((*cid, norm_type.clone()))
                            .or_default()
                            .push(target_idx);
                    }
                }
            }

            for entry in &node.dh {
                index.by_dhash.entry(entry.dhash.clone()).or_insert(target_idx);
            }
        }

        // 2. Register all global shared textures (never override character-owned entries).
        // Entries without `dh` (e.g. `ea3b578e`) must still be registered so `is_shared` checks
        // prevent them from triggering legacy `CheckTextureOverride = ps-t*` preservation.
        let mut shared_keys: Vec<&String> = shared_textures.keys().collect();
        shared_keys.sort();
        for sh_key in shared_keys {
            let Some(sh_node) = shared_textures.get(sh_key) else {
                continue;
            };
            let sh_low = sh_key.trim().to_ascii_lowercase();
            let target_idx = index.targets.len();
            let explicit_dh_bps = sh_node.dh.iter().map(|e| e.confidence_bps).collect();
            index.targets.push(ResolvedDHashTarget {
                canonical_hash: sh_low.clone(),
                dh: sh_node.dh.clone(),
                explicit_dh_bps,
                meta_type: String::new(),
                state: None,
                component_ids: Vec::new(),
                is_shared: true,
                no_dhash: false,
                state_variants: Vec::new(),
                state_variant_hashes: Vec::new(),
            });
            index.by_hash.entry(sh_low).or_insert(target_idx);
            for rep in &sh_node.replace {
                index
                    .by_hash
                    .entry(rep.trim().to_ascii_lowercase())
                    .or_insert(target_idx);
            }
            for entry in &sh_node.dh {
                index.by_dhash.entry(entry.dhash.clone()).or_insert(target_idx);
            }
        }

        // 3. Auto-raise match_confidence when distinct textures of the same format exceed XXMI's 0.75 default.
        index.compute_collision_confidences();

        index
    }

    fn compute_peer_collision_bps(
        &self,
        owner: &ResolvedDHashTarget,
        entry: &DHashEntry,
        excluded_canonical_hashes: &HashSet<&str>,
    ) -> Option<u16> {
        self.compute_peer_collision_bps_inner(owner, entry, excluded_canonical_hashes, false)
    }

    fn compute_peer_collision_bps_inner(
        &self,
        owner: &ResolvedDHashTarget,
        entry: &DHashEntry,
        excluded_canonical_hashes: &HashSet<&str>,
        include_owner: bool,
    ) -> Option<u16> {
        let bits = u64::from_str_radix(&entry.dhash, 16).ok()?;
        let fmt = expand_dxgi_format_code(&entry.format).to_ascii_uppercase();
        let mut min_dist: Option<u32> = None;

        for peer in &self.targets {
            if (!include_owner && peer.canonical_hash == owner.canonical_hash)
                || excluded_canonical_hashes.contains(peer.canonical_hash.as_str())
            {
                continue;
            }
            // Only peers coexisting on an overlapping component (or global shared pools) can collide at draw time.
            let shares_component = peer.is_shared
                || owner.component_ids.is_empty()
                || peer.component_ids.is_empty()
                || owner.component_ids.iter().any(|c| peer.component_ids.contains(c));
            if !shares_component {
                continue;
            }
            for peer_entry in &peer.dh {
                if !expand_dxgi_format_code(&peer_entry.format)
                    .to_ascii_uppercase()
                    .eq(&fmt)
                {
                    continue;
                }
                let Ok(peer_bits) = u64::from_str_radix(&peer_entry.dhash, 16) else {
                    continue;
                };
                let dist = (bits ^ peer_bits).count_ones();
                // Identical 64-bit dhashes cannot be disambiguated by confidence; keep default/explicit threshold.
                if dist == 0 {
                    continue;
                }
                min_dist = Some(min_dist.map_or(dist, |m| m.min(dist)));
            }
        }

        let dist = min_dist?;
        let max_sim = 1.0 - (dist as f64 / 64.0);
        if max_sim >= 0.75 {
            // Keep dist=2 at 0.98 instead of 0.99 so 1-bit runtime mip/LOD drift (63/64 = 0.9844) still matches.
            let bps = if dist == 1 {
                9900
            } else {
                ((((max_sim + 0.02) * 100.0).ceil() as u16) * 100).min(9800)
            };
            Some(bps)
        } else {
            None
        }
    }

    pub fn effective_confidence_bps_excluding(
        &self,
        target: &ResolvedDHashTarget,
        entry_idx: usize,
        excluded_canonical_hashes: &HashSet<&str>,
    ) -> Option<u16> {
        let entry = target.dh.get(entry_idx)?;
        let auto = self.compute_peer_collision_bps(target, entry, excluded_canonical_hashes);
        let explicit = target.explicit_dh_bps.get(entry_idx).copied().flatten();
        match (explicit, auto) {
            (Some(e), Some(a)) => Some(e.max(a)),
            (Some(e), None) => Some(e),
            (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    fn compute_collision_confidences(&mut self) {
        let no_exclusions: HashSet<&str> = HashSet::new();
        let all_updates: Vec<(Vec<Option<u16>>, Vec<Vec<Option<u16>>>)> = (0..self.targets.len())
            .map(|idx| {
                if self.targets[idx].is_shared {
                    return (Vec::new(), Vec::new());
                }
                let owner = &self.targets[idx];
                let dh_updates = owner
                    .dh
                    .iter()
                    .map(|e| self.compute_peer_collision_bps(owner, e, &no_exclusions))
                    .collect();
                let var_updates = owner
                    .state_variants
                    .iter()
                    .map(|(_, list)| {
                        list.iter()
                            .map(|e| self.compute_peer_collision_bps_inner(owner, e, &no_exclusions, true))
                            .collect()
                    })
                    .collect();
                (dh_updates, var_updates)
            })
            .collect();

        for (target, (dh_updates, var_updates)) in self.targets.iter_mut().zip(all_updates) {
            if target.is_shared {
                continue;
            }
            for (e, auto) in target.dh.iter_mut().zip(dh_updates) {
                if let Some(a) = auto {
                    e.confidence_bps = Some(e.confidence_bps.map_or(a, |prev| prev.max(a)));
                }
            }
            for ((_, list), autos) in target.state_variants.iter_mut().zip(var_updates) {
                for (e, auto) in list.iter_mut().zip(autos) {
                    if let Some(a) = auto {
                        e.confidence_bps = Some(e.confidence_bps.map_or(a, |prev| prev.max(a)));
                    }
                }
            }
        }
    }

    pub fn resolve_by_hash(&self, hash: &str) -> Option<&ResolvedDHashTarget> {
        let idx = self.by_hash.get(&hash.trim().to_ascii_lowercase())?;
        self.targets.get(*idx)
    }

    pub fn resolve_by_component_slot(&self, comp_id: u32, slot_id: u32) -> Vec<&ResolvedDHashTarget> {
        let Some(indices) = self.by_comp_slot.get(&(comp_id, slot_id)) else {
            return Vec::new();
        };
        indices.iter().filter_map(|&i| self.targets.get(i)).collect()
    }

    pub fn resolve_by_component_type(&self, comp_id: u32, meta_type: &str) -> Vec<&ResolvedDHashTarget> {
        let norm = meta_type.trim().to_ascii_uppercase();
        if norm.is_empty() {
            return Vec::new();
        }
        let Some(indices) = self.by_comp_type.get(&(comp_id, norm)) else {
            return Vec::new();
        };
        indices.iter().filter_map(|&i| self.targets.get(i)).collect()
    }

    pub fn resolve_by_dhash(&self, dhash: &str) -> Option<&ResolvedDHashTarget> {
        let idx = self.by_dhash.get(&dhash.trim().to_ascii_lowercase())?;
        self.targets.get(*idx)
    }

    /// Returns all non-shared, dHash-enabled targets belonging to `comp_id`.
    pub fn targets_for_component(&self, comp_id: u32) -> Vec<&ResolvedDHashTarget> {
        self.targets
            .iter()
            .filter(|t| !t.is_shared && !t.no_dhash && !t.dh.is_empty() && t.component_ids.contains(&comp_id))
            .collect()
    }

    /// Returns the configured `DHashEntry` list for `hash` (canonical, replace, or shared).
    pub fn dh_for_hash(&self, hash: &str) -> Option<&[DHashEntry]> {
        self.resolve_by_hash(hash).map(|t| t.dh.as_slice())
    }

    /// Returns true if no character or shared texture carries a `dhash` entry.
    pub fn is_empty(&self) -> bool {
        self.by_dhash.is_empty()
    }

    /// Returns true if at least one character-owned (non-shared) texture carries a `dhash` entry.
    pub fn has_character_dhashes(&self) -> bool {
        self.targets.iter().any(|t| !t.is_shared && !t.dh.is_empty())
    }

    /// Returns true if any character-owned or shared target carries a `DHashEntry` with `fmt_upper`.
    pub fn has_any_dh_format(&self, fmt_upper: &str) -> bool {
        self.targets.iter().any(|t| {
            t.dh.iter()
                .any(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt_upper))
                || t.state_variants.iter().any(|(_, list)| {
                    list.iter()
                        .any(|e| expand_dxgi_format_code(&e.format).eq_ignore_ascii_case(fmt_upper))
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{GlobalConfig, TextureNode};

    #[test]
    fn test_dxgi_shortcode_expansion() {
        assert_eq!(expand_dxgi_format_code("7u"), "BC7_UNORM");
        assert_eq!(expand_dxgi_format_code("7s"), "BC7_UNORM_SRGB");
        assert_eq!(expand_dxgi_format_code("3u"), "BC3_UNORM");
        assert_eq!(expand_dxgi_format_code("1u"), "BC1_UNORM");
        assert_eq!(expand_dxgi_format_code("1s"), "BC1_UNORM_SRGB");
        assert_eq!(expand_dxgi_format_code("r8"), "R8_UNORM");
        assert_eq!(expand_dxgi_format_code("b8"), "B8G8R8A8_UNORM");
        assert_eq!(expand_dxgi_format_code("b8s"), "B8G8R8A8_UNORM_SRGB");
        assert_eq!(expand_dxgi_format_code("r16g16b16a16_float"), "R16G16B16A16_FLOAT");
    }

    #[test]
    fn test_dhash_entry_parse_and_validation() {
        let ok = DHashEntry::parse("6C65C9E69684A58D:7u").unwrap();
        assert_eq!(ok.dhash, "6c65c9e69684a58d");
        assert_eq!(ok.format, "BC7_UNORM");

        assert!(DHashEntry::parse("badhex:7u").is_err());
        assert!(DHashEntry::parse("6c65c9e69684a58d").is_err());
        assert!(DHashEntry::parse("6c65c9e69684a58d:").is_err());
    }

    #[test]
    fn test_dhash_index_resolution_binds_and_states() {
        let json = r#"{
            "settings": {
                "shared_textures": {
                    "4bee4070": { "dh": "1a237358dd296387:7s", "replace": ["e5df00a8"] }
                }
            },
            "characters": {
                "TestChar": {
                    "textures": {
                        "22932116": {
                            "meta": { "id": 3, "type": "D", "slot": 3 },
                            "replace": ["f58624fb"],
                            "derive": { "LOD": ["ffccbf31"], "Charged": ["86c4b5fd"] },
                            "dh": "1111222233334444:7s"
                        },
                        "86c4b5fd": {
                            "meta": { "id": 3, "type": "D", "slot": 3 },
                            "dh": ["5555666677778888:7s", "9999aaaabbbbcccc:7s"]
                        },
                        "a506a70d": {
                            "meta": { "binds": { "2": [0, 1], "6": 2 } },
                            "dh": "0056c60b0f0f5448:3s"
                        }
                    }
                }
            }
        }"#;
        let cfg: GlobalConfig = serde_json::from_str(json).unwrap();
        let ch = cfg.characters_ref().get("TestChar").unwrap();
        let idx = CharacterDHashIndex::build(ch, &cfg.settings_ref().shared_textures);

        let by_lod = idx.resolve_by_hash("FFCCBF31").unwrap();
        assert_eq!(by_lod.canonical_hash, "22932116");
        assert_eq!(by_lod.state_variants.len(), 1);
        assert_eq!(by_lod.state_variants[0].0, "Charged");
        assert_eq!(by_lod.state_variants[0].1.len(), 2);

        let multi = idx.resolve_by_hash("a506a70d").unwrap();
        assert_eq!(multi.component_ids, vec![2, 6]);
        assert_eq!(idx.resolve_by_component_slot(2, 1).len(), 1);
        assert_eq!(idx.resolve_by_component_slot(6, 2).len(), 1);

        let shared = idx.resolve_by_hash("E5DF00A8").unwrap();
        assert!(shared.is_shared);
        assert_eq!(shared.dh[0].dhash, "1a237358dd296387");
    }

    #[test]
    fn test_component_scoped_collision_confidence() {
        let mut cfg = CharacterConfig::default();
        // Close 2-bit dhash peers on DIFFERENT components (C0 vs C5) must not raise each other's confidence.
        cfg.textures.insert(
            "aaaa0000".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![0],
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("0000000000000000:7s").unwrap()],
                ..Default::default()
            },
        );
        cfg.textures.insert(
            "bbbb0000".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![5],
                    slot: Some(vec![0]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("0000000000000003:7s").unwrap()],
                ..Default::default()
            },
        );
        // Peer on SAME component C5 (`00000000000000ff`, dist=6 from bbbb0000) MUST trigger auto confidence.
        cfg.textures.insert(
            "cccc0000".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![5],
                    slot: Some(vec![1]),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("00000000000000ff:7s").unwrap()],
                ..Default::default()
            },
        );
        let mut shared = HashMap::new();
        // Shared texture (`000000000000000f`, dist=4 from aaaa0000) MUST still collide with C0.
        shared.insert(
            "dddd0000".to_string(),
            SharedTextureNode {
                dh: vec![DHashEntry::parse("000000000000000f:7s").unwrap()],
                ..Default::default()
            },
        );

        let idx = CharacterDHashIndex::build(&cfg, &shared);
        let a = idx.resolve_by_hash("aaaa0000").unwrap();
        let b = idx.resolve_by_hash("bbbb0000").unwrap();
        // `aaaa0000` only collides with shared `dddd0000` (dist=4, sim=0.9375 -> 0.96), NOT with C5 `bbbb0000` (dist=2 -> 0.98).
        assert_eq!(a.dh[0].confidence_bps, Some(9600));
        // `bbbb0000` only collides with C5 sibling `cccc0000` (dist=6 -> sim=0.90625 -> 0.93) and shared `dddd0000` (dist=2 -> 0.98), NOT C0.
        assert_eq!(b.dh[0].confidence_bps, Some(9800));
    }

    #[test]
    fn state_variant_collision_confidence_includes_parent_dh() {
        let mut cfg = CharacterConfig::default();
        cfg.textures.insert(
            "bf997bb0".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "L".to_string(),
                    slot: Some(vec![1]),
                    state: Some("normal".to_string()),
                    ..Default::default()
                }),
                derive: HashMap::from([("Charged".to_string(), vec!["0c9de429".to_string()])]),
                dh: vec![DHashEntry::parse("2235378c2bac7532:3u").unwrap()],
                ..Default::default()
            },
        );
        cfg.textures.insert(
            "0c9de429".to_string(),
            TextureNode {
                meta: Some(TextureMeta {
                    id: vec![3],
                    type_: "L".to_string(),
                    slot: Some(vec![2, 7]),
                    state: Some("charged".to_string()),
                    ..Default::default()
                }),
                dh: vec![DHashEntry::parse("2237378c2bbc7434:3u").unwrap()],
                ..Default::default()
            },
        );

        let idx = CharacterDHashIndex::build(&cfg, &HashMap::new());
        let parent = idx.resolve_by_hash("bf997bb0").unwrap();
        assert_eq!(parent.dh[0].confidence_bps, Some(9500));
        let charged_entries = parent
            .state_variants
            .iter()
            .find(|(label, _)| label.eq_ignore_ascii_case("Charged"))
            .map(|(_, list)| list)
            .unwrap();
        assert_eq!(charged_entries[0].confidence_bps, Some(9500));
    }
}

// src-core/src/domain/texture_binding/target.rs

use std::collections::{HashMap, HashSet};

use crate::config::{CharacterConfig, DHashEntry, SharedTextureNode};

use super::expand_dh_specs;

/// Unified specification of a logical character/shared texture target regardless of how a mod binds it
/// (legacy `hash`, Pattern B `ps-tN`, dHash `ps-t[Filter*]`, or RabbitFX TSR channel).
#[derive(Debug, Default, Clone)]
pub struct TextureTarget {
    pub canonical_hash: Option<String>,
    pub all_hashes: HashSet<String>,
    pub dh: Vec<DHashEntry>,
    pub dh_specs: Vec<(String, String)>,
    pub component_ids: Vec<u32>,
    pub slots_by_component: HashMap<u32, Vec<u32>>,
    pub role_type: Option<String>,
    pub no_dhash: bool,
}

impl TextureTarget {
    /// Finds the first configured canonical texture hash for `(comp_id, role_type)` (e.g. `L`, `D`, `M`).
    pub fn find_hash_by_role(config: &CharacterConfig, comp_id: u32, role_type: &str) -> Option<String> {
        config.textures.iter().find_map(|(h, node)| {
            node.meta.as_ref().and_then(|m| {
                if m.type_.eq_ignore_ascii_case(role_type) && m.id.contains(&comp_id) {
                    Some(h.clone())
                } else {
                    None
                }
            })
        })
    }

    /// Resolves a target from a configured texture hash (or shared texture hash), expanding
    /// `replace` + `derive` hashes and `dh` entries.
    pub fn from_hash(
        config: &CharacterConfig,
        shared_textures: &HashMap<String, SharedTextureNode>,
        hash_key: &str,
    ) -> Self {
        let mut target = Self {
            canonical_hash: Some(hash_key.to_string()),
            ..Self::default()
        };
        target.all_hashes.insert(hash_key.to_ascii_lowercase());

        if let Some((canon, node)) = config.find_texture_by_hash(hash_key) {
            target.canonical_hash = Some(canon.clone());
            target.all_hashes.insert(canon.to_ascii_lowercase());
            for rep in &node.replace {
                target.all_hashes.insert(rep.to_ascii_lowercase());
            }
            for dh_list in node.derive.values() {
                for h in dh_list {
                    target.all_hashes.insert(h.to_ascii_lowercase());
                }
            }
            target.dh = node.dh.clone();
            target.dh_specs = expand_dh_specs(&node.dh);
            if let Some(meta) = &node.meta {
                target.component_ids = meta.component_ids();
                for &cid in &target.component_ids {
                    if let Some(slots) = meta.slots_for_component(cid) {
                        target.slots_by_component.insert(cid, slots);
                    }
                }
                if !meta.type_.trim().is_empty() {
                    target.role_type = Some(meta.type_.trim().to_ascii_uppercase());
                }
                target.no_dhash = meta.is_dhash_disabled();
            }
            return target;
        }

        if let Some((canon, sh)) = shared_textures.iter().find(|(k, n)| {
            k.eq_ignore_ascii_case(hash_key) || n.replace.iter().any(|r| r.eq_ignore_ascii_case(hash_key))
        }) {
            target.canonical_hash = Some(canon.clone());
            target.all_hashes.insert(canon.to_ascii_lowercase());
            for rep in &sh.replace {
                target.all_hashes.insert(rep.to_ascii_lowercase());
            }
            target.dh = sh.dh.clone();
            target.dh_specs = expand_dh_specs(&sh.dh);
        }

        target
    }

    /// Aggregates all texture nodes belonging to `(comp_id, role_type)` (e.g. Component 0 Diffuse).
    pub fn from_role(config: &CharacterConfig, comp_id: u32, role_type: &str) -> Self {
        let mut target = Self {
            role_type: Some(role_type.trim().to_ascii_uppercase()),
            component_ids: vec![comp_id],
            ..Self::default()
        };

        let mut matched_any = false;
        let mut all_no_dhash = true;
        for (base_hash, node) in &config.textures {
            let Some(meta) = &node.meta else {
                continue;
            };
            if meta.id.contains(&comp_id) && meta.type_.eq_ignore_ascii_case(role_type) {
                matched_any = true;
                all_no_dhash &= meta.is_dhash_disabled();
                target.all_hashes.insert(base_hash.to_ascii_lowercase());
                for old_h in &node.replace {
                    target.all_hashes.insert(old_h.to_ascii_lowercase());
                }
                for derive_hashes in node.derive.values() {
                    for h in derive_hashes {
                        target.all_hashes.insert(h.to_ascii_lowercase());
                    }
                }
                if let Some(slots) = meta.slots_for_component(comp_id) {
                    let entry = target.slots_by_component.entry(comp_id).or_default();
                    for s in slots {
                        if !entry.contains(&s) {
                            entry.push(s);
                        }
                    }
                }
                for dh_entry in &node.dh {
                    if !target.dh.contains(dh_entry) {
                        target.dh.push(dh_entry.clone());
                    }
                }
            }
        }
        target.no_dhash = matched_any && all_no_dhash;
        target.dh_specs = expand_dh_specs(&target.dh);
        target
    }

    /// Merges extra trigger hashes (and any matching `config.textures` `dh` entries) into this target.
    pub fn with_extra_hashes(mut self, config: &CharacterConfig, extra_hashes: &[String]) -> Self {
        if extra_hashes.is_empty() {
            return self;
        }
        let mut extra_set = HashSet::new();
        for h in extra_hashes {
            let low = h.trim().to_ascii_lowercase();
            if !low.is_empty() {
                self.all_hashes.insert(low.clone());
                extra_set.insert(low);
            }
        }
        for (base_hash, node) in &config.textures {
            if node.dh.is_empty() {
                continue;
            }
            let matches = extra_set.contains(&base_hash.to_ascii_lowercase())
                || node.replace.iter().any(|r| extra_set.contains(&r.to_ascii_lowercase()));
            if matches {
                for dh_entry in &node.dh {
                    if !self.dh.contains(dh_entry) {
                        self.dh.push(dh_entry.clone());
                    }
                }
            }
        }
        self.dh_specs = expand_dh_specs(&self.dh);
        self
    }
}

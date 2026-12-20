// src-core/src/domain/texture_binding/service.rs

use crate::{
    config::{CharacterConfig, CharacterDHashIndex},
    domain::{
        asset_inventory::ResourceInventory,
        control_flow::ControlFlowBlock,
        cst::{IniCstDocument, IniCstSection},
        dhash_lifecycle::ensure_filters_and_bind_to_components_with_index,
        options::FixerOptions,
        sections::rewrite_component_filter_values,
    },
};

use super::{query::TextureBindingQuery, target::TextureTarget};

/// Request parameters for dual-mode (`dHash` vs legacy `[TextureOverride*]`) binding injection.
#[derive(Debug, Clone)]
pub struct BindTargetRequest {
    pub template_cf: ControlFlowBlock,
    pub target_cids: Vec<u32>,
    pub anchor_res: Option<String>,
    pub legacy_section_name: String,
    pub legacy_anchor_section: Option<String>,
    pub wrap_object_detected_in_legacy: bool,
    pub ensure_object_detected_global_in_legacy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    BoundDHash,
    BoundLegacy,
    Unchanged,
}

/// Mutable facade providing unified dHash/Legacy binding and resource reference repair.
pub struct TextureBindingService<'a> {
    pub ini: &'a mut IniCstDocument,
    pub config: &'a CharacterConfig,
    pub options: &'a FixerOptions,
    dhash_index: Option<&'a CharacterDHashIndex>,
}

impl<'a> TextureBindingService<'a> {
    pub fn new(ini: &'a mut IniCstDocument, config: &'a CharacterConfig, options: &'a FixerOptions) -> Self {
        Self {
            ini,
            config,
            options,
            dhash_index: None,
        }
    }

    pub fn with_dhash_index(mut self, index: Option<&'a CharacterDHashIndex>) -> Self {
        self.dhash_index = index;
        self
    }

    pub fn query(&self) -> TextureBindingQuery<'_> {
        TextureBindingQuery::new(self.ini)
    }

    /// Ensures `[res_name]` exists with normalized `filename`, inserting after `anchor_section`
    /// if newly created and the anchor section is present.
    pub fn ensure_resource_section(&mut self, res_name: &str, filename: &str, anchor_section: Option<&str>) -> bool {
        let clean_filename = filename
            .trim()
            .trim_matches('"')
            .trim_start_matches(|c| c == '/' || c == '\\');

        if let Some(mut res_view) = self.ini.as_resource_mut(res_name) {
            if res_view.filename().as_deref() != Some(clean_filename) {
                res_view.set_filename(clean_filename);
                return true;
            }
            return false;
        }

        let mut res_sec = IniCstSection::new(res_name);
        res_sec.as_resource_view_mut().set_filename(clean_filename);
        if let Some(anchor) = anchor_section {
            if self.ini.insert_section_after(anchor, res_sec.clone()) {
                return true;
            }
        }
        self.ini.sections.push(res_sec);
        true
    }

    /// Binds `target` using dHash filters (when enabled and `dh` entries + target components exist)
    /// or falls back to creating `[req.legacy_section_name]`.
    pub fn bind_target(&mut self, target: &TextureTarget, req: BindTargetRequest) -> BindOutcome {
        let existing_cids: Vec<u32> = self.ini.sections.iter().filter_map(|s| s.component_id()).collect();
        let active_cids: Vec<u32> = if !req.target_cids.is_empty() {
            req.target_cids
                .into_iter()
                .filter(|cid| existing_cids.contains(cid))
                .collect()
        } else if !target.component_ids.is_empty() {
            target
                .component_ids
                .iter()
                .copied()
                .filter(|cid| existing_cids.contains(cid))
                .collect()
        } else {
            existing_cids.clone()
        };

        if self.options.enable_dhash_convert && !target.no_dhash && !target.dh.is_empty() && !active_cids.is_empty() {
            let modified = ensure_filters_and_bind_to_components_with_index(
                self.ini,
                self.config,
                &target.dh,
                &active_cids,
                &req.template_cf,
                req.anchor_res.as_deref(),
                self.dhash_index,
            );
            return if modified {
                BindOutcome::BoundDHash
            } else {
                BindOutcome::Unchanged
            };
        }

        let mut modified = false;
        if req.ensure_object_detected_global_in_legacy {
            let mut consts_view = self.ini.ensure_constants();
            if !consts_view.has_global("$object_detected") {
                consts_view.prepend_global("$object_detected", "0");
                modified = true;
            }
            for &cid in &active_cids {
                if let Some(mut comp) = self.ini.as_component_mut(cid) {
                    if comp.ensure_object_detected_flag() {
                        modified = true;
                    }
                }
            }
        }

        if !self.ini.has_section(&req.legacy_section_name) {
            let hash_val = target.canonical_hash.as_deref().unwrap_or("");
            let mut new_sec = IniCstSection::new(&req.legacy_section_name);
            {
                let mut ovr_view = new_sec.as_texture_override_view_mut();
                if !hash_val.is_empty() {
                    ovr_view.set_hash(hash_val);
                }
                ovr_view.set_match_priority("0");
            }

            if req.wrap_object_detected_in_legacy {
                let mut cf = req.template_cf;
                cf.strip_outer_object_detected();
                new_sec.lines.push("if $object_detected".to_string());
                new_sec.lines.extend(cf.to_lines_with_base_indent("    "));
                new_sec.lines.push("endif".to_string());
            } else {
                new_sec.lines.extend(req.template_cf.to_lines());
            }

            let anchor_name = req
                .legacy_anchor_section
                .or_else(|| self.ini.iter_texture_overrides().last().map(|s| s.name.clone()));
            let inserted = anchor_name
                .as_deref()
                .is_some_and(|anchor| self.ini.insert_section_after(anchor, new_sec.clone()));
            if !inserted {
                self.ini.sections.push(new_sec);
            }
            modified = true;
        }

        if modified {
            BindOutcome::BoundLegacy
        } else {
            BindOutcome::Unchanged
        }
    }

    /// Repairs missing/null resource references across both legacy `[TextureOverride*]` (`this = ...`)
    /// and component `ps-t[Filter*] = ...` bindings for `target`.
    pub fn repair_invalid_references(
        &mut self,
        target: &TextureTarget,
        inventory: &ResourceInventory,
        fallback_res: &str,
    ) -> bool {
        let mut modified = false;
        let query = TextureBindingQuery::new(self.ini);
        let matching_indices = query.matching_legacy_override_indices(target);
        let filter_names = query.matching_filter_names(target);

        for sec_idx in matching_indices {
            let all_this = self.ini.sections[sec_idx].get_all_values("this");
            let has_invalid = all_this.is_empty() || all_this.iter().any(|v| !inventory.is_resource_ref_valid(v));
            if !has_invalid {
                continue;
            }

            let sec_mut = &mut self.ini.sections[sec_idx];
            let mut cf = sec_mut.to_control_flow();
            let mut replaced_any = false;
            cf.transform_resource_bindings(|key, val| {
                if key.eq_ignore_ascii_case("this") && !inventory.is_resource_ref_valid(val) {
                    replaced_any = true;
                    Some(fallback_res.to_string())
                } else {
                    None
                }
            });

            if !replaced_any && all_this.is_empty() {
                sec_mut
                    .as_texture_override_view_mut()
                    .set_object_detected_this(fallback_res);
            } else {
                sec_mut.apply_control_flow(&cf);
            }
            modified = true;
        }

        if !filter_names.is_empty()
            && rewrite_component_filter_values(self.ini, &filter_names, |val| {
                (!inventory.is_resource_ref_valid(val)).then(|| format!("ref {}", fallback_res))
            })
        {
            modified = true;
        }

        modified
    }
}

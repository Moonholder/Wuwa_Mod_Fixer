// src-core/src/domain/filter_registry.rs

use std::collections::{HashMap, HashSet};

use crate::{
    config::{DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        cst::{IniCstDocument, IniCstSection},
        sections::{FilterSectionView, build_filter_section},
    },
};

struct PendingFilterInsert {
    section: IniCstSection,
    anchor_section: Option<String>,
}

/// Manages deduplicated `[Filter*]` section registration, hybrid naming, confidence updates,
/// and deterministic document insertion order.
pub struct FilterRegistry {
    by_spec: HashMap<(String, String), String>,
    used_names: HashSet<String>,
    resource_usage: HashMap<(String, String), HashSet<String>>,
    pending_inserts: Vec<PendingFilterInsert>,
    pending_conf_updates: HashMap<String, (u16, String)>,
}

impl FilterRegistry {
    /// Indexes existing `[Filter*]` sections already present in `ini`.
    pub fn from_document(ini: &IniCstDocument) -> Self {
        let mut by_spec = HashMap::new();
        let mut used_names = HashSet::new();

        for sec in ini.iter_filters() {
            used_names.insert(sec.name.to_ascii_lowercase());
            let mut sec_clone = sec.clone();
            let view = FilterSectionView::new(&mut sec_clone);
            if let (Some(fmt), Some(dh)) = (view.match_format(), view.match_dhash()) {
                by_spec
                    .entry((fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase()))
                    .or_insert_with(|| sec.name.clone());
            }
        }

        Self {
            by_spec,
            used_names,
            resource_usage: HashMap::new(),
            pending_inserts: Vec::new(),
            pending_conf_updates: HashMap::new(),
        }
    }

    /// Records a resource symbol binding to `(fmt_upper, dh_low)` so hybrid naming detects sharing.
    pub fn record_resource_usage(&mut self, fmt_upper: &str, dh_low: &str, res_name: &str) {
        let low = res_name.trim().to_ascii_lowercase();
        if low.is_empty() || low == "null" || low == "none" {
            return;
        }
        self.resource_usage
            .entry((fmt_upper.to_string(), dh_low.to_string()))
            .or_default()
            .insert(low);
    }

    /// Computes canonical semantic filter name (`Filter_C{cid}_{Type}_{dh8}`, etc.) when shared.
    pub fn semantic_target_name(target: &ResolvedDHashTarget, dh_low: &str) -> String {
        let short_dh = crate::infra::ini_syntax::truncate_chars(dh_low, 8);
        let single_cid = (target.component_ids.len() == 1).then(|| target.component_ids[0]);
        let ty: String = target
            .meta_type
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let opt_ty = (!ty.is_empty()).then_some(ty.as_str());

        match (single_cid, opt_ty) {
            (Some(cid), Some(t)) => format!("Filter_C{}_{}_{}", cid, t, short_dh),
            (Some(cid), None) => format!("Filter_C{}_{}", cid, short_dh),
            (None, Some(t)) => format!("Filter_{}_{}", t, short_dh),
            (None, None) => format!("Filter_{}", short_dh),
        }
    }

    fn derive_base_name(anchor_section: Option<&str>, dh_low: &str) -> String {
        if let Some(raw) = anchor_section {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if let Some(suffix) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "resource") {
                    if !suffix.is_empty() && !suffix.starts_with(['\\', '/']) {
                        return format!("Filter{}", suffix);
                    }
                }
                if !trimmed.starts_with(['\\', '/']) {
                    return format!("Filter{}", trimmed);
                }
            }
        }
        format!("Filter_{}", dh_low)
    }

    /// Ensures a filter section exists for `entry`, deriving name from `anchor_section`.
    pub fn ensure_filter(&mut self, entry: &DHashEntry, anchor_section: Option<&str>) -> String {
        self.ensure_filter_with_hint(entry, anchor_section, anchor_section, None)
    }

    /// Ensures a filter section exists for `entry` with hybrid single/multi-resource naming.
    pub fn ensure_filter_with_hint(
        &mut self,
        entry: &DHashEntry,
        anchor_section: Option<&str>,
        name_hint: Option<&str>,
        semantic_name: Option<&str>,
    ) -> String {
        let fmt_expanded = expand_dxgi_format_code(&entry.format);
        let fmt_upper = fmt_expanded.trim().to_ascii_uppercase();
        let dh_low = entry.dhash.trim().to_ascii_lowercase();
        let key = (fmt_upper.clone(), dh_low.clone());
        let conf_str = entry.confidence_str();

        if let Some(existing) = self.by_spec.get(&key) {
            if let (Some(bps), Some(cs)) = (entry.confidence_bps, conf_str) {
                let sec_key = existing.to_ascii_lowercase();
                let replace = self
                    .pending_conf_updates
                    .get(&sec_key)
                    .is_none_or(|(prev_bps, _)| bps > *prev_bps);
                if replace {
                    self.pending_conf_updates.insert(sec_key, (bps, cs));
                }
            }
            return existing.clone();
        }

        let shared_by_multiple_resources = self.resource_usage.get(&key).is_some_and(|set| set.len() > 1);
        let base_candidate = if shared_by_multiple_resources {
            semantic_name
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("Filter_{}", crate::infra::ini_syntax::truncate_chars(&dh_low, 8)))
        } else {
            Self::derive_base_name(name_hint.or(anchor_section), &dh_low)
        };

        let name = if !self.used_names.contains(&base_candidate.to_ascii_lowercase()) {
            base_candidate
        } else {
            let mut idx = 2usize;
            loop {
                let numbered = format!("{}_{}", base_candidate, idx);
                if !self.used_names.contains(&numbered.to_ascii_lowercase()) {
                    break numbered;
                }
                idx += 1;
            }
        };

        self.used_names.insert(name.to_ascii_lowercase());
        self.by_spec.insert(key, name.clone());
        self.pending_inserts.push(PendingFilterInsert {
            section: build_filter_section(&name, &fmt_upper, &dh_low, conf_str.as_deref()),
            anchor_section: anchor_section.map(|s| s.to_string()),
        });
        name
    }

    /// Flushes queued filter inserts and confidence upgrades into `ini`.
    pub fn flush_into(self, ini: &mut IniCstDocument) -> bool {
        let mut modified = false;

        if !self.pending_conf_updates.is_empty() {
            for sec in &mut ini.sections {
                if !sec.is_filter_section() {
                    continue;
                }
                if let Some((bps, cs)) = self.pending_conf_updates.get(&sec.name.to_ascii_lowercase()) {
                    if FilterSectionView::new(sec).ensure_confidence(*bps, cs) {
                        modified = true;
                    }
                }
            }
        }

        let mut last_inserted_for_anchor: HashMap<String, String> = HashMap::new();
        for pending in self.pending_inserts {
            modified = true;
            if let Some(ref anchor) = pending.anchor_section {
                let anchor_low = anchor.to_ascii_lowercase();
                let insert_after = last_inserted_for_anchor
                    .get(&anchor_low)
                    .map(|s| s.as_str())
                    .unwrap_or(anchor.as_str());
                if ini.insert_section_after(insert_after, pending.section.clone()) {
                    last_inserted_for_anchor.insert(anchor_low, pending.section.name.clone());
                    continue;
                }
            }
            ini.sections.push(pending.section);
        }
        modified
    }
}

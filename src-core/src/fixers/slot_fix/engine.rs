// src-core/src/fixers/slot_fix/engine.rs
// Document-level planning and transactional writeback orchestration for slot_fix.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
};

use crate::{
    config::{CharacterConfig, CompiledSlotRule},
    domain::cst::IniCstDocument,
};

use super::{
    analyzer::{ComponentState, RemoteComponentContext, analyze_component_ext},
    cross_file::CrossFileIndex,
    scope::{compute_scope, find_roots, isolate_shared_sections_ext, lower_index},
    session::SlotFixSession,
};

/// Aggregate result of one `apply_to_document` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotFixOutcome {
    pub modified: bool,
    /// Statements whose slot identifier actually moved.
    pub shifted: usize,
    /// Statements whose slot stayed identical and only an anchor was written.
    pub pinned: usize,
    /// Anchored statements recomputed from `orig` because `rev` changed.
    pub upgraded: usize,
    pub ambiguous: usize,
}

/// One statement rewrite, plus the anchor line that must precede it.
#[derive(Debug, Clone)]
pub struct PlannedWrite {
    pub sec_idx: usize,
    /// Index of the statement line inside `sec.lines`.
    pub line_idx: usize,
    /// Index of the existing anchor line to replace, when `line_idx - 1` already
    /// carries an anchor of this rule (avoids stacking anchors).
    pub anchor_idx: Option<usize>,
    pub new_line: String,
    pub new_anchor_line: String,
    /// `true` when the slot identifier actually changed (otherwise it was pinned).
    pub moved: bool,
}

/// Applies all planned writes, rebuilding each affected section line by line so
/// that inserted anchor lines can never invalidate a planned index.
pub fn apply_planned_writes(ini: &mut IniCstDocument, writes: &[PlannedWrite]) -> usize {
    let mut by_section: HashMap<usize, Vec<&PlannedWrite>> = HashMap::new();
    for write in writes {
        by_section.entry(write.sec_idx).or_default().push(write);
    }

    let mut applied = 0usize;
    for (sec_idx, list) in by_section {
        let Some(sec) = ini.sections.get_mut(sec_idx) else {
            continue;
        };

        let mut per_line: HashMap<usize, &PlannedWrite> = HashMap::new();
        let mut replaced_anchor: HashSet<usize> = HashSet::new();
        for write in list {
            per_line.insert(write.line_idx, write);
            if let Some(anchor_idx) = write.anchor_idx {
                replaced_anchor.insert(anchor_idx);
            }
        }

        let mut rebuilt: Vec<String> = Vec::with_capacity(sec.lines.len() + per_line.len());
        let mut changed = false;
        for (idx, line) in sec.lines.iter().enumerate() {
            if replaced_anchor.contains(&idx) {
                changed = true;
                continue;
            }
            match per_line.get(&idx) {
                Some(write) => {
                    rebuilt.push(write.new_anchor_line.clone());
                    rebuilt.push(write.new_line.clone());
                    changed = true;
                }
                None => rebuilt.push(line.clone()),
            }
        }
        // Only claim a mutation when the rebuilt body really differs: a planned
        // write that happens to be byte identical must not count as a change,
        // otherwise the caller would rewrite (and back up) an unchanged file.
        if changed && rebuilt != sec.lines {
            sec.lines = rebuilt;
            applied += per_line.len();
        }
    }
    applied
}

/// Applies the slot-fix rule to one document, in place.
///
/// `co_mutated_sections` carries the sections whose `vb0` hash was rewritten
/// earlier in this same session (pipeline Step 1) — the Level 2 short-circuit.
pub fn apply_to_document(
    ini: &mut IniCstDocument,
    rule: &CompiledSlotRule,
    config: &CharacterConfig,
    co_mutated_sections: &HashSet<String>,
    ini_path: &Path,
    session: &SlotFixSession,
) -> SlotFixOutcome {
    apply_to_document_filtered(ini, rule, config, co_mutated_sections, ini_path, session, None)
}

struct ComponentUnit {
    root_name: String,
    is_local_root: bool,
    entry_names: Vec<String>,
    remote_unmarked: Vec<(String, bool)>,
    remote_co_mutated: bool,
    remote_root_path: Option<PathBuf>,
}

fn collect_unit_scope(ini: &IniCstDocument, index: &HashMap<String, usize>, entry_names: &[String]) -> Vec<usize> {
    let mut all: BTreeSet<usize> = BTreeSet::new();
    for name in entry_names {
        if let Some(&idx) = index.get(&name.to_ascii_lowercase()) {
            all.extend(compute_scope(ini, index, idx));
        }
    }
    all.into_iter().collect()
}

/// Same as [`apply_to_document`] but only touches the component owning
/// `only_section` and forces its state — used by phase 2.
pub fn apply_to_document_filtered(
    ini: &mut IniCstDocument,
    rule: &CompiledSlotRule,
    config: &CharacterConfig,
    co_mutated_sections: &HashSet<String>,
    ini_path: &Path,
    session: &SlotFixSession,
    forced: Option<(&str, ComponentState)>,
) -> SlotFixOutcome {
    let mut outcome = SlotFixOutcome::default();

    let cross_file = session
        .cross_file
        .clone()
        .or_else(|| CrossFileIndex::discover_around(ini_path));
    let mut cf_plan = cross_file
        .as_ref()
        .map(|cf| cf.plan_for_document(ini_path, rule, config))
        .unwrap_or_default();

    let local_roots = find_roots(ini, rule);
    let mut units: Vec<ComponentUnit> = Vec::new();
    let mut extra_redirect_map: HashMap<String, String> = HashMap::new();
    for root_idx in &local_roots {
        let root_name = ini.sections[*root_idx].name.clone();
        let remote_info = cf_plan
            .local_root_info
            .remove(&root_name.to_ascii_lowercase())
            .unwrap_or_default();
        extra_redirect_map.extend(remote_info.remote_redirect_map);
        units.push(ComponentUnit {
            root_name: root_name.clone(),
            is_local_root: true,
            entry_names: vec![root_name],
            remote_unmarked: remote_info.remote_unmarked_stmts,
            remote_co_mutated: false,
            remote_root_path: None,
        });
    }

    for rr in cf_plan.remote_roots {
        units.push(ComponentUnit {
            root_name: rr.root_name,
            is_local_root: false,
            entry_names: rr.entry_sections_in_target,
            remote_unmarked: rr.remote_unmarked_stmts,
            remote_co_mutated: rr.remote_co_mutated,
            remote_root_path: Some(rr.root_file),
        });
    }

    if let Some((only_section, _)) = forced {
        let index = lower_index(ini);
        let target = only_section.to_ascii_lowercase();
        units.retain(|u| {
            if u.root_name.eq_ignore_ascii_case(only_section) {
                return true;
            }
            let scope = collect_unit_scope(ini, &index, &u.entry_names);
            scope
                .iter()
                .any(|idx| ini.sections[*idx].name.to_ascii_lowercase() == target)
        });
    }
    if units.is_empty() {
        return outcome;
    }

    // ── Shared sub-section protection ───────────────────────────────────────
    {
        let index = lower_index(ini);
        let mut local_root_indices: Vec<usize> = Vec::new();
        let mut scope_of: HashMap<usize, Vec<usize>> = HashMap::new();
        for (unit_idx, unit) in units.iter().enumerate() {
            let scope = collect_unit_scope(ini, &index, &unit.entry_names);
            if unit.is_local_root {
                if let Some(&root_idx) = index.get(&unit.root_name.to_ascii_lowercase()) {
                    local_root_indices.push(root_idx);
                }
            }
            scope_of.insert(unit_idx, scope);
        }
        if isolate_shared_sections_ext(
            ini,
            &local_root_indices,
            &scope_of,
            &cf_plan.foreign_polluted_sections_in_target,
            &extra_redirect_map,
            rule,
        ) {
            outcome.modified = true;
        }
    }

    // If a cross-file entry section was cloned for isolation, point remote units to the clone.
    let suffix = format!("_{}", rule.rule_id);
    let index = lower_index(ini);
    for unit in &mut units {
        if !unit.is_local_root {
            for entry in &mut unit.entry_names {
                let cloned = format!("{entry}{suffix}");
                if index.contains_key(&cloned.to_ascii_lowercase()) {
                    *entry = cloned;
                }
            }
        }
    }

    let co_mutated_lower: HashSet<String> = co_mutated_sections
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();

    for unit in units {
        let scope = collect_unit_scope(ini, &index, &unit.entry_names);
        if scope.is_empty() {
            continue;
        }
        let remote_ctx = RemoteComponentContext {
            unmarked_stmts: &unit.remote_unmarked,
            co_mutated: unit.remote_co_mutated,
            root_path: unit.remote_root_path.as_deref(),
        };
        let component = analyze_component_ext(
            ini,
            &scope,
            rule,
            config,
            &co_mutated_lower,
            ini_path,
            &unit.root_name,
            session,
            forced.as_ref().map(|(s, st)| (*s, st)),
            Some(&remote_ctx),
        );

        match component.state {
            ComponentState::Ambiguous { .. } | ComponentState::MixedEpochConflict => {
                outcome.ambiguous += 1;
                if let Some(item) = component.ambiguous_item {
                    session.push_ambiguous(item);
                }
            }
            ComponentState::DeterminedEpoch(_) => {
                if !component.writes.is_empty() {
                    let applied = apply_planned_writes(ini, &component.writes);
                    if applied > 0 {
                        outcome.modified = true;
                        for write in &component.writes {
                            if write.moved {
                                outcome.shifted += 1;
                            } else if write.anchor_idx.is_none() {
                                outcome.pinned += 1;
                            }
                        }
                    }
                }
                outcome.upgraded += component.upgraded_count;
            }
        }

        for event in component.events {
            session.emit(event);
        }
    }

    outcome
}

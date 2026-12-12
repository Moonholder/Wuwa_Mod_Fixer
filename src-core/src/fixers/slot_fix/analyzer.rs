// src-core/src/fixers/slot_fix/analyzer.rs
// Read-only component state analysis, epoch resolution, and statement plan construction.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

use crate::{
    config::{CharacterConfig, CompiledSlotRule},
    domain::cst::IniCstDocument,
    events::{SlotFixChange, SlotFixEvent, SlotFixStatus},
};

use super::{
    anchor::{WmfAnchor, compute_stmt_sig, format_wmf_anchor_line, indent_of, parse_wmf_anchor_line},
    engine::PlannedWrite,
    lineage::lineage_state,
    scope::section_headers,
    session::{AmbiguousLinePreview, AmbiguousSlotItem, OverlapPolicy, SlotFixSession, short_hash_id},
    statement::parse_slot_statement,
};

/// Deterministic verdict for one component scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentState {
    /// Deterministically resolved to epoch `base_rev`.
    DeterminedEpoch(u32),
    /// Ambiguous with multiple candidate epochs having non-equivalent outcomes.
    Ambiguous { candidate_epochs: Vec<u32> },
    /// Conflicting slots from disjoint revisions in the same section.
    MixedEpochConflict,
}

impl Default for ComponentState {
    fn default() -> Self {
        Self::DeterminedEpoch(0)
    }
}

impl ComponentState {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::DeterminedEpoch(_) => "epoch_determined",
            Self::Ambiguous { .. } => "undecidable_overlap",
            Self::MixedEpochConflict => "mixed_epoch_conflict",
        }
    }
}

#[derive(Default)]
pub struct ComponentAnalysis {
    pub state: ComponentState,
    pub writes: Vec<PlannedWrite>,
    pub events: Vec<SlotFixEvent>,
    pub ambiguous_item: Option<AmbiguousSlotItem>,
    pub upgraded_count: usize,
}

/// One unanchored statement collected for the Levels 2..5 funnel.
pub struct Unmarked {
    pub sec_idx: usize,
    pub line_idx: usize,
    pub anchor_idx: Option<usize>,
    pub slot: String,
    pub is_null_clear: bool,
    pub line_number: usize,
    pub raw_code: String,
}

pub struct RemoteComponentContext<'a> {
    pub unmarked_stmts: &'a [(String, bool)],
    pub co_mutated: bool,
    pub root_path: Option<&'a Path>,
}

fn intersect_valid_epochs(slots: &BTreeSet<String>, rule: &CompiledSlotRule) -> Vec<u32> {
    let mut candidate_set: Option<BTreeSet<u32>> = None;
    for slot in slots {
        let epochs = rule.valid_epochs.get(slot).cloned().unwrap_or_default();
        let set: BTreeSet<u32> = epochs.into_iter().collect();
        match &mut candidate_set {
            None => candidate_set = Some(set),
            Some(c) => *c = c.intersection(&set).copied().collect(),
        }
    }
    candidate_set.map(|s| s.into_iter().collect()).unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_component(
    ini: &IniCstDocument,
    scope: &[usize],
    rule: &CompiledSlotRule,
    config: &CharacterConfig,
    co_mutated_lower: &HashSet<String>,
    ini_path: &Path,
    root_name: &str,
    session: &SlotFixSession,
    forced: Option<(&str, &ComponentState)>,
) -> ComponentAnalysis {
    analyze_component_ext(
        ini,
        scope,
        rule,
        config,
        co_mutated_lower,
        ini_path,
        root_name,
        session,
        forced,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_component_ext(
    ini: &IniCstDocument,
    scope: &[usize],
    rule: &CompiledSlotRule,
    config: &CharacterConfig,
    co_mutated_lower: &HashSet<String>,
    ini_path: &Path,
    root_name: &str,
    session: &SlotFixSession,
    forced: Option<(&str, &ComponentState)>,
    remote: Option<&RemoteComponentContext<'_>>,
) -> ComponentAnalysis {
    let headers = section_headers(ini);
    let rel = session.rel_path(ini_path);
    let mod_folder = {
        let folder = SlotFixSession::mod_folder_of(&rel);
        if folder.is_empty() {
            // The .ini sits directly in the selected root: fall back to its own
            // directory name so the GUI drawer can still group it by mod package.
            ini_path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        } else {
            folder
        }
    };

    // ── Level 1: the standalone anchor on the preceding line ───────────────
    let mut writes: Vec<PlannedWrite> = Vec::new();
    let mut changes: Vec<SlotFixChange> = Vec::new();
    let mut unmarked: Vec<Unmarked> = Vec::new();
    let mut unmarked_slots: BTreeSet<String> = BTreeSet::new();
    let mut unmarked_non_null_slots: BTreeSet<String> = BTreeSet::new();
    let mut upgraded_count = 0usize;

    for &sec_idx in scope {
        let Some(sec) = ini.sections.get(sec_idx) else {
            continue;
        };
        for (line_idx, raw_line) in sec.lines.iter().enumerate() {
            let Some(stmt) = parse_slot_statement(raw_line) else {
                continue;
            };
            let line_number = headers.get(sec_idx).copied().unwrap_or(0) + 1 + line_idx;

            // The anchor for this statement lives on the line immediately above.
            let prev_idx = line_idx.checked_sub(1);
            let own_anchor = prev_idx.and_then(|idx| {
                let parsed = sec.lines.get(idx).and_then(|line| parse_wmf_anchor_line(line))?;
                if parsed.rule_id == rule.rule_id {
                    Some((idx, parsed))
                } else {
                    None
                }
            });

            let Some((anchor_idx, anchor)) = own_anchor else {
                if rule.is_affected(&stmt.slot) {
                    if !stmt.is_null_clear {
                        unmarked_non_null_slots.insert(stmt.slot.clone());
                    }
                    unmarked_slots.insert(stmt.slot.clone());
                    unmarked.push(Unmarked {
                        sec_idx,
                        line_idx,
                        anchor_idx: None,
                        slot: stmt.slot.clone(),
                        is_null_clear: stmt.is_null_clear,
                        line_number,
                        raw_code: raw_line.trim().to_string(),
                    });
                }
                continue;
            };

            // A user edit invalidates the anchor: demote to "unmarked".
            if anchor.sig != compute_stmt_sig(raw_line) {
                if rule.is_affected(&stmt.slot) {
                    if !stmt.is_null_clear {
                        unmarked_non_null_slots.insert(stmt.slot.clone());
                    }
                    unmarked_slots.insert(stmt.slot.clone());
                    unmarked.push(Unmarked {
                        sec_idx,
                        line_idx,
                        anchor_idx: Some(anchor_idx),
                        slot: stmt.slot.clone(),
                        is_null_clear: stmt.is_null_clear,
                        line_number,
                        raw_code: raw_line.trim().to_string(),
                    });
                }
                continue;
            }
            if anchor.rev == rule.latest_rev {
                // UpToDate: byte-identical, never touched.
                continue;
            }

            // NeedsRevUpgrade: ignore current slot, recompute from orig at base_rev.
            let target = rule
                .closures
                .get(&anchor.base_rev)
                .and_then(|m| m.get(&anchor.orig_slot))
                .cloned()
                .unwrap_or_else(|| stmt.slot.clone());
            let new_line = if target != stmt.slot {
                stmt.rewrite(raw_line, &target)
            } else {
                raw_line.clone()
            };
            let new_anchor_line = format_wmf_anchor_line(
                indent_of(raw_line),
                &WmfAnchor {
                    rule_id: rule.rule_id.clone(),
                    rev: rule.latest_rev,
                    base_rev: anchor.base_rev,
                    orig_slot: anchor.orig_slot.clone(),
                    sig: compute_stmt_sig(&new_line),
                },
            );
            if new_line != *raw_line || new_anchor_line != sec.lines[anchor_idx] {
                upgraded_count += 1;
                changes.push(SlotFixChange {
                    line: line_number,
                    from: stmt.slot.clone(),
                    to: target.clone(),
                    orig: anchor.orig_slot.clone(),
                });
                writes.push(PlannedWrite {
                    sec_idx,
                    line_idx,
                    anchor_idx: Some(anchor_idx),
                    new_line,
                    new_anchor_line,
                    moved: target != stmt.slot,
                });
            }
        }
    }

    if unmarked.is_empty() {
        let mut analysis = ComponentAnalysis {
            state: ComponentState::DeterminedEpoch(rule.latest_rev),
            writes: Vec::new(),
            events: Vec::new(),
            ambiguous_item: None,
            upgraded_count,
        };
        if !writes.is_empty() {
            analysis.writes = writes;
            analysis.events.push(SlotFixEvent {
                status: if analysis.writes.iter().any(|w| w.moved) {
                    SlotFixStatus::Applied
                } else {
                    SlotFixStatus::PinnedExisting
                },
                character: Some(rule.character.clone()),
                item_id: None,
                mod_folder: Some(mod_folder),
                file: rel,
                section: Some(root_name.to_string()),
                rule_id: rule.rule_id.clone(),
                rev: rule.latest_rev,
                reason: Some("anchor_rev_upgrade".to_string()),
                changes,
                overlap_slots: Vec::new(),
                lines: Vec::new(),
            });
        }
        return analysis;
    }

    // ── Levels 2..5: decide the component state ────────────────────────────
    if let Some(remote_ctx) = remote {
        for (slot, is_null) in remote_ctx.unmarked_stmts {
            unmarked_slots.insert(slot.clone());
            if !*is_null {
                unmarked_non_null_slots.insert(slot.clone());
            }
        }
    }

    let has_co_mutation = remote.map(|r| r.co_mutated).unwrap_or(false)
        || co_mutated_lower.contains(&root_name.to_ascii_lowercase())
        || scope
            .iter()
            .filter_map(|idx| ini.sections.get(*idx))
            .any(|sec| co_mutated_lower.contains(&sec.name.to_ascii_lowercase()));

    let reason: String;
    let state = if let Some((_, forced_state)) = forced {
        reason = "phase2_forced_decision".to_string();
        (*forced_state).clone()
    } else {
        // Compute intersection of valid_epochs for all unmarked tracked slots.
        // If `= null` unbind statements collide with active resource bindings
        // (e.g. defensive `ps-t8 = null` alongside `ps-t6 = ResourceWhite` in a
        // pre-update mod), fall back to intersecting only non-null statements.
        let mut candidate_epochs = intersect_valid_epochs(&unmarked_slots, rule);
        if candidate_epochs.is_empty() && !unmarked_non_null_slots.is_empty() {
            candidate_epochs = intersect_valid_epochs(&unmarked_non_null_slots, rule);
        }

        if candidate_epochs.is_empty() {
            // MixedEpochConflict: conflicting slots from disjoint revisions in the same section.
            reason = "mixed_epoch_conflict".to_string();
            ComponentState::MixedEpochConflict
        } else if candidate_epochs.len() == 1 {
            let ep = candidate_epochs[0];
            reason = ComponentState::DeterminedEpoch(ep).reason().to_string();
            ComponentState::DeterminedEpoch(ep)
        } else {
            // candidate_epochs.len() > 1: check outcome equivalence
            let target_for = |ep: u32, slot: &str| -> String {
                rule.closures
                    .get(&ep)
                    .and_then(|m| m.get(slot))
                    .cloned()
                    .unwrap_or_else(|| slot.to_string())
            };
            let outcome_equivalent = unmarked_slots.iter().all(|slot| {
                let first_target = target_for(candidate_epochs[0], slot);
                candidate_epochs
                    .iter()
                    .skip(1)
                    .all(|&ep| target_for(ep, slot) == first_target)
            });

            let backup_lineage = lineage_state(ini_path, root_name, rule, config, &unmarked_slots).or_else(|| {
                remote
                    .and_then(|r| r.root_path)
                    .and_then(|rp| lineage_state(rp, root_name, rule, config, &unmarked_slots))
            });

            if outcome_equivalent {
                let highest_ep = *candidate_epochs.last().unwrap();
                reason = "outcome_equivalent_resolved".to_string();
                ComponentState::DeterminedEpoch(highest_ep)
            } else if has_co_mutation {
                reason = "co_mutated_component".to_string();
                ComponentState::DeterminedEpoch(0)
            } else if let Some(lineage) = backup_lineage {
                reason = match lineage {
                    ComponentState::DeterminedEpoch(ep) if ep > 0 => "backup_lineage_shifted",
                    _ => "backup_lineage_unshifted",
                }
                .to_string();
                lineage
            } else {
                match session.policy {
                    OverlapPolicy::Ask => {
                        reason = "undecidable_overlap".to_string();
                        ComponentState::Ambiguous {
                            candidate_epochs: candidate_epochs.clone(),
                        }
                    }
                    OverlapPolicy::ShiftAll => {
                        reason = "policy_shift_all".to_string();
                        let lowest_ep = *candidate_epochs.first().unwrap_or(&0);
                        ComponentState::DeterminedEpoch(lowest_ep)
                    }
                    OverlapPolicy::KeepAllAndPin => {
                        reason = "policy_keep_all_and_pin".to_string();
                        let highest_ep = *candidate_epochs.last().unwrap_or(&rule.latest_rev);
                        ComponentState::DeterminedEpoch(highest_ep)
                    }
                    OverlapPolicy::SkipAll => {
                        reason = "policy_skip_all".to_string();
                        ComponentState::Ambiguous {
                            candidate_epochs: candidate_epochs.clone(),
                        }
                    }
                }
            }
        }
    };

    // SkipAll leaves ambiguous components completely untouched (no shift, no anchor).
    let effectively_skipped = session.policy == OverlapPolicy::SkipAll && forced.is_none();

    match state {
        ComponentState::Ambiguous { ref candidate_epochs } => {
            let mut previews = Vec::new();
            for u in &unmarked {
                let current = u.slot.clone();
                let min_ep = candidate_epochs.first().copied().unwrap_or(0);
                let if_shifted = rule
                    .closures
                    .get(&min_ep)
                    .and_then(|m| m.get(&current))
                    .cloned()
                    .unwrap_or_else(|| current.clone());
                let if_kept = rule
                    .closures
                    .get(&0)
                    .and_then(|m| m.iter().find(|(_, v)| *v == &current).map(|(k, _)| k.clone()))
                    .unwrap_or_else(|| current.clone());

                let mut epoch_targets = HashMap::new();
                for &ep in candidate_epochs {
                    let tgt = rule
                        .closures
                        .get(&ep)
                        .and_then(|m| m.get(&current))
                        .cloned()
                        .unwrap_or_else(|| current.clone());
                    epoch_targets.insert(ep, tgt);
                }

                previews.push(AmbiguousLinePreview {
                    line_number: u.line_number,
                    raw_code: u.raw_code.clone(),
                    current_slot: current,
                    if_shifted_slot: if_shifted,
                    if_kept_orig_slot: if_kept,
                    epoch_targets,
                });
            }
            let item = AmbiguousSlotItem {
                item_id: short_hash_id(&rel, root_name, &rule.rule_id),
                mod_folder_name: mod_folder.clone(),
                rel_ini_path: rel.clone(),
                abs_ini_path: ini_path.to_string_lossy().to_string(),
                section_name: root_name.to_string(),
                rule_id: rule.rule_id.clone(),
                character: rule.character.clone(),
                rev: rule.latest_rev,
                affected_lines: previews.clone(),
                candidate_epochs: candidate_epochs.clone(),
                conflict_reason: None,
            };
            let mut events = Vec::new();
            if !effectively_skipped {
                events.push(SlotFixEvent {
                    status: SlotFixStatus::AmbiguousPending,
                    character: Some(rule.character.clone()),
                    item_id: Some(item.item_id.clone()),
                    mod_folder: Some(mod_folder),
                    file: rel,
                    section: Some(root_name.to_string()),
                    rule_id: rule.rule_id.clone(),
                    rev: rule.latest_rev,
                    reason: Some(reason),
                    changes,
                    overlap_slots: unmarked_slots.iter().cloned().collect(),
                    lines: previews,
                });
            } else {
                session.record_skipped_slots(
                    &item.abs_ini_path,
                    &item.section_name,
                    previews.iter().map(|p| p.current_slot.clone()),
                );
            }
            ComponentAnalysis {
                state,
                writes: Vec::new(),
                events,
                ambiguous_item: if effectively_skipped { None } else { Some(item) },
                upgraded_count,
            }
        }
        ComponentState::MixedEpochConflict => {
            let conflict_msg =
                "Mixed epoch conflict: statements within this section belong to disjoint revisions".to_string();
            let mut previews = Vec::new();
            for u in &unmarked {
                previews.push(AmbiguousLinePreview {
                    line_number: u.line_number,
                    raw_code: u.raw_code.clone(),
                    current_slot: u.slot.clone(),
                    if_shifted_slot: format!("conflict ({})", u.slot),
                    if_kept_orig_slot: u.slot.clone(),
                    epoch_targets: HashMap::new(),
                });
            }
            let item = AmbiguousSlotItem {
                item_id: short_hash_id(&rel, root_name, &rule.rule_id),
                mod_folder_name: mod_folder.clone(),
                rel_ini_path: rel.clone(),
                abs_ini_path: ini_path.to_string_lossy().to_string(),
                section_name: root_name.to_string(),
                rule_id: rule.rule_id.clone(),
                character: rule.character.clone(),
                rev: rule.latest_rev,
                affected_lines: previews.clone(),
                candidate_epochs: Vec::new(),
                conflict_reason: Some(conflict_msg),
            };
            let mut events = Vec::new();
            if !effectively_skipped {
                events.push(SlotFixEvent {
                    status: SlotFixStatus::MixedEpochConflict,
                    character: Some(rule.character.clone()),
                    item_id: Some(item.item_id.clone()),
                    mod_folder: Some(mod_folder),
                    file: rel,
                    section: Some(root_name.to_string()),
                    rule_id: rule.rule_id.clone(),
                    rev: rule.latest_rev,
                    reason: Some("mixed_epoch_conflict".to_string()),
                    changes,
                    overlap_slots: unmarked_slots.iter().cloned().collect(),
                    lines: previews,
                });
            } else {
                session.record_skipped_slots(
                    &item.abs_ini_path,
                    &item.section_name,
                    previews.iter().map(|p| p.current_slot.clone()),
                );
            }
            ComponentAnalysis {
                state: ComponentState::MixedEpochConflict,
                writes: Vec::new(),
                events,
                ambiguous_item: if effectively_skipped { None } else { Some(item) },
                upgraded_count,
            }
        }
        ComponentState::DeterminedEpoch(ep) => {
            let mut shifted = 0usize;
            for u in &unmarked {
                let new_slot = rule
                    .closures
                    .get(&ep)
                    .and_then(|m| m.get(&u.slot))
                    .cloned()
                    .unwrap_or_else(|| u.slot.clone());
                let orig_slot = u.slot.clone();

                let sec = &ini.sections[u.sec_idx];
                let raw_line = &sec.lines[u.line_idx];
                let Some(stmt) = parse_slot_statement(raw_line) else {
                    continue;
                };
                let new_line = if new_slot != stmt.slot {
                    stmt.rewrite(raw_line, &new_slot)
                } else {
                    raw_line.clone()
                };
                let new_anchor_line = format_wmf_anchor_line(
                    indent_of(raw_line),
                    &WmfAnchor {
                        rule_id: rule.rule_id.clone(),
                        rev: rule.latest_rev,
                        base_rev: ep,
                        orig_slot: orig_slot.clone(),
                        sig: compute_stmt_sig(&new_line),
                    },
                );

                let moved = new_slot != stmt.slot;
                if moved {
                    shifted += 1;
                }
                changes.push(SlotFixChange {
                    line: u.line_number,
                    from: stmt.slot.clone(),
                    to: new_slot.clone(),
                    orig: orig_slot.clone(),
                });
                writes.push(PlannedWrite {
                    sec_idx: u.sec_idx,
                    line_idx: u.line_idx,
                    anchor_idx: u.anchor_idx,
                    new_line,
                    new_anchor_line,
                    moved,
                });
            }

            let mut events = Vec::new();
            if !writes.is_empty() {
                events.push(SlotFixEvent {
                    status: if shifted > 0 {
                        SlotFixStatus::Applied
                    } else {
                        SlotFixStatus::PinnedExisting
                    },
                    character: Some(rule.character.clone()),
                    item_id: None,
                    mod_folder: Some(mod_folder),
                    file: rel,
                    section: Some(root_name.to_string()),
                    rule_id: rule.rule_id.clone(),
                    rev: rule.latest_rev,
                    reason: Some(reason),
                    changes,
                    overlap_slots: Vec::new(),
                    lines: Vec::new(),
                });
            }
            ComponentAnalysis {
                state: ComponentState::DeterminedEpoch(ep),
                writes,
                events,
                ambiguous_item: None,
                upgraded_count,
            }
        }
    }
}

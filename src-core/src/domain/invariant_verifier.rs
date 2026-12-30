// src-core/src/domain/invariant_verifier.rs

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};

use crate::{
    domain::{
        cst::IniCstDocument,
        scope_tree::ScopeTree,
        symbol_graph::{SymbolGraph, is_external_framework_ref},
    },
    infra::ini_syntax::parse_line_ref,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvariantKind {
    DanglingFilterRef {
        section: String,
        filter_name: String,
    },
    MalformedFilterSection {
        section: String,
        reason: String,
    },
    OrphanFilterSection {
        section: String,
    },
    DuplicateSameBranchFilterBinding {
        section: String,
        filter_key: String,
        first_line: usize,
        duplicate_line: usize,
    },
    SnapshotBeforeHeaderGuard {
        section: String,
        snapshot_line: usize,
        guard_key: String,
        guard_line: usize,
    },
    UnpairedSnapshotRestore {
        section: String,
        has_snapshot: bool,
        has_restore: bool,
    },
    SyncRestoreInDrawlessCompanion {
        section: String,
        line: usize,
    },
    UnbalancedControlFlow {
        section: String,
        unclosed_ifs: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantViolation {
    pub severity: InvariantSeverity,
    pub kind: InvariantKind,
    pub message: String,
}

#[derive(Debug, Default, Clone)]
pub struct InvariantReport {
    pub violations: Vec<InvariantViolation>,
}

impl InvariantReport {
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    pub fn has_errors(&self) -> bool {
        self.violations.iter().any(|v| v.severity == InvariantSeverity::Error)
    }

    pub fn errors(&self) -> Vec<&InvariantViolation> {
        self.violations
            .iter()
            .filter(|v| v.severity == InvariantSeverity::Error)
            .collect()
    }

    pub fn warnings(&self) -> Vec<&InvariantViolation> {
        self.violations
            .iter()
            .filter(|v| v.severity == InvariantSeverity::Warning)
            .collect()
    }

    pub fn format_summary(&self) -> String {
        self.violations
            .iter()
            .map(|v| {
                let tag = match v.severity {
                    InvariantSeverity::Error => "ERROR",
                    InvariantSeverity::Warning => "WARN",
                };
                format!("[{}] {}", tag, v.message)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn is_submesh_draw_boundary(line: &str) -> bool {
    let trimmed = line.trim_start().trim_start_matches(';').trim_start();
    trimmed
        .get(..11)
        .is_some_and(|head| head.eq_ignore_ascii_case("drawindexed"))
        && trimmed
            .as_bytes()
            .get(11)
            .is_none_or(|b| b.is_ascii_whitespace() || *b == b'=')
}

fn is_post_run_key(key: &str) -> bool {
    let parts: Vec<&str> = key.split_whitespace().collect();
    parts.len() == 2 && parts[0].eq_ignore_ascii_case("post") && parts[1].eq_ignore_ascii_case("run")
}

/// Verifies structural and dHash lifecycle invariants across a rendered [`IniCstDocument`].
pub struct InvariantVerifier;

impl InvariantVerifier {
    pub fn verify(doc: &IniCstDocument) -> InvariantReport {
        Self::verify_with_graph(doc, None, None)
    }

    /// Verifies invariants for every document in a package using a shared [`SymbolGraph`].
    pub fn verify_package(docs: &[(PathBuf, &IniCstDocument)], graph: &SymbolGraph) -> Vec<(PathBuf, InvariantReport)> {
        docs.iter()
            .map(|(path, doc)| {
                let file_idx = graph.file_index(path);
                (path.clone(), Self::verify_with_graph(doc, Some(graph), file_idx))
            })
            .collect()
    }

    /// Verifies structural and dHash lifecycle invariants, resolving cross-file `[Filter*]`
    /// references and transitive `CommandList` filter bindings when `graph` is provided.
    pub fn verify_with_graph(
        doc: &IniCstDocument,
        graph: Option<&SymbolGraph>,
        file_idx: Option<usize>,
    ) -> InvariantReport {
        let mut violations = Vec::new();

        // 1. Validate `[Filter*]` definitions and build known-filter index.
        let mut declared_filters = HashSet::new();
        let mut declared_filter_names = Vec::new();
        for sec in doc.iter_filters() {
            let low = sec.name.trim().to_ascii_lowercase();
            declared_filters.insert(low.clone());
            declared_filter_names.push((low, sec.name.clone()));

            let has_fmt = sec.get_value_ref("match_format").is_some_and(|v| !v.trim().is_empty());
            let dhash_ok = sec.get_value_ref("match_dhash").is_some_and(|v| {
                let t = v.trim();
                t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if !has_fmt {
                violations.push(InvariantViolation {
                    severity: InvariantSeverity::Error,
                    kind: InvariantKind::MalformedFilterSection {
                        section: sec.name.clone(),
                        reason: "missing match_format".to_string(),
                    },
                    message: format!("[{}] is missing `match_format`", sec.name),
                });
            }
            if !dhash_ok {
                violations.push(InvariantViolation {
                    severity: InvariantSeverity::Error,
                    kind: InvariantKind::MalformedFilterSection {
                        section: sec.name.clone(),
                        reason: "missing or invalid 16-hex match_dhash".to_string(),
                    },
                    message: format!("[{}] is missing a valid 16-hex `match_dhash`", sec.name),
                });
            }
        }

        // 2. Scan sections for filter bindings, duplicate active-branch bindings, and control-flow balance.
        let mut used_filters = HashSet::new();
        let mut doc_has_drawindexed = false;
        let mut has_component_section = false;

        for sec in &doc.sections {
            let scope = ScopeTree::parse(&sec.lines);
            let open_ifs = scope.open_ifs_before(sec.lines.len());
            if !open_ifs.is_empty() {
                violations.push(InvariantViolation {
                    severity: InvariantSeverity::Warning,
                    kind: InvariantKind::UnbalancedControlFlow {
                        section: sec.name.clone(),
                        unclosed_ifs: open_ifs.len(),
                    },
                    message: format!("[{}] has {} unclosed `if` block(s)", sec.name, open_ifs.len()),
                });
            }

            let mut seen_by_filter_key: HashMap<String, Vec<usize>> = HashMap::new();
            for (line_idx, line) in sec.lines.iter().enumerate() {
                let (Some(k), _, _) = parse_line_ref(line) else {
                    continue;
                };
                let key_low = k.trim().to_ascii_lowercase();
                if sec.is_component_section() && key_low == "drawindexed" {
                    doc_has_drawindexed = true;
                }
                if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                    let filter_low = filter_name.trim().to_string();
                    if filter_low.is_empty() {
                        continue;
                    }
                    used_filters.insert(filter_low.clone());
                    let resolved_remotely = graph
                        .zip(file_idx)
                        .is_some_and(|(g, f_idx)| g.resolve_filter(f_idx, &filter_low).is_some());
                    let is_external = is_external_framework_ref(&filter_low)
                        || (filter_low.contains('\\')
                            && !graph.is_some_and(|g| g.references_known_namespace(&filter_low)));
                    if !declared_filters.contains(&filter_low) && !resolved_remotely && !is_external {
                        violations.push(InvariantViolation {
                            severity: InvariantSeverity::Error,
                            kind: InvariantKind::DanglingFilterRef {
                                section: sec.name.clone(),
                                filter_name: filter_low.clone(),
                            },
                            message: format!("[{}] references undeclared filter `ps-t[{}]`", sec.name, filter_low),
                        });
                    }

                    let bucket = seen_by_filter_key.entry(key_low).or_default();
                    if let Some(&first_idx) = bucket.iter().find(|&&prev_idx| {
                        scope.same_branch(prev_idx, line_idx)
                            && !sec.lines[(prev_idx + 1)..line_idx]
                                .iter()
                                .any(|l| is_submesh_draw_boundary(l))
                    }) {
                        violations.push(InvariantViolation {
                            severity: InvariantSeverity::Error,
                            kind: InvariantKind::DuplicateSameBranchFilterBinding {
                                section: sec.name.clone(),
                                filter_key: format!("ps-t[{}]", filter_low),
                                first_line: first_idx + 1,
                                duplicate_line: line_idx + 1,
                            },
                            message: format!(
                                "[{}] binds `ps-t[{}]` multiple times in the same active branch (lines {} and {})",
                                sec.name,
                                filter_low,
                                first_idx + 1,
                                line_idx + 1
                            ),
                        });
                    }
                    bucket.push(line_idx);
                }
            }

            if sec.is_component_section() {
                has_component_section = true;
            }
        }

        // 3. Report orphan `[Filter*]` sections not referenced locally or across sibling files.
        let mut cross_file_used_filter_secs = HashSet::new();
        if let (Some(g), Some(f_idx)) = (graph, file_idx) {
            for (other_f_idx, other_file) in g.files.iter().enumerate() {
                if other_f_idx == f_idx {
                    continue;
                }
                for node in &other_file.nodes {
                    for filter_name in &node.used_filters {
                        if let Some((dest_f, dest_s)) = g.resolve_filter(other_f_idx, filter_name) {
                            if dest_f == f_idx {
                                cross_file_used_filter_secs.insert(g.files[f_idx].nodes[dest_s].name_lower.clone());
                            }
                        }
                    }
                }
            }
        }
        for (low, orig_name) in declared_filter_names {
            if !used_filters.contains(&low) && !cross_file_used_filter_secs.contains(&low) {
                violations.push(InvariantViolation {
                    severity: InvariantSeverity::Warning,
                    kind: InvariantKind::OrphanFilterSection {
                        section: orig_name.clone(),
                    },
                    message: format!("[{}] is not referenced by any `ps-t[...]` binding", orig_name),
                });
            }
        }

        // 4. Inspect Trigger/Cleanup shared lifecycle command lists (including prefixed merged-INI groups).
        let is_prefixed_cleanup = |name: &str| -> bool {
            let low = name.trim().to_ascii_lowercase();
            low == "commandlistcleanupsharedresources"
                || (low.starts_with("commandlist_") && low.ends_with("_cleanupsharedresources"))
        };
        for csec in doc.sections.iter().filter(|s| is_prefixed_cleanup(&s.name)) {
            for (idx, line) in csec.lines.iter().enumerate() {
                let (k, v, _) = parse_line_ref(line);
                if let (Some(key), Some(val)) = (k, v) {
                    if val.trim().eq_ignore_ascii_case("RestoreInitialTextures")
                        && key.eq_ignore_ascii_case("run")
                        && has_component_section
                        && !doc_has_drawindexed
                    {
                        violations.push(InvariantViolation {
                            severity: InvariantSeverity::Error,
                            kind: InvariantKind::SyncRestoreInDrawlessCompanion {
                                section: csec.name.clone(),
                                line: idx + 1,
                            },
                            message: format!(
                                "[{}] uses synchronous `run = RestoreInitialTextures` at line {} in a drawless companion INI",
                                csec.name,
                                idx + 1
                            ),
                        });
                    }
                }
            }
        }

        // 5. Inspect component lifecycle pairing and snapshot guard ordering.
        // Collect mesh hashes of components that actively participate in the 3A dHash lifecycle
        // (direct `ps-t[Filter*]`, `SnapshotInitialTextures`, or `RestoreInitialTextures`).
        // Unrelated mesh sections with a disjoint hash and no direct filter/lifecycle lines are
        // not required to adopt 3A Snapshot/Restore merely for calling a shared CommandList.
        let mut lifecycle_owner_hashes: HashSet<String> = HashSet::new();
        for sec in &doc.sections {
            let Some((comp_prefix, _)) = crate::domain::cst::IniCstSection::parse_component_header(&sec.name) else {
                continue;
            };
            let Some(sec_hash) = sec
                .get_value_ref("hash")
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
            else {
                continue;
            };
            let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(comp_prefix);
            let cleanup_name = crate::domain::cst::IniCstSection::cleanup_commandlist_name(comp_prefix);
            let trigger_has_snap = doc.get_section(&trigger_name).is_some_and(|s| {
                s.lines.iter().any(|l| {
                    let (k, v, _) = parse_line_ref(l);
                    matches!((k, v), (Some(key), Some(val))
                        if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case("SnapshotInitialTextures"))
                })
            });
            let cleanup_has_rest = doc.get_section(&cleanup_name).is_some_and(|s| {
                s.lines.iter().any(|l| {
                    let (k, v, _) = parse_line_ref(l);
                    matches!((k, v), (Some(key), Some(val))
                        if val.trim().eq_ignore_ascii_case("RestoreInitialTextures")
                            && (key.eq_ignore_ascii_case("run") || is_post_run_key(key)))
                })
            });
            let owns_lifecycle = sec.lines.iter().any(|line| {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    return false;
                };
                let key_low = k.trim().to_ascii_lowercase();
                let val_trim = v.trim();
                (key_low.starts_with("ps-t[") && key_low.ends_with(']'))
                    || (key_low == "run"
                        && (val_trim.eq_ignore_ascii_case("SnapshotInitialTextures")
                            || val_trim.eq_ignore_ascii_case("RestoreInitialTextures")
                            || (trigger_has_snap && val_trim.eq_ignore_ascii_case(&trigger_name))
                            || (cleanup_has_rest && val_trim.eq_ignore_ascii_case(&cleanup_name))))
                    || (is_post_run_key(k) && val_trim.eq_ignore_ascii_case("RestoreInitialTextures"))
            });
            if owns_lifecycle {
                lifecycle_owner_hashes.insert(sec_hash);
            }
        }

        for sec in &doc.sections {
            let Some((comp_prefix, _)) = crate::domain::cst::IniCstSection::parse_component_header(&sec.name) else {
                continue;
            };
            let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(comp_prefix);
            let cleanup_name = crate::domain::cst::IniCstSection::cleanup_commandlist_name(comp_prefix);
            let trigger_has_snapshot = doc.get_section(&trigger_name).is_some_and(|s| {
                s.lines.iter().any(|l| {
                    let (k, v, _) = parse_line_ref(l);
                    matches!((k, v), (Some(key), Some(val))
                        if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case("SnapshotInitialTextures"))
                })
            });
            let cleanup_has_restore = doc.get_section(&cleanup_name).is_some_and(|csec| {
                csec.lines.iter().any(|line| {
                    let (k, v, _) = parse_line_ref(line);
                    matches!((k, v), (Some(key), Some(val))
                        if val.trim().eq_ignore_ascii_case("RestoreInitialTextures")
                            && (key.eq_ignore_ascii_case("run") || is_post_run_key(key)))
                })
            });

            let mut has_filter_binding = false;
            let mut direct_snapshots = Vec::new();
            let mut trigger_calls = Vec::new();
            let mut direct_sync_restores = Vec::new();
            let mut direct_post_restores = Vec::new();
            let mut calls_cleanup = false;
            let mut guard_lines: Vec<(&str, usize)> = Vec::new();
            let mut override_lines: Vec<usize> = Vec::new();

            for (idx, line) in sec.lines.iter().enumerate() {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                let key_low = k.trim().to_ascii_lowercase();
                let val_trim = v.trim();

                if key_low.starts_with("ps-t[") && key_low.ends_with(']') {
                    has_filter_binding = true;
                    override_lines.push(idx);
                } else if key_low
                    .strip_prefix("ps-t")
                    .is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n <= 15))
                    && !val_trim.eq_ignore_ascii_case("null")
                    && !val_trim.eq_ignore_ascii_case("none")
                {
                    override_lines.push(idx);
                }
                if key_low == "hash" {
                    guard_lines.push(("hash", idx));
                } else if key_low == "handling" && val_trim.eq_ignore_ascii_case("skip") {
                    guard_lines.push(("handling = skip", idx));
                }

                if key_low == "run" {
                    if val_trim.eq_ignore_ascii_case("SnapshotInitialTextures") {
                        direct_snapshots.push(idx);
                    } else if val_trim.eq_ignore_ascii_case(&trigger_name) {
                        trigger_calls.push(idx);
                    } else if val_trim.eq_ignore_ascii_case("RestoreInitialTextures") {
                        direct_sync_restores.push(idx);
                    } else if val_trim.eq_ignore_ascii_case(&cleanup_name) {
                        calls_cleanup = true;
                    }
                } else if is_post_run_key(k) && val_trim.eq_ignore_ascii_case("RestoreInitialTextures") {
                    direct_post_restores.push(idx);
                }
            }

            if !doc_has_drawindexed {
                for &idx in &direct_sync_restores {
                    violations.push(InvariantViolation {
                        severity: InvariantSeverity::Error,
                        kind: InvariantKind::SyncRestoreInDrawlessCompanion {
                            section: sec.name.clone(),
                            line: idx + 1,
                        },
                        message: format!(
                            "[{}] uses synchronous `run = RestoreInitialTextures` at line {} in a drawless companion INI",
                            sec.name,
                            idx + 1
                        ),
                    });
                }
            }

            let effective_snap_lines: Vec<usize> = if trigger_has_snapshot && !trigger_calls.is_empty() {
                direct_snapshots.iter().chain(trigger_calls.iter()).copied().collect()
            } else {
                direct_snapshots.clone()
            };
            for snap_idx in effective_snap_lines {
                for &(guard_key, guard_idx) in &guard_lines {
                    let has_pre_skip_override = guard_key == "handling = skip"
                        && override_lines
                            .iter()
                            .any(|&ov_idx| snap_idx < ov_idx && ov_idx < guard_idx);
                    if snap_idx < guard_idx && !has_pre_skip_override {
                        violations.push(InvariantViolation {
                            severity: InvariantSeverity::Error,
                            kind: InvariantKind::SnapshotBeforeHeaderGuard {
                                section: sec.name.clone(),
                                snapshot_line: snap_idx + 1,
                                guard_key: guard_key.to_string(),
                                guard_line: guard_idx + 1,
                            },
                            message: format!(
                                "[{}] triggers SnapshotInitialTextures (line {}) before `{}` (line {})",
                                sec.name,
                                snap_idx + 1,
                                guard_key,
                                guard_idx + 1
                            ),
                        });
                    }
                }
            }

            let sec_hash_low = sec
                .get_value_ref("hash")
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty());
            let belongs_to_lifecycle_mesh = lifecycle_owner_hashes.is_empty()
                || sec_hash_low.as_ref().is_none_or(|h| lifecycle_owner_hashes.contains(h));
            let has_manual_save_restore = section_has_manual_ps_t_save_restore(doc, sec);

            if !has_filter_binding && belongs_to_lifecycle_mesh && !has_manual_save_restore {
                if let (Some(g), Some(f_idx)) = (graph, file_idx) {
                    if let Some(&s_idx) = g
                        .files
                        .get(f_idx)
                        .and_then(|f| f.node_by_lower.get(&sec.name.to_ascii_lowercase()))
                    {
                        has_filter_binding = g.section_reaches_filter_binding(f_idx, s_idx);
                    }
                } else {
                    has_filter_binding = crate::domain::dhash_lifecycle::section_reaches_filter_binding_local(doc, sec);
                }
            }

            let has_direct_snapshot = !direct_snapshots.is_empty();
            let has_snapshot = has_direct_snapshot || (trigger_has_snapshot && !trigger_calls.is_empty());
            let has_restore = !direct_sync_restores.is_empty()
                || !direct_post_restores.is_empty()
                || (cleanup_has_restore && calls_cleanup);

            // Calling a shared `CommandListTriggerResourceOverrides` (e.g. from a secondary mesh component
            // that has no `ps-t[Filter*]` bindings and uses its own cleanup list) only snapshots slots
            // without mutating `ps-t*`, so it does not require `RestoreInitialTextures`.
            // Likewise, a component that manually saves and restores `ps-t*` slots via `ref` resources
            // (and has no half-paired WWMI Snapshot/Restore) already preserves texture state.
            let needs_lifecycle_pair =
                (has_filter_binding && !has_manual_save_restore) || has_direct_snapshot || has_restore;
            if needs_lifecycle_pair && !(has_snapshot && has_restore) {
                violations.push(InvariantViolation {
                    severity: InvariantSeverity::Error,
                    kind: InvariantKind::UnpairedSnapshotRestore {
                        section: sec.name.clone(),
                        has_snapshot,
                        has_restore,
                    },
                    message: format!(
                        "[{}] has unpaired Snapshot/Restore lifecycle (has_snapshot={}, has_restore={})",
                        sec.name, has_snapshot, has_restore
                    ),
                });
            }
        }

        InvariantReport { violations }
    }
}

/// Returns true if `sec` (or local `CommandList`s it invokes) both saves at least one `ps-t<0..15>`
/// slot into a resource (`ResourceX = ref ps-tN`) and restores that same resource back to `ps-tN`
/// (`ps-tN = ref ResourceX`).
fn section_has_manual_ps_t_save_restore(doc: &IniCstDocument, sec: &crate::domain::cst::IniCstSection) -> bool {
    fn parse_ps_t_slot(token: &str) -> Option<u32> {
        token
            .trim()
            .to_ascii_lowercase()
            .strip_prefix("ps-t")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&n| n <= 15)
    }
    fn strip_ref_prefix(val: &str) -> Option<&str> {
        let trimmed = val.trim();
        let rest = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "ref")?;
        if rest.starts_with(char::is_whitespace) {
            Some(rest.trim())
        } else {
            None
        }
    }
    fn collect(
        doc: &IniCstDocument,
        cur: &crate::domain::cst::IniCstSection,
        visited: &mut HashSet<String>,
        saved: &mut HashSet<(String, u32)>,
        restored: &mut HashSet<(String, u32)>,
    ) {
        for line in &cur.lines {
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let key_trim = k.trim();
            let val_trim = v.trim();
            if key_trim.eq_ignore_ascii_case("run") || is_post_run_key(key_trim) {
                let target_low = val_trim.to_ascii_lowercase();
                if visited.insert(target_low) {
                    if let Some(target_sec) = doc.get_section(val_trim) {
                        collect(doc, target_sec, visited, saved, restored);
                    }
                }
                continue;
            }
            let Some(ref_target) = strip_ref_prefix(val_trim) else {
                continue;
            };
            if let Some(slot) = parse_ps_t_slot(key_trim) {
                restored.insert((ref_target.to_ascii_lowercase(), slot));
            } else if let Some(slot) = parse_ps_t_slot(ref_target) {
                saved.insert((key_trim.to_ascii_lowercase(), slot));
            }
        }
    }

    let mut visited = HashSet::from([sec.name.to_ascii_lowercase()]);
    let mut saved = HashSet::new();
    let mut restored = HashSet::new();
    collect(doc, sec, &mut visited, &mut saved, &mut restored);
    !saved.is_disjoint(&restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_3a_document_passes_all_invariants() {
        let doc = IniCstDocument::parse(
            "\
[CommandListTriggerResourceOverrides]
run = SnapshotInitialTextures
CheckTextureOverride = vs-cb3

[CommandListCleanupSharedResources]
vb0 = ref ResourceBypassVB0
run = RestoreInitialTextures

[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = CommandListTriggerResourceOverrides
run = CommandListOverrideSharedResources
if $variant == 0
    ps-t[FilterDiffuse] = ref ResourceA
else
    ps-t[FilterDiffuse] = ref ResourceB
endif
drawindexed = 100, 0, 0
run = CommandListCleanupSharedResources

[FilterDiffuse]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );

        let report = InvariantVerifier::verify(&doc);
        assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());
    }

    #[test]
    fn detects_dangling_malformed_orphan_and_duplicate_same_branch() {
        let doc = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = SnapshotInitialTextures
ps-t[FilterValid] = ref ResourceA
ps-t[FilterValid] = ref ResourceB
ps-t[FilterMissing] = ref ResourceC
drawindexed = 100, 0, 0
post run = RestoreInitialTextures

[FilterValid]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344

[FilterOrphan]
match_dhash = not_hex
",
        );

        let report = InvariantVerifier::verify(&doc);
        assert!(report.has_errors());
        assert!(report.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::DuplicateSameBranchFilterBinding { filter_key, .. } if filter_key == "ps-t[filtervalid]"
        )));
        assert!(report.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::DanglingFilterRef { filter_name, .. } if filter_name == "filtermissing"
        )));
        assert!(report.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::MalformedFilterSection { section, .. } if section == "FilterOrphan"
        )));
        assert!(report.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::OrphanFilterSection { section } if section == "FilterOrphan"
        )));
    }

    #[test]
    fn detects_snapshot_before_guard_unpaired_lifecycle_and_drawless_sync_restore() {
        let bad_snap = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
run = SnapshotInitialTextures
hash = 12345678
handling = skip
ps-t[FilterA] = ref ResourceA
drawindexed = 100, 0, 0

[FilterA]
match_format = BC7_UNORM
match_dhash = 0123456789abcdef
",
        );
        let rep1 = InvariantVerifier::verify(&bad_snap);
        assert!(rep1.has_errors());
        assert!(rep1.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::SnapshotBeforeHeaderGuard { guard_key, .. } if guard_key == "hash"
        )));
        assert!(rep1.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::UnpairedSnapshotRestore {
                has_snapshot: true,
                has_restore: false,
                ..
            }
        )));

        let bad_drawless = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 12345678
handling = skip
run = SnapshotInitialTextures
ps-t[FilterA] = ref ResourceA
run = RestoreInitialTextures

[FilterA]
match_format = BC7_UNORM
match_dhash = 0123456789abcdef
",
        );
        let rep2 = InvariantVerifier::verify(&bad_drawless);
        assert!(rep2.has_errors());
        assert!(
            rep2.violations
                .iter()
                .any(|v| matches!(v.kind, InvariantKind::SyncRestoreInDrawlessCompanion { .. }))
        );

        // Replacing `run = RestoreInitialTextures` with `post run = RestoreInitialTextures` clears the error.
        let ok_drawless = IniCstDocument::parse(
            &bad_drawless
                .to_string()
                .replace("run = RestoreInitialTextures", "post run = RestoreInitialTextures"),
        );
        assert!(InvariantVerifier::verify(&ok_drawless).is_clean());
    }

    #[test]
    fn allows_multi_submesh_filter_rebinding_across_drawindexed() {
        let multi_submesh = IniCstDocument::parse(
            "\
[TextureOverrideComponent3]
hash = 46159a16
run = SnapshotInitialTextures
ps-t[FilterDiffuse] = ref ResourceA
drawindexed = 100, 0, 0
ps-t[FilterDiffuse] = ref ResourceB
;drawindexed = 200, 100, 0
ps-t[FilterDiffuse] = ref ResourceC
drawindexed = 300, 300, 0
post run = RestoreInitialTextures

[FilterDiffuse]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        assert!(InvariantVerifier::verify(&multi_submesh).is_clean());
    }

    #[test]
    fn allows_snapshot_before_handling_skip_only_when_override_precedes_skip() {
        let with_pre_skip_override = IniCstDocument::parse(
            "\
[TextureOverrideComponent2]
hash = efd45ce3
run = SnapshotInitialTextures
if $mod_enabled
    if $M == 0
        ps-t[FilterM] = ref ResourceM
    endif
    if ResourceMergedSkeleton !== null
        handling = skip
        drawindexed = 100, 0, 0
    endif
endif
post run = RestoreInitialTextures

[FilterM]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        assert!(InvariantVerifier::verify(&with_pre_skip_override).is_clean());

        let without_pre_skip_override = IniCstDocument::parse(
            "\
[TextureOverrideComponent2]
hash = efd45ce3
run = SnapshotInitialTextures
handling = skip
ps-t[FilterM] = ref ResourceM
drawindexed = 100, 0, 0
post run = RestoreInitialTextures

[FilterM]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let rep = InvariantVerifier::verify(&without_pre_skip_override);
        assert!(rep.has_errors());
        assert!(rep.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::SnapshotBeforeHeaderGuard { guard_key, .. } if guard_key == "handling = skip"
        )));
    }

    #[test]
    fn unrelated_hash_and_manual_save_restore_components_are_clean_regardless_of_name() {
        // 1. Disjoint mesh hash (even without `_LOD` in the section name) calling a shared CommandList.
        let disjoint_hash = IniCstDocument::parse(
            "\
[CommandListMaterial]
ps-t[FilterBody] = ref ResourceBody

[TextureOverrideComponent1]
hash = 49ea4558
run = SnapshotInitialTextures
run = CommandListMaterial
drawindexed = 100, 0, 0
post run = RestoreInitialTextures

[TextureOverrideComponent1_Far]
hash = 6d2ab648
run = CommandListMaterial
drawindexed = 50, 0, 0

[FilterBody]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let report = InvariantVerifier::verify(&disjoint_hash);
        assert!(report.is_clean(), "unexpected violations: {}", report.format_summary());

        // 2. Same mesh hash with manual `ps-t*` save/restore CommandLists.
        let manual_save_restore = IniCstDocument::parse(
            "\
[CommandListSaveBindings]
ResourceSaved0 = ref ps-t0

[CommandListRestoreBindings]
ps-t0 = ref ResourceSaved0

[CommandListMaterial]
ps-t[FilterBody] = ref ResourceBody

[TextureOverrideComponent1]
hash = 49ea4558
run = CommandListSaveBindings
run = CommandListMaterial
drawindexed = 100, 0, 0
run = CommandListRestoreBindings

[FilterBody]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let report2 = InvariantVerifier::verify(&manual_save_restore);
        assert!(
            report2.is_clean(),
            "unexpected violations: {}",
            report2.format_summary()
        );

        // 3. Same mesh hash without Snapshot/Restore and without manual save/restore must be caught.
        let missing_same_hash = IniCstDocument::parse(
            "\
[CommandListMaterial]
ps-t[FilterBody] = ref ResourceBody

[TextureOverrideComponent1]
hash = 49ea4558
run = SnapshotInitialTextures
run = CommandListMaterial
drawindexed = 100, 0, 0
post run = RestoreInitialTextures

[TextureOverrideComponent2]
hash = 49ea4558
run = CommandListMaterial
drawindexed = 50, 0, 0

[FilterBody]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344
",
        );
        let rep3 = InvariantVerifier::verify(&missing_same_hash);
        assert!(rep3.violations.iter().any(|v| matches!(
            &v.kind,
            InvariantKind::UnpairedSnapshotRestore {
                section,
                has_snapshot: false,
                has_restore: false,
            } if section == "TextureOverrideComponent2"
        )));
    }
}

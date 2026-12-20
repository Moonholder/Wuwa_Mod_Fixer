use std::collections::{HashMap, HashSet};

use crate::{
    config::{CharacterDHashIndex, DHashEntry, ResolvedDHashTarget, expand_dxgi_format_code},
    domain::{
        control_flow::{ConditionBranch, ControlFlowBlock, Statement},
        cst::IniCstDocument,
        filter_registry::FilterRegistry,
        scope_tree::ScopeTree,
    },
    infra::ini_syntax::parse_line_ref,
};

use super::{analyze::ModAnalysis, pattern_a::QueuedComponentBinding};

pub(super) struct StagedRabbitFxEntry {
    pub(super) entry: DHashEntry,
    pub(super) fmt_upper: String,
    pub(super) dh_low: String,
    pub(super) semantic_name: String,
}

pub(super) struct StagedRabbitFxLine {
    pub(super) line_idx: usize,
    pub(super) indent: String,
    pub(super) res_name: String,
    pub(super) comment_suffix: String,
    pub(super) anchor_section: Option<String>,
    pub(super) relocate_to_anchor: bool,
    pub(super) entries: Vec<StagedRabbitFxEntry>,
}

pub(super) struct StagedRabbitFxSection {
    pub(super) cid: u32,
    pub(super) lines: Vec<StagedRabbitFxLine>,
    pub(super) source_lines: Option<(usize, Vec<String>)>,
}

#[derive(Debug, Clone)]
pub(super) struct RabbitFxSlotBinding {
    pub(super) line_idx: usize,
    pub(super) slot_id: u32,
    pub(super) res_low: String,
}

#[derive(Debug, Default, Clone)]
pub(super) struct RabbitFxShadowIndex {
    by_section: HashMap<usize, Vec<RabbitFxSlotBinding>>,
}

fn is_active_draw_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }
    let (Some(k), _, _) = parse_line_ref(line) else {
        return false;
    };
    matches!(
        k.trim().to_ascii_lowercase().as_str(),
        "drawindexed" | "draw" | "drawauto" | "drawindexedinstanced"
    )
}

fn has_draw_boundary_between(lines: &[String], a: usize, b: usize) -> bool {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    if hi <= lo + 1 {
        return false;
    }
    lines[(lo + 1)..hi].iter().any(|l| is_active_draw_line(l))
}

impl RabbitFxShadowIndex {
    pub(super) fn record(&mut self, sec_idx: usize, line_idx: usize, slot_id: u32, res_low: String) {
        self.by_section.entry(sec_idx).or_default().push(RabbitFxSlotBinding {
            line_idx,
            slot_id,
            res_low,
        });
    }

    pub(super) fn shadows_slot(
        &self,
        sec_idx: usize,
        lines: &[String],
        scope: &ScopeTree,
        line_idx: usize,
        slot_id: u32,
    ) -> bool {
        let Some(bindings) = self.by_section.get(&sec_idx) else {
            return false;
        };
        bindings.iter().any(|b| {
            b.slot_id == slot_id
                && !has_draw_boundary_between(lines, b.line_idx, line_idx)
                && !scope.mutually_exclusive(b.line_idx, line_idx)
        })
    }

    pub(super) fn shadows_slot_resource(
        &self,
        sec_idx: usize,
        lines: &[String],
        scope: &ScopeTree,
        line_idx: usize,
        slot_id: u32,
        res_low: &str,
    ) -> bool {
        let Some(bindings) = self.by_section.get(&sec_idx) else {
            return false;
        };
        bindings.iter().any(|b| {
            b.slot_id == slot_id
                && b.res_low == res_low
                && !has_draw_boundary_between(lines, b.line_idx, line_idx)
                && !scope.mutually_exclusive(b.line_idx, line_idx)
        })
    }
}

pub(super) struct StagedRabbitFxPlan {
    pub(super) by_section: HashMap<usize, StagedRabbitFxSection>,
    pub(super) drop_set_textures_lines: HashMap<usize, HashSet<usize>>,
    pub(super) orphan_set_textures: HashMap<usize, (u32, Vec<usize>)>,
    pub(super) owned_filters: HashSet<(u32, String, String)>,
    pub(super) owned_slots: HashSet<(u32, u32)>,
    pub(super) shadow_index: RabbitFxShadowIndex,
}

pub(super) struct RabbitFxSectionPlan {
    pub(super) line_replacements: HashMap<usize, Vec<String>>,
    pub(super) drop_lines: HashSet<usize>,
}

enum ParsedRabbitFxLine {
    Convertible {
        role_code: &'static str,
        indent: String,
        res_name: String,
        comment: Option<String>,
    },
    NonConvertibleTsr,
    Ignore,
}

fn parse_rabbitfx_tsr_line(line: &str) -> ParsedRabbitFxLine {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return ParsedRabbitFxLine::Ignore;
    }
    if trimmed
        .split_whitespace()
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("post"))
    {
        return ParsedRabbitFxLine::Ignore;
    }

    let (Some(k), Some(v), comment) = parse_line_ref(line) else {
        return ParsedRabbitFxLine::Ignore;
    };
    let key_low = k.trim().to_ascii_lowercase();
    let Some(suffix) = key_low.strip_prefix("resource\\rabbitfx\\") else {
        return ParsedRabbitFxLine::Ignore;
    };

    let role_code = match suffix {
        "diffuse" => "D",
        "lightmap" => "L",
        "normalmap" => "N",
        "materialmap" | "shadowmap" => "M",
        // GlowMap / FXMap drive CommandList\RabbitFX\Run, not SetTextures TSR slots.
        "glowmap" | "fxmap" => return ParsedRabbitFxLine::Ignore,
        // Cutoutmap / Specialmap / unknown TSR channels must keep SetTextures active.
        _ => return ParsedRabbitFxLine::NonConvertibleTsr,
    };

    let mut rhs = v.trim();
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(rhs, "ref ") {
        rhs = rest.trim();
    }
    let clean_rhs = rhs.trim_matches('"');
    let first_tok = clean_rhs.split_whitespace().next().unwrap_or("");
    let lower_tok = first_tok.to_ascii_lowercase();
    if !lower_tok.starts_with("resource") || first_tok != clean_rhs {
        return ParsedRabbitFxLine::NonConvertibleTsr;
    }

    let indent: String = line
        .chars()
        .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
        .collect();

    ParsedRabbitFxLine::Convertible {
        role_code,
        indent,
        res_name: first_tok.to_string(),
        comment: comment.map(|s| s.to_string()),
    }
}

fn find_post_skip_anchor_index(lines: &[String], skip_idx: usize) -> usize {
    let find_run = |target: &str| -> Option<usize> {
        lines.iter().enumerate().position(|(idx, line)| {
            if idx <= skip_idx {
                return false;
            }
            let (k, v, _) = parse_line_ref(line);
            matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        })
    };
    if let Some(idx) = find_run("CommandListOverrideSharedResources") {
        return idx + 1;
    }
    if let Some(idx) = find_run("CommandListTriggerResourceOverrides") {
        return idx + 1;
    }
    if let Some(idx) = find_run("Commandlist\\RabbitFX\\SetTextures") {
        return idx + 1;
    }
    if let Some(idx) = lines.iter().enumerate().position(|(idx, line)| {
        if idx <= skip_idx {
            return false;
        }
        let (k, _, _) = parse_line_ref(line);
        k.is_some_and(|key| key.eq_ignore_ascii_case("drawindexed"))
    }) {
        return idx;
    }
    lines.len()
}

/// Reconstructs a `ControlFlowBlock` containing only the relocated bindings from `replacements`,
/// preserving any closed conditional wrapper before `anchor_idx` while unwrapping guards that
/// already enclose `anchor_idx`.
fn build_relocated_control_flow_block(
    lines: &[String],
    anchor_idx: usize,
    replacements: &HashMap<usize, Vec<String>>,
) -> ControlFlowBlock {
    enum ParseTerm {
        ElifOrElse,
        Endif,
        Eof,
    }

    fn parse_range(
        lines: &[String],
        idx: &mut usize,
        depth: usize,
        anchor_idx: usize,
        replacements: &HashMap<usize, Vec<String>>,
    ) -> (Vec<Statement>, ParseTerm) {
        let mut stmts = Vec::new();
        while *idx < lines.len() {
            let line = &lines[*idx];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                *idx += 1;
                continue;
            }

            let mut words = trimmed.split_whitespace();
            let first = words.next().unwrap_or("").to_ascii_lowercase();

            if first == "endif" {
                if depth > 0 {
                    return (stmts, ParseTerm::Endif);
                }
                *idx += 1;
                continue;
            }
            if (first == "elif" || first == "else") && depth > 0 {
                return (stmts, ParseTerm::ElifOrElse);
            }

            if first == "if" {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                let cond_str = trimmed[2..].trim().to_string();
                let first_start = *idx + 1;
                *idx += 1;

                let mut branch_ranges: Vec<(usize, usize)> = Vec::new();
                let mut branches: Vec<ConditionBranch> = Vec::new();
                let mut else_range: Option<(usize, usize)> = None;
                let mut else_branch: Option<Vec<Statement>> = None;

                let (first_body, mut term) = parse_range(lines, idx, depth + 1, anchor_idx, replacements);
                branch_ranges.push((first_start, *idx));
                branches.push(ConditionBranch {
                    indent,
                    keyword: "if".to_string(),
                    condition: cond_str,
                    body: first_body,
                });

                while matches!(term, ParseTerm::ElifOrElse) && *idx < lines.len() {
                    let next_line = &lines[*idx];
                    let next_trimmed = next_line.trim();
                    let mut nwords = next_trimmed.split_whitespace();
                    let nfirst = nwords.next().unwrap_or("").to_ascii_lowercase();
                    let nsecond = nwords.next().map(|w| w.to_ascii_lowercase());

                    if nfirst == "elif" || (nfirst == "else" && nsecond.as_deref() == Some("if")) {
                        let b_indent: String = next_line
                            .chars()
                            .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                            .collect();
                        let cond = if nfirst == "elif" {
                            next_trimmed[4..].trim().to_string()
                        } else {
                            let after_else = next_trimmed[4..].trim_start();
                            after_else[2..].trim().to_string()
                        };
                        let b_start = *idx + 1;
                        *idx += 1;
                        let (b_body, next_term) = parse_range(lines, idx, depth + 1, anchor_idx, replacements);
                        branch_ranges.push((b_start, *idx));
                        branches.push(ConditionBranch {
                            indent: b_indent,
                            keyword: if nfirst == "elif" {
                                "elif".to_string()
                            } else {
                                "else if".to_string()
                            },
                            condition: cond,
                            body: b_body,
                        });
                        term = next_term;
                    } else if nfirst == "else" && else_branch.is_none() {
                        let e_start = *idx + 1;
                        *idx += 1;
                        let (e_body, next_term) = parse_range(lines, idx, depth + 1, anchor_idx, replacements);
                        else_range = Some((e_start, *idx));
                        else_branch = Some(e_body);
                        term = next_term;
                    } else {
                        break;
                    }
                }

                if matches!(term, ParseTerm::Endif) && *idx < lines.len() {
                    *idx += 1;
                }

                if let Some((b_idx, _)) = branch_ranges
                    .iter()
                    .enumerate()
                    .find(|&(_, &(s, e))| anchor_idx >= s && anchor_idx <= e)
                {
                    stmts.extend(branches.swap_remove(b_idx).body);
                    continue;
                }
                if else_range.is_some_and(|(s, e)| anchor_idx >= s && anchor_idx <= e) {
                    if let Some(e_body) = else_branch {
                        stmts.extend(e_body);
                    }
                    continue;
                }

                if let Some(ref e_body) = else_branch {
                    if e_body.is_empty() {
                        else_branch = None;
                    }
                }
                while else_branch.is_none() && branches.len() > 1 && branches.last().is_some_and(|b| b.body.is_empty())
                {
                    branches.pop();
                }
                let has_any =
                    branches.iter().any(|b| !b.body.is_empty()) || else_branch.as_ref().is_some_and(|e| !e.is_empty());
                if has_any {
                    stmts.push(Statement::IfBlock { branches, else_branch });
                }
                continue;
            }

            if let Some(repl_lines) = replacements.get(idx) {
                for s in repl_lines {
                    if let (Some(k), Some(v), comm) = parse_line_ref(s) {
                        stmts.push(Statement::KeyValue {
                            indent: String::new(),
                            key: k.trim().to_string(),
                            value: v.trim().to_string(),
                            comment: comm.map(|c| c.to_string()),
                        });
                    }
                }
            }
            *idx += 1;
        }
        (stmts, ParseTerm::Eof)
    }

    let mut idx = 0;
    let (statements, _) = parse_range(lines, &mut idx, 0, anchor_idx, replacements);
    ControlFlowBlock { statements }
}

pub(super) fn stage_rabbitfx(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> StagedRabbitFxPlan {
    let mut by_section: HashMap<usize, StagedRabbitFxSection> = HashMap::new();
    let mut drop_set_textures_lines: HashMap<usize, HashSet<usize>> = HashMap::new();
    let mut orphan_set_textures: HashMap<usize, (u32, Vec<usize>)> = HashMap::new();
    let mut owned_filters: HashSet<(u32, String, String)> = HashSet::new();
    let mut owned_slots: HashSet<(u32, u32)> = HashSet::new();
    let mut shadow_index = RabbitFxShadowIndex::default();
    let claimed_override_dhashes: HashSet<String> = super::pattern_a::collect_override_owned_dhashes(ini, index)
        .into_values()
        .flatten()
        .collect();

    // Non-component helper CommandLists can assign TSR channels before calling SetTextures.
    let has_external_rabbitfx_setter = ini.sections.iter().filter(|s| s.component_id().is_none()).any(|s| {
        s.lines.iter().any(|l| {
            let (Some(k), _, _) = parse_line_ref(l) else {
                return false;
            };
            let kl = k.trim().to_ascii_lowercase();
            kl.strip_prefix("resource\\rabbitfx\\")
                .is_some_and(|suffix| suffix != "glowmap" && suffix != "fxmap")
        })
    });

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let Some(cid) = analysis.active_component_id(sec) else {
            continue;
        };
        let set_textures_indices: Vec<usize> = sec
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| {
                let (k, v, _) = parse_line_ref(line);
                matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run")
                        && val.trim().eq_ignore_ascii_case("Commandlist\\RabbitFX\\SetTextures"))
                .then_some(idx)
            })
            .collect();
        if set_textures_indices.is_empty() {
            continue;
        }

        let handling_skip_idx = sec.lines.iter().position(|line| {
            let (k, v, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case("handling"))
                && v.is_some_and(|val| val.trim().eq_ignore_ascii_case("skip"))
        });

        let mut staged_lines: Vec<StagedRabbitFxLine> = Vec::new();
        let mut has_unconverted_tsr = false;
        let mut has_relocated = false;
        let mut has_any_rabbitfx_resource = false;

        for (idx, line) in sec.lines.iter().enumerate() {
            if let (Some(k), _, _) = parse_line_ref(line) {
                if k.trim().to_ascii_lowercase().starts_with("resource\\rabbitfx\\") {
                    has_any_rabbitfx_resource = true;
                }
            }
            let (role_code, indent, res_name, comment) = match parse_rabbitfx_tsr_line(line) {
                ParsedRabbitFxLine::Ignore => continue,
                ParsedRabbitFxLine::NonConvertibleTsr => {
                    has_unconverted_tsr = true;
                    continue;
                }
                ParsedRabbitFxLine::Convertible {
                    role_code,
                    indent,
                    res_name,
                    comment,
                } => (role_code, indent, res_name, comment),
            };

            let res_low = res_name.to_ascii_lowercase();
            if analysis.resources.missing_resources.contains(&res_low) {
                log::warn!(
                    "Skipping RabbitFX dhash conversion for `{}` in `[{}]`: referenced resource file is missing or unbacked ({})",
                    line.trim(),
                    sec.name,
                    res_name
                );
                has_unconverted_tsr = true;
                continue;
            }

            let candidates: Vec<&ResolvedDHashTarget> = index
                .resolve_by_component_type(cid, role_code)
                .into_iter()
                .filter(|t| !t.is_shared && !t.no_dhash && !t.dh.is_empty())
                .collect();
            if candidates.is_empty() {
                has_unconverted_tsr = true;
                continue;
            }

            // Pre-`handling = skip` RabbitFX TSR lines sit outside the guarded draw/cleanup scope
            // (`$mod_enabled` / `ResourceMergedSkeleton`). Instead of leaving them unconverted, drop
            // them from the pre-skip region and relocate the converted `ps-t[Filter*]` block after
            // `handling = skip` / `CommandListOverrideSharedResources` while preserving enclosing guards.
            let relocate_to_anchor = handling_skip_idx.is_some_and(|skip_idx| idx < skip_idx);
            let anchor_section = analysis.existing_sections.get(&res_low).cloned();
            let comment_suffix = comment.as_deref().map(|c| format!(" {}", c)).unwrap_or_default();
            let sibling_hashes: HashSet<&str> = if candidates.len() > 1 {
                candidates.iter().map(|t| t.canonical_hash.as_str()).collect()
            } else {
                HashSet::new()
            };

            let mut staged_entries = Vec::new();
            let mut seen_entry_keys: HashSet<(String, String)> = HashSet::new();
            let mut candidate_slots: Vec<u32> = Vec::new();
            for target in &candidates {
                if let Some(slots) = analysis
                    .texture_slots_by_hash
                    .get(&target.canonical_hash)
                    .and_then(|m| m.get(&cid))
                {
                    for &slot in slots {
                        owned_slots.insert((cid, slot));
                        candidate_slots.push(slot);
                    }
                }
                let mut target_entries: Vec<DHashEntry> = target
                    .dh
                    .iter()
                    .enumerate()
                    .map(|(entry_idx, entry)| {
                        let mut adjusted_entry = entry.clone();
                        if candidates.len() > 1 {
                            adjusted_entry.confidence_bps =
                                index.effective_confidence_bps_excluding(target, entry_idx, &sibling_hashes);
                        }
                        adjusted_entry
                    })
                    .collect();

                let base_dhashes: HashSet<&str> = target.dh.iter().map(|e| e.dhash.as_str()).collect();
                for (_state_name, state_entries) in &target.state_variants {
                    for se in state_entries {
                        if !base_dhashes.contains(se.dhash.as_str()) && !claimed_override_dhashes.contains(&se.dhash) {
                            target_entries.push(se.clone());
                        }
                    }
                }

                for adjusted_entry in target_entries {
                    let fmt_upper = expand_dxgi_format_code(&adjusted_entry.format)
                        .trim()
                        .to_ascii_uppercase();
                    let dh_low = adjusted_entry.dhash.trim().to_ascii_lowercase();
                    if !seen_entry_keys.insert((fmt_upper.clone(), dh_low.clone())) {
                        continue;
                    }
                    owned_filters.insert((cid, fmt_upper.clone(), dh_low.clone()));
                    staged_entries.push(StagedRabbitFxEntry {
                        entry: adjusted_entry,
                        fmt_upper,
                        dh_low: dh_low.clone(),
                        semantic_name: FilterRegistry::semantic_target_name(target, &dh_low),
                    });
                }
            }

            if staged_entries.is_empty() {
                has_unconverted_tsr = true;
            } else {
                for slot in candidate_slots {
                    shadow_index.record(sec_idx, idx, slot, res_low.clone());
                }
                has_relocated |= relocate_to_anchor;
                staged_lines.push(StagedRabbitFxLine {
                    line_idx: idx,
                    indent,
                    res_name,
                    comment_suffix,
                    anchor_section,
                    relocate_to_anchor,
                    entries: staged_entries,
                });
            }
        }

        if !staged_lines.is_empty() {
            let source_lines = if has_relocated {
                let skip_idx = handling_skip_idx.unwrap_or(0);
                Some((find_post_skip_anchor_index(&sec.lines, skip_idx), sec.lines.clone()))
            } else {
                None
            };
            by_section.insert(
                sec_idx,
                StagedRabbitFxSection {
                    cid,
                    lines: staged_lines,
                    source_lines,
                },
            );
            if !has_unconverted_tsr {
                drop_set_textures_lines
                    .entry(sec_idx)
                    .or_default()
                    .extend(set_textures_indices);
            }
        } else if !has_unconverted_tsr && !has_any_rabbitfx_resource && !has_external_rabbitfx_setter {
            orphan_set_textures.insert(sec_idx, (cid, set_textures_indices));
        }
    }

    StagedRabbitFxPlan {
        by_section,
        drop_set_textures_lines,
        orphan_set_textures,
        owned_filters,
        owned_slots,
        shadow_index,
    }
}

pub(super) fn materialize_rabbitfx(
    staged_by_section: HashMap<usize, StagedRabbitFxSection>,
    mut drop_set_textures_lines: HashMap<usize, HashSet<usize>>,
    filter_reg: &mut FilterRegistry,
) -> (
    HashMap<usize, RabbitFxSectionPlan>,
    HashMap<u32, Vec<QueuedComponentBinding>>,
) {
    let mut section_plans = HashMap::new();
    let mut relocated_queue: HashMap<u32, Vec<QueuedComponentBinding>> = HashMap::new();

    for (sec_idx, sec) in staged_by_section {
        let mut line_replacements = HashMap::new();
        let mut relocated_replacements = HashMap::new();
        let mut drop_lines = drop_set_textures_lines.remove(&sec_idx).unwrap_or_default();

        for line in sec.lines {
            let mut emitted_filters = HashSet::new();
            let mut replacement_lines = Vec::new();
            let target_indent = if line.relocate_to_anchor {
                ""
            } else {
                line.indent.as_str()
            };
            for item in &line.entries {
                let filter_name = filter_reg.ensure_filter_with_hint(
                    &item.entry,
                    line.anchor_section.as_deref(),
                    Some(&line.res_name),
                    Some(&item.semantic_name),
                );
                if emitted_filters.insert(filter_name.to_ascii_lowercase()) {
                    replacement_lines.push(format!(
                        "{}ps-t[{}] = ref {}{}",
                        target_indent, filter_name, line.res_name, line.comment_suffix
                    ));
                }
            }
            if !replacement_lines.is_empty() {
                if line.relocate_to_anchor {
                    drop_lines.insert(line.line_idx);
                    relocated_replacements.insert(line.line_idx, replacement_lines);
                } else {
                    line_replacements.insert(line.line_idx, replacement_lines);
                }
            }
        }

        if !relocated_replacements.is_empty() {
            if let Some((anchor_idx, source_lines)) = sec.source_lines {
                let block = build_relocated_control_flow_block(&source_lines, anchor_idx, &relocated_replacements);
                if !block.statements.is_empty() {
                    relocated_queue
                        .entry(sec.cid)
                        .or_default()
                        .push(QueuedComponentBinding { block });
                }
            }
        }

        if !line_replacements.is_empty() || !drop_lines.is_empty() {
            section_plans.insert(
                sec_idx,
                RabbitFxSectionPlan {
                    line_replacements,
                    drop_lines,
                },
            );
        }
    }

    for (sec_idx, drop_lines) in drop_set_textures_lines {
        if !drop_lines.is_empty() {
            section_plans.insert(
                sec_idx,
                RabbitFxSectionPlan {
                    line_replacements: HashMap::new(),
                    drop_lines,
                },
            );
        }
    }

    (section_plans, relocated_queue)
}

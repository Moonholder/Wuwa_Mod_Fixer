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

pub(super) struct StaleLightmapSection {
    pub(super) cid: u32,
    pub(super) has_other_unconverted_tsr: bool,
    pub(super) lightmap_lines: Vec<(usize, String)>,
    pub(super) set_textures_indices: Vec<usize>,
    pub(super) null_clear_indices: Vec<usize>,
    pub(super) null_submit_helper_calls: Vec<(usize, String)>,
}

pub(super) struct StagedRabbitFxPlan {
    pub(super) by_section: HashMap<usize, StagedRabbitFxSection>,
    pub(super) drop_set_textures_lines: HashMap<usize, HashSet<usize>>,
    pub(super) orphan_set_textures: HashMap<usize, (u32, Vec<usize>)>,
    pub(super) stale_lightmap_sections: HashMap<usize, StaleLightmapSection>,
    pub(super) pure_null_submit_helpers: HashMap<String, PureNullSubmitHelper>,
    pub(super) direct_callers: HashMap<String, Vec<usize>>,
    pub(super) consumed_submit_helpers: HashMap<String, HashSet<usize>>,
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
    NullClear,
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

    // GlowMap / FXMap drive CommandList\RabbitFX\Run, not SetTextures TSR slots.
    if matches!(suffix, "glowmap" | "fxmap") {
        return ParsedRabbitFxLine::Ignore;
    }

    let mut rhs = v.trim();
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(rhs, "ref ") {
        rhs = rest.trim();
    }
    let clean_rhs = rhs.trim_matches('"');

    // RabbitFX 8.0+ TSR clears unused auxiliary channels with `= null`.
    // Only drop these lines when the enclosing SetTextures itself is safely removed.
    if clean_rhs.eq_ignore_ascii_case("null")
        && matches!(
            suffix,
            "diffuse" | "lightmap" | "normalmap" | "materialmap" | "shadowmap" | "cutoutmap" | "specialmap"
        )
    {
        return ParsedRabbitFxLine::NullClear;
    }

    let role_code = match suffix {
        "diffuse" => "D",
        "lightmap" => "L",
        "normalmap" => "N",
        "materialmap" | "shadowmap" => "M",
        // Non-null Cutoutmap / Specialmap / unknown TSR channels must keep SetTextures active.
        _ => return ParsedRabbitFxLine::NonConvertibleTsr,
    };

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
                if depth >= crate::domain::control_flow::MAX_CONTROL_FLOW_DEPTH {
                    *idx += 1;
                    continue;
                }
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

pub(super) struct PureNullSubmitHelper {
    pub(super) sec_idx: usize,
    pub(super) cid: u32,
    pub(super) drop_line_indices: Vec<usize>,
}

fn is_set_textures_run_line(line: &str) -> bool {
    let (k, v, _) = parse_line_ref(line);
    matches!((k, v), (Some(key), Some(val))
        if key.eq_ignore_ascii_case("run")
            && val.trim().eq_ignore_ascii_case("Commandlist\\RabbitFX\\SetTextures"))
}

/// Collects direct `run = <target>` caller section indices across the entire document
/// (including CustomShaders and non-active components) to prevent misattributing shared helpers.
fn collect_direct_run_callers(ini: &IniCstDocument) -> HashMap<String, Vec<usize>> {
    let mut callers: HashMap<String, Vec<usize>> = HashMap::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let mut seen_targets = HashSet::new();
        for line in &sec.lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            if !k.trim().eq_ignore_ascii_case("run") {
                continue;
            }
            let target_low = v.trim().to_ascii_lowercase();
            if !target_low.is_empty() && seen_targets.insert(target_low.clone()) {
                callers.entry(target_low).or_default().push(sec_idx);
            }
        }
    }
    callers
}

/// Returns helper `[CommandList*]` sections whose every direct caller in the document belongs
/// exclusively to the same single active component `cid`.
fn collect_strict_rabbitfx_helper_cids(
    ini: &IniCstDocument,
    analysis: &ModAnalysis,
    direct_callers: &HashMap<String, Vec<usize>>,
) -> HashMap<usize, u32> {
    let mut candidates: HashMap<usize, u32> = HashMap::new();
    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if sec.component_id().is_some() {
            continue;
        }
        if let Some(cid) = analysis.effective_component_id(sec) {
            candidates.insert(sec_idx, cid);
        }
    }

    loop {
        let mut removed = Vec::new();
        for (&sec_idx, &cid) in &candidates {
            let sec_low = ini.sections[sec_idx].name.trim().to_ascii_lowercase();
            let Some(callers) = direct_callers.get(&sec_low) else {
                removed.push(sec_idx);
                continue;
            };
            if callers.is_empty() {
                removed.push(sec_idx);
                continue;
            }
            let all_same_cid = callers.iter().all(|&caller_idx| {
                let caller_sec = &ini.sections[caller_idx];
                analysis.active_component_id(caller_sec) == Some(cid)
                    || candidates.get(&caller_idx).copied() == Some(cid)
            });
            if !all_same_cid {
                removed.push(sec_idx);
            }
        }
        if removed.is_empty() {
            break;
        }
        for idx in removed {
            candidates.remove(&idx);
        }
    }

    candidates
}

/// Identifies single-owner helper CommandLists that contain ONLY `Resource\RabbitFX\<ch> = null`
/// clears and `run = Commandlist\RabbitFX\SetTextures` (plus comments/blank lines).
fn collect_pure_null_set_textures_helpers(
    ini: &IniCstDocument,
    strict_helpers: &HashMap<usize, u32>,
) -> HashMap<String, PureNullSubmitHelper> {
    let mut out = HashMap::new();
    for (&sec_idx, &cid) in strict_helpers {
        let sec = &ini.sections[sec_idx];
        let mut drop_line_indices = Vec::new();
        let mut has_set_textures = false;
        let mut is_pure = true;
        for (line_idx, line) in sec.lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            if is_set_textures_run_line(line) {
                has_set_textures = true;
                drop_line_indices.push(line_idx);
                continue;
            }
            if matches!(parse_rabbitfx_tsr_line(line), ParsedRabbitFxLine::NullClear) {
                drop_line_indices.push(line_idx);
                continue;
            }
            is_pure = false;
            break;
        }
        if is_pure && has_set_textures {
            out.insert(
                sec.name.trim().to_ascii_lowercase(),
                PureNullSubmitHelper {
                    sec_idx,
                    cid,
                    drop_line_indices,
                },
            );
        }
    }
    out
}

fn contains_rabbitfx_texture_tag_token(cond_expr: &str) -> bool {
    const TAGS: [&str; 3] = ["1718.3", "1718.4", "1718.6"];
    let bytes = cond_expr.as_bytes();
    for tag in TAGS {
        let mut start = 0;
        while let Some(pos) = cond_expr[start..].find(tag) {
            let abs = start + pos;
            let end = abs + tag.len();
            let left_ok = abs == 0 || !(bytes[abs - 1].is_ascii_digit() || bytes[abs - 1] == b'.');
            let right_ok = end == bytes.len() || !(bytes[end].is_ascii_digit() || bytes[end] == b'.');
            if left_ok && right_ok {
                return true;
            }
            start = end;
        }
    }
    false
}

fn is_rabbitfx_texture_tag_guard_line(line: &str) -> bool {
    let code = line.split(';').next().unwrap_or("").trim();
    if code.is_empty() {
        return false;
    }
    let low = code.to_ascii_lowercase();
    let is_cond = low.starts_with("if ")
        || low.starts_with("if(")
        || low.starts_with("elif ")
        || low.starts_with("elif(")
        || low.starts_with("else if ")
        || low.starts_with("else if(");
    is_cond && contains_rabbitfx_texture_tag_token(&low)
}

pub(super) fn detect_residual_rabbitfx_warnings(
    ini: &IniCstDocument,
    drop_set_textures_lines: &HashMap<usize, HashSet<usize>>,
    orphan_set_textures: &HashMap<usize, (u32, Vec<usize>)>,
) -> (Vec<String>, Vec<String>) {
    let mut remaining_set_textures = Vec::new();
    let mut remaining_set_seen = HashSet::new();
    let mut texture_tag_guards = Vec::new();
    let mut tag_guard_seen = HashSet::new();

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        let dropped = drop_set_textures_lines.get(&sec_idx);
        let orphan = orphan_set_textures.get(&sec_idx).map(|(_, idxs)| idxs.as_slice());
        for (line_idx, line) in sec.lines.iter().enumerate() {
            if is_set_textures_run_line(line) {
                let is_dropped = dropped.is_some_and(|s| s.contains(&line_idx))
                    || orphan.is_some_and(|idxs| idxs.contains(&line_idx));
                if !is_dropped && remaining_set_seen.insert(sec.name.to_ascii_lowercase()) {
                    remaining_set_textures.push(sec.name.clone());
                }
            }
            if is_rabbitfx_texture_tag_guard_line(line) && tag_guard_seen.insert(sec.name.to_ascii_lowercase()) {
                texture_tag_guards.push(sec.name.clone());
            }
        }
    }

    (remaining_set_textures, texture_tag_guards)
}

fn is_draw_skipped_dead_component(sec: &crate::domain::cst::IniCstSection) -> bool {
    let mut has_handling_skip = false;
    for line in &sec.lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if is_active_draw_line(line) {
            return false;
        }
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        let key_low = k.trim().to_ascii_lowercase();
        let val_trim = v.trim();
        if key_low == "handling" && val_trim.eq_ignore_ascii_case("skip") {
            has_handling_skip = true;
            continue;
        }
        if key_low == "run" {
            let allowed = val_trim.eq_ignore_ascii_case("CommandListMergeSkeleton")
                || val_trim.eq_ignore_ascii_case("Commandlist\\RabbitFX\\SetTextures");
            if !allowed {
                return false;
            }
        }
    }
    has_handling_skip
}

fn collect_dead_component_rabbitfx_drops(
    sec: &crate::domain::cst::IniCstSection,
    analysis: &ModAnalysis,
) -> Option<HashSet<usize>> {
    let dead_cid = sec.component_id()?;
    if !analysis.section_matches_host_prefix(sec)
        || !analysis
            .owned_component_sections
            .contains(&sec.name.to_ascii_lowercase())
        || analysis.active_components.contains(&dead_cid)
        || !is_draw_skipped_dead_component(sec)
    {
        return None;
    }
    let mut drops = HashSet::new();
    let mut has_set_textures = false;
    for (idx, line) in sec.lines.iter().enumerate() {
        if is_set_textures_run_line(line) {
            has_set_textures = true;
            drops.insert(idx);
        } else if !matches!(parse_rabbitfx_tsr_line(line), ParsedRabbitFxLine::Ignore) {
            drops.insert(idx);
        }
    }
    (has_set_textures && !drops.is_empty()).then_some(drops)
}

pub(super) fn stage_rabbitfx(
    ini: &IniCstDocument,
    index: &CharacterDHashIndex,
    analysis: &ModAnalysis,
) -> StagedRabbitFxPlan {
    let mut by_section: HashMap<usize, StagedRabbitFxSection> = HashMap::new();
    let mut drop_set_textures_lines: HashMap<usize, HashSet<usize>> = HashMap::new();
    let mut orphan_set_textures: HashMap<usize, (u32, Vec<usize>)> = HashMap::new();
    let mut stale_lightmap_sections: HashMap<usize, StaleLightmapSection> = HashMap::new();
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

    let direct_callers = collect_direct_run_callers(ini);
    let strict_helpers = collect_strict_rabbitfx_helper_cids(ini, analysis, &direct_callers);
    let pure_null_submit_helpers = collect_pure_null_set_textures_helpers(ini, &strict_helpers);
    let pure_null_helper_sec_indices: HashSet<usize> = pure_null_submit_helpers.values().map(|h| h.sec_idx).collect();
    let mut consumed_submit_helpers: HashMap<String, HashSet<usize>> = HashMap::new();

    for (sec_idx, sec) in ini.sections.iter().enumerate() {
        if pure_null_helper_sec_indices.contains(&sec_idx) {
            continue;
        }
        let Some(cid) = analysis
            .active_component_id(sec)
            .or_else(|| strict_helpers.get(&sec_idx).copied())
        else {
            if let Some(dead_drops) = collect_dead_component_rabbitfx_drops(sec, analysis) {
                drop_set_textures_lines.entry(sec_idx).or_default().extend(dead_drops);
            }
            continue;
        };
        let set_textures_indices: Vec<usize> = sec
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| is_set_textures_run_line(line).then_some(idx))
            .collect();
        let null_submit_helper_calls: Vec<(usize, String)> = sec
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    return None;
                };
                if !k.trim().eq_ignore_ascii_case("run") {
                    return None;
                }
                let target_low = v.trim().to_ascii_lowercase();
                pure_null_submit_helpers
                    .get(&target_low)
                    .filter(|h| h.cid == cid)
                    .map(|_| (idx, target_low))
            })
            .collect();
        if set_textures_indices.is_empty() && null_submit_helper_calls.is_empty() {
            continue;
        }

        let handling_skip_idx = sec.lines.iter().position(|line| {
            let (k, v, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case("handling"))
                && v.is_some_and(|val| val.trim().eq_ignore_ascii_case("skip"))
        });

        let mut staged_lines: Vec<StagedRabbitFxLine> = Vec::new();
        let mut null_clear_indices: Vec<usize> = Vec::new();
        let mut stale_lightmap_lines: Vec<(usize, String)> = Vec::new();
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
                ParsedRabbitFxLine::NullClear => {
                    null_clear_indices.push(idx);
                    continue;
                }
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
                if role_code == "L" {
                    stale_lightmap_lines.push((idx, res_low));
                } else {
                    has_unconverted_tsr = true;
                }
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

        let effective_has_unconverted = has_unconverted_tsr || !stale_lightmap_lines.is_empty();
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
            if !effective_has_unconverted {
                let drops = drop_set_textures_lines.entry(sec_idx).or_default();
                drops.extend(set_textures_indices);
                drops.extend(null_clear_indices);
                for (call_idx, helper_low) in null_submit_helper_calls {
                    drops.insert(call_idx);
                    consumed_submit_helpers.entry(helper_low).or_default().insert(sec_idx);
                }
                continue;
            }
        } else if sec.component_id().is_some()
            && !set_textures_indices.is_empty()
            && !effective_has_unconverted
            && !has_any_rabbitfx_resource
            && !has_external_rabbitfx_setter
        {
            orphan_set_textures.insert(sec_idx, (cid, set_textures_indices));
            continue;
        }

        if !stale_lightmap_lines.is_empty() {
            stale_lightmap_sections.insert(
                sec_idx,
                StaleLightmapSection {
                    cid,
                    has_other_unconverted_tsr: has_unconverted_tsr,
                    lightmap_lines: stale_lightmap_lines,
                    set_textures_indices,
                    null_clear_indices,
                    null_submit_helper_calls,
                },
            );
        }
    }

    StagedRabbitFxPlan {
        by_section,
        drop_set_textures_lines,
        orphan_set_textures,
        stale_lightmap_sections,
        pure_null_submit_helpers,
        direct_callers,
        consumed_submit_helpers,
        owned_filters,
        owned_slots,
        shadow_index,
    }
}

fn parse_rhs_resource_lower(v: &str) -> Option<String> {
    let mut rhs = v.trim();
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(rhs, "ref ") {
        rhs = rest.trim();
    }
    let tok = rhs.trim_matches('"').split_whitespace().next().unwrap_or("");
    let low = tok.to_ascii_lowercase();
    low.starts_with("resource").then_some(low)
}

fn collect_existing_filter_resources(sec: &crate::domain::cst::IniCstSection) -> HashSet<String> {
    sec.lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                return None;
            }
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                return None;
            };
            let kl = k.trim().to_ascii_lowercase();
            (kl.starts_with("ps-t[") && kl.ends_with(']')).then(|| parse_rhs_resource_lower(v))?
        })
        .collect()
}

fn collect_texture_override_resources(ini: &IniCstDocument) -> HashSet<String> {
    ini.iter_texture_overrides()
        .filter(|sec| sec.component_id().is_none())
        .flat_map(|sec| sec.lines.iter())
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                return None;
            }
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                return None;
            };
            let kl = k.trim().to_ascii_lowercase();
            (kl == "this" || kl.starts_with("ps-t")).then(|| parse_rhs_resource_lower(v))?
        })
        .collect()
}

pub(super) fn finalize_rabbitfx_pruning(
    ini: &IniCstDocument,
    analysis: &ModAnalysis,
    prior_owned_filters: &HashSet<(u32, String, String)>,
    pattern_a_owned_filters: &HashSet<(u32, String, String)>,
    pattern_a_converted_by_cid: &HashMap<u32, HashSet<String>>,
    staged_rfx: &mut StagedRabbitFxPlan,
) {
    let comp_has_filter = |cid: u32| -> bool {
        analysis.existing_component_filters.iter().any(|(c, _, _)| *c == cid)
            || prior_owned_filters.iter().any(|(c, _, _)| *c == cid)
            || pattern_a_owned_filters.iter().any(|(c, _, _)| *c == cid)
    };

    // 1. Prune stale/legacy `Resource\RabbitFX\Lightmap = ref ResourceX` when config has no
    //    convertible `type: L` target for that component AND `ResourceX` is provably redundant:
    //    either already bound via dHash (`ps-t[Filter*]` / Pattern A) or backed by an existing
    //    `[TextureOverride*]` (e.g. `no_dhash` KeepLegacy or legacy `RabbitFxFixer` copy).
    let override_res = if staged_rfx.stale_lightmap_sections.is_empty() {
        HashSet::new()
    } else {
        collect_texture_override_resources(ini)
    };
    for (sec_idx, stale) in std::mem::take(&mut staged_rfx.stale_lightmap_sections) {
        if !comp_has_filter(stale.cid) {
            continue;
        }
        let existing_res = collect_existing_filter_resources(&ini.sections[sec_idx]);
        let pat_a_res = pattern_a_converted_by_cid.get(&stale.cid);

        let pruned_indices: Vec<usize> = stale
            .lightmap_lines
            .iter()
            .filter_map(|(line_idx, res_low)| {
                let covered = existing_res.contains(res_low)
                    || pat_a_res.is_some_and(|s| s.contains(res_low))
                    || override_res.contains(res_low);
                covered.then_some(*line_idx)
            })
            .collect();
        if pruned_indices.is_empty() {
            continue;
        }
        let drops = staged_rfx.drop_set_textures_lines.entry(sec_idx).or_default();
        let all_pruned = pruned_indices.len() == stale.lightmap_lines.len();
        drops.extend(pruned_indices);
        if all_pruned && !stale.has_other_unconverted_tsr {
            drops.extend(stale.set_textures_indices);
            drops.extend(stale.null_clear_indices);
            for (call_idx, helper_low) in stale.null_submit_helper_calls {
                drops.insert(call_idx);
                staged_rfx
                    .consumed_submit_helpers
                    .entry(helper_low)
                    .or_default()
                    .insert(sec_idx);
            }
        }
    }

    // 2. Prune orphan `run = Commandlist\RabbitFX\SetTextures` when its component owns dHash
    //    filter bindings and has zero active `Resource\RabbitFX\*` assignments anywhere in the file.
    for (sec_idx, (cid, indices)) in std::mem::take(&mut staged_rfx.orphan_set_textures) {
        if comp_has_filter(cid) {
            staged_rfx
                .drop_set_textures_lines
                .entry(sec_idx)
                .or_default()
                .extend(indices);
        }
    }

    // 3. Drop pure-null submit helpers once all callers have been consumed.
    for (helper_low, helper_info) in &staged_rfx.pure_null_submit_helpers {
        let all_callers_consumed = staged_rfx.direct_callers.get(helper_low).is_some_and(|callers| {
            !callers.is_empty()
                && callers.iter().all(|caller_idx| {
                    staged_rfx
                        .consumed_submit_helpers
                        .get(helper_low)
                        .is_some_and(|consumed| consumed.contains(caller_idx))
                })
        });
        if all_callers_consumed {
            staged_rfx
                .drop_set_textures_lines
                .entry(helper_info.sec_idx)
                .or_default()
                .extend(helper_info.drop_line_indices.iter().copied());
        }
    }

    let (remaining_set_textures, texture_tag_guards) = detect_residual_rabbitfx_warnings(
        ini,
        &staged_rfx.drop_set_textures_lines,
        &staged_rfx.orphan_set_textures,
    );
    if !remaining_set_textures.is_empty() {
        log::warn!(
            "RabbitFX TSR `SetTextures` remains active in sections [{}]; this mod still requires RabbitFX TSR or manual adjustment for custom/shared/auxiliary channels.",
            remaining_set_textures.join(", ")
        );
    }
    if !texture_tag_guards.is_empty() {
        log::warn!(
            "RabbitFX texture-tag guards (1718.3/1718.4/1718.6) remain in sections [{}]; disabling RabbitFX TSR may cause textures in those sections to fall back to vanilla.",
            texture_tag_guards.join(", ")
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_residual_warnings_flags_active_tsr_and_texture_tag_guards_only() {
        let ini = IniCstDocument::parse(
            "\
[CommandListConverted]
run = CommandList\\RabbitFX\\SetTextures

[CommandListRelay]
Resource\\RabbitFX\\Diffuse = ref ps-t60
run = CommandList\\RabbitFX\\SetTextures

[CommandListFabricV4Bind]
; comment mentioning 1718.3 should not trigger
if (ps-t0 == 1718.3 || ps-t0 == 1718.6) && ps-t2 == 1718.4
    ps-t0 = ref ResourceA
endif

[CommandListVersionNote]
if $ver == 1718.30
    ps-t0 = ref ResourceB
endif
",
        );

        let mut dropped = HashMap::new();
        dropped.insert(0usize, HashSet::from([0usize]));
        let (rem_tsr, tag_guards) = detect_residual_rabbitfx_warnings(&ini, &dropped, &HashMap::new());
        assert_eq!(rem_tsr, vec!["CommandListRelay".to_string()]);
        assert_eq!(tag_guards, vec!["CommandListFabricV4Bind".to_string()]);
    }
}

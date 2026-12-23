// src-core/src/domain/editor/quick_fix.rs

use serde::{Deserialize, Serialize};

use super::span_index::{SectionSpan, join_raw_lines, split_raw_lines};
use crate::{app::reports::Diagnostic, domain::cst::IniCstDocument, infra::ini_syntax::parse_line_ref};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextLineEdit {
    /// 1-based physical line where replacement or insertion starts.
    pub start_line: usize,
    /// Number of existing lines removed starting at `start_line` (`0` means pure insertion).
    pub delete_count: usize,
    pub insert_lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFixAction {
    pub id: String,
    pub title: String,
    pub code: String,
    pub file_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_line: Option<usize>,
    pub edits: Vec<TextLineEdit>,
}

fn find_span<'a>(spans: &'a [SectionSpan], section_name: &str) -> Option<&'a SectionSpan> {
    let target = section_name.trim().to_ascii_lowercase();
    spans.iter().find(|s| s.name_lower == target)
}

fn last_non_blank_line_in_section(span: &SectionSpan, lines: &[String]) -> usize {
    let start = span.body_start_line;
    let end = span.end_line.min(lines.len());
    let mut last = span.header_line;
    if start <= end {
        for line_no in start..=end {
            if lines.get(line_no - 1).is_some_and(|l| !l.trim().is_empty()) {
                last = line_no;
            }
        }
    }
    last
}

fn last_guard_line_in_section(span: &SectionSpan, lines: &[String]) -> usize {
    let start = span.body_start_line;
    let end = span.end_line.min(lines.len());
    let mut last = span.header_line;
    if start <= end {
        for line_no in start..=end {
            let Some(line) = lines.get(line_no - 1) else {
                continue;
            };
            let (Some(k), Some(_), _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            if key_low == "hash"
                || key_low.starts_with("match_")
                || key_low == "handling"
                || key_low == "allow_duplicate_hash"
            {
                last = line_no;
            }
        }
    }
    last
}

fn line_indent(line: &str) -> &str {
    let bytes = line
        .char_indices()
        .find(|&(_, c)| !c.is_whitespace() || c == '\r' || c == '\n')
        .map(|(idx, _)| idx)
        .unwrap_or(line.len());
    &line[..bytes]
}

fn rewrite_key_value_line(orig_line: &str, new_val: &str) -> String {
    let (Some(key), _, comment) = parse_line_ref(orig_line) else {
        return orig_line.to_string();
    };
    let indent = line_indent(orig_line);
    if let Some(comm) = comment {
        format!("{}{} = {} {}", indent, key.trim(), new_val, comm)
    } else {
        format!("{}{} = {}", indent, key.trim(), new_val)
    }
}

/// Applies non-overlapping line edits bottom-up while preserving line endings and trailing newline.
pub fn apply_text_edits(content: &str, edits: &[TextLineEdit]) -> String {
    if edits.is_empty() {
        return content.to_string();
    }
    let (mut lines, eol, had_trailing_nl) = split_raw_lines(content);
    let mut sorted = edits.to_vec();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.start_line));

    for edit in sorted {
        let zero_idx = edit.start_line.saturating_sub(1).min(lines.len());
        let del_end = zero_idx.saturating_add(edit.delete_count).min(lines.len());
        lines.splice(zero_idx..del_end, edit.insert_lines);
    }

    join_raw_lines(&lines, eol, had_trailing_nl)
}

fn extract_backticked_var(message: &str) -> Option<String> {
    let start = message.find("`$")?;
    let rest = &message[start + 2..];
    let end = rest.find('`')?;
    let name = rest[..end].trim();
    if name.is_empty() || name.contains('\\') {
        return None;
    }
    Some(name.to_string())
}

fn replace_single_eq_in_condition(orig_line: &str) -> Option<String> {
    let comment_pos = {
        let mut in_quotes = false;
        orig_line
            .char_indices()
            .find(|&(_, ch)| {
                if ch == '"' {
                    in_quotes = !in_quotes;
                    false
                } else {
                    ch == ';' && !in_quotes
                }
            })
            .map(|(i, _)| i)
            .unwrap_or(orig_line.len())
    };
    let code_part = &orig_line[..comment_pos];
    let comment_part = &orig_line[comment_pos..];

    let bytes = code_part.as_bytes();
    let mut in_quotes = false;
    let mut out = String::with_capacity(code_part.len() + 1);
    let mut replaced = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            in_quotes = !in_quotes;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_quotes && b == b'=' && !replaced {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            let is_cmp = prev == b'=' || prev == b'!' || prev == b'<' || prev == b'>' || next == b'=';
            if !is_cmp {
                out.push_str("==");
                replaced = true;
                i += 1;
                continue;
            }
        }
        let ch = code_part[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    if replaced {
        Some(format!("{out}{comment_part}"))
    } else {
        None
    }
}

/// Builds safe, deterministic Quick Fix actions for structural invariants, syntax issues, and missing-file typos.
pub fn collect_quick_fixes(
    file_path: &str,
    content: &str,
    spans: &[SectionSpan],
    diagnostics: &[Diagnostic],
    missing_suggestions: &[(String, usize, String)],
) -> Vec<QuickFixAction> {
    let (lines, _, _) = split_raw_lines(content);
    let doc = IniCstDocument::parse(content);
    let mut actions = Vec::new();
    let mut declared_quick_fix_vars = std::collections::HashSet::<String>::new();

    for (idx, (section_name, line_no, suggested_path)) in missing_suggestions.iter().enumerate() {
        if let Some(orig) = lines.get(line_no.saturating_sub(1)) {
            let new_line = rewrite_key_value_line(orig, suggested_path);
            if new_line != *orig {
                actions.push(QuickFixAction {
                    id: format!("fix_missing_res_{idx}_{section_name}"),
                    title: format!("→ {suggested_path}"),
                    code: "missing_resource_file".to_string(),
                    file_path: file_path.to_string(),
                    section: Some(section_name.clone()),
                    target_line: Some(*line_no),
                    edits: vec![TextLineEdit {
                        start_line: *line_no,
                        delete_count: 1,
                        insert_lines: vec![new_line],
                    }],
                });
            }
        }
    }

    for (idx, diag) in diagnostics.iter().enumerate() {
        // Section-less diagnostics (e.g. preamble lines before first `[Section]`)
        if diag.code == "uncommented_preamble_line" {
            if let Some(line_no) = diag.line {
                if let Some(orig) = lines.get(line_no.saturating_sub(1)) {
                    actions.push(QuickFixAction {
                        id: format!("qf_comment_preamble_{idx}_{line_no}"),
                        title: "; comment line".to_string(),
                        code: diag.code.clone(),
                        file_path: file_path.to_string(),
                        section: None,
                        target_line: Some(line_no),
                        edits: vec![TextLineEdit {
                            start_line: line_no,
                            delete_count: 1,
                            insert_lines: vec![format!("; {orig}")],
                        }],
                    });
                }
            }
            continue;
        }

        let Some(ref section_name) = diag.section else {
            continue;
        };
        let Some(span) = find_span(spans, section_name) else {
            continue;
        };

        match diag.code.as_str() {
            "unused_missing_resource" => {
                // Only offer reversible comment-out when no confident disk replacement exists.
                let has_replace_fix = actions.iter().any(|a| {
                    a.section
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(section_name))
                        && a.code == "missing_resource_file"
                });
                if !has_replace_fix {
                    let end = last_non_blank_line_in_section(span, &lines).min(lines.len());
                    let mut edits = Vec::new();
                    for line_no in span.header_line..=end {
                        if let Some(orig) = lines.get(line_no - 1) {
                            let trimmed = orig.trim();
                            if !trimmed.is_empty() && !trimmed.starts_with(';') {
                                edits.push(TextLineEdit {
                                    start_line: line_no,
                                    delete_count: 1,
                                    insert_lines: vec![format!("; {orig}")],
                                });
                            }
                        }
                    }
                    if !edits.is_empty() {
                        actions.push(QuickFixAction {
                            id: format!("qf_comment_unused_{idx}_{}", span.header_line),
                            title: format!("; [{}]", section_name),
                            code: diag.code.clone(),
                            file_path: file_path.to_string(),
                            section: Some(section_name.clone()),
                            target_line: diag.line,
                            edits,
                        });
                    }
                }
            }
            "sync_restore_in_drawless_companion" => {
                if let Some(line_no) = diag.line {
                    if let Some(orig) = lines.get(line_no.saturating_sub(1)) {
                        let indent = line_indent(orig);
                        let comment = parse_line_ref(orig).2;
                        let new_line = match comment {
                            Some(c) => format!("{indent}post run = RestoreInitialTextures {c}"),
                            None => format!("{indent}post run = RestoreInitialTextures"),
                        };
                        actions.push(QuickFixAction {
                            id: format!("qf_sync_restore_{idx}_{line_no}"),
                            title: "→ post run = RestoreInitialTextures".to_string(),
                            code: diag.code.clone(),
                            file_path: file_path.to_string(),
                            section: Some(section_name.clone()),
                            target_line: Some(line_no),
                            edits: vec![TextLineEdit {
                                start_line: line_no,
                                delete_count: 1,
                                insert_lines: vec![new_line],
                            }],
                        });
                    }
                }
            }
            "unpaired_snapshot_restore" => {
                let sec_cst = doc.get_section(section_name);
                let has_snap = diag.message.contains("has_snapshot=true")
                    || sec_cst.is_some_and(|s| {
                        s.lines.iter().any(|l| {
                            parse_line_ref(l)
                                .1
                                .is_some_and(|v| v.trim().eq_ignore_ascii_case("SnapshotInitialTextures"))
                        })
                    });
                let has_restore = diag.message.contains("has_restore=true");
                if has_snap && !has_restore {
                    let insert_after = last_non_blank_line_in_section(span, &lines);
                    actions.push(QuickFixAction {
                        id: format!("qf_add_restore_{idx}_{}", span.header_line),
                        title: "+ post run = RestoreInitialTextures".to_string(),
                        code: diag.code.clone(),
                        file_path: file_path.to_string(),
                        section: Some(section_name.clone()),
                        target_line: diag.line,
                        edits: vec![TextLineEdit {
                            start_line: insert_after + 1,
                            delete_count: 0,
                            insert_lines: vec!["post run = RestoreInitialTextures".to_string()],
                        }],
                    });
                } else if !has_snap && has_restore && span.category == super::span_index::SymbolCategory::Component {
                    let guard_line = last_guard_line_in_section(span, &lines);
                    actions.push(QuickFixAction {
                        id: format!("qf_add_snapshot_{idx}_{}", span.header_line),
                        title: "+ run = SnapshotInitialTextures".to_string(),
                        code: diag.code.clone(),
                        file_path: file_path.to_string(),
                        section: Some(section_name.clone()),
                        target_line: diag.line,
                        edits: vec![TextLineEdit {
                            start_line: guard_line + 1,
                            delete_count: 0,
                            insert_lines: vec!["run = SnapshotInitialTextures".to_string()],
                        }],
                    });
                }
            }
            "snapshot_before_header_guard" => {
                if let Some(snap_line_no) = diag.line {
                    let last_guard = last_guard_line_in_section(span, &lines);
                    if snap_line_no < last_guard {
                        if let Some(snap_raw) = lines.get(snap_line_no.saturating_sub(1)).cloned() {
                            actions.push(QuickFixAction {
                                id: format!("qf_move_snapshot_{idx}_{snap_line_no}"),
                                title: "Move Snapshot after guard".to_string(),
                                code: diag.code.clone(),
                                file_path: file_path.to_string(),
                                section: Some(section_name.clone()),
                                target_line: Some(snap_line_no),
                                edits: vec![
                                    TextLineEdit {
                                        start_line: last_guard + 1,
                                        delete_count: 0,
                                        insert_lines: vec![snap_raw],
                                    },
                                    TextLineEdit {
                                        start_line: snap_line_no,
                                        delete_count: 1,
                                        insert_lines: Vec::new(),
                                    },
                                ],
                            });
                        }
                    }
                }
            }
            "unbalanced_control_flow" => {
                let insert_after = last_non_blank_line_in_section(span, &lines);
                actions.push(QuickFixAction {
                    id: format!("qf_add_endif_{idx}_{}", span.header_line),
                    title: "+ endif".to_string(),
                    code: diag.code.clone(),
                    file_path: file_path.to_string(),
                    section: Some(section_name.clone()),
                    target_line: diag.line,
                    edits: vec![TextLineEdit {
                        start_line: insert_after + 1,
                        delete_count: 0,
                        insert_lines: vec!["endif".to_string()],
                    }],
                });
            }
            "unmatched_control_flow" => {
                if let Some(line_no) = diag.line {
                    actions.push(QuickFixAction {
                        id: format!("qf_remove_unmatched_cf_{idx}_{line_no}"),
                        title: "Remove unmatched control flow".to_string(),
                        code: diag.code.clone(),
                        file_path: file_path.to_string(),
                        section: Some(section_name.clone()),
                        target_line: Some(line_no),
                        edits: vec![TextLineEdit {
                            start_line: line_no,
                            delete_count: 1,
                            insert_lines: Vec::new(),
                        }],
                    });
                }
            }
            "constants_missing_global" => {
                if let Some(line_no) = diag.line {
                    if let Some(orig) = lines.get(line_no.saturating_sub(1)) {
                        let indent = line_indent(orig);
                        let trimmed = orig.trim_start();
                        actions.push(QuickFixAction {
                            id: format!("qf_add_global_{idx}_{line_no}"),
                            title: "+ global".to_string(),
                            code: diag.code.clone(),
                            file_path: file_path.to_string(),
                            section: Some(section_name.clone()),
                            target_line: Some(line_no),
                            edits: vec![TextLineEdit {
                                start_line: line_no,
                                delete_count: 1,
                                insert_lines: vec![format!("{indent}global {trimmed}")],
                            }],
                        });
                    }
                }
            }
            "assignment_in_condition" => {
                if let Some(line_no) = diag.line {
                    if let Some(orig) = lines.get(line_no.saturating_sub(1)) {
                        if let Some(fixed) = replace_single_eq_in_condition(orig) {
                            actions.push(QuickFixAction {
                                id: format!("qf_fix_eq_{idx}_{line_no}"),
                                title: "= → ==".to_string(),
                                code: diag.code.clone(),
                                file_path: file_path.to_string(),
                                section: Some(section_name.clone()),
                                target_line: Some(line_no),
                                edits: vec![TextLineEdit {
                                    start_line: line_no,
                                    delete_count: 1,
                                    insert_lines: vec![fixed],
                                }],
                            });
                        }
                    }
                }
            }
            "undeclared_variable" => {
                if let Some(var_name) = extract_backticked_var(&diag.message) {
                    let var_low = var_name.to_ascii_lowercase();
                    if declared_quick_fix_vars.insert(var_low) {
                        let (start_line, insert_lines) = if let Some(const_span) = find_span(spans, "constants") {
                            let insert_after = last_non_blank_line_in_section(const_span, &lines);
                            (insert_after + 1, vec![format!("global ${var_name} = 0")])
                        } else {
                            let first_header = spans.first().map(|s| s.header_line).unwrap_or(1);
                            (
                                first_header,
                                vec![
                                    "[Constants]".to_string(),
                                    format!("global ${var_name} = 0"),
                                    String::new(),
                                ],
                            )
                        };
                        actions.push(QuickFixAction {
                            id: format!("qf_declare_global_{idx}_{var_name}"),
                            title: format!("+ global ${var_name} = 0"),
                            code: diag.code.clone(),
                            file_path: file_path.to_string(),
                            section: Some(section_name.clone()),
                            target_line: diag.line,
                            edits: vec![TextLineEdit {
                                start_line,
                                delete_count: 0,
                                insert_lines,
                            }],
                        });
                    }
                }
            }
            _ => {}
        }
    }

    actions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::reports::DiagnosticSeverity, domain::editor::span_index::compute_section_spans};

    #[test]
    fn quick_fix_fixes_missing_resource_filename_and_snapshot_placement() {
        let content = "\
[TextureOverrideComponent0]
run = SnapshotInitialTextures
hash = 91cff509

[ResourceBad]
filename = Textures/JSP.jpg
";
        let spans = compute_section_spans(content);
        let diags = vec![Diagnostic {
            severity: DiagnosticSeverity::Error,
            code: "snapshot_before_header_guard".to_string(),
            message: "before hash".to_string(),
            path: Some("mod.ini".into()),
            section: Some("TextureOverrideComponent0".to_string()),
            line: Some(2),
            end_line: Some(2),
        }];
        let qfs = collect_quick_fixes(
            "mod.ini",
            content,
            &spans,
            &diags,
            &[("ResourceBad".to_string(), 6, "Textures/JSP.dds".to_string())],
        );
        assert_eq!(qfs.len(), 2);

        let after_path = apply_text_edits(content, &qfs[0].edits);
        assert!(after_path.contains("filename = Textures/JSP.dds"));

        let after_move = apply_text_edits(content, &qfs[1].edits);
        assert!(after_move.contains("hash = 91cff509\nrun = SnapshotInitialTextures"));
    }

    #[test]
    fn quick_fix_handles_phase3_syntax_and_semantic_rules() {
        let content = "\
bad preamble text
[Constants]
$foo = 1

[TextureOverrideBody]
if $foo = 1
    $sw = 1
endif
endif
";
        let spans = compute_section_spans(content);
        let diags = vec![
            Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "uncommented_preamble_line".to_string(),
                message: "Uncommented text".to_string(),
                path: Some("mod.ini".into()),
                section: None,
                line: Some(1),
                end_line: Some(1),
            },
            Diagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "constants_missing_global".to_string(),
                message: "missing global".to_string(),
                path: Some("mod.ini".into()),
                section: Some("Constants".to_string()),
                line: Some(3),
                end_line: Some(3),
            },
            Diagnostic {
                severity: DiagnosticSeverity::Warning,
                code: "assignment_in_condition".to_string(),
                message: "single '='".to_string(),
                path: Some("mod.ini".into()),
                section: Some("TextureOverrideBody".to_string()),
                line: Some(6),
                end_line: Some(6),
            },
            Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "undeclared_variable".to_string(),
                message: "[TextureOverrideBody] references undeclared variable `$sw` (not found in [Constants] or local scope)".to_string(),
                path: Some("mod.ini".into()),
                section: Some("TextureOverrideBody".to_string()),
                line: Some(7),
                end_line: Some(7),
            },
            Diagnostic {
                severity: DiagnosticSeverity::Error,
                code: "unmatched_control_flow".to_string(),
                message: "unmatched endif".to_string(),
                path: Some("mod.ini".into()),
                section: Some("TextureOverrideBody".to_string()),
                line: Some(9),
                end_line: Some(9),
            },
        ];

        let qfs = collect_quick_fixes("mod.ini", content, &spans, &diags, &[]);
        assert_eq!(qfs.len(), 5);

        assert!(apply_text_edits(content, &qfs[0].edits).starts_with("; bad preamble text"));
        assert!(apply_text_edits(content, &qfs[1].edits).contains("global $foo = 1"));
        assert!(apply_text_edits(content, &qfs[2].edits).contains("if $foo == 1"));
        assert!(apply_text_edits(content, &qfs[3].edits).contains("global $sw = 0"));
        let after_del = apply_text_edits(content, &qfs[4].edits);
        assert_eq!(after_del.matches("endif").count(), 1);
    }
}

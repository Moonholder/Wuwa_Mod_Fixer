// src-core/src/domain/editor/span_index.rs

use serde::{Deserialize, Serialize};

use crate::{domain::invariant_verifier::InvariantKind, infra::ini_syntax::parse_line_ref};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolCategory {
    Constants,
    Key,
    Component,
    CommandList,
    TextureOverride,
    Filter,
    Resource,
    Shader,
    Present,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionSpan {
    pub name: String,
    pub name_lower: String,
    pub category: SymbolCategory,
    /// 1-based physical line index of `[SectionHeader]`.
    pub header_line: usize,
    /// 1-based line immediately following `[SectionHeader]`.
    pub body_start_line: usize,
    /// 1-based last physical line belonging to this section (including trailing blanks before next header).
    pub end_line: usize,
}

pub fn classify_section_category(name: &str) -> SymbolCategory {
    let low = name.trim().to_ascii_lowercase();
    if low == "constants" {
        SymbolCategory::Constants
    } else if low == "present" {
        SymbolCategory::Present
    } else if low.starts_with("key") {
        SymbolCategory::Key
    } else if low.starts_with("textureoverridecomponent") {
        SymbolCategory::Component
    } else if low.starts_with("commandlist") {
        SymbolCategory::CommandList
    } else if low.starts_with("textureoverride") {
        SymbolCategory::TextureOverride
    } else if low.starts_with("filter") {
        SymbolCategory::Filter
    } else if low.starts_with("resource") {
        SymbolCategory::Resource
    } else if low.starts_with("customshader") || low.starts_with("shaderoverride") || low.starts_with("shaderregex") {
        SymbolCategory::Shader
    } else {
        SymbolCategory::Other
    }
}

/// Splits raw INI text preserving line-by-line correspondence with physical 1-based line numbers,
/// detected dominant line ending, and whether the original buffer terminated with a newline.
pub fn split_raw_lines(content: &str) -> (Vec<String>, &'static str, bool) {
    let line_ending = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_nl = content.ends_with('\n');
    let mut raw_lines: Vec<String> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect();
    if had_trailing_nl && raw_lines.last().is_some_and(String::is_empty) {
        raw_lines.pop();
    }
    (raw_lines, line_ending, had_trailing_nl)
}

/// Reconstructs INI text from physical lines while preserving original line endings and trailing newline.
pub fn join_raw_lines(lines: &[String], line_ending: &str, had_trailing_nl: bool) -> String {
    let mut out = lines.join(line_ending);
    if had_trailing_nl && (!lines.is_empty() || out.is_empty()) {
        out.push_str(line_ending);
    }
    out
}

fn strip_comment_ignoring_quotes(line: &str) -> &str {
    let line = line.trim_start_matches('\u{FEFF}');
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && c == ';' {
            return &line[..idx];
        }
    }
    line
}

pub(crate) fn parse_section_header_name(line: &str) -> Option<&str> {
    let clean = strip_comment_ignoring_quotes(line).trim();
    if !clean.starts_with('[') {
        return None;
    }
    let mut name_part = &clean[1..];
    if let Some(stripped) = name_part.strip_suffix(']') {
        name_part = stripped;
    }
    let trimmed = name_part.trim();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

/// Computes exact 1-based physical line ranges for every `[Section]` in `content`.
///
/// Mirrors `IniCstDocument::parse` section-header rules so section-relative line offsets
/// returned by `InvariantVerifier` map 1-to-1 via `body_start_line + rel_line - 1`.
pub fn compute_section_spans(content: &str) -> Vec<SectionSpan> {
    let (lines, _, _) = split_raw_lines(content);
    let mut spans: Vec<SectionSpan> = Vec::new();
    let mut active_idx: Option<usize> = None;

    for (zero_idx, line) in lines.iter().enumerate() {
        let line_no = zero_idx + 1;
        if let Some(name) = parse_section_header_name(line) {
            if let Some(prev) = active_idx {
                spans[prev].end_line = line_no.saturating_sub(1);
            }
            spans.push(SectionSpan {
                name: name.to_string(),
                name_lower: name.to_ascii_lowercase(),
                category: classify_section_category(name),
                header_line: line_no,
                body_start_line: line_no + 1,
                end_line: line_no,
            });
            active_idx = Some(spans.len() - 1);
        } else if let Some(prev) = active_idx {
            spans[prev].end_line = line_no;
        }
    }

    spans
}

fn find_section_line_matching(
    spans: &[SectionSpan],
    lines: &[String],
    section_name: &str,
    mut pred: impl FnMut(&str) -> bool,
) -> Option<usize> {
    let target = section_name.trim().to_ascii_lowercase();
    let span = spans.iter().find(|s| s.name_lower == target)?;
    let start = span.body_start_line;
    let end = span.end_line.min(lines.len());
    if start > end {
        return Some(span.header_line);
    }
    for line_no in start..=end {
        if let Some(line) = lines.get(line_no - 1) {
            if pred(line) {
                return Some(line_no);
            }
        }
    }
    Some(span.header_line)
}

fn find_first_unclosed_if_line(span: &SectionSpan, lines: &[String]) -> Option<usize> {
    let start = span.body_start_line;
    let end = span.end_line.min(lines.len());
    if start > end {
        return Some(span.header_line);
    }
    let mut stack: Vec<usize> = Vec::new();
    for line_no in start..=end {
        let line = lines.get(line_no - 1)?;
        let code = strip_comment_ignoring_quotes(line).trim();
        if code.is_empty() {
            continue;
        }
        let first_word = code.split_whitespace().next().unwrap_or("");
        if first_word.eq_ignore_ascii_case("if") {
            stack.push(line_no);
        } else if first_word.eq_ignore_ascii_case("endif") {
            stack.pop();
        }
    }
    stack.first().copied().or(Some(span.header_line))
}

/// Resolves an `InvariantKind` violation to physical 1-based `(start_line, end_line)`.
pub fn resolve_violation_lines(
    spans: &[SectionSpan],
    content: &str,
    kind: &InvariantKind,
) -> (Option<usize>, Option<usize>) {
    let (lines, _, _) = split_raw_lines(content);
    let to_phys = |sec: &str, rel_1based: usize| -> Option<usize> {
        let target = sec.trim().to_ascii_lowercase();
        let span = spans.iter().find(|s| s.name_lower == target)?;
        let candidate = span.header_line + rel_1based;
        Some(candidate.min(span.end_line.max(span.header_line)))
    };

    match kind {
        InvariantKind::DanglingFilterRef { section, filter_name } => {
            let needle = format!("ps-t[{}]", filter_name.to_ascii_lowercase());
            let line = find_section_line_matching(spans, &lines, section, |l| {
                parse_line_ref(l)
                    .0
                    .is_some_and(|k| k.trim().eq_ignore_ascii_case(&needle))
            });
            (line, line)
        }
        InvariantKind::MalformedFilterSection { section, reason } => {
            let key_hint = if reason.contains("match_dhash") {
                "match_dhash"
            } else {
                "match_format"
            };
            let line = find_section_line_matching(spans, &lines, section, |l| {
                parse_line_ref(l)
                    .0
                    .is_some_and(|k| k.trim().eq_ignore_ascii_case(key_hint))
            });
            (line, line)
        }
        InvariantKind::OrphanFilterSection { section } => {
            let line = spans
                .iter()
                .find(|s| s.name_lower == section.trim().to_ascii_lowercase())
                .map(|s| s.header_line);
            (line, line)
        }
        InvariantKind::DuplicateSameBranchFilterBinding {
            section,
            duplicate_line,
            ..
        } => {
            let line = to_phys(section, *duplicate_line);
            (line, line)
        }
        InvariantKind::SnapshotBeforeHeaderGuard {
            section, snapshot_line, ..
        } => {
            let line = to_phys(section, *snapshot_line);
            (line, line)
        }
        InvariantKind::UnpairedSnapshotRestore { section, .. } => {
            let line = find_section_line_matching(spans, &lines, section, |l| {
                let (k, v, _) = parse_line_ref(l);
                matches!((k, v), (Some(_), Some(val))
                    if val.trim().eq_ignore_ascii_case("SnapshotInitialTextures")
                        || val.trim().eq_ignore_ascii_case("RestoreInitialTextures"))
            });
            (line, line)
        }
        InvariantKind::SyncRestoreInDrawlessCompanion { section, line } => {
            let phys = to_phys(section, *line);
            (phys, phys)
        }
        InvariantKind::UnbalancedControlFlow { section, .. } => {
            let target = section.trim().to_ascii_lowercase();
            let line = spans
                .iter()
                .find(|s| s.name_lower == target)
                .and_then(|sp| find_first_unclosed_if_line(sp, &lines));
            (line, line)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn section_spans_and_raw_lines_preserve_exact_line_numbers() {
        let content =
            "; File Header\r\n[Constants]\r\nglobal persist $x = 1\r\n\r\n; Next comment\r\n[KeyToggle]\r\nkey = k\r\n";
        let spans = compute_section_spans(content);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].name, "Constants");
        assert_eq!(spans[0].header_line, 2);
        assert_eq!(spans[0].body_start_line, 3);
        assert_eq!(spans[0].end_line, 5);
        assert_eq!(spans[1].name, "KeyToggle");
        assert_eq!(spans[1].header_line, 6);
        assert_eq!(spans[1].body_start_line, 7);
        assert_eq!(spans[1].end_line, 7);

        let (lines, eol, trailing) = split_raw_lines(content);
        assert_eq!(eol, "\r\n");
        assert!(trailing);
        assert_eq!(join_raw_lines(&lines, eol, trailing), content);
    }
}

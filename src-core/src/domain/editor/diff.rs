// src-core/src/domain/editor/diff.rs

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::span_index::split_raw_lines;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IniDiffMode {
    LatestBackup,
    DryRunPreview,
    UnsavedDraft,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Context,
    Add,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<DiffLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IniDiffPayload {
    pub file_path: String,
    pub rel_path: String,
    pub mode: IniDiffMode,
    pub left_label: String,
    pub right_label: String,
    pub has_changes: bool,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub hunks: Vec<DiffHunk>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawOp {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

const MAX_DP_CELLS: usize = 4_000_000;

/// Computes bounded unified hunks between `left` and `right` text with `context_lines` context.
pub fn compute_line_diff(
    file_path: String,
    rel_path: String,
    mode: IniDiffMode,
    left_label: String,
    right_label: String,
    left_text: &str,
    right_text: &str,
    context_lines: usize,
    note: Option<String>,
) -> IniDiffPayload {
    if left_text == right_text {
        return IniDiffPayload {
            file_path,
            rel_path,
            mode,
            left_label,
            right_label,
            has_changes: false,
            added_lines: 0,
            removed_lines: 0,
            hunks: Vec::new(),
            note,
        };
    }

    let (old_lines, _, _) = split_raw_lines(left_text);
    let (new_lines, _, _) = split_raw_lines(right_text);

    let ops = diff_operations(&old_lines, &new_lines);
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut changed_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        match op {
            RawOp::Equal(_, _) => {}
            RawOp::Delete(_) => {
                removed += 1;
                changed_indices.push(idx);
            }
            RawOp::Insert(_) => {
                added += 1;
                changed_indices.push(idx);
            }
        }
    }

    // Group adjacent changed operations together whenever their context windows overlap.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for ch_idx in changed_indices {
        let start = ch_idx.saturating_sub(context_lines);
        let end = (ch_idx + context_lines).min(ops.len().saturating_sub(1));
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 + 1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let hunks = ranges
        .into_iter()
        .map(|(start, end)| {
            let mut hunk_lines = Vec::with_capacity(end - start + 1);
            let mut old_start = None;
            let mut new_start = None;
            let mut old_count = 0usize;
            let mut new_count = 0usize;

            for op in &ops[start..=end] {
                match *op {
                    RawOp::Equal(oi, ni) => {
                        old_start.get_or_insert(oi + 1);
                        new_start.get_or_insert(ni + 1);
                        old_count += 1;
                        new_count += 1;
                        hunk_lines.push(DiffLine {
                            kind: DiffLineKind::Context,
                            old_line: Some(oi + 1),
                            new_line: Some(ni + 1),
                            text: old_lines[oi].clone(),
                        });
                    }
                    RawOp::Delete(oi) => {
                        old_start.get_or_insert(oi + 1);
                        old_count += 1;
                        hunk_lines.push(DiffLine {
                            kind: DiffLineKind::Remove,
                            old_line: Some(oi + 1),
                            new_line: None,
                            text: old_lines[oi].clone(),
                        });
                    }
                    RawOp::Insert(ni) => {
                        new_start.get_or_insert(ni + 1);
                        new_count += 1;
                        hunk_lines.push(DiffLine {
                            kind: DiffLineKind::Add,
                            old_line: None,
                            new_line: Some(ni + 1),
                            text: new_lines[ni].clone(),
                        });
                    }
                }
            }

            DiffHunk {
                old_start: old_start.unwrap_or(1),
                old_lines: old_count,
                new_start: new_start.unwrap_or(1),
                new_lines: new_count,
                lines: hunk_lines,
            }
        })
        .collect();

    IniDiffPayload {
        file_path,
        rel_path,
        mode,
        left_label,
        right_label,
        has_changes: added > 0 || removed > 0 || left_text != right_text,
        added_lines: added,
        removed_lines: removed,
        hunks,
        note,
    }
}

fn diff_operations(old_lines: &[String], new_lines: &[String]) -> Vec<RawOp> {
    let mut prefix = 0usize;
    let common_max = old_lines.len().min(new_lines.len());
    while prefix < common_max && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut ops = Vec::with_capacity(old_lines.len().max(new_lines.len()) + 8);
    for idx in 0..prefix {
        ops.push(RawOp::Equal(idx, idx));
    }

    let old_mid_len = old_lines.len() - prefix - suffix;
    let new_mid_len = new_lines.len() - prefix - suffix;

    if old_mid_len == 0 {
        for j in 0..new_mid_len {
            ops.push(RawOp::Insert(prefix + j));
        }
    } else if new_mid_len == 0 {
        for i in 0..old_mid_len {
            ops.push(RawOp::Delete(prefix + i));
        }
    } else if old_mid_len.saturating_mul(new_mid_len) <= MAX_DP_CELLS {
        lcs_mid_diff(
            &old_lines[prefix..prefix + old_mid_len],
            &new_lines[prefix..prefix + new_mid_len],
            prefix,
            &mut ops,
        );
    } else {
        // Fallback for extremely large changed windows: match unique anchor lines greedily.
        anchor_mid_diff(
            &old_lines[prefix..prefix + old_mid_len],
            &new_lines[prefix..prefix + new_mid_len],
            prefix,
            &mut ops,
        );
    }

    let old_tail = old_lines.len() - suffix;
    let new_tail = new_lines.len() - suffix;
    for k in 0..suffix {
        ops.push(RawOp::Equal(old_tail + k, new_tail + k));
    }

    ops
}

fn lcs_mid_diff(old_mid: &[String], new_mid: &[String], offset: usize, ops: &mut Vec<RawOp>) {
    let n = old_mid.len();
    let m = new_mid.len();
    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < n && j < m {
        if old_mid[i] == new_mid[j] {
            ops.push(RawOp::Equal(offset + i, offset + j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            ops.push(RawOp::Delete(offset + i));
            i += 1;
        } else {
            ops.push(RawOp::Insert(offset + j));
            j += 1;
        }
    }
    while i < n {
        ops.push(RawOp::Delete(offset + i));
        i += 1;
    }
    while j < m {
        ops.push(RawOp::Insert(offset + j));
        j += 1;
    }
}

fn anchor_mid_diff(old_mid: &[String], new_mid: &[String], offset: usize, ops: &mut Vec<RawOp>) {
    let mut new_pos_by_line: HashMap<&str, usize> = HashMap::new();
    for (idx, line) in new_mid.iter().enumerate() {
        new_pos_by_line.entry(line.as_str()).or_insert(idx);
    }

    let mut i = 0usize;
    let mut j = 0usize;
    while i < old_mid.len() && j < new_mid.len() {
        if old_mid[i] == new_mid[j] {
            ops.push(RawOp::Equal(offset + i, offset + j));
            i += 1;
            j += 1;
        } else if let Some(&next_j) = new_pos_by_line.get(old_mid[i].as_str()) {
            if next_j >= j && next_j - j <= 64 {
                while j < next_j {
                    ops.push(RawOp::Insert(offset + j));
                    j += 1;
                }
                continue;
            }
            ops.push(RawOp::Delete(offset + i));
            i += 1;
        } else {
            ops.push(RawOp::Delete(offset + i));
            i += 1;
        }
    }
    while i < old_mid.len() {
        ops.push(RawOp::Delete(offset + i));
        i += 1;
    }
    while j < new_mid.len() {
        ops.push(RawOp::Insert(offset + j));
        j += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_diff_groups_hunks_with_accurate_line_numbers() {
        let old = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\n";
        let new = "a\nb\nX\nd\ne\nf\ng\nh\ni\nj\nY\nZ\nl\n";
        let diff = compute_line_diff(
            "mod.ini".to_string(),
            "mod.ini".to_string(),
            IniDiffMode::DryRunPreview,
            "Current".to_string(),
            "Preview".to_string(),
            old,
            new,
            1,
            None,
        );
        assert!(diff.has_changes);
        assert_eq!(diff.removed_lines, 2);
        assert_eq!(diff.added_lines, 3);
        assert_eq!(diff.hunks.len(), 2);
        assert_eq!(diff.hunks[0].old_start, 2);
        assert_eq!(diff.hunks[1].new_start, 10);
    }
}

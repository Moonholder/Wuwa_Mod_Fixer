// src-core/src/domain/scope_tree.rs

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfKeyword<'a> {
    If(&'a str),
    Elif(&'a str),
    Else,
    Endif,
}

fn strip_keyword_arg<'a>(code: &'a str, keyword: &str) -> Option<&'a str> {
    let head = code.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = &code[keyword.len()..];
    if rest.starts_with(char::is_whitespace) || rest.starts_with('(') {
        Some(rest.trim())
    } else {
        None
    }
}

fn matches_bare_or_trailing_keyword(code: &str, keyword: &str) -> bool {
    if code.eq_ignore_ascii_case(keyword) {
        return true;
    }
    if let Some(head) = code.get(..keyword.len()) {
        if head.eq_ignore_ascii_case(keyword) {
            let rest = &code[keyword.len()..];
            return rest.starts_with(char::is_whitespace);
        }
    }
    false
}

impl<'a> CfKeyword<'a> {
    /// Parses a 3DMigoto INI line into its leading control-flow directive, ignoring `;` comments.
    pub fn parse(line: &'a str) -> Option<Self> {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            return None;
        }
        if let Some(cond) = strip_keyword_arg(code, "if") {
            return Some(Self::If(cond));
        }
        if let Some(cond) = strip_keyword_arg(code, "elif").or_else(|| strip_keyword_arg(code, "else if")) {
            return Some(Self::Elif(cond));
        }
        if matches_bare_or_trailing_keyword(code, "else") {
            return Some(Self::Else);
        }
        if matches_bare_or_trailing_keyword(code, "endif") {
            return Some(Self::Endif);
        }
        None
    }
}

/// Returns true if `line` contains active INI code outside `;` comments.
pub fn is_active_code_line(line: &str) -> bool {
    !line.split(';').next().unwrap_or("").trim().is_empty()
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if let Some(inner) = trimmed.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
            // Only strip matching outer parens when nesting depth stays positive through the interior.
            let mut depth = 0i32;
            let mut balanced = true;
            for ch in inner.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            balanced = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if balanced && depth == 0 {
                s = inner;
                continue;
            }
        }
        return trimmed;
    }
}

/// Returns true iff `expr` consists solely of standard WWMI component activation wrappers.
pub fn is_boilerplate_component_guard(expr: &str) -> bool {
    let expr = strip_outer_parens(expr);
    let clauses: Vec<&str> = expr.split("&&").collect();
    if clauses.is_empty() {
        return false;
    }
    for raw in clauses {
        let unwrapped = strip_outer_parens(raw);
        let collapsed = unwrapped
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        if !matches!(
            collapsed.as_str(),
            "$mod_enabled"
                | "$mod_enabled == 1"
                | "$mod_enabled != 0"
                | "$object_detected"
                | "$object_detected == 1"
                | "$object_detected != 0"
                | "$active"
                | "$active == 1"
                | "$active != 0"
                | "$instance_valid"
                | "$instance_valid == 1"
                | "$instance_valid != 0"
                | "resourcemergedskeleton !== null"
                | "resourcemergedskeleton != null"
        ) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineCfKind {
    If,
    BranchSep,
    Endif,
    Statement,
}

#[derive(Debug, Clone)]
struct LineScopeInfo {
    kind: LineCfKind,
    depth: usize,
    is_unconditional: bool,
    branch_path: Vec<(u32, u32)>,
}

/// Lossless control-flow overlay indexed by source line number without rewriting CST lines.
#[derive(Debug, Clone)]
pub struct ScopeTree {
    lines: Vec<LineScopeInfo>,
}

impl ScopeTree {
    /// Builds a line-mapped control-flow tree across `lines`.
    pub fn parse(lines: &[String]) -> Self {
        struct CondFrame {
            is_boilerplate: bool,
            if_id: u32,
            branch_seq: u32,
        }

        let mut stack: Vec<CondFrame> = Vec::new();
        let mut next_if_id: u32 = 1;
        let mut next_branch_id: u32 = 1;
        let mut infos = Vec::with_capacity(lines.len());

        for line in lines {
            let kind = match CfKeyword::parse(line) {
                Some(CfKeyword::If(cond)) => {
                    let if_id = next_if_id;
                    next_if_id += 1;
                    let seq = next_branch_id;
                    next_branch_id += 1;
                    stack.push(CondFrame {
                        is_boilerplate: is_boilerplate_component_guard(cond),
                        if_id,
                        branch_seq: seq,
                    });
                    LineCfKind::If
                }
                Some(CfKeyword::Elif(_) | CfKeyword::Else) => {
                    let seq = next_branch_id;
                    next_branch_id += 1;
                    if let Some(top) = stack.last_mut() {
                        top.is_boilerplate = false;
                        top.branch_seq = seq;
                    }
                    LineCfKind::BranchSep
                }
                Some(CfKeyword::Endif) => {
                    stack.pop();
                    LineCfKind::Endif
                }
                None => LineCfKind::Statement,
            };

            let depth = stack.len();
            let is_unconditional = stack.iter().all(|f| f.is_boilerplate);
            let branch_path = stack.iter().map(|f| (f.if_id, f.branch_seq)).collect();
            infos.push(LineScopeInfo {
                kind,
                depth,
                is_unconditional,
                branch_path,
            });
        }

        Self { lines: infos }
    }

    /// Returns nesting depth at `line_idx` (`0` for top-level statements outside `if`).
    pub fn depth_at(&self, line_idx: usize) -> usize {
        self.lines.get(line_idx).map(|info| info.depth).unwrap_or(0)
    }

    /// Returns true if `line_idx` is guarded solely by boilerplate WWMI component wrappers.
    pub fn is_unconditional_at(&self, line_idx: usize) -> bool {
        self.lines.get(line_idx).is_some_and(|info| info.is_unconditional)
    }

    /// Returns line indices of unclosed `if` headers strictly before `limit`.
    pub fn open_ifs_before(&self, limit: usize) -> Vec<usize> {
        let mut open = Vec::new();
        for (idx, info) in self.lines.iter().take(limit).enumerate() {
            match info.kind {
                LineCfKind::If => open.push(idx),
                LineCfKind::Endif => {
                    open.pop();
                }
                LineCfKind::BranchSep | LineCfKind::Statement => {}
            }
        }
        open
    }

    /// Returns true if execution reaching `target_idx` is strictly dominated by `anchor_idx`
    /// without leaving `anchor_idx`'s branch (no shallower depth or sibling `elif`/`else` in between).
    pub fn dominates(&self, anchor_idx: usize, target_idx: usize) -> bool {
        if anchor_idx >= target_idx || target_idx >= self.lines.len() {
            return false;
        }
        let anchor_depth = self.lines[anchor_idx].depth;
        for info in &self.lines[(anchor_idx + 1)..=target_idx] {
            if info.depth < anchor_depth || (info.kind == LineCfKind::BranchSep && info.depth == anchor_depth) {
                return false;
            }
        }
        true
    }

    /// Returns true if `target_idx` sits after `anchor_idx` within the exact same control-flow block.
    pub fn same_block(&self, anchor_idx: usize, target_idx: usize) -> bool {
        self.dominates(anchor_idx, target_idx) && self.lines[target_idx].depth == self.lines[anchor_idx].depth
    }

    /// Returns true if two lines inhabit the exact same active branch path.
    pub fn same_branch(&self, a: usize, b: usize) -> bool {
        match (self.lines.get(a), self.lines.get(b)) {
            (Some(la), Some(lb)) => la.branch_path == lb.branch_path,
            _ => false,
        }
    }

    /// Returns true if two lines lie in mutually exclusive branches of a shared enclosing `if`.
    pub fn are_mutually_exclusive(&self, a: usize, b: usize) -> bool {
        let (Some(la), Some(lb)) = (self.lines.get(a), self.lines.get(b)) else {
            return false;
        };
        la.branch_path
            .iter()
            .zip(lb.branch_path.iter())
            .any(|(&(if_a, br_a), &(if_b, br_b))| if_a == if_b && br_a != br_b)
    }

    /// If `child_idx` is strictly dominated by `parent_idx` inside one or more nested `if` blocks,
    /// returns the `endif` line index of the outermost `if ... endif` block at `parent_idx`'s depth
    /// that begins after `parent_idx` and encloses `child_idx`.
    pub fn enclosing_endif_at_parent_depth(&self, parent_idx: usize, child_idx: usize) -> Option<usize> {
        if !self.dominates(parent_idx, child_idx) {
            return None;
        }
        let parent_depth = self.lines[parent_idx].depth;
        if self.lines[child_idx].depth <= parent_depth {
            return None;
        }
        for idx in (child_idx + 1)..self.lines.len() {
            let info = &self.lines[idx];
            if info.kind == LineCfKind::Endif && info.depth == parent_depth {
                return Some(idx);
            }
            if info.depth < parent_depth {
                return None;
            }
        }
        None
    }

    /// Returns true if two lines sit in mutually exclusive branches of a shared enclosing `if`.
    pub fn mutually_exclusive(&self, a: usize, b: usize) -> bool {
        match (self.lines.get(a), self.lines.get(b)) {
            (Some(la), Some(lb)) => la
                .branch_path
                .iter()
                .zip(lb.branch_path.iter())
                .any(|(&(if_a, br_a), &(if_b, br_b))| if_a == if_b && br_a != br_b),
            _ => false,
        }
    }
}

/// Expands `drop_set` to remove balanced `if/elif/else/endif` shells (or trailing empty
/// `elif`/`else` branches) that became empty specifically because lines inside them were dropped.
/// Unbalanced `if` blocks and pre-existing empty branches with zero drops are left untouched.
pub fn expand_drops_for_emptied_chains(lines: &[String], drop_set: &mut HashSet<usize>) {
    if drop_set.is_empty() {
        return;
    }

    struct OpenChain {
        branches: Vec<usize>,
    }

    let mut stack: Vec<OpenChain> = Vec::new();
    let mut completed: Vec<(Vec<usize>, usize)> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        if drop_set.contains(&idx) {
            continue;
        }
        match CfKeyword::parse(line) {
            Some(CfKeyword::If(_)) => stack.push(OpenChain { branches: vec![idx] }),
            Some(CfKeyword::Elif(_) | CfKeyword::Else) => {
                if let Some(top) = stack.last_mut() {
                    top.branches.push(idx);
                }
            }
            Some(CfKeyword::Endif) => {
                if let Some(chain) = stack.pop() {
                    completed.push((chain.branches, idx));
                }
            }
            None => {}
        }
    }

    // `completed` is ordered innermost-first, so collapsing an inner chain feeds directly into
    // its enclosing outer chain's emptiness check.
    for (mut branches, endif_idx) in completed {
        let branch_bounds = |branches: &[usize], b: usize| -> (usize, usize) {
            let start = branches[b] + 1;
            let end = if b + 1 < branches.len() {
                branches[b + 1]
            } else {
                endif_idx
            };
            (start, end)
        };

        let mut any_had_drop = false;
        let mut all_empty = true;
        for b in 0..branches.len() {
            let (start, end) = branch_bounds(&branches, b);
            if (start..end).any(|i| drop_set.contains(&i)) {
                any_had_drop = true;
            }
            if (start..end).any(|i| !drop_set.contains(&i) && is_active_code_line(&lines[i])) {
                all_empty = false;
            }
        }

        if any_had_drop && all_empty {
            for i in branches[0]..=endif_idx {
                drop_set.insert(i);
            }
            continue;
        }

        // Only prune trailing emptied `elif`/`else` branches; dropping an earlier empty branch
        // while a later `elif`/`else` still has live code would invert the later branch's condition.
        while branches.len() > 1 {
            let last_b = branches.len() - 1;
            let (start, end) = branch_bounds(&branches, last_b);
            let had_drop = (start..end).any(|i| drop_set.contains(&i));
            let has_live = (start..end).any(|i| !drop_set.contains(&i) && is_active_code_line(&lines[i]));
            if had_drop && !has_live {
                for i in branches[last_b]..end {
                    drop_set.insert(i);
                }
                branches.pop();
            } else {
                break;
            }
        }
    }
}

/// Applies line drops and multi-line replacements to `lines`, automatically collapsing
/// newly-emptied control-flow chains and adjacent redundant blank lines.
pub fn apply_section_patch(
    lines: &[String],
    drop_lines: &HashSet<usize>,
    replacements: &HashMap<usize, Vec<String>>,
) -> (Vec<String>, bool) {
    if drop_lines.is_empty() && replacements.is_empty() {
        return (lines.to_vec(), false);
    }

    let mut drop_set = drop_lines.clone();
    expand_drops_for_emptied_chains(lines, &mut drop_set);

    let mut new_lines = Vec::with_capacity(lines.len());
    let mut modified = false;
    let mut dropped_since_last_code = false;

    for (idx, line) in lines.iter().enumerate() {
        if drop_set.contains(&idx) {
            modified = true;
            dropped_since_last_code = true;
            continue;
        }
        if let Some(repl) = replacements.get(&idx) {
            new_lines.extend(repl.iter().cloned());
            modified = true;
            dropped_since_last_code = false;
        } else {
            if dropped_since_last_code
                && line.trim().is_empty()
                && new_lines.last().is_some_and(|prev: &String| prev.trim().is_empty())
            {
                modified = true;
                continue;
            }
            if !line.trim().is_empty() {
                dropped_since_last_code = false;
            }
            new_lines.push(line.clone());
        }
    }

    (new_lines, modified)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_lines(raw: &str) -> Vec<String> {
        raw.lines().map(|l| l.to_string()).collect()
    }

    #[test]
    fn scope_tree_tracks_dialects_guards_and_dominance() {
        let lines = to_lines(
            "hash = 91cff509\n\
             if($mod_enabled && ($active == 1))\n\
                 run = SnapshotInitialTextures\n\
                 if $custom == 0\n\
                     ps-t0 = ref ResourceA\n\
                 else if($custom == 1)\n\
                     ps-t0 = ref ResourceB\n\
                 endif\n\
                 ps-t[Filter] = ref ResourceC\n\
             else\n\
                 $fallback = 1\n\
             endif\n\
             post run = RestoreInitialTextures",
        );
        let tree = ScopeTree::parse(&lines);

        assert_eq!(tree.depth_at(0), 0);
        assert!(tree.is_unconditional_at(2));
        assert!(!tree.is_unconditional_at(4));
        assert!(!tree.is_unconditional_at(6));
        assert!(tree.is_unconditional_at(8));

        // Snapshot (2) dominates lines 4, 6, 8, but NOT line 10 (`else` branch) or 12 (outside `endif`).
        assert!(tree.dominates(2, 4));
        assert!(tree.dominates(2, 6));
        assert!(tree.dominates(2, 8));
        assert!(!tree.dominates(2, 10));
        assert!(!tree.dominates(2, 12));

        // Same block requires identical depth as well as dominance.
        assert!(!tree.same_block(2, 4));
        assert!(tree.same_block(2, 8));
        assert!(tree.same_branch(2, 8));
        assert!(!tree.same_branch(4, 6));
        assert!(!tree.mutually_exclusive(2, 8));
        assert!(tree.mutually_exclusive(4, 6));
        assert!(tree.mutually_exclusive(4, 10));
        assert_eq!(tree.depth_at(12), 0);
    }

    #[test]
    fn scope_tree_mutually_exclusive_distinguishes_branches_from_sequential_ifs() {
        let lines = to_lines(
            "if $state == 0\n\
                 if $nested == 1\n\
                     ps-t3 = ref A\n\
                 endif\n\
             elif $state == 1\n\
                 ps-t3 = ref B\n\
             else\n\
                 if $deep == 1\n\
                     ps-t3 = ref C\n\
                 endif\n\
             endif\n\
             if $state == 0\n\
                 ps-t3 = ref D\n\
             endif",
        );
        let tree = ScopeTree::parse(&lines);

        // Nested lines inside `if` (2), `elif` (5), and nested inside `else` (8) are pairwise exclusive.
        assert!(tree.mutually_exclusive(2, 5));
        assert!(tree.mutually_exclusive(2, 8));
        assert!(tree.mutually_exclusive(5, 8));

        // Same-branch and separate sequential `if` blocks are not mutually exclusive.
        assert!(!tree.mutually_exclusive(2, 2));
        assert!(!tree.mutually_exclusive(2, 12));
        assert!(!tree.mutually_exclusive(8, 12));
    }

    #[test]
    fn scope_tree_open_ifs_before_handles_unbalanced_chains() {
        let lines = to_lines(
            "if $mod_enabled\n\
                 if $object_detected\n\
                 ps-t0 = ref ResourceFace\n\
             endif",
        );
        let tree = ScopeTree::parse(&lines);
        assert_eq!(tree.open_ifs_before(2), vec![0, 1]);
        assert_eq!(tree.open_ifs_before(4), vec![0]);
    }

    #[test]
    fn apply_section_patch_collapses_only_drop_emptied_chains() {
        let lines = to_lines(
            "if $dress == 0\n\
            \x20   ps-t3 = ResourceD1\n\
             elif $dress == 1\n\
            \x20   ps-t3 = ResourceD2\n\
             endif\n\
             \n\
             if $preexisting_empty == 1\n\
             endif\n\
             if $mixed == 0\n\
            \x20   $flag = 1\n\
             else\n\
            \x20   ps-t3 = ResourceD1\n\
             endif\n\
             if $keep_header == 0\n\
            \x20   ps-t3 = ResourceD2\n\
             else\n\
            \x20   $other = 1\n\
             endif",
        );
        // Drop lines 1 (ResourceD1), 3 (ResourceD2), 11 (else ResourceD1), 14 (keep_header ResourceD2).
        let drops = HashSet::from([1, 3, 11, 14]);
        let (out_lines, modified) = apply_section_patch(&lines, &drops, &HashMap::new());
        assert!(modified);
        let joined = out_lines.join("\n");

        assert!(!joined.contains("$dress"));
        assert!(joined.contains("if $preexisting_empty == 1\nendif"));
        assert!(joined.contains("if $mixed == 0\n    $flag = 1\nendif"));
        assert!(!joined.contains("    else\nendif"));
        assert!(joined.contains("if $keep_header == 0\nelse\n    $other = 1\nendif"));
    }
}

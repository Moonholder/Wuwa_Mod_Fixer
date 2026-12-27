// src-core/src/domain/control_flow.rs

use std::collections::HashSet;

use crate::infra::ini_syntax::parse_line_ref;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    KeyValue {
        indent: String,
        key: String,
        value: String,
        comment: Option<String>,
    },
    Raw {
        raw: String,
    },
    IfBlock {
        branches: Vec<ConditionBranch>,
        else_branch: Option<Vec<Statement>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionBranch {
    pub indent: String,
    pub keyword: String,   // "if" | "elif" | "else if"
    pub condition: String, // "$object_detected", "$swapvar == 1", etc.
    pub body: Vec<Statement>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlFlowBlock {
    pub statements: Vec<Statement>,
}

/// Maximum nesting depth allowed when recursively parsing `if` control-flow blocks.
/// Prevents stack overflow on malformed/auto-generated INI files with hundreds of unclosed `if`s.
pub const MAX_CONTROL_FLOW_DEPTH: usize = 64;

impl ControlFlowBlock {
    /// Parses structured control flow statements from raw section lines.
    pub fn parse(lines: &[String]) -> Self {
        let mut idx = 0;
        let statements = Self::parse_statements(lines, &mut idx, 0);
        Self { statements }
    }

    fn parse_statements(lines: &[String], idx: &mut usize, depth: usize) -> Vec<Statement> {
        let mut stmts = Vec::new();

        while *idx < lines.len() {
            let line = &lines[*idx];
            let trimmed = line.trim();

            if trimmed.is_empty() || trimmed.starts_with(';') {
                stmts.push(Statement::Raw { raw: line.clone() });
                *idx += 1;
                continue;
            }

            let first_word = trimmed.split_whitespace().next().unwrap_or("");
            let first_word_lower = first_word.to_ascii_lowercase();

            if first_word_lower == "endif" {
                if depth > 0 {
                    return stmts;
                } else {
                    stmts.push(Statement::Raw { raw: line.clone() });
                    *idx += 1;
                    continue;
                }
            }

            if (first_word_lower == "elif" || first_word_lower == "else") && depth > 0 {
                // Handled by outer branch parsing.
                return stmts;
            }

            if first_word_lower == "if" {
                if depth >= MAX_CONTROL_FLOW_DEPTH {
                    stmts.push(Statement::Raw { raw: line.clone() });
                    *idx += 1;
                    continue;
                }
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                let cond_str = trimmed[2..].trim().to_string();
                *idx += 1;

                let mut branches = Vec::new();
                let first_body = Self::parse_statements(lines, idx, depth + 1);
                branches.push(ConditionBranch {
                    indent: indent.clone(),
                    keyword: "if".to_string(),
                    condition: cond_str,
                    body: first_body,
                });

                let mut else_branch = None;

                let mut closed_with_endif = false;
                while *idx < lines.len() {
                    let next_line = &lines[*idx];
                    let next_trimmed = next_line.trim();
                    let mut words = next_trimmed.split_whitespace();
                    let next_word = words.next().unwrap_or("").to_ascii_lowercase();
                    let second_word = words.next().map(|w| w.to_ascii_lowercase());

                    if next_word == "elif" || (next_word == "else" && second_word.as_deref() == Some("if")) {
                        let b_indent: String = next_line
                            .chars()
                            .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                            .collect();
                        let cond = if next_word == "elif" {
                            next_trimmed[4..].trim().to_string()
                        } else {
                            let after_else = next_trimmed[4..].trim_start();
                            after_else[2..].trim().to_string()
                        };
                        *idx += 1;
                        let b_body = Self::parse_statements(lines, idx, depth + 1);
                        branches.push(ConditionBranch {
                            indent: b_indent,
                            keyword: if next_word == "elif" {
                                "elif".to_string()
                            } else {
                                "else if".to_string()
                            },
                            condition: cond,
                            body: b_body,
                        });
                    } else if next_word == "else" && else_branch.is_none() {
                        *idx += 1;
                        let e_body = Self::parse_statements(lines, idx, depth + 1);
                        else_branch = Some(e_body);
                    } else if next_word == "endif" {
                        *idx += 1;
                        closed_with_endif = true;
                        break;
                    } else {
                        break;
                    }
                }

                if !closed_with_endif {
                    Self::recover_dangling_same_var_if(&mut branches, &mut else_branch);
                }

                stmts.push(Statement::IfBlock { branches, else_branch });
                continue;
            }

            let (k, v, comm) = parse_line_ref(line);
            if let (Some(k_str), Some(v_str)) = (k, v) {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                stmts.push(Statement::KeyValue {
                    indent,
                    key: k_str.to_string(),
                    value: v_str.to_string(),
                    comment: comm.map(|c| c.to_string()),
                });
            } else {
                stmts.push(Statement::Raw { raw: line.clone() });
            }
            *idx += 1;
        }

        stmts
    }

    /// Serializes statements back to INI line representations.
    pub fn to_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        Self::render_statements(&self.statements, &mut lines);
        lines
    }

    /// Serializes statements with normalized 4-space nesting relative to `base_indent`.
    pub fn to_lines_with_base_indent(&self, base_indent: &str) -> Vec<String> {
        let mut lines = Vec::new();
        Self::render_statements_normalized(&self.statements, base_indent, 0, &mut lines);
        lines
    }

    /// Returns trimmed non-empty lines with normalized nesting for structural block deduplication.
    pub fn normalized_trimmed_lines(&self) -> Vec<String> {
        self.to_lines_with_base_indent("")
            .into_iter()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn render_statements_normalized(stmts: &[Statement], base_indent: &str, depth: usize, lines: &mut Vec<String>) {
        let indent = format!("{}{}", base_indent, "    ".repeat(depth));
        for stmt in stmts {
            match stmt {
                Statement::Raw { raw } => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        lines.push(String::new());
                    } else {
                        lines.push(format!("{}{}", indent, trimmed));
                    }
                }
                Statement::KeyValue {
                    key, value, comment, ..
                } => {
                    if let Some(c) = comment {
                        lines.push(format!("{}{} = {} {}", indent, key, value, c));
                    } else {
                        lines.push(format!("{}{} = {}", indent, key, value));
                    }
                }
                Statement::IfBlock { branches, else_branch } => {
                    for branch in branches {
                        lines.push(format!("{}{} {}", indent, branch.keyword, branch.condition));
                        Self::render_statements_normalized(&branch.body, base_indent, depth + 1, lines);
                    }
                    if let Some(else_stmts) = else_branch {
                        lines.push(format!("{}else", indent));
                        Self::render_statements_normalized(else_stmts, base_indent, depth + 1, lines);
                    }
                    lines.push(format!("{}endif", indent));
                }
            }
        }
    }

    fn render_statements(stmts: &[Statement], lines: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                Statement::Raw { raw } => {
                    lines.push(raw.clone());
                }
                Statement::KeyValue {
                    indent,
                    key,
                    value,
                    comment,
                } => {
                    if let Some(c) = comment {
                        lines.push(format!("{}{} = {} {}", indent, key, value, c));
                    } else {
                        lines.push(format!("{}{} = {}", indent, key, value));
                    }
                }
                Statement::IfBlock { branches, else_branch } => {
                    let mut fallback_indent = "    ";
                    for branch in branches {
                        fallback_indent = &branch.indent;
                        lines.push(format!("{}{} {}", branch.indent, branch.keyword, branch.condition));
                        Self::render_statements(&branch.body, lines);
                    }
                    if let Some(else_stmts) = else_branch {
                        lines.push(format!("{}else", fallback_indent));
                        Self::render_statements(else_stmts, lines);
                    }
                    lines.push(format!("{}endif", fallback_indent));
                }
            }
        }
    }

    /// Collects all unique lowercase `$var` identifiers appearing in conditions, keys, and values.
    pub fn collect_referenced_variables(&self) -> std::collections::HashSet<String> {
        let mut vars = std::collections::HashSet::new();
        Self::collect_vars_in_stmts(&self.statements, &mut vars);
        vars
    }

    fn collect_vars_in_text(text: &str, out: &mut std::collections::HashSet<String>) {
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'\\') {
                    i += 1;
                }
                if i > start + 1 {
                    out.insert(text[start..i].to_ascii_lowercase());
                }
            } else {
                i += 1;
            }
        }
    }

    fn collect_vars_in_stmts(stmts: &[Statement], out: &mut std::collections::HashSet<String>) {
        for stmt in stmts {
            match stmt {
                Statement::KeyValue { key, value, .. } => {
                    Self::collect_vars_in_text(key, out);
                    Self::collect_vars_in_text(value, out);
                }
                Statement::IfBlock { branches, else_branch } => {
                    for b in branches {
                        Self::collect_vars_in_text(&b.condition, out);
                        Self::collect_vars_in_stmts(&b.body, out);
                    }
                    if let Some(e) = else_branch {
                        Self::collect_vars_in_stmts(e, out);
                    }
                }
                Statement::Raw { .. } => {}
            }
        }
    }

    /// Rewrites unqualified `$var` identifiers belonging to `declared_vars` to `$\<namespace>\<var>`.
    pub fn qualify_unscoped_variables(&mut self, namespace: &str, declared_vars: &std::collections::HashSet<String>) {
        Self::qualify_vars_in_stmts(&mut self.statements, namespace, declared_vars);
    }

    fn qualify_vars_in_text(text: &str, namespace: &str, declared_vars: &std::collections::HashSet<String>) -> String {
        let mut out = String::with_capacity(text.len());
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'\\') {
                    i += 1;
                }
                let tok = &text[start..i];
                let tok_low = tok.to_ascii_lowercase();
                if i > start + 1 && !tok.starts_with("$\\") && declared_vars.contains(&tok_low) {
                    out.push_str("$\\");
                    out.push_str(namespace);
                    out.push('\\');
                    out.push_str(&tok[1..]);
                } else {
                    out.push_str(tok);
                }
            } else {
                let ch = text[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn qualify_vars_in_stmts(
        stmts: &mut [Statement],
        namespace: &str,
        declared_vars: &std::collections::HashSet<String>,
    ) {
        for stmt in stmts {
            match stmt {
                Statement::KeyValue { key, value, .. } => {
                    *key = Self::qualify_vars_in_text(key, namespace, declared_vars);
                    *value = Self::qualify_vars_in_text(value, namespace, declared_vars);
                }
                Statement::IfBlock { branches, else_branch } => {
                    for b in branches {
                        b.condition = Self::qualify_vars_in_text(&b.condition, namespace, declared_vars);
                        Self::qualify_vars_in_stmts(&mut b.body, namespace, declared_vars);
                    }
                    if let Some(e) = else_branch {
                        Self::qualify_vars_in_stmts(e, namespace, declared_vars);
                    }
                }
                Statement::Raw { .. } => {}
            }
        }
    }

    /// Recursively transforms resource assignment values across statements.
    pub fn transform_resource_bindings<F>(&mut self, mut transform: F)
    where
        F: FnMut(&str, &str) -> Option<String>,
    {
        Self::transform_statements_mut(&mut self.statements, &mut transform);
    }

    fn transform_statements_mut<F>(stmts: &mut [Statement], transform: &mut F)
    where
        F: FnMut(&str, &str) -> Option<String>,
    {
        for stmt in stmts {
            match stmt {
                Statement::KeyValue { key, value, .. } => {
                    if let Some(new_val) = transform(key, value) {
                        *value = new_val;
                    }
                }
                Statement::IfBlock { branches, else_branch } => {
                    for b in branches {
                        Self::transform_statements_mut(&mut b.body, transform);
                    }
                    if let Some(e) = else_branch {
                        Self::transform_statements_mut(e, transform);
                    }
                }
                _ => {}
            }
        }
    }

    /// Removes section metadata keys such as hash and match_priority.
    pub fn strip_metadata_keys(&mut self) {
        Self::filter_statements_mut(&mut self.statements, &|stmt| match stmt {
            Statement::KeyValue { key, .. } => {
                let k = key.to_ascii_lowercase();
                k != "hash" && k != "match_priority"
            }
            _ => true,
        });
    }

    /// Removes unparsed raw lines and standalone comments.
    pub fn strip_raw_statements(&mut self) {
        Self::filter_statements_mut(&mut self.statements, &|stmt| !matches!(stmt, Statement::Raw { .. }));
    }

    /// Retains only resource binding statements and enclosing control flow blocks.
    pub fn retain_resource_bindings_only(&mut self) {
        Self::filter_statements_mut(&mut self.statements, &|stmt| match stmt {
            Statement::KeyValue { key, .. } => {
                let k = key.to_ascii_lowercase();
                k == "this" || k.starts_with("ps-t") || k.starts_with("resource")
            }
            Statement::IfBlock { .. } => true,
            Statement::Raw { .. } => false,
        });
    }

    /// Retains only `this = ...` assignments and their enclosing conditional branches.
    pub fn retain_this_bindings_only(&mut self) {
        Self::filter_statements_mut(&mut self.statements, &|stmt| match stmt {
            Statement::KeyValue { key, .. } => key.eq_ignore_ascii_case("this"),
            Statement::IfBlock { .. } => true,
            Statement::Raw { .. } => false,
        });
    }

    /// Removes all `this = ...` assignments and prunes branches that become empty.
    pub fn remove_this_bindings(&mut self) {
        Self::filter_statements_mut(&mut self.statements, &|stmt| match stmt {
            Statement::KeyValue { key, .. } => !key.eq_ignore_ascii_case("this"),
            Statement::IfBlock { .. } | Statement::Raw { .. } => true,
        });
    }

    fn is_presence_var_name(ident_low: &str, base: &str) -> bool {
        ident_low == base
            || ident_low
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('_') && rest.len() > 1)
    }

    /// Removes `$object_detected = 1` (or `$object_detected_<suffix> = 1`) flag assignments
    /// and prunes any emptied conditional blocks, returning true if at least one assignment was removed.
    pub fn remove_object_detected_assignments(&mut self) -> bool {
        let mut removed = false;
        Self::remove_presence_flag_recursive(&mut self.statements, "$object_detected", &mut removed);
        removed
    }

    /// Removes `$active = 1` (or `$active_<suffix> = 1`) flag assignments and prunes emptied branches.
    pub fn remove_active_assignments(&mut self) -> bool {
        let mut removed = false;
        Self::remove_presence_flag_recursive(&mut self.statements, "$active", &mut removed);
        removed
    }

    /// Removes `<var_name> = 1` flag assignments case-insensitively and prunes emptied branches.
    pub fn remove_flag_assignments(&mut self, var_name: &str) -> bool {
        let mut removed = false;
        Self::remove_flag_recursive(&mut self.statements, var_name, &mut removed);
        removed
    }

    fn remove_presence_flag_recursive(stmts: &mut Vec<Statement>, base_var: &str, removed: &mut bool) {
        stmts.retain_mut(|stmt| match stmt {
            Statement::KeyValue { key, value, .. } => {
                let k_low = key.trim().to_ascii_lowercase();
                if Self::is_presence_var_name(&k_low, base_var) && value.trim() == "1" {
                    *removed = true;
                    return false;
                }
                true
            }
            Statement::IfBlock { branches, else_branch } => {
                for b in branches.iter_mut() {
                    Self::remove_presence_flag_recursive(&mut b.body, base_var, removed);
                }
                if let Some(e) = else_branch.as_mut() {
                    Self::remove_presence_flag_recursive(e, base_var, removed);
                }
                branches.retain(|b| !b.body.is_empty());
                if let Some(e) = else_branch {
                    if e.is_empty() {
                        *else_branch = None;
                    }
                }
                !branches.is_empty() || else_branch.is_some()
            }
            Statement::Raw { .. } => true,
        });
    }

    fn remove_flag_recursive(stmts: &mut Vec<Statement>, var_name: &str, removed: &mut bool) {
        stmts.retain_mut(|stmt| match stmt {
            Statement::KeyValue { key, value, .. } => {
                if key.trim().eq_ignore_ascii_case(var_name) && value.trim() == "1" {
                    *removed = true;
                    return false;
                }
                true
            }
            Statement::IfBlock { branches, else_branch } => {
                for b in branches.iter_mut() {
                    Self::remove_flag_recursive(&mut b.body, var_name, removed);
                }
                if let Some(e) = else_branch.as_mut() {
                    Self::remove_flag_recursive(e, var_name, removed);
                }
                branches.retain(|b| !b.body.is_empty());
                if let Some(e) = else_branch {
                    if e.is_empty() {
                        *else_branch = None;
                    }
                }
                !branches.is_empty() || else_branch.is_some()
            }
            Statement::Raw { .. } => true,
        });
    }

    /// Returns true if any non-metadata, non-comment statement exists in the block.
    pub fn has_non_metadata_statements(&self) -> bool {
        let mut cloned = self.clone();
        cloned.strip_metadata_keys();
        cloned.strip_raw_statements();
        !cloned.statements.is_empty()
    }

    /// Returns true when the block binds textures/resources (`this`, `ps-t*`, `Resource*`) or calls a CommandList (`run`).
    pub fn has_ps_or_run_statements(&self) -> bool {
        Self::stmts_have_ps_or_run(&self.statements)
    }

    fn stmts_have_ps_or_run(stmts: &[Statement]) -> bool {
        stmts.iter().any(|stmt| match stmt {
            Statement::KeyValue { key, .. } => {
                let k = key.to_ascii_lowercase();
                k == "this" || k.starts_with("ps-t") || k.starts_with("resource") || k == "run"
            }
            Statement::IfBlock { branches, else_branch } => {
                branches.iter().any(|b| Self::stmts_have_ps_or_run(&b.body))
                    || else_branch.as_ref().is_some_and(|e| Self::stmts_have_ps_or_run(e))
            }
            Statement::Raw { .. } => false,
        })
    }

    fn parse_simple_equality(cond: &str) -> Option<(String, String)> {
        let trimmed = cond.trim().trim_start_matches('(').trim_end_matches(')').trim();
        let (lhs, rhs) = trimmed.split_once("==")?;
        if lhs.contains("&&") || lhs.contains("||") || rhs.contains("&&") || rhs.contains("||") {
            return None;
        }
        Some((lhs.trim().to_ascii_lowercase(), rhs.trim().to_ascii_lowercase()))
    }

    /// Recovers unclosed `if $x == A ... if $x == B ... endif` patterns where an omitted `endif`
    /// caused the mutually exclusive second branch to be parsed inside the first branch until EOF.
    fn recover_dangling_same_var_if(branches: &mut Vec<ConditionBranch>, else_branch: &mut Option<Vec<Statement>>) {
        if branches.len() != 1 || else_branch.is_some() {
            return;
        }
        let Some((outer_var, outer_val)) = Self::parse_simple_equality(&branches[0].condition) else {
            return;
        };
        let last_non_raw_idx = branches[0]
            .body
            .iter()
            .rposition(|s| !matches!(s, Statement::Raw { .. }));
        let Some(idx) = last_non_raw_idx else {
            return;
        };
        let Some((inner_var, inner_val)) = (match &branches[0].body[idx] {
            Statement::IfBlock { branches: inner, .. } => {
                inner.first().and_then(|b| Self::parse_simple_equality(&b.condition))
            }
            _ => None,
        }) else {
            return;
        };
        if inner_var != outer_var || inner_val == outer_val {
            return;
        }
        let Statement::IfBlock {
            branches: mut inner_branches,
            else_branch: inner_else,
        } = branches[0].body.remove(idx)
        else {
            return;
        };
        let outer_indent = branches[0].indent.clone();
        for (i, mut br) in inner_branches.drain(..).enumerate() {
            if i == 0 {
                br.keyword = "elif".to_string();
                br.indent = outer_indent.clone();
            }
            branches.push(br);
        }
        *else_branch = inner_else;
    }

    fn filter_statements_mut<F>(stmts: &mut Vec<Statement>, predicate: &F)
    where
        F: Fn(&Statement) -> bool,
    {
        stmts.retain_mut(|stmt| {
            if !predicate(stmt) {
                return false;
            }
            if let Statement::IfBlock { branches, else_branch } = stmt {
                for b in branches.iter_mut() {
                    Self::filter_statements_mut(&mut b.body, predicate);
                }
                if let Some(e) = else_branch.as_mut() {
                    Self::filter_statements_mut(e, predicate);
                }
                // Prune empty conditional blocks.
                let has_any_body = branches.iter().any(|b| !b.body.is_empty())
                    || else_branch.as_ref().map_or(false, |e| !e.is_empty());
                has_any_body
            } else {
                true
            }
        });
    }

    /// Recursively renames target keys across all branches.
    pub fn rename_key(&mut self, from_key: &str, to_key: &str) {
        Self::rename_key_internal(&mut self.statements, from_key, to_key);
    }

    fn rename_key_internal(stmts: &mut [Statement], from_key: &str, to_key: &str) {
        for stmt in stmts {
            match stmt {
                Statement::KeyValue { key, .. } => {
                    if key.eq_ignore_ascii_case(from_key) {
                        *key = to_key.to_string();
                    }
                }
                Statement::IfBlock { branches, else_branch } => {
                    for b in branches {
                        Self::rename_key_internal(&mut b.body, from_key, to_key);
                    }
                    if let Some(e) = else_branch {
                        Self::rename_key_internal(e, from_key, to_key);
                    }
                }
                _ => {}
            }
        }
    }

    /// Collects all referenced resource identifiers from assignment statements.
    pub fn collect_referenced_resources(&self) -> Vec<String> {
        let mut resources = Vec::new();
        Self::collect_resources_internal(&self.statements, &mut resources);
        resources
    }

    fn collect_resources_internal(stmts: &[Statement], out: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                Statement::KeyValue { key, value, .. } => {
                    let k_lower = key.to_ascii_lowercase();
                    if k_lower == "this" || k_lower.starts_with("ps-t") || k_lower.contains("rabbitfx") {
                        let clean = value.trim().replace('"', "");
                        let res_name = clean.strip_prefix("ref ").unwrap_or(&clean).trim();
                        let first_token = res_name.split_whitespace().next().unwrap_or(res_name);
                        let lower = first_token.to_ascii_lowercase();
                        if !lower.is_empty() && lower != "null" && lower != "none" {
                            if !out.iter().any(|r| r.eq_ignore_ascii_case(first_token)) {
                                out.push(first_token.to_string());
                            }
                        }
                    }
                }
                Statement::IfBlock { branches, else_branch } => {
                    for b in branches {
                        Self::collect_resources_internal(&b.body, out);
                    }
                    if let Some(e) = else_branch {
                        Self::collect_resources_internal(e, out);
                    }
                }
                _ => {}
            }
        }
    }

    /// Recursively strips outer runtime presence guards from conditional statements.
    pub fn strip_outer_object_detected(&mut self) -> bool {
        Self::strip_object_detected_recursive(&mut self.statements)
    }

    fn is_presence_condition_only(cond_trimmed_lower: &str) -> bool {
        if Self::is_presence_var_name(cond_trimmed_lower, "$object_detected") {
            return true;
        }
        if let Some((lhs, rhs)) = cond_trimmed_lower.split_once("==") {
            return Self::is_presence_var_name(lhs.trim(), "$object_detected") && rhs.trim() == "1";
        }
        if let Some((lhs, rhs)) = cond_trimmed_lower.split_once("!=") {
            return Self::is_presence_var_name(lhs.trim(), "$object_detected") && rhs.trim() == "0";
        }
        false
    }

    fn strip_object_detected_conjunction(cond: &str) -> Option<String> {
        let cond_trim = cond.trim();
        let cond_lower = cond_trim.to_ascii_lowercase();
        if let Some(pos) = cond_lower.find("&&") {
            let lhs_low = cond_lower[..pos].trim();
            if Self::is_presence_condition_only(lhs_low) {
                return Some(cond_trim[pos + 2..].trim().to_string());
            }
        }
        if let Some(pos) = cond_lower.rfind("&&") {
            let rhs_low = cond_lower[pos + 2..].trim();
            if Self::is_presence_condition_only(rhs_low) {
                return Some(cond_trim[..pos].trim().to_string());
            }
        }
        None
    }

    fn strip_object_detected_recursive(stmts: &mut Vec<Statement>) -> bool {
        let mut any_stripped = false;
        let mut i = 0;
        while i < stmts.len() {
            let is_target = match &stmts[i] {
                Statement::IfBlock { branches, else_branch } => {
                    if branches.len() == 1 && else_branch.is_none() {
                        Self::is_presence_condition_only(branches[0].condition.to_ascii_lowercase().trim())
                    } else {
                        false
                    }
                }
                _ => false,
            };

            if is_target {
                if let Statement::IfBlock { mut branches, .. } = stmts.remove(i) {
                    let mut inner = branches.remove(0).body;
                    Self::strip_object_detected_recursive(&mut inner);
                    let inner_len = inner.len();
                    for (offset, stmt) in inner.into_iter().enumerate() {
                        stmts.insert(i + offset, stmt);
                    }
                    i += inner_len;
                    any_stripped = true;
                    continue;
                }
            }

            if let Statement::IfBlock { branches, else_branch } = &mut stmts[i] {
                for b in branches {
                    if let Some(stripped) = Self::strip_object_detected_conjunction(&b.condition) {
                        b.condition = stripped;
                        any_stripped = true;
                    }

                    if Self::strip_object_detected_recursive(&mut b.body) {
                        any_stripped = true;
                    }
                }
                if let Some(e) = else_branch {
                    if Self::strip_object_detected_recursive(e) {
                        any_stripped = true;
                    }
                }
            }
            i += 1;
        }
        any_stripped
    }

    /// Normalizes an `if`/`elif` condition for structural equality comparison
    /// (strips trailing inline comments, lowercases, and ignores whitespace).
    pub fn normalize_condition_for_guard_match(cond: &str) -> String {
        let without_comment = cond.split(';').next().unwrap_or(cond);
        without_comment
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    /// Recursively unwraps single-branch `if <cond> ... endif` blocks whose normalized
    /// condition is already guaranteed true by an enclosing guard at the injection site.
    /// Blocks with `elif` or `else` branches are never unwrapped.
    pub fn strip_redundant_outer_guards(&mut self, enclosing_conditions: &HashSet<String>) -> bool {
        if enclosing_conditions.is_empty() {
            return false;
        }
        Self::strip_redundant_guards_recursive(&mut self.statements, enclosing_conditions)
    }

    fn strip_redundant_guards_recursive(stmts: &mut Vec<Statement>, enclosing_conditions: &HashSet<String>) -> bool {
        let mut any_stripped = false;
        let mut i = 0;
        while i < stmts.len() {
            let is_redundant = match &stmts[i] {
                Statement::IfBlock { branches, else_branch } => {
                    branches.len() == 1
                        && else_branch.is_none()
                        && enclosing_conditions
                            .contains(&Self::normalize_condition_for_guard_match(&branches[0].condition))
                }
                _ => false,
            };

            if is_redundant {
                if let Statement::IfBlock { mut branches, .. } = stmts.remove(i) {
                    let mut inner = branches.remove(0).body;
                    Self::strip_redundant_guards_recursive(&mut inner, enclosing_conditions);
                    let inner_len = inner.len();
                    for (offset, stmt) in inner.into_iter().enumerate() {
                        stmts.insert(i + offset, stmt);
                    }
                    i += inner_len;
                    any_stripped = true;
                    continue;
                }
            }

            if let Statement::IfBlock { branches, else_branch } = &mut stmts[i] {
                for b in branches {
                    if Self::strip_redundant_guards_recursive(&mut b.body, enclosing_conditions) {
                        any_stripped = true;
                    }
                }
                if let Some(e) = else_branch {
                    if Self::strip_redundant_guards_recursive(e, enclosing_conditions) {
                        any_stripped = true;
                    }
                }
            }
            i += 1;
        }
        any_stripped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_control_flow_roundtrip_complex() {
        let lines: Vec<String> = vec![
            "hash = c3375aee".to_string(),
            "match_priority = 0".to_string(),
            "if $object_detected".to_string(),
            "    if $siwa == 0".to_string(),
            "        this = ResourceTexture27".to_string(),
            "    elif $siwa == 1".to_string(),
            "        this = ResourceTexture27.1".to_string(),
            "    else".to_string(),
            "        this = ResourceTexture27.default".to_string(),
            "    endif".to_string(),
            "endif".to_string(),
        ];

        let block = ControlFlowBlock::parse(&lines);
        let res = block.collect_referenced_resources();
        assert_eq!(
            res,
            vec!["ResourceTexture27", "ResourceTexture27.1", "ResourceTexture27.default"]
        );

        let rendered = block.to_lines();
        assert_eq!(rendered, lines);
    }

    #[test]
    fn test_strip_outer_object_detected() {
        let lines = vec![
            "if $object_detected".to_string(),
            "    this = ResourceCustomTex".to_string(),
            "endif".to_string(),
        ];

        let mut block = ControlFlowBlock::parse(&lines);
        let stripped = block.strip_outer_object_detected();
        assert!(stripped);
        assert_eq!(block.to_lines(), vec!["    this = ResourceCustomTex".to_string()]);
    }

    #[test]
    fn test_strip_redundant_outer_guards_nested_and_preserves_inner() {
        let lines = vec![
            "if $\\baizhi_nude_7in1\\Master\\swapvar == 1".to_string(),
            "    if $\\]\\Master\\swapvar==0".to_string(),
            "        if $inner_toggle == 1".to_string(),
            "            ps-t[FilterTexture0] = ref ResourceTexture0".to_string(),
            "        endif".to_string(),
            "    endif".to_string(),
            "endif".to_string(),
        ];
        let enclosing: HashSet<String> = [
            ControlFlowBlock::normalize_condition_for_guard_match("$\\baizhi_nude_7in1\\Master\\swapvar==1"),
            ControlFlowBlock::normalize_condition_for_guard_match("$\\]\\Master\\swapvar == 0"),
        ]
        .into_iter()
        .collect();

        let mut block = ControlFlowBlock::parse(&lines);
        assert!(block.strip_redundant_outer_guards(&enclosing));
        assert_eq!(
            block.normalized_trimmed_lines(),
            vec![
                "if $inner_toggle == 1",
                "ps-t[FilterTexture0] = ref ResourceTexture0",
                "endif",
            ]
        );
    }

    #[test]
    fn test_strip_redundant_outer_guards_keeps_elif_else_blocks() {
        let lines = vec![
            "if $swapvar == 1".to_string(),
            "    ps-t[FilterTexture0] = ref ResourceTexture0".to_string(),
            "else".to_string(),
            "    ps-t[FilterTexture0] = ref ResourceTexture1".to_string(),
            "endif".to_string(),
        ];
        let enclosing: HashSet<String> = [ControlFlowBlock::normalize_condition_for_guard_match("$swapvar==1")]
            .into_iter()
            .collect();

        let mut block = ControlFlowBlock::parse(&lines);
        assert!(!block.strip_redundant_outer_guards(&enclosing));
        assert_eq!(block.to_lines(), lines);
    }

    #[test]
    fn test_transform_resource_bindings_nested() {
        let lines = vec![
            "if $object_detected".to_string(),
            "    if $key_press == 1".to_string(),
            "        this = ResourceOldA ; inline comment".to_string(),
            "    else".to_string(),
            "        this = ref ResourceOldB".to_string(),
            "    endif".to_string(),
            "endif".to_string(),
        ];

        let mut block = ControlFlowBlock::parse(&lines);
        block.transform_resource_bindings(|key, val| {
            if key == "this" {
                if val.contains("ResourceOldA") {
                    Some("ResourceNewA".to_string())
                } else if val.contains("ResourceOldB") {
                    Some("ResourceNewB".to_string())
                } else {
                    None
                }
            } else {
                None
            }
        });

        let rendered = block.to_lines();
        assert_eq!(
            rendered,
            vec![
                "if $object_detected".to_string(),
                "    if $key_press == 1".to_string(),
                "        this = ResourceNewA ; inline comment".to_string(),
                "    else".to_string(),
                "        this = ResourceNewB".to_string(),
                "    endif".to_string(),
                "endif".to_string(),
            ]
        );
    }

    #[test]
    fn test_to_lines_with_base_indent() {
        let lines = vec![
            "if $object_detected".to_string(),
            "    if $hair == 1".to_string(),
            "        this = ResourceTextureHair1".to_string(),
            "    else".to_string(),
            "        this = ResourceTextureHair2".to_string(),
            "    endif".to_string(),
            "endif".to_string(),
        ];

        let mut block = ControlFlowBlock::parse(&lines);
        block.strip_outer_object_detected();
        let formatted = block.to_lines_with_base_indent("        ");
        assert_eq!(
            formatted,
            vec![
                "        if $hair == 1".to_string(),
                "            this = ResourceTextureHair1".to_string(),
                "        else".to_string(),
                "            this = ResourceTextureHair2".to_string(),
                "        endif".to_string(),
            ]
        );
    }

    #[test]
    fn test_nested_endif_sibling_blocks_and_flat_indent_normalization() {
        let lines: Vec<String> = vec![
            "if $siwa != 5".to_string(),
            "if $object_detected".to_string(),
            "if $siwa == 0 || $siwa == 4".to_string(),
            "if $color1 == 0".to_string(),
            "    this = ResourceA".to_string(),
            "elif $color1 == 1".to_string(),
            "    this = ResourceB".to_string(),
            "endif".to_string(),
            "endif".to_string(),
            "if $siwa == 1".to_string(),
            "    this = ResourceC".to_string(),
            "endif".to_string(),
            "endif".to_string(),
            "endif".to_string(),
        ];

        let mut block = ControlFlowBlock::parse(&lines);
        assert_eq!(block.to_lines(), lines);
        block.strip_outer_object_detected();

        let formatted = block.to_lines_with_base_indent("    ");
        assert_eq!(
            formatted,
            vec![
                "    if $siwa != 5",
                "        if $siwa == 0 || $siwa == 4",
                "            if $color1 == 0",
                "                this = ResourceA",
                "            elif $color1 == 1",
                "                this = ResourceB",
                "            endif",
                "        endif",
                "        if $siwa == 1",
                "            this = ResourceC",
                "        endif",
                "    endif",
            ]
        );
    }

    #[test]
    fn test_deep_unclosed_if_does_not_overflow_stack() {
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let mut lines: Vec<String> = (0..2000).map(|i| format!("if $v{i} == 1")).collect();
                lines.push("this = ResourceTex".to_string());
                let block = ControlFlowBlock::parse(&lines);
                let rendered = block.to_lines();
                assert!(!rendered.is_empty());
            })
            .expect("spawn test thread");
        handle.join().expect("deep unclosed if should not overflow stack");
    }
}

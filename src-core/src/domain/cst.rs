// src-core/src/domain/cst.rs

use std::collections::{HashMap, HashSet};

use crate::{
    domain::control_flow::ControlFlowBlock,
    infra::ini_syntax::{parse_line, parse_line_ref, strip_ascii_prefix_ignore_case},
};

/// Concrete Syntax Tree representation of an INI section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IniCstSection {
    pub leading_lines: Vec<String>, // Leading comments and empty lines bound to section header
    pub name: String,               // Section header identifier
    pub header_comment: Option<String>, // Inline trailing comment on header line
    pub lines: Vec<String>,         // Raw body lines
    pub blank_before: bool,         // Whether at least one blank line separates this section from the previous one
}

impl IniCstSection {
    pub fn new(name: &str) -> Self {
        Self {
            leading_lines: Vec::new(),
            name: name.to_string(),
            header_comment: None,
            lines: Vec::new(),
            blank_before: true,
        }
    }

    /// Checks whether the section contains the specified key (case-insensitive).
    pub fn has_key(&self, key: &str) -> bool {
        self.lines.iter().any(|line| {
            let (k, _, _) = parse_line_ref(line);
            if let Some(k_str) = k {
                k_str.eq_ignore_ascii_case(key)
            } else {
                false
            }
        })
    }

    /// Updates an existing key in place, preserving original indentation and comments.
    fn update_existing_key(&mut self, key: &str, value: &str) -> bool {
        for line in &mut self.lines {
            let (k, _, comment) = parse_line_ref(line);
            if let Some(k_str) = k {
                if k_str.eq_ignore_ascii_case(key) {
                    let original_indent: String = line
                        .chars()
                        .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                        .collect();

                    if let Some(comm) = comment {
                        *line = format!("{}{} = {} {}", original_indent, key, value, comm);
                    } else {
                        *line = format!("{}{} = {}", original_indent, key, value);
                    }
                    return true;
                }
            }
        }
        false
    }

    /// Sets a key-value pair, updating in place if present or appending if absent.
    pub fn set_key_value(&mut self, key: &str, value: &str, fallback_indent: &str) {
        if !self.update_existing_key(key, value) {
            self.push_line_tight(format!("{}{} = {}", fallback_indent, key, value));
        }
    }

    /// Prepends a key-value pair at the beginning of the section body.
    pub fn prepend_key_value(&mut self, key: &str, value: &str, fallback_indent: &str) {
        if !self.update_existing_key(key, value) {
            self.lines.insert(0, format!("{}{} = {}", fallback_indent, key, value));
        }
    }

    /// Inserts a line before any trailing whitespace in the section.
    pub fn push_line_tight(&mut self, line: String) {
        let mut insert_idx = self.lines.len();
        while insert_idx > 0 && self.lines[insert_idx - 1].trim().is_empty() {
            insert_idx -= 1;
        }
        self.lines.insert(insert_idx, line);
    }

    /// Appends a key-value pair without checking for existing keys.
    pub fn push_key_value_tight(&mut self, key: &str, value: &str, indent: &str) {
        self.push_line_tight(format!("{}{} = {}", indent, key, value));
    }

    /// Removes lines matching the specified key.
    pub fn remove_key(&mut self, key: &str) -> bool {
        let before_len = self.lines.len();
        self.lines.retain(|line| {
            let (k, _, _) = parse_line_ref(line);
            if let Some(k_str) = k {
                !k_str.eq_ignore_ascii_case(key)
            } else {
                true
            }
        });
        self.lines.len() != before_len
    }

    /// Returns a zero-allocation reference to the value of the specified key.
    pub fn get_value_ref<'a>(&'a self, key: &str) -> Option<&'a str> {
        for line in &self.lines {
            let (k, v, _) = parse_line_ref(line);
            if let (Some(k_str), Some(v_str)) = (k, v) {
                if k_str.eq_ignore_ascii_case(key) {
                    return Some(v_str);
                }
            }
        }
        None
    }

    /// Parses `match_priority` (defaulting to `0` per 3DMigoto semantics).
    pub fn match_priority(&self) -> i32 {
        self.get_value_ref("match_priority")
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(0)
    }

    /// Returns the value string of the specified key.
    pub fn get_value(&self, key: &str) -> Option<String> {
        self.get_value_ref(key).map(|s| s.to_string())
    }

    /// Collects all values associated with the specified key.
    pub fn get_all_values(&self, key: &str) -> Vec<String> {
        let mut values = Vec::new();
        for line in &self.lines {
            let (k, v, _) = parse_line_ref(line);
            if let (Some(k_str), Some(v_str)) = (k, v) {
                if k_str.eq_ignore_ascii_case(key) {
                    values.push(v_str.to_string());
                }
            }
        }
        values
    }

    /// Returns the unquoted value string of the specified key.
    pub fn get_unquoted_value(&self, key: &str) -> Option<String> {
        self.get_value_ref(key).map(|v| {
            let trimmed = v.trim();
            if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
                trimmed[1..trimmed.len() - 1].to_string()
            } else {
                trimmed.to_string()
            }
        })
    }

    /// Extracts control flow and transformed resource lines with original hierarchy preserved.
    pub fn extract_control_flow_and_resources<F>(
        &self,
        strip_object_detected: bool,
        mut transform_key_value: F,
    ) -> Vec<String>
    where
        F: FnMut(&str, &str, &str) -> Option<String>,
    {
        let mut result = Vec::new();
        for line in &self.lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }

            let first_word = trimmed.split_whitespace().next().unwrap_or("");
            let is_control_flow = ["if", "else", "elif", "endif"]
                .iter()
                .any(|&kw| first_word.eq_ignore_ascii_case(kw));

            if is_control_flow {
                result.push(line.clone());
            } else {
                let (k, v, _) = parse_line_ref(line);
                if let (Some(key_str), Some(val_str)) = (k, v) {
                    let indent: String = line
                        .chars()
                        .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                        .collect();

                    if let Some(transformed_line) = transform_key_value(&indent, key_str, val_str) {
                        result.push(transformed_line);
                    }
                }
            }
        }

        if strip_object_detected
            && result.len() >= 2
            && result[0].trim().to_lowercase().contains("$object_detected")
            && result[result.len() - 1].trim().eq_ignore_ascii_case("endif")
        {
            result.remove(0);
            result.pop();

            if let Some(first_remaining) = result.first() {
                let cut_prefix: String = first_remaining
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                if !cut_prefix.is_empty() {
                    for line in &mut result {
                        if line.starts_with(&cut_prefix) {
                            *line = line[cut_prefix.len()..].to_string();
                        }
                    }
                }
            }
        }

        result
    }

    // ── Domain Predicates ────────────────────────────────────────────────────────

    /// Returns the component section name for `prefix` and `component_id`.
    pub fn component_section_name(prefix: Option<&str>, component_id: u32) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("TextureOverride_{}_Component{}", p, component_id),
            _ => format!("TextureOverrideComponent{}", component_id),
        }
    }

    /// Returns the trigger command-list section name for `prefix`.
    pub fn trigger_commandlist_name(prefix: Option<&str>) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("CommandList_{}_TriggerResourceOverrides", p),
            _ => "CommandListTriggerResourceOverrides".to_string(),
        }
    }

    /// Returns the cleanup command-list section name for `prefix`.
    pub fn cleanup_commandlist_name(prefix: Option<&str>) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("CommandList_{}_CleanupSharedResources", p),
            _ => "CommandListCleanupSharedResources".to_string(),
        }
    }

    /// Returns the shared-resources override command-list section name for `prefix`.
    pub fn override_shared_commandlist_name(prefix: Option<&str>) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("CommandList_{}_OverrideSharedResources", p),
            _ => "CommandListOverrideSharedResources".to_string(),
        }
    }

    /// Returns the per-component multi-trigger dHash helper command-list name for `(prefix, cid)`.
    pub fn dhash_helper_commandlist_name(prefix: Option<&str>, cid: u32) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("CommandList_{}_DHashComponent{}", p, cid),
            _ => format!("CommandListDHashComponent{}", cid),
        }
    }

    /// Returns the `$object_detected` variable name for `prefix`.
    pub fn object_detected_var_name(prefix: Option<&str>) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("$object_detected_{}", p),
            _ => "$object_detected".to_string(),
        }
    }

    /// Returns the `$active` variable name for `prefix`.
    pub fn active_var_name(prefix: Option<&str>) -> String {
        match prefix {
            Some(p) if !p.is_empty() => format!("$active_{}", p),
            _ => "$active".to_string(),
        }
    }

    fn split_component_id_and_suffix(rest: &str) -> Option<(u32, Option<&str>)> {
        let digit_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digit_len == 0 {
            return None;
        }
        let cid = rest[..digit_len].parse::<u32>().ok()?;
        let tail = &rest[digit_len..];
        if tail.is_empty() {
            return Some((cid, None));
        }
        if let Some(after_sep) = tail.strip_prefix('_').or_else(|| tail.strip_prefix('.')) {
            return (!after_sep.is_empty()).then_some((cid, Some(after_sep)));
        }
        if tail.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) {
            return Some((cid, Some(tail)));
        }
        None
    }

    fn parse_component_header_parts(name: &str) -> Option<(Option<&str>, u32, Option<&str>)> {
        if let Some(rest) = strip_ascii_prefix_ignore_case(name, "TextureOverrideComponent") {
            if let Some((cid, suffix)) = Self::split_component_id_and_suffix(rest) {
                return Some((None, cid, suffix));
            }
        }
        if let Some(after) = strip_ascii_prefix_ignore_case(name, "TextureOverride_") {
            let after_low = after.to_ascii_lowercase();
            if let Some(pos) = after_low.rfind("_component") {
                let prefix = &after[..pos];
                let rest = &after[pos + "_component".len()..];
                if !prefix.is_empty() && !rest.is_empty() {
                    if let Some((cid, suffix)) = Self::split_component_id_and_suffix(rest) {
                        return Some((Some(prefix), cid, suffix));
                    }
                }
            }
        }
        None
    }

    /// Extracts `(optional_prefix, component_id)` from `TextureOverrideComponent<N>` (plus optional
    /// `_<suffix>` such as `_LOD0`) or merged-INI `TextureOverride_<Prefix>_Component<N>` headers.
    pub fn parse_component_header(name: &str) -> Option<(Option<&str>, u32)> {
        Self::parse_component_header_parts(name).map(|(prefix, cid, _)| (prefix, cid))
    }

    /// Returns true if section carries a non-zero `_LOD<n>` suffix (`n >= 1`), e.g. `Component0_LOD1`.
    pub fn has_non_zero_lod_suffix(&self) -> bool {
        let Some((_, _, suffix)) = Self::parse_component_header_parts(&self.name) else {
            return false;
        };
        suffix.is_some_and(|s| {
            strip_ascii_prefix_ignore_case(s, "lod")
                .and_then(|num| num.parse::<u32>().ok())
                .is_some_and(|n| n > 0)
        })
    }

    /// Returns true if section represents a pure texture override (excludes component/shapekey).
    #[inline]
    pub fn is_texture_override(&self) -> bool {
        let lower = self.name.to_ascii_lowercase();
        lower.starts_with("textureoverride") && !self.is_component_section() && !self.is_shapekey_section()
    }

    /// Returns true if section represents a component draw call override.
    #[inline]
    pub fn is_component_section(&self) -> bool {
        Self::parse_component_header(&self.name).is_some()
    }

    /// Infers which merged-INI component prefix (lowercased) a non-component override targets, if any.
    pub fn override_prefix(&self, known_prefixes: &HashSet<String>) -> Option<String> {
        if known_prefixes.is_empty() {
            return None;
        }
        for line in &self.lines {
            let code = line.split(';').next().unwrap_or("");
            let bytes = code.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'$' {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                        i += 1;
                    }
                    let tok_low = code[start..i].to_ascii_lowercase();
                    for base in ["$object_detected_", "$active_"] {
                        if let Some(suff) = tok_low.strip_prefix(base) {
                            if known_prefixes.contains(suff) {
                                return Some(suff.to_string());
                            }
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
        if let Some(after) = strip_ascii_prefix_ignore_case(&self.name, "TextureOverride_") {
            if let Some((cand, _)) = after.split_once('_') {
                let cand_low = cand.to_ascii_lowercase();
                if known_prefixes.contains(&cand_low) {
                    return Some(cand_low);
                }
            }
        }
        None
    }

    /// Returns true if a non-component override belongs to `host_prefix` given `known_prefixes`.
    pub fn belongs_to_component_prefix(&self, host_prefix: Option<&str>, known_prefixes: &HashSet<String>) -> bool {
        if known_prefixes.is_empty() && host_prefix.is_none() {
            return true;
        }
        match self.override_prefix(known_prefixes) {
            Some(ov_pref) => host_prefix.is_some_and(|hp| hp.eq_ignore_ascii_case(&ov_pref)),
            None => host_prefix.is_none(),
        }
    }

    /// Returns the merged-INI component prefix (e.g. `Some("A")` for `[TextureOverride_A_Component0]`).
    #[inline]
    pub fn component_prefix(&self) -> Option<&str> {
        Self::parse_component_header(&self.name).and_then(|(prefix, _)| prefix)
    }

    /// Extracts component index if section is a component override.
    pub fn component_id(&self) -> Option<u32> {
        Self::parse_component_header(&self.name).map(|(_, cid)| cid)
    }

    /// Returns true if section represents a shape key override.
    #[inline]
    pub fn is_shapekey_section(&self) -> bool {
        let lower = self.name.to_ascii_lowercase();
        lower.starts_with("textureoverrideshapekey")
            || (lower.starts_with("textureoverride_") && lower.contains("_shapekey"))
    }

    /// Returns true if section represents a dhash `[Filter*]` section.
    #[inline]
    pub fn is_filter_section(&self) -> bool {
        self.name.to_ascii_lowercase().starts_with("filter")
    }

    /// Checks whether section matches the specified texture hash.
    #[inline]
    pub fn matches_texture_hash(&self, target_hash: &str) -> bool {
        if !self.is_texture_override() {
            return false;
        }
        self.get_value_ref("hash")
            .map_or(false, |h| h.trim().eq_ignore_ascii_case(target_hash))
    }

    #[inline]
    pub fn as_resource_view_mut(&mut self) -> crate::domain::sections::ResourceSectionView<'_> {
        crate::domain::sections::ResourceSectionView::new(self)
    }

    #[inline]
    pub fn as_texture_override_view_mut(&mut self) -> crate::domain::sections::TextureOverrideSectionView<'_> {
        crate::domain::sections::TextureOverrideSectionView::new(self)
    }

    #[inline]
    pub fn as_component_view_mut(&mut self) -> crate::domain::sections::ComponentSectionView<'_> {
        let comp_id = self.component_id().unwrap_or(0);
        crate::domain::sections::ComponentSectionView::new(self, comp_id)
    }

    /// Returns true if the section contains any `ps-t[...]` dhash filter binding.
    #[inline]
    pub fn has_any_filter_binding(&self) -> bool {
        self.lines.iter().any(|line| {
            let (k, _, _) = parse_line_ref(line);
            k.is_some_and(|key| {
                let t = key.trim();
                t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("ps-t[")) && t.len() >= 6 && t.ends_with(']')
            })
        })
    }

    /// Checks whether section matches any hash in the provided set.
    #[inline]
    pub fn matches_any_texture_hash(&self, hashes: &HashSet<String>) -> bool {
        if !self.is_texture_override() {
            return false;
        }
        self.get_value_ref("hash")
            .map_or(false, |h| hashes.contains(&h.trim().to_ascii_lowercase()))
    }

    // ── AST Integration ────────────────────────────────────────────────────────

    /// Parses section lines into a control flow AST.
    pub fn to_control_flow(&self) -> ControlFlowBlock {
        ControlFlowBlock::parse(&self.lines)
    }

    /// Applies control flow AST back to section body lines.
    pub fn apply_control_flow(&mut self, block: &ControlFlowBlock) {
        self.lines = block.to_lines();
    }

    /// Collects all referenced resource names within section and control flow branches.
    #[inline]
    pub fn collect_referenced_resources(&self) -> Vec<String> {
        self.to_control_flow().collect_referenced_resources()
    }

    /// Recursively rewrites resource bindings across control flow branches.
    pub fn rewrite_resource_bindings<F>(&mut self, transform: F)
    where
        F: FnMut(&str, &str) -> Option<String>,
    {
        let mut cf = self.to_control_flow();
        cf.transform_resource_bindings(transform);
        self.apply_control_flow(&cf);
    }
}

/// High-fidelity Concrete Syntax Tree representation of an INI document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IniCstDocument {
    pub pre_lines: Vec<String>,
    pub sections: Vec<IniCstSection>,
    pub line_ending: String,
}

impl IniCstDocument {
    /// Splits leading comments bound to the subsequent section from preceding buffer lines.
    /// Returns `(leading_lines, had_blank_before_section)`.
    fn split_leading_lines(buf: &mut Vec<String>, allow_start_of_buf: bool) -> (Vec<String>, bool) {
        if buf.is_empty() {
            return (Vec::new(), false);
        }

        let had_trailing_blank = buf.last().is_some_and(|l| l.trim().is_empty());
        let mut idx = buf.len();
        let mut trailing_blank_count = 0;
        while idx > 0 && buf[idx - 1].trim().is_empty() {
            idx -= 1;
            trailing_blank_count += 1;
        }

        if idx == 0 {
            // Buffer contains only blank lines.
            return (Vec::new(), true);
        }

        let mut comment_count = 0;
        while idx > 0 && buf[idx - 1].trim_start().starts_with(';') {
            idx -= 1;
            comment_count += 1;
        }

        if comment_count == 0 {
            // No comment lines detected.
            return (Vec::new(), had_trailing_blank);
        }

        let comment_start_idx = idx;

        // Preserves comments belonging to the preceding section when separated from the next
        // header by blank lines (both `sec_start -> comment -> blank -> [Next]` and
        // `code -> comment -> blank -> [Next]`).
        if trailing_blank_count > 0 {
            if comment_start_idx > 0 {
                if !buf[comment_start_idx - 1].trim().is_empty() {
                    return (Vec::new(), had_trailing_blank);
                }
            } else if !allow_start_of_buf {
                return (Vec::new(), had_trailing_blank);
            }
        }

        // Extract leading comments belonging to the next section.
        let leading = buf.drain(comment_start_idx..).collect::<Vec<_>>();
        let had_blank_before = buf.last().is_some_and(|l| l.trim().is_empty());

        // Strip remaining trailing blank lines so `blank_before` emits the single separator cleanly.
        while buf.last().is_some_and(|l| l.trim().is_empty()) {
            buf.pop();
        }

        (leading, had_blank_before)
    }

    pub fn parse(content: &str) -> Self {
        let line_ending = if content.contains("\r\n") { "\r\n" } else { "\n" };
        let mut pre_lines = Vec::new();
        let mut sections = Vec::new();
        let mut current_section: Option<IniCstSection> = None;

        for line in content.split('\n') {
            let mut line_str = line.to_string();
            if line_str.ends_with('\r') {
                line_str.pop();
            }

            let mut in_quotes = false;
            let mut escaped = false;
            let mut comment_idx = None;

            for (idx, c) in line_str.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes && c == ';' {
                    comment_idx = Some(idx);
                    break;
                }
            }

            let clean_line = if let Some(idx) = comment_idx {
                &line_str[..idx]
            } else {
                &line_str
            };
            let trimmed = clean_line.trim();

            if trimmed.starts_with('[') {
                let open_pos = line_str.find('[').unwrap();
                let limit = comment_idx.unwrap_or(line_str.len());
                let close_pos = line_str[open_pos + 1..limit].find(']').map(|rel| open_pos + 1 + rel);

                let (name, header_comment) = if let Some(cpos) = close_pos {
                    let parsed_name = line_str[open_pos + 1..cpos].trim();
                    let between = &line_str[cpos + 1..limit];
                    let hc = if between.trim().is_empty() {
                        comment_idx.map(|idx| line_str[idx..].to_string())
                    } else {
                        Some(line_str[cpos + 1..].to_string())
                    };
                    (parsed_name, hc)
                } else {
                    let parsed_name = trimmed[1..].trim();
                    let hc = comment_idx.map(|idx| line_str[idx..].to_string());
                    (parsed_name, hc)
                };

                if !name.is_empty() {
                    let (leading_lines, blank_before) = if let Some(sec) = &mut current_section {
                        Self::split_leading_lines(&mut sec.lines, false)
                    } else {
                        Self::split_leading_lines(&mut pre_lines, true)
                    };

                    if let Some(sec) = current_section.take() {
                        sections.push(sec);
                    }
                    let mut sec = IniCstSection::new(name);
                    sec.leading_lines = leading_lines;
                    sec.blank_before = blank_before;
                    sec.header_comment = header_comment;
                    current_section = Some(sec);
                    continue;
                }
            }

            if let Some(sec) = &mut current_section {
                sec.lines.push(line_str);
            } else {
                pre_lines.push(line_str);
            }
        }

        if let Some(sec) = current_section {
            sections.push(sec);
        }

        Self {
            pre_lines,
            sections,
            line_ending: line_ending.to_string(),
        }
    }

    /// Serializes document back to formatted INI string with original formatting preserved.
    pub fn to_string(&self) -> String {
        let mut out = String::new();
        for line in &self.pre_lines {
            out.push_str(line);
            out.push_str(&self.line_ending);
        }
        for (i, sec) in self.sections.iter().enumerate() {
            if sec.blank_before && (i > 0 || !self.pre_lines.is_empty()) {
                if !out.is_empty() && !out.ends_with(&format!("{}{}", self.line_ending, self.line_ending)) {
                    if out.ends_with(&self.line_ending) {
                        out.push_str(&self.line_ending);
                    } else {
                        out.push_str(&self.line_ending);
                        out.push_str(&self.line_ending);
                    }
                }
            }

            for line in &sec.leading_lines {
                out.push_str(line);
                out.push_str(&self.line_ending);
            }

            if let Some(ref comm) = sec.header_comment {
                out.push_str(&format!("[{}]{}{}", sec.name, comm, self.line_ending));
            } else {
                out.push_str(&format!("[{}]{}", sec.name, self.line_ending));
            }

            for line in &sec.lines {
                out.push_str(line);
                out.push_str(&self.line_ending);
            }
        }
        if !out.is_empty() && out.ends_with(&self.line_ending) {
            out.truncate(out.len() - self.line_ending.len());
        }
        out
    }

    pub fn get_section(&self, name: &str) -> Option<&IniCstSection> {
        self.sections.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn get_section_mut(&mut self, name: &str) -> Option<&mut IniCstSection> {
        self.sections.iter_mut().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub fn has_section(&self, name: &str) -> bool {
        self.get_section(name).is_some()
    }

    pub fn remove_section(&mut self, name: &str) -> bool {
        self.retain_sections(|s| !s.name.eq_ignore_ascii_case(name))
    }

    pub fn remove_section_at(&mut self, index: usize) -> bool {
        let mut cur = 0usize;
        self.retain_sections(|_| {
            let keep = cur != index;
            cur += 1;
            keep
        })
    }

    /// Retains sections matching `keep`, preserving detached comment banners and footers
    /// that were separated from a removed section by blank lines or divider rules (`---`).
    pub fn retain_sections<F>(&mut self, mut keep: F) -> bool
    where
        F: FnMut(&IniCstSection) -> bool,
    {
        self.retain_sections_by_index(|_, sec| keep(sec))
    }

    pub fn retain_sections_by_index<F>(&mut self, mut keep: F) -> bool
    where
        F: FnMut(usize, &IniCstSection) -> bool,
    {
        fn is_detached_comment_block(leading: &[String]) -> bool {
            let has_comment = leading.iter().any(|l| l.trim_start().starts_with(';'));
            if !has_comment {
                return false;
            }
            leading.last().is_some_and(|l| l.trim().is_empty()) || leading.iter().any(|l| l.contains("---"))
        }

        let sections = std::mem::take(&mut self.sections);
        let mut kept: Vec<IniCstSection> = Vec::with_capacity(sections.len());
        let mut pending_comments: Vec<String> = Vec::new();
        let mut pending_blank = false;
        let mut removed = false;

        for (sec_idx, mut sec) in sections.into_iter().enumerate() {
            if !keep(sec_idx, &sec) {
                removed = true;
                pending_blank |= sec.blank_before;
                if is_detached_comment_block(&sec.leading_lines) {
                    if !pending_comments.is_empty() && pending_comments.last().is_some_and(|l| !l.trim().is_empty()) {
                        pending_comments.push(String::new());
                    }
                    pending_comments.extend(sec.leading_lines);
                }
                continue;
            }
            if pending_blank {
                sec.blank_before = true;
                pending_blank = false;
            }
            if !pending_comments.is_empty() {
                let mut combined = std::mem::take(&mut pending_comments);
                if !sec.leading_lines.is_empty()
                    && combined.last().is_some_and(|l| !l.trim().is_empty())
                    && !sec.leading_lines[0].trim().is_empty()
                {
                    combined.push(String::new());
                }
                combined.extend(std::mem::take(&mut sec.leading_lines));
                sec.leading_lines = combined;
            }
            kept.push(sec);
        }

        if !pending_comments.is_empty() {
            while pending_comments.last().is_some_and(|l| l.trim().is_empty()) {
                pending_comments.pop();
            }
            if !pending_comments.is_empty() {
                if let Some(last) = kept.last_mut() {
                    while last.lines.last().is_some_and(|l| l.trim().is_empty()) {
                        last.lines.pop();
                    }
                    if !last.lines.is_empty() {
                        last.lines.push(String::new());
                    }
                    last.lines.extend(pending_comments);
                } else {
                    while self.pre_lines.last().is_some_and(|l| l.trim().is_empty()) {
                        self.pre_lines.pop();
                    }
                    if !self.pre_lines.is_empty() {
                        self.pre_lines.push(String::new());
                    }
                    self.pre_lines.extend(pending_comments);
                }
            }
        }

        self.sections = kept;
        removed
    }

    pub fn add_section(&mut self, name: &str) -> &mut IniCstSection {
        if let Some(idx) = self.sections.iter().position(|s| s.name.eq_ignore_ascii_case(name)) {
            &mut self.sections[idx]
        } else {
            let sec = IniCstSection::new(name);
            if name.eq_ignore_ascii_case("Constants") {
                self.sections.insert(0, sec);
                &mut self.sections[0]
            } else {
                let idx = self.sections.len();
                self.sections.push(sec);
                &mut self.sections[idx]
            }
        }
    }

    pub fn insert_section_after(&mut self, target_name: &str, new_section: IniCstSection) -> bool {
        if let Some(pos) = self
            .sections
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(target_name))
        {
            self.sections.insert(pos + 1, new_section);
            true
        } else {
            false
        }
    }

    /// Rewrites section body while preserving section header and leading comments.
    pub fn rewrite_section_content(&mut self, section_name: &str, new_content: &str) -> bool {
        fn trim_trailing_blanks(lines: &[String]) -> &[String] {
            let mut end = lines.len();
            while end > 0 && lines[end - 1].trim().is_empty() {
                end -= 1;
            }
            &lines[..end]
        }

        if let Some(target) = self.get_section_mut(section_name) {
            let trimmed = new_content.trim_end_matches(['\r', '\n']);
            let mut dummy_doc = if trimmed.trim_start().starts_with('[') {
                Self::parse(trimmed)
            } else {
                Self::parse(&format!("[{}]\n{}", section_name, trimmed))
            };
            if let Some(mut sec) = dummy_doc.sections.pop() {
                while sec.lines.last().is_some_and(|l| l.trim().is_empty()) {
                    sec.lines.pop();
                }
                if sec.leading_lines.is_empty() {
                    sec.leading_lines = target.leading_lines.clone();
                }
                if target.name == sec.name
                    && target.header_comment == sec.header_comment
                    && target.leading_lines == sec.leading_lines
                    && trim_trailing_blanks(&target.lines) == sec.lines.as_slice()
                {
                    return false;
                }
                *target = sec;
                return true;
            }
        }
        false
    }

    pub fn iter_texture_overrides(&self) -> impl Iterator<Item = &IniCstSection> {
        self.sections.iter().filter(|s| s.is_texture_override())
    }

    pub fn iter_filters(&self) -> impl Iterator<Item = &IniCstSection> {
        self.sections.iter().filter(|s| s.is_filter_section())
    }

    pub fn iter_texture_overrides_mut(&mut self) -> impl Iterator<Item = &mut IniCstSection> {
        self.sections.iter_mut().filter(|s| s.is_texture_override())
    }

    pub fn find_texture_override_by_hash(&self, hash: &str) -> Option<&IniCstSection> {
        let hash_lower = hash.to_lowercase();
        let matching: Vec<_> = self
            .iter_texture_overrides()
            .filter(|s| s.matches_texture_hash(&hash_lower))
            .collect();
        if matching.is_empty() {
            return None;
        }
        // Prefer section with active resource bindings over auxiliary detection sections.
        if let Some(sec) = matching.iter().find(|s| !s.collect_referenced_resources().is_empty()) {
            return Some(*sec);
        }
        Some(matching[0])
    }

    pub fn find_texture_override_by_hashes(&self, hashes: &HashSet<String>) -> Option<&IniCstSection> {
        self.iter_texture_overrides()
            .find(|s| s.matches_any_texture_hash(hashes))
    }

    /// Returns a typed view for the [Constants] section.
    pub fn as_constants_mut(&mut self) -> Option<crate::domain::sections::ConstantsSectionView<'_>> {
        self.get_section_mut("Constants")
            .map(crate::domain::sections::ConstantsSectionView::new)
    }

    /// Returns or creates a typed view for the [Constants] section.
    pub fn ensure_constants(&mut self) -> crate::domain::sections::ConstantsSectionView<'_> {
        let sec = self.add_section("Constants");
        crate::domain::sections::ConstantsSectionView::new(sec)
    }

    /// Returns a typed view for the specified [CommandList] section.
    pub fn as_command_list_mut(&mut self, name: &str) -> Option<crate::domain::sections::CommandListSectionView<'_>> {
        self.get_section_mut(name)
            .map(crate::domain::sections::CommandListSectionView::new)
    }

    /// Returns or creates a typed view for the specified [CommandList] section.
    pub fn ensure_command_list(&mut self, name: &str) -> crate::domain::sections::CommandListSectionView<'_> {
        let sec = self.add_section(name);
        crate::domain::sections::CommandListSectionView::new(sec)
    }

    /// Collects all unique lowercased non-empty component prefixes declared in this document.
    pub fn collect_component_prefixes(&self) -> HashSet<String> {
        self.sections
            .iter()
            .filter_map(|s| s.component_prefix().map(|p| p.to_ascii_lowercase()))
            .collect()
    }

    /// Returns a typed view for the specified component override section.
    pub fn as_component_mut(&mut self, component_id: u32) -> Option<crate::domain::sections::ComponentSectionView<'_>> {
        self.as_component_in_prefix_mut(None, component_id)
    }

    /// Returns a typed view for the component override section scoped to `prefix`.
    /// Prefers exact unsuffixed `[TextureOverride*Component<N>]`, falling back to `_LOD0`/suffixed sections.
    pub fn as_component_in_prefix_mut(
        &mut self,
        prefix: Option<&str>,
        component_id: u32,
    ) -> Option<crate::domain::sections::ComponentSectionView<'_>> {
        let exact_name = IniCstSection::component_section_name(prefix, component_id);
        let match_idx = self
            .sections
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(&exact_name))
            .or_else(|| {
                self.sections.iter().position(|s| {
                    IniCstSection::parse_component_header(&s.name).is_some_and(|(sec_pref, cid)| {
                        cid == component_id
                            && match (sec_pref, prefix) {
                                (None, None) => true,
                                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                                _ => false,
                            }
                            && !s.has_non_zero_lod_suffix()
                    })
                })
            })
            .or_else(|| {
                self.sections.iter().position(|s| {
                    IniCstSection::parse_component_header(&s.name).is_some_and(|(sec_pref, cid)| {
                        cid == component_id
                            && match (sec_pref, prefix) {
                                (None, None) => true,
                                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                                _ => false,
                            }
                    })
                })
            })?;
        self.sections
            .get_mut(match_idx)
            .map(|s| crate::domain::sections::ComponentSectionView::new(s, component_id))
    }

    /// Invokes `visitor` on every component section matching `(prefix, component_id)`,
    /// handling suffixed (`_LOD0`) and duplicate component headers consistently.
    pub fn for_each_component_in_prefix_mut<F>(&mut self, prefix: Option<&str>, component_id: u32, mut visitor: F)
    where
        F: FnMut(crate::domain::sections::ComponentSectionView<'_>),
    {
        for sec in &mut self.sections {
            let matches = IniCstSection::parse_component_header(&sec.name).is_some_and(|(sec_pref, cid)| {
                cid == component_id
                    && match (sec_pref, prefix) {
                        (None, None) => true,
                        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                        _ => false,
                    }
            });
            if matches {
                visitor(crate::domain::sections::ComponentSectionView::new(sec, component_id));
            }
        }
    }

    /// Returns a typed view for the specified [Resource] section.
    pub fn as_resource_mut(&mut self, name: &str) -> Option<crate::domain::sections::ResourceSectionView<'_>> {
        self.get_section_mut(name)
            .map(crate::domain::sections::ResourceSectionView::new)
    }

    /// Returns or creates a typed view for the specified [Resource] section.
    pub fn ensure_resource(&mut self, name: &str) -> crate::domain::sections::ResourceSectionView<'_> {
        let sec = self.add_section(name);
        crate::domain::sections::ResourceSectionView::new(sec)
    }

    /// Returns a typed view for the specified [TextureOverride] section.
    pub fn as_texture_override_mut(
        &mut self,
        name: &str,
    ) -> Option<crate::domain::sections::TextureOverrideSectionView<'_>> {
        self.get_section_mut(name)
            .map(crate::domain::sections::TextureOverrideSectionView::new)
    }

    /// Returns or creates a typed view for the specified [TextureOverride] section.
    pub fn ensure_texture_override(&mut self, name: &str) -> crate::domain::sections::TextureOverrideSectionView<'_> {
        let sec = self.add_section(name);
        crate::domain::sections::TextureOverrideSectionView::new(sec)
    }

    /// Extracts resource buffer paths and strides matching the buffer type.
    pub fn collect_resource_buffers(
        &self,
        buf_type: crate::domain::mesh_buffer::BufferType,
        ini_path: &std::path::Path,
    ) -> Vec<(std::path::PathBuf, Option<usize>)> {
        use crate::domain::mesh_buffer::BufferType;

        let mut results = Vec::new();
        let base_dir = ini_path.parent().unwrap_or_else(|| std::path::Path::new("."));

        let is_target_sec = |name: &str| -> bool {
            let lower = name.to_lowercase();
            if lower.contains("override")
                || lower.ends_with("rw")
                || lower.ends_with("rw]")
                || lower == "resourceblendbuffernostride"
            {
                return false;
            }

            match buf_type {
                BufferType::Blend => lower.starts_with("resourceblendbuffer"),
                BufferType::TexCoord => lower.starts_with("resourcetexcoordbuffer"),
                BufferType::Position => lower.starts_with("resourcepositionbuffer"),
                BufferType::Index => lower.starts_with("resourceindexbuffer"),
                BufferType::BlendRemapForward => lower.starts_with("resourceblendremapforwardbuffer"),
                BufferType::Color => lower.starts_with("resourcecolorbuffer"),
                BufferType::Vector => lower.starts_with("resourcevectorbuffer"),
                BufferType::ShapeKeyOffset => lower.starts_with("resourceshapekeyoffsetbuffer"),
                BufferType::ShapeKeyVertexId => lower.starts_with("resourceshapekeyvertexidbuffer"),
                BufferType::ShapeKeyVertexOffset => lower.starts_with("resourceshapekeyvertexoffsetbuffer"),
            }
        };

        for sec in &self.sections {
            if is_target_sec(&sec.name) {
                if let Some(filename) = sec.get_unquoted_value("filename") {
                    let stride = sec.get_value("stride").and_then(|s| s.parse().ok());
                    let path = base_dir.join(filename);
                    results.push((path, stride));
                }
            }
        }
        results
    }

    /// Collects draw indexed ranges across component override sections.
    pub fn collect_component_indices(&self) -> HashMap<u8, (usize, usize)> {
        let mut comp_map = HashMap::new();

        for sec in &self.sections {
            if let Some(comp_id) = sec.component_id() {
                let mut min_offset = usize::MAX;
                let mut max_end_offset = 0;

                for line in &sec.lines {
                    if let Some((count, offset)) = parse_drawindexed_pair(line) {
                        min_offset = min_offset.min(offset);
                        max_end_offset = max_end_offset.max(offset + count);
                    }
                }

                if min_offset != usize::MAX {
                    let key = comp_id as u8;
                    if !comp_map.contains_key(&key) || !sec.has_non_zero_lod_suffix() {
                        comp_map.insert(key, (max_end_offset - min_offset, min_offset));
                    }
                }
            }
        }
        comp_map
    }

    /// Collects draw indexed ranges restricted to `$swapvar == <draw_block_index>` branches.
    pub fn collect_component_indices_for_swapvar(&self, draw_block_index: &str) -> HashMap<u8, (usize, usize)> {
        let mut comp_map = HashMap::new();
        let target = draw_block_index.trim();

        for sec in &self.sections {
            let Some(comp_id) = sec.component_id() else {
                continue;
            };
            let mut min_offset = usize::MAX;
            let mut max_end_offset = 0;
            let mut branch_stack: Vec<Option<bool>> = Vec::new();

            for line in &sec.lines {
                let trimmed = line.split(';').next().unwrap_or("").trim();
                let lower = trimmed.to_ascii_lowercase();

                if let Some(cond) = strip_if_prefix(&lower) {
                    branch_stack.push(eval_swapvar_branch(cond, target));
                } else if let Some(cond) = strip_elif_prefix(&lower) {
                    if let Some(top) = branch_stack.last_mut() {
                        if top.is_some() {
                            *top = eval_swapvar_branch(cond, target);
                        }
                    }
                } else if lower == "else" {
                    if let Some(top) = branch_stack.last_mut() {
                        if top.is_some() {
                            *top = Some(false);
                        }
                    }
                } else if lower == "endif" {
                    branch_stack.pop();
                } else if branch_stack.iter().any(|f| *f == Some(true))
                    && !branch_stack.iter().any(|f| *f == Some(false))
                {
                    if let Some((count, offset)) = parse_drawindexed_pair(line) {
                        min_offset = min_offset.min(offset);
                        max_end_offset = max_end_offset.max(offset + count);
                    }
                }
            }

            if min_offset != usize::MAX {
                let key = comp_id as u8;
                if !comp_map.contains_key(&key) || !sec.has_non_zero_lod_suffix() {
                    comp_map.insert(key, (max_end_offset - min_offset, min_offset));
                }
            }
        }

        comp_map
    }

    /// Collects all unique lowercase `hash = ...` values from already-parsed sections without re-scanning raw text.
    pub fn extract_hashes(&self) -> HashSet<String> {
        let mut hashes = HashSet::new();
        for sec in &self.sections {
            for line in &sec.lines {
                let (k, v, _) = parse_line_ref(line);
                if let (Some(key), Some(val)) = (k, v) {
                    if key.eq_ignore_ascii_case("hash") {
                        let h = val.trim().to_ascii_lowercase();
                        if !h.is_empty() {
                            hashes.insert(h);
                        }
                    }
                }
            }
        }
        hashes
    }

    /// Collects vertex group offsets across component override sections (including namespaced `$\...\vg_offset`).
    pub fn collect_vg_offsets(&self) -> HashMap<u8, u16> {
        let mut offsets = HashMap::new();
        for sec in &self.sections {
            if let Some(comp_id) = sec.component_id() {
                let key = comp_id as u8;
                if offsets.contains_key(&key) && sec.has_non_zero_lod_suffix() {
                    continue;
                }
                for line in &sec.lines {
                    let (k, v, _) = parse_line_ref(line);
                    if let (Some(key_str), Some(val)) = (k, v) {
                        if key_str.to_ascii_lowercase().ends_with("vg_offset") {
                            if let Ok(offset_val) = val.trim().parse::<u16>() {
                                offsets.insert(key, offset_val);
                            }
                        }
                    }
                }
            }
        }
        offsets
    }

    /// Collects custom shapekey IDs explicitly registered in the INI (e.g. `$\WWMIv1\shapekey_id = 105`).
    pub fn collect_custom_shapekey_ids(&self) -> HashSet<u32> {
        let mut ids = HashSet::new();
        for sec in &self.sections {
            for line in &sec.lines {
                let (k, v, _) = parse_line_ref(line);
                if let (Some(key), Some(val)) = (k, v) {
                    if key.to_ascii_lowercase().ends_with("shapekey_id") {
                        if let Ok(id) = val.trim().parse::<u32>() {
                            ids.insert(id);
                        }
                    }
                }
            }
        }
        ids
    }

    /// Replaces values for the specified key across lines while preserving indentation and comments.
    pub fn replace_key_values<F>(&mut self, target_key: &str, mut replacer: F) -> bool
    where
        F: FnMut(&str) -> Option<String>,
    {
        let mut modified = false;

        let mut replace_line = |line: &mut String| -> bool {
            let trimmed_start = line.trim_start();
            let is_comment = trimmed_start.starts_with(';');

            let (clean_line, comment_prefix) = if is_comment {
                let prefix: String = line.chars().take_while(|&c| c.is_whitespace() || c == ';').collect();
                (&line[prefix.len()..], Some(prefix))
            } else {
                (line.as_str(), None)
            };

            let (k, v, comment) = parse_line(clean_line);
            if let (Some(key), Some(val)) = (k, v) {
                if key.eq_ignore_ascii_case(target_key) {
                    if let Some(new_val) = replacer(val.trim()) {
                        if let Some(ref prefix) = comment_prefix {
                            if let Some(comm) = comment {
                                *line = format!("{}{} = {} {}", prefix, key, new_val, comm);
                            } else {
                                *line = format!("{}{} = {}", prefix, key, new_val);
                            }
                        } else {
                            let indent: String = line
                                .chars()
                                .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                                .collect();

                            if let Some(comm) = comment {
                                *line = format!("{}{} = {} {}", indent, key, new_val, comm);
                            } else {
                                *line = format!("{}{} = {}", indent, key, new_val);
                            }
                        }
                        return true;
                    }
                }
            }
            false
        };

        for line in &mut self.pre_lines {
            if replace_line(line) {
                modified = true;
            }
        }

        for section in &mut self.sections {
            for line in &mut section.leading_lines {
                if replace_line(line) {
                    modified = true;
                }
            }
            for line in &mut section.lines {
                if replace_line(line) {
                    modified = true;
                }
            }
        }

        modified
    }

    /// Appends new sections if not already present in document.
    pub fn push_sections_if_missing(&mut self, new_sections: Vec<IniCstSection>) -> bool {
        let mut inserted = false;
        for sec in new_sections {
            if !self.has_section(&sec.name) {
                self.sections.push(sec);
                inserted = true;
            }
        }
        inserted
    }

    /// Inserts new sections at index if not already present in document.
    pub fn insert_sections_if_missing(&mut self, mut at_index: usize, new_sections: Vec<IniCstSection>) -> bool {
        let mut inserted = false;
        for sec in new_sections {
            if !self.has_section(&sec.name) {
                if at_index > self.sections.len() {
                    at_index = self.sections.len();
                }
                self.sections.insert(at_index, sec);
                at_index += 1;
                inserted = true;
            }
        }
        inserted
    }

    /// Finds section indices matching the predicate.
    pub fn find_section_indices<F>(&self, mut predicate: F) -> Vec<usize>
    where
        F: FnMut(&IniCstSection) -> bool,
    {
        self.sections
            .iter()
            .enumerate()
            .filter(|(_, sec)| predicate(sec))
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Iterates mutable typed views over resource sections.
    pub fn iter_resources_mut(&mut self) -> impl Iterator<Item = crate::domain::sections::ResourceSectionView<'_>> {
        self.sections
            .iter_mut()
            .filter(|s| s.name.to_ascii_lowercase().starts_with("resource"))
            .map(crate::domain::sections::ResourceSectionView::new)
    }

    /// Iterates mutable typed views over component sections.
    pub fn iter_components_mut(&mut self) -> impl Iterator<Item = crate::domain::sections::ComponentSectionView<'_>> {
        self.sections.iter_mut().filter(|s| s.is_component_section()).map(|s| {
            let id = s.component_id().unwrap_or(0);
            crate::domain::sections::ComponentSectionView::new(s, id)
        })
    }

    /// Applies a mutating closure across all document lines.
    pub fn transform_all_lines<F>(&mut self, mut f: F) -> bool
    where
        F: FnMut(&mut String) -> bool,
    {
        let mut modified = false;
        for line in &mut self.pre_lines {
            if f(line) {
                modified = true;
            }
        }
        for sec in &mut self.sections {
            for line in &mut sec.leading_lines {
                if f(line) {
                    modified = true;
                }
            }
            for line in &mut sec.lines {
                if f(line) {
                    modified = true;
                }
            }
        }
        modified
    }

    /// Inserts sections immediately after the specified anchor section.
    pub fn insert_sections_after(&mut self, anchor_name: &str, new_sections: Vec<IniCstSection>) -> bool {
        if let Some(anchor_idx) = self
            .sections
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(anchor_name))
        {
            let mut insert_cursor = anchor_idx + 1;
            let mut inserted = false;
            for sec in new_sections {
                if !self.has_section(&sec.name) {
                    self.sections.insert(insert_cursor, sec);
                    insert_cursor += 1;
                    inserted = true;
                }
            }
            inserted
        } else {
            false
        }
    }
}

fn parse_drawindexed_pair(line: &str) -> Option<(usize, usize)> {
    let (k, v, _) = parse_line_ref(line);
    if k.is_some_and(|key| key.eq_ignore_ascii_case("drawindexed")) {
        let mut parts = v?.split(',');
        let count = parts.next()?.trim().parse::<usize>().ok()?;
        let offset = parts.next()?.trim().parse::<usize>().ok()?;
        return Some((count, offset));
    }
    None
}

fn strip_if_prefix(lower: &str) -> Option<&str> {
    let rest = lower.strip_prefix("if")?;
    if rest.starts_with(char::is_whitespace) {
        Some(rest.trim())
    } else {
        None
    }
}

fn strip_elif_prefix(lower: &str) -> Option<&str> {
    if let Some(rest) = lower.strip_prefix("else if") {
        if rest.starts_with(char::is_whitespace) {
            return Some(rest.trim());
        }
    } else if let Some(rest) = lower.strip_prefix("elif") {
        if rest.starts_with(char::is_whitespace) {
            return Some(rest.trim());
        }
    }
    None
}

fn eval_swapvar_branch(cond: &str, target: &str) -> Option<bool> {
    let (lhs, rhs) = cond.split_once("==")?;
    if lhs.trim() == "$swapvar" {
        Some(rhs.trim() == target)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::IniCstDocument;

    #[test]
    fn rewrite_section_content_is_idempotent_across_commented_and_blank_boundaries() {
        let ini = "\
; Setup shapekeys
[CommandListSetupShapeKeysBatch]
k1 = v1

; Load shapekeys
[CommandListLoadShapeKeysBatch]
k2 = v2

[NextNoComment]
k3 = v3
";
        let mut doc = IniCstDocument::parse(ini);
        let setup_yaml = "[CommandListSetupShapeKeysBatch]\nk1 = v1\n";
        let load_yaml = "[CommandListLoadShapeKeysBatch]\nk2 = v2\n";

        assert!(!doc.rewrite_section_content("CommandListSetupShapeKeysBatch", setup_yaml));
        assert!(!doc.rewrite_section_content("CommandListLoadShapeKeysBatch", load_yaml));

        let legacy_ini = "; Setup shapekeys\n[CommandListSetupShapeKeys]\nold = 1\n\n; Next\n[Other]\n";
        let mut legacy_doc = IniCstDocument::parse(legacy_ini);
        assert!(legacy_doc.rewrite_section_content("CommandListSetupShapeKeys", setup_yaml));
        let rendered = legacy_doc.to_string();
        assert!(
            !IniCstDocument::parse(&rendered).rewrite_section_content("CommandListSetupShapeKeysBatch", setup_yaml)
        );
    }

    #[test]
    fn collect_vg_offsets_matches_namespaced_and_skips_comments() {
        let ini = r#"
[TextureOverrideComponent0]
$\WWMIv1\vg_offset = 10

[TextureOverrideComponent6]
$\WWMIv1\vg_offset = 139

[TextureOverrideComponent7]
; $\WWMIv1\vg_offset = 250
vg_offset = 42
"#;
        let doc = IniCstDocument::parse(ini);
        let offsets = doc.collect_vg_offsets();
        assert_eq!(offsets.get(&0), Some(&10));
        assert_eq!(offsets.get(&6), Some(&139));
        assert_eq!(offsets.get(&7), Some(&42));
    }

    #[test]
    fn collect_component_indices_for_swapvar_isolates_matching_branch() {
        let ini = r#"
[TextureOverrideComponent0]
if $swapvar == 0
    drawindexed = 100, 50, 0
else if $swapvar == 1
    if $nested
        drawindexed = 300, 200, 0
    endif
elif $swapvar == 10
    drawindexed = 999, 900, 0
else
    drawindexed = 50, 600, 0
endif
"#;
        let doc = IniCstDocument::parse(ini);
        let branch0 = doc.collect_component_indices_for_swapvar("0");
        assert_eq!(branch0.get(&0), Some(&(100, 50)));

        let branch1 = doc.collect_component_indices_for_swapvar("1");
        assert_eq!(branch1.get(&0), Some(&(300, 200)));

        let branch10 = doc.collect_component_indices_for_swapvar("10");
        assert_eq!(branch10.get(&0), Some(&(999, 900)));
    }

    #[test]
    fn collect_custom_shapekey_ids_extracts_active_assignments_only() {
        let ini = r#"
[CommandListSetShapeKey105]
$\WWMIv1\shapekey_id = 105
$\WWMIv1\shapekey_value = 1.000000

[CommandListCustomSlider108]
; Some comment
shapekey_id = 108 ; trailing comment

[CommentedOut]
; $\WWMIv1\shapekey_id = 120

[AnotherKey]
$\WWMIv1\shapekey_id = 161
"#;
        let doc = IniCstDocument::parse(ini);
        let parsed = doc.collect_custom_shapekey_ids();
        assert_eq!(parsed.len(), 3);
        assert!(parsed.contains(&105));
        assert!(parsed.contains(&108));
        assert!(parsed.contains(&161));
        assert!(!parsed.contains(&120));
    }

    #[test]
    fn retain_sections_preserves_detached_banners_and_wwmi_footer_comments() {
        let ini = "\
[HeaderSec]
k = 1

; Shading: Textures -------------------------

[RemovedFirst]
hash = 11111111

; glued dead note
[RemovedGlued]
hash = 44444444

[KeptTexture]
hash = 22222222

; Autogenerated -------------------------

; This mod.ini was generated by WWMI Tools Blender addon v1.7.3

; XXMI Launcher GitHub: https://github.com/SpectrumQT/XXMI-Launcher
; SHA256 CHECKSUM: deadbeef

[RemovedTrailing]
hash = 33333333
";
        let mut doc = IniCstDocument::parse(ini);
        assert!(doc.retain_sections(|s| !s.name.starts_with("Removed")));
        let rendered = doc.to_string();

        assert!(
            rendered.contains("; Shading: Textures -------------------------"),
            "{rendered}"
        );
        assert!(!rendered.contains("glued dead note"), "{rendered}");
        assert!(rendered.contains("[KeptTexture]"), "{rendered}");
        assert!(
            rendered.contains("; Autogenerated -------------------------"),
            "{rendered}"
        );
        assert!(
            rendered.contains("; This mod.ini was generated by WWMI Tools Blender addon v1.7.3"),
            "{rendered}"
        );
        assert!(
            rendered.contains("; XXMI Launcher GitHub: https://github.com/SpectrumQT/XXMI-Launcher"),
            "{rendered}"
        );
        assert!(rendered.contains("; SHA256 CHECKSUM: deadbeef"), "{rendered}");
        assert!(!rendered.contains("[RemovedFirst]"), "{rendered}");
        assert!(!rendered.contains("[RemovedGlued]"), "{rendered}");
        assert!(!rendered.contains("[RemovedTrailing]"), "{rendered}");
    }

    #[test]
    fn preserves_adjacent_empty_sections_and_commented_section_bodies_without_extra_blanks() {
        let ini = "\
[ResourceMergedSkeletonRemap]
[ResourceExtraMergedSkeletonRemap]

[ResourceModDesc]
; type = Buffer
; data = \"Empty\"

[ResourceModLink]
type = Buffer
";
        let mut doc = IniCstDocument::parse(ini);
        assert_eq!(doc.to_string(), ini);

        // Programmatically inserted sections still receive a blank separator line.
        let mut filter = super::IniCstSection::new("FilterNew");
        filter.lines.push("match_format = BC7_UNORM".to_string());
        doc.insert_section_after("ResourceModLink", filter);
        let rendered = doc.to_string();
        assert!(rendered.contains("type = Buffer\n\n[FilterNew]"), "{rendered}");
        assert!(
            rendered.contains("[ResourceMergedSkeletonRemap]\n[ResourceExtraMergedSkeletonRemap]"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[ResourceModDesc]\n; type = Buffer\n; data = \"Empty\"\n\n[ResourceModLink]"),
            "{rendered}"
        );
    }

    #[test]
    fn remove_section_at_preserves_multi_paragraph_wwmi_footer() {
        let ini = "\
[ResourceShapeKeyVertexOffsetBuffer]
type = Buffer

; Autogenerated -------------------------

; This mod.ini was automatically generated by WWMI Tools Blender addon v1.4.1

; XXMI Launcher GameBanana: https://gamebanana.com/tools/17252
; SHA256 CHECKSUM: b424a656

[TextureOverrideYangyangPosition_LOD]
hash = 08bbee12

[TextureOverrideYangyangPosition_LOD_0]
hash = bba349e7
";
        let mut doc = IniCstDocument::parse(ini);
        assert!(doc.remove_section_at(2));
        assert!(doc.remove_section_at(1));
        let rendered = doc.to_string();

        assert!(
            rendered.contains("; Autogenerated -------------------------"),
            "{rendered}"
        );
        assert!(
            rendered.contains("; This mod.ini was automatically generated by WWMI Tools Blender addon v1.4.1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("; XXMI Launcher GameBanana: https://gamebanana.com/tools/17252"),
            "{rendered}"
        );
        assert!(rendered.contains("; SHA256 CHECKSUM: b424a656"), "{rendered}");
        assert!(!rendered.contains("08bbee12"), "{rendered}");
        assert!(!rendered.contains("bba349e7"), "{rendered}");
    }

    #[test]
    fn section_header_with_inline_suffix_roundtrips_without_extra_bracket() {
        let ini = "\
[CustomShaderTransparencyCloth1]body_tag
blend = ADD BLEND_FACTOR INV_BLEND_FACTOR

[ResourceTexture2] tag]; note
filename = Textures/cloth.dds
";
        let doc = IniCstDocument::parse(ini);
        assert_eq!(doc.sections[0].name, "CustomShaderTransparencyCloth1");
        assert_eq!(doc.sections[1].name, "ResourceTexture2");
        assert_eq!(doc.to_string(), ini);
    }
}

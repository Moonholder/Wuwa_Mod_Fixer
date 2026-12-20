// src-core/src/domain/sections/command_list.rs

use std::collections::HashSet;

use crate::{domain::cst::IniCstSection, infra::ini_syntax::parse_line_ref};

pub struct CommandListSectionView<'a> {
    pub section: &'a mut IniCstSection,
}

impl<'a> CommandListSectionView<'a> {
    pub fn new(section: &'a mut IniCstSection) -> Self {
        Self { section }
    }

    pub fn check_texture_overrides(&self) -> Vec<String> {
        self.section.get_all_values("CheckTextureOverride")
    }

    pub fn ensure_check_texture_override(&mut self, slot_val: &str) -> bool {
        let existing = self.check_texture_overrides();
        if !existing.iter().any(|v| v.eq_ignore_ascii_case(slot_val)) {
            self.section.push_key_value_tight("CheckTextureOverride", slot_val, "");
            true
        } else {
            false
        }
    }

    /// Returns true if the section contains an active `run = <target>` statement.
    pub fn has_run_target(&self, target: &str) -> bool {
        self.section.lines.iter().any(|line| {
            let (k, v, _) = parse_line_ref(line);
            matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        })
    }

    fn detected_indent(&self) -> String {
        for line in &self.section.lines {
            let (k, _, _) = parse_line_ref(line);
            if k.is_some() {
                return line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
            }
        }
        String::new()
    }

    /// Inserts `run = <target>` before other statements if not already present.
    pub fn ensure_run_at_top(&mut self, target: &str) -> bool {
        if self.has_run_target(target) {
            return false;
        }
        let indent = self.detected_indent();
        let insert_idx = self
            .section
            .lines
            .iter()
            .position(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with(';')
            })
            .unwrap_or(0);
        self.section
            .lines
            .insert(insert_idx, format!("{}run = {}", indent, target));
        true
    }

    /// Appends `run = <target>` at the tight end of the section if not already present.
    pub fn ensure_run_at_end(&mut self, target: &str) -> bool {
        if self.has_run_target(target) {
            return false;
        }
        let indent = self.detected_indent();
        self.section.push_key_value_tight("run", target, &indent);
        true
    }

    fn is_post_run_key(key: &str) -> bool {
        let mut parts = key.split_whitespace();
        matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None)
            if a.eq_ignore_ascii_case("post") && b.eq_ignore_ascii_case("run"))
    }

    /// Ensures `post run = <target>` at the tight end and strips synchronous `run = <target>`
    /// (required for drawless companion cleanup command lists).
    pub fn ensure_post_run_at_end(&mut self, target: &str) -> bool {
        let before_len = self.section.lines.len();
        self.section.lines.retain(|line| {
            let (k, v, _) = parse_line_ref(line);
            !matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        });
        let mut modified = self.section.lines.len() != before_len;

        let has_post = self.section.lines.iter().any(|line| {
            let (k, v, _) = parse_line_ref(line);
            matches!((k, v), (Some(key), Some(val))
                if Self::is_post_run_key(key) && val.trim().eq_ignore_ascii_case(target))
        });
        if !has_post {
            let indent = self.detected_indent();
            self.section.push_key_value_tight("post run", target, &indent);
            modified = true;
        }
        modified
    }

    /// Removes all `run = <target>` statements from the section.
    pub fn remove_run_target(&mut self, target: &str) -> bool {
        let before = self.section.lines.len();
        self.section.lines.retain(|line| {
            let (k, v, _) = parse_line_ref(line);
            !matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        });
        self.section.lines.len() != before
    }

    /// Prunes unneeded `CheckTextureOverride = ps-t<N>` lines while keeping `vs-cb*` and required slots.
    pub fn prune_check_texture_override_slots(&mut self, keep_slots: &HashSet<u32>, preserve_all_ps_t: bool) -> bool {
        if preserve_all_ps_t {
            return false;
        }
        let before = self.section.lines.len();
        self.section.lines.retain(|line| {
            let (k, v, _) = parse_line_ref(line);
            let Some(key) = k else { return true };
            let Some(val) = v else { return true };
            if !key.eq_ignore_ascii_case("checktextureoverride") && !key.eq_ignore_ascii_case("check_texture_override")
            {
                return true;
            }
            let val_lower = val.trim().to_ascii_lowercase();
            if let Some(slot_num) = val_lower.strip_prefix("ps-t").and_then(|s| s.parse::<u32>().ok()) {
                keep_slots.contains(&slot_num)
            } else {
                true
            }
        });
        self.section.lines.len() != before
    }
}

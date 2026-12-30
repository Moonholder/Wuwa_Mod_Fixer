// src-core/src/domain/sections/component.rs

use std::{collections::HashSet, sync::LazyLock};

use regex::Regex;

use crate::{
    domain::{control_flow::ControlFlowBlock, cst::IniCstSection, scope_tree::ScopeTree},
    infra::ini_syntax::parse_line_ref,
};

static RE_MATCH_FIRST_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*match_first_index\s*=\s*(\d+)").unwrap());

static RE_MATCH_COUNT_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*match_index_count\s*=\s*(\d+)").unwrap());

static RE_VG_OFFSET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^\s*.*vg_offset\s*=\s*\d+").unwrap());

static RE_VG_COUNT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^\s*.*vg_count\s*=\s*\d+").unwrap());

static RE_RUN_CMD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*run\s*=\s*Commandlist\\RabbitFX\\SetTextures").unwrap());

static RE_HANDLING_SKIP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^\s*handling\s*=\s*skip").unwrap());

pub(crate) fn is_handling_skip_line(line: &str) -> bool {
    RE_HANDLING_SKIP.is_match(line)
}

pub struct ComponentSectionView<'a> {
    pub section: &'a mut IniCstSection,
    pub component_id: u32,
    pub component_prefix: Option<String>,
}

impl<'a> ComponentSectionView<'a> {
    pub fn new(section: &'a mut IniCstSection, component_id: u32) -> Self {
        let component_prefix = section.component_prefix().map(str::to_string);
        Self {
            section,
            component_id,
            component_prefix,
        }
    }

    pub fn trigger_commandlist(&self) -> String {
        IniCstSection::trigger_commandlist_name(self.component_prefix.as_deref())
    }

    pub fn cleanup_commandlist(&self) -> String {
        IniCstSection::cleanup_commandlist_name(self.component_prefix.as_deref())
    }

    pub fn override_shared_commandlist(&self) -> String {
        IniCstSection::override_shared_commandlist_name(self.component_prefix.as_deref())
    }

    pub fn match_first_index(&self) -> Option<String> {
        self.section.get_value("match_first_index")
    }

    pub fn match_index_count(&self) -> Option<String> {
        self.section.get_value("match_index_count")
    }

    pub fn set_match_first_index(&mut self, val: &str) {
        let mut replaced = false;
        for line in &mut self.section.lines {
            if RE_MATCH_FIRST_LINE.is_match(line) {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                *line = format!("{}match_first_index = {}", indent, val);
                replaced = true;
                break;
            }
        }
        if !replaced {
            self.section.set_key_value("match_first_index", val, "");
        }
    }

    pub fn set_match_index_count(&mut self, val: &str) {
        let mut replaced = false;
        for line in &mut self.section.lines {
            if RE_MATCH_COUNT_LINE.is_match(line) {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                *line = format!("{}match_index_count = {}", indent, val);
                replaced = true;
                break;
            }
        }
        if !replaced {
            self.section.set_key_value("match_index_count", val, "");
        }
    }

    pub fn set_vg_offset_and_count(&mut self, offset: u16, count: u16) {
        let mut offset_replaced = false;
        let mut count_replaced = false;

        for line in &mut self.section.lines {
            if RE_VG_OFFSET.is_match(line) {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                *line = format!("{}$\\WWMIv1\\vg_offset = {}", indent, offset);
                offset_replaced = true;
            } else if RE_VG_COUNT.is_match(line) {
                let indent: String = line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                *line = format!("{}$\\WWMIv1\\vg_count = {}", indent, count);
                count_replaced = true;
            }
        }

        if !offset_replaced {
            self.section
                .set_key_value("$\\WWMIv1\\vg_offset", &offset.to_string(), "");
        }
        if !count_replaced {
            self.section
                .set_key_value("$\\WWMIv1\\vg_count", &count.to_string(), "");
        }
    }

    /// Injects auxiliary fx texture assignment block and command list invocation.
    pub fn inject_rabbit_fx_block(&mut self, insert_content: &str) -> bool {
        let run_cmd = "run = Commandlist\\RabbitFX\\SetTextures";

        let mut insert_idx = self.section.lines.len();
        let mut append_run = false;

        if let Some(idx) = self.section.lines.iter().position(|l| RE_RUN_CMD.is_match(l)) {
            insert_idx = idx;
        } else {
            if let Some(idx) = self.section.lines.iter().position(|l| RE_HANDLING_SKIP.is_match(l)) {
                insert_idx = idx + 1;
            }
            append_run = true;
        }

        let base_indent = if insert_idx > 0 && insert_idx <= self.section.lines.len() {
            let ref_line = &self.section.lines[insert_idx - 1];
            ref_line
                .chars()
                .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                .collect()
        } else {
            String::new()
        };

        let min_indent = insert_content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                l.chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .count()
            })
            .min()
            .unwrap_or(0);

        let mut block: Vec<String> = insert_content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let stripped = if min_indent > 0 && l.len() >= min_indent {
                    &l[min_indent..]
                } else {
                    l.trim_start()
                };
                format!("{}{}", base_indent, stripped)
            })
            .collect();

        if append_run {
            block.push(format!("{}{}", base_indent, run_cmd));
        }

        self.section.lines.splice(insert_idx..insert_idx, block);
        true
    }

    /// Ensures runtime object detection flag is declared in component section.
    pub fn ensure_object_detected_flag(&mut self) -> bool {
        let var_name = IniCstSection::object_detected_var_name(self.component_prefix.as_deref());
        self.ensure_flag_assignment(&var_name)
    }

    /// Ensures `$active = 1` flag is declared in component section.
    pub fn ensure_active_flag(&mut self) -> bool {
        let var_name = IniCstSection::active_var_name(self.component_prefix.as_deref());
        self.ensure_flag_assignment(&var_name)
    }

    /// Ensures `<var_name> = 1` is declared in component section when missing.
    pub fn ensure_flag_assignment(&mut self, var_name: &str) -> bool {
        if !self.section.has_key(var_name) {
            let mut insert_idx = self.section.lines.len();
            for (i, line) in self.section.lines.iter().enumerate() {
                if line.contains("match_index_count") || line.contains("drawindexed") {
                    insert_idx = i + 1;
                    break;
                }
            }
            let indent = if insert_idx > 0 && insert_idx <= self.section.lines.len() {
                let ref_line = &self.section.lines[insert_idx - 1];
                let ind: String = ref_line
                    .chars()
                    .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
                    .collect();
                if ind.is_empty() { "    ".to_string() } else { ind }
            } else {
                "    ".to_string()
            };
            self.section
                .lines
                .insert(insert_idx, format!("{}{} = 1", indent, var_name));
            return true;
        }
        false
    }

    fn line_indent(line: &str) -> String {
        line.chars()
            .take_while(|c| c.is_whitespace() && *c != '\r' && *c != '\n')
            .collect()
    }

    fn is_post_run_key(key: &str) -> bool {
        let mut parts = key.split_whitespace();
        matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(p), Some(r), None) if p.eq_ignore_ascii_case("post") && r.eq_ignore_ascii_case("run")
        )
    }

    /// Returns true if the component has an active `run = <target>` statement.
    pub fn has_run_target(&self, target: &str) -> bool {
        self.count_run_target(target) > 0
    }

    /// Counts active `run = <target>` statements in the component.
    pub fn count_run_target(&self, target: &str) -> usize {
        self.section
            .lines
            .iter()
            .filter(|line| {
                let (k, v, _) = parse_line_ref(line);
                matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
            })
            .count()
    }

    /// Removes all active `run = <target>` statements from the component.
    pub fn remove_run_target(&mut self, target: &str) -> bool {
        let before = self.section.lines.len();
        self.section.lines.retain(|line| {
            let (k, v, _) = parse_line_ref(line);
            !matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        });
        self.section.lines.len() != before
    }

    /// Returns true if the component contains an active `drawindexed = ...` call.
    pub fn has_active_drawindexed(&self) -> bool {
        self.section.lines.iter().any(|line| {
            let (k, _, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case("drawindexed"))
        })
    }

    /// Returns true if the component already contains a `ps-t[<filter_name>]` binding.
    pub fn has_filter_binding(&self, filter_name: &str) -> bool {
        let target_key = format!("ps-t[{}]", filter_name);
        self.section.lines.iter().any(|line| {
            let (k, _, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case(&target_key))
        })
    }

    /// Returns true if the component already contains a contiguous line slice matching `block` modulo indentation.
    pub fn contains_normalized_block(&self, block: &ControlFlowBlock) -> bool {
        let needle = block.normalized_trimmed_lines();
        if needle.is_empty() {
            return false;
        }
        let haystack: Vec<&str> = self
            .section
            .lines
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect();
        haystack
            .windows(needle.len())
            .any(|win| win.iter().zip(needle.iter()).all(|(a, b)| *a == b))
    }

    /// Returns true if the component contains any `ps-t[...]` dhash filter binding.
    pub fn has_any_filter_binding(&self) -> bool {
        self.section.has_any_filter_binding()
    }

    fn find_dhash_injection_anchors(&self) -> Vec<(usize, String)> {
        let skip_idx = self.find_handling_skip_index();
        let matches_run = |idx: usize, line: &str, target: &str| -> bool {
            if skip_idx.is_some_and(|s| idx <= s) {
                return false;
            }
            let (k, v, _) = parse_line_ref(line);
            matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
        };
        let find_run = |target: &str| -> Option<usize> {
            self.section
                .lines
                .iter()
                .enumerate()
                .position(|(idx, line)| matches_run(idx, line, target))
        };

        // Insert Pattern A and relocated bindings after shared-resource/trigger/RabbitFX setup
        // (strictly after `handling = skip` when present) and right before drawindexed so
        // SnapshotInitialTextures and RabbitFX\SetTextures observe unmutated ps-t slots.
        // When a component invokes `CommandListTriggerResourceOverrides` multiple times
        // (multi-sub-pass `$texture_id` + BackupTexture/RestoreTexture switching) or places
        // the trigger after `CommandListOverrideSharedResources`, inject right after each
        // trigger site so per-pass variables and texture backups are respected.
        let override_shared = self.override_shared_commandlist();
        let trigger_cmd = self.trigger_commandlist();
        let trigger_indices: Vec<usize> = self
            .section
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| matches_run(idx, line, &trigger_cmd).then_some(idx))
            .collect();
        let override_shared_idx = find_run(&override_shared);

        if trigger_indices.len() >= 2 {
            return trigger_indices
                .into_iter()
                .map(|idx| (idx + 1, Self::line_indent(&self.section.lines[idx])))
                .collect();
        }
        if let Some(&trig_idx) = trigger_indices.first() {
            if let Some(ovr_idx) = override_shared_idx {
                if ovr_idx > trig_idx {
                    let indent = Self::line_indent(&self.section.lines[ovr_idx]);
                    return vec![(ovr_idx + 1, indent)];
                }
            }
            let indent = Self::line_indent(&self.section.lines[trig_idx]);
            return vec![(trig_idx + 1, indent)];
        }
        if let Some(idx) = override_shared_idx {
            let indent = Self::line_indent(&self.section.lines[idx]);
            return vec![(idx + 1, indent)];
        }
        if let Some(idx) = find_run("Commandlist\\RabbitFX\\SetTextures") {
            let indent = Self::line_indent(&self.section.lines[idx]);
            return vec![(idx + 1, indent)];
        }
        if let Some(idx) = self.section.lines.iter().enumerate().position(|(idx, line)| {
            if skip_idx.is_some_and(|s| idx <= s) {
                return false;
            }
            let (k, _, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case("drawindexed"))
        }) {
            let indent = Self::line_indent(&self.section.lines[idx]);
            let insert_idx = if idx > 0
                && self.section.lines[idx - 1]
                    .trim_start()
                    .to_ascii_lowercase()
                    .starts_with("; draw")
            {
                idx - 1
            } else {
                idx
            };
            return vec![(insert_idx, indent)];
        }

        let min_idx = skip_idx.map(|s| s + 1).unwrap_or(0);
        let mut insert_idx = self.section.lines.len();
        while insert_idx > min_idx {
            let trimmed = self.section.lines[insert_idx - 1].trim();
            if trimmed.is_empty() {
                insert_idx -= 1;
                continue;
            }
            let (k, v, _) = parse_line_ref(&self.section.lines[insert_idx - 1]);
            let is_restore = matches!((k, v), (Some(key), Some(val))
                if (key.eq_ignore_ascii_case("run") || Self::is_post_run_key(key))
                    && val.trim().eq_ignore_ascii_case("RestoreInitialTextures"));
            if is_restore {
                insert_idx -= 1;
                continue;
            }
            break;
        }
        let indent = self
            .section
            .lines
            .iter()
            .rev()
            .find_map(|l| parse_line_ref(l).0.map(|_| Self::line_indent(l)))
            .unwrap_or_default();
        vec![(insert_idx, indent)]
    }

    /// Returns all line indices of `run = <trigger_cmd>` strictly after `handling = skip`
    /// (when present) if this component invokes Trigger at least twice (multi-pass switching).
    pub fn multi_trigger_indices(&self) -> Vec<usize> {
        let skip_idx = self.find_handling_skip_index();
        let trigger_cmd = self.trigger_commandlist();
        let indices: Vec<usize> = self
            .section
            .lines
            .iter()
            .enumerate()
            .filter_map(|(idx, line)| {
                if skip_idx.is_some_and(|s| idx <= s) {
                    return None;
                }
                let (k, v, _) = parse_line_ref(line);
                matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(&trigger_cmd))
                .then_some(idx)
            })
            .collect();
        if indices.len() >= 2 { indices } else { Vec::new() }
    }

    pub(crate) fn is_texture_restore_line(line: &str) -> bool {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            return false;
        };
        let key_low = k.trim().to_ascii_lowercase();
        let val_low = v.trim().to_ascii_lowercase();
        if key_low == "run" || Self::is_post_run_key(&key_low) {
            return val_low == "restoreinitialtextures"
                || val_low == "commandlistrestoretexture"
                || (val_low.contains("restore") && val_low.contains("texture"));
        }
        if Self::is_direct_ps_slot_key(&key_low) {
            return val_low.contains("resourcebackup") || val_low.contains("resourceinitial");
        }
        false
    }

    fn is_texture_backup_run(line: &str) -> bool {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            return false;
        };
        if !k.trim().eq_ignore_ascii_case("run") {
            return false;
        }
        let val_low = v.trim().to_ascii_lowercase();
        val_low == "commandlistbackuptexture" || (val_low.contains("backup") && val_low.contains("texture"))
    }

    fn next_active_line_idx(&self, after_idx: usize) -> Option<usize> {
        ((after_idx + 1)..self.section.lines.len()).find(|&i| {
            let trimmed = self.section.lines[i].trim();
            !trimmed.is_empty() && !trimmed.starts_with(';')
        })
    }

    fn prev_active_line_idx(&self, before_idx: usize) -> Option<usize> {
        (0..before_idx).rev().find(|&i| {
            let trimmed = self.section.lines[i].trim();
            !trimmed.is_empty() && !trimmed.starts_with(';')
        })
    }

    /// Wires `run = <helper_name>` immediately after each `CommandListTriggerResourceOverrides`
    /// call in a multi-trigger component. If two consecutive triggers have no texture restore
    /// between them, inserts `run = RestoreInitialTextures` before the subsequent trigger
    /// (or its immediately preceding `CommandListBackupTexture`) so dHash filters observe
    /// unmutated original game textures on every sub-pass.
    pub fn wire_multi_trigger_helper(&mut self, helper_name: &str) -> bool {
        let trigger_indices = self.multi_trigger_indices();
        if trigger_indices.len() < 2 {
            return false;
        }
        let mut modified = false;
        for pos in (0..trigger_indices.len()).rev() {
            let trig_idx = trigger_indices[pos];
            let trig_indent = Self::line_indent(&self.section.lines[trig_idx]);

            // 1. Ensure `run = <helper_name>` right after `trig_idx`.
            let already_wired = self.next_active_line_idx(trig_idx).is_some_and(|next_idx| {
                let (k, v, _) = parse_line_ref(&self.section.lines[next_idx]);
                matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(helper_name))
            });
            if !already_wired {
                self.section
                    .lines
                    .insert(trig_idx + 1, format!("{}run = {}", trig_indent, helper_name));
                modified = true;
            }

            // 2. For subsequent sub-passes, ensure original ps-t* were restored since the previous trigger.
            if pos > 0 {
                let prev_trig = trigger_indices[pos - 1];
                let has_restore_between = self.section.lines[(prev_trig + 1)..trig_idx]
                    .iter()
                    .any(|line| Self::is_texture_restore_line(line));
                if !has_restore_between {
                    let insert_before = self
                        .prev_active_line_idx(trig_idx)
                        .filter(|&prev_idx| {
                            prev_idx > prev_trig && Self::is_texture_backup_run(&self.section.lines[prev_idx])
                        })
                        .unwrap_or(trig_idx);
                    let already_restored = self.prev_active_line_idx(insert_before).is_some_and(|p| {
                        let (k, v, _) = parse_line_ref(&self.section.lines[p]);
                        matches!((k, v), (Some(key), Some(val))
                            if key.eq_ignore_ascii_case("run")
                                && val.trim().eq_ignore_ascii_case("RestoreInitialTextures"))
                    });
                    if !already_restored {
                        let insert_indent = Self::line_indent(&self.section.lines[insert_before]);
                        self.section
                            .lines
                            .insert(insert_before, format!("{}run = RestoreInitialTextures", insert_indent));
                        modified = true;
                    }
                }
            }
        }
        modified
    }

    /// Returns normalized positive `if`/`elif` conditions currently active on the control-flow
    /// stack dominating `line_idx`.
    pub fn enclosing_if_conditions_at(&self, line_idx: usize) -> HashSet<String> {
        let mut stack: Vec<Option<String>> = Vec::new();
        let limit = line_idx.min(self.section.lines.len());
        for line in &self.section.lines[..limit] {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            let mut words = trimmed.split_whitespace();
            let first = words.next().unwrap_or("").to_ascii_lowercase();
            let second = words.next().map(str::to_ascii_lowercase);
            match first.as_str() {
                "if" => {
                    let norm = ControlFlowBlock::normalize_condition_for_guard_match(trimmed[2..].trim());
                    stack.push((!norm.is_empty()).then_some(norm));
                }
                "elif" => {
                    let norm = ControlFlowBlock::normalize_condition_for_guard_match(trimmed[4..].trim());
                    if let Some(top) = stack.last_mut() {
                        *top = (!norm.is_empty()).then_some(norm);
                    }
                }
                "else" if second.as_deref() == Some("if") => {
                    let after_else = trimmed[4..].trim_start();
                    let norm = ControlFlowBlock::normalize_condition_for_guard_match(after_else[2..].trim());
                    if let Some(top) = stack.last_mut() {
                        *top = (!norm.is_empty()).then_some(norm);
                    }
                }
                "else" => {
                    if let Some(top) = stack.last_mut() {
                        *top = None;
                    }
                }
                "endif" => {
                    stack.pop();
                }
                _ => {}
            }
        }
        stack.into_iter().flatten().collect()
    }

    /// Injects converted `ps-t[Filter*] = ref ...` control flow blocks in order at every
    /// applicable trigger/setup anchor, stripping outer `if` guards already guaranteed true
    /// at each anchor and skipping blocks already present in the section.
    pub fn inject_dhash_blocks(&mut self, blocks: &[ControlFlowBlock]) -> bool {
        if blocks.is_empty() {
            return false;
        }
        let anchors = self.find_dhash_injection_anchors();
        let mut planned_injections: Vec<(usize, Vec<String>)> = Vec::new();
        for (insert_idx, base_indent) in anchors {
            let enclosing = self.enclosing_if_conditions_at(insert_idx);
            let mut queued_for_anchor: HashSet<Vec<String>> = HashSet::new();
            let mut rendered = Vec::new();
            for block in blocks {
                let mut effective = block.clone();
                effective.strip_redundant_outer_guards(&enclosing);
                let normalized = effective.normalized_trimmed_lines();
                if normalized.is_empty()
                    || !queued_for_anchor.insert(normalized)
                    || self.contains_normalized_block(&effective)
                {
                    continue;
                }
                rendered.extend(effective.to_lines_with_base_indent(&base_indent));
            }
            if !rendered.is_empty() {
                planned_injections.push((insert_idx, rendered));
            }
        }
        let mut injected = false;
        for (insert_idx, rendered) in planned_injections.into_iter().rev() {
            self.section.lines.splice(insert_idx..insert_idx, rendered);
            injected = true;
        }
        injected
    }

    fn is_direct_ps_slot_key(key: &str) -> bool {
        let low = key.trim().to_ascii_lowercase();
        low.strip_prefix("ps-t")
            .is_some_and(|rest| rest.parse::<u32>().is_ok_and(|n| n <= 15))
    }

    fn is_trigger_or_override_run(val_trim: &str, prefix: Option<&str>) -> bool {
        let vlow = val_trim.to_ascii_lowercase();
        if let Some(p) = prefix {
            let trig = IniCstSection::trigger_commandlist_name(Some(p)).to_ascii_lowercase();
            let ovr = IniCstSection::override_shared_commandlist_name(Some(p)).to_ascii_lowercase();
            vlow == trig || vlow == ovr
        } else {
            vlow == "commandlisttriggerresourceoverrides" || vlow == "commandlistoverridesharedresources"
        }
    }

    fn is_override_action_line_for(line: &str, prefix: Option<&str>) -> bool {
        let (k, v, _) = parse_line_ref(line);
        k.is_some_and(|key| {
            let low = key.to_ascii_lowercase();
            (low.starts_with("ps-t[") && low.ends_with(']'))
                || Self::is_direct_ps_slot_key(&low)
                || low.starts_with("resource\\rabbitfx\\")
                || (low == "run"
                    && v.is_some_and(|val| {
                        let vlow = val.trim().to_ascii_lowercase();
                        vlow == "commandlist\\rabbitfx\\settextures"
                            || vlow == "commandlist\\rabbitfx\\run"
                            || Self::is_trigger_or_override_run(&vlow, prefix)
                    }))
        })
    }

    /// Returns index of earliest statement that mutates textures or triggers texture overrides.
    pub fn first_override_action_index(&self) -> Option<usize> {
        let pref = self.component_prefix.as_deref();
        self.section
            .lines
            .iter()
            .position(|line| Self::is_override_action_line_for(line, pref))
    }

    fn first_blocking_override_action_index(&self) -> Option<usize> {
        let pref = self.component_prefix.as_deref();
        if let Some(skip_idx) = self.find_handling_skip_index() {
            let has_pre_skip_blocking = self.section.lines[..skip_idx].iter().any(|line| {
                !Self::is_direct_ps_slot_null_unbind(line)
                    && !Self::is_rabbitfx_line(line)
                    && Self::is_override_action_line_for(line, pref)
            });
            if !has_pre_skip_blocking {
                return self
                    .section
                    .lines
                    .iter()
                    .enumerate()
                    .skip(skip_idx + 1)
                    .find(|(_, line)| Self::is_override_action_line_for(line, pref))
                    .map(|(idx, _)| idx);
            }
        }
        self.first_override_action_index()
    }

    fn is_direct_ps_slot_null_unbind(line: &str) -> bool {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            return false;
        };
        if !Self::is_direct_ps_slot_key(k) {
            return false;
        }
        let vlow = v.trim().to_ascii_lowercase();
        vlow == "null" || vlow == "none"
    }

    fn is_section_metadata_key(key: &str) -> bool {
        key.eq_ignore_ascii_case("hash")
            || key.eq_ignore_ascii_case("match_first_index")
            || key.eq_ignore_ascii_case("match_index_count")
            || key.eq_ignore_ascii_case("match_priority")
            || key.eq_ignore_ascii_case("match_vertex_count")
            || key.eq_ignore_ascii_case("match_type")
            || key.eq_ignore_ascii_case("allow_duplicate_hash")
    }

    fn is_rabbitfx_line(line: &str) -> bool {
        let (Some(k), v, _) = parse_line_ref(line) else {
            return false;
        };
        let low = k.trim().to_ascii_lowercase();
        low.starts_with("resource\\rabbitfx\\")
            || (low == "run"
                && v.is_some_and(|val| val.trim().to_ascii_lowercase().starts_with("commandlist\\rabbitfx\\")))
    }

    pub(crate) fn find_handling_skip_index(&self) -> Option<usize> {
        self.section.lines.iter().position(|line| {
            let (k, v, _) = parse_line_ref(line);
            k.is_some_and(|key| key.eq_ignore_ascii_case("handling"))
                && v.is_some_and(|val| val.trim().eq_ignore_ascii_case("skip"))
        })
    }

    fn find_unconditional_snapshot_anchor(&self) -> (usize, String) {
        // Prefer inserting right after `handling = skip` when no active `ps-t0..15` override
        // precedes it (ignoring pre-guard `ps-tN = null` and RabbitFX lines that only touch
        // RabbitFX private slots `ps-t50..65`), keeping `SnapshotInitialTextures` strictly
        // paired with `CommandListCleanupSharedResources`.
        if let Some(skip_idx) = self.find_handling_skip_index() {
            let pref = self.component_prefix.as_deref();
            let has_pre_skip_override = self.section.lines[..skip_idx].iter().any(|line| {
                if Self::is_direct_ps_slot_null_unbind(line) || Self::is_rabbitfx_line(line) {
                    return false;
                }
                let (k, v, _) = parse_line_ref(line);
                k.is_some_and(|key| {
                    let low = key.to_ascii_lowercase();
                    (low.starts_with("ps-t[") && low.ends_with(']'))
                        || Self::is_direct_ps_slot_key(&low)
                        || (low == "run" && v.is_some_and(|val| Self::is_trigger_or_override_run(val.trim(), pref)))
                })
            });
            if !has_pre_skip_override {
                return (skip_idx + 1, Self::line_indent(&self.section.lines[skip_idx]));
            }
        }

        let limit = self.first_override_action_index().unwrap_or(self.section.lines.len());

        // Find outermost unclosed `if` header before `limit` so snapshots never land inside a branch.
        let scope = ScopeTree::parse(&self.section.lines);
        let open_ifs = scope.open_ifs_before(limit);
        let search_limit = open_ifs.first().copied().unwrap_or(limit);

        // Never place `run = SnapshotInitialTextures` before section match metadata (`hash`, `match_*`).
        let meta_end = (0..search_limit)
            .rev()
            .find(|&i| {
                let (k, _, _) = parse_line_ref(&self.section.lines[i]);
                k.is_some_and(Self::is_section_metadata_key)
            })
            .map(|i| i + 1)
            .unwrap_or(0);

        let first_stmt = (meta_end..search_limit).find(|&i| {
            let trimmed = self.section.lines[i].trim();
            !trimmed.is_empty() && !trimmed.starts_with(';')
        });
        if let Some(idx) = first_stmt {
            return (idx, Self::line_indent(&self.section.lines[idx]));
        }
        if let Some(&outer_if) = open_ifs.first() {
            return (outer_if, Self::line_indent(&self.section.lines[outer_if]));
        }
        let indent = self
            .section
            .lines
            .get(search_limit)
            .map(|l| Self::line_indent(l))
            .unwrap_or_default();
        (search_limit, indent)
    }

    /// Ensures `run = SnapshotInitialTextures` executes strictly before any texture override,
    /// RabbitFX call, or `CommandListTriggerResourceOverrides` within this component.
    pub fn ensure_snapshot_before_overrides(&mut self) -> bool {
        let first_snap = self.section.lines.iter().position(|line| {
            let (k, v, _) = parse_line_ref(line);
            matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case("SnapshotInitialTextures"))
        });
        let first_action = self.first_blocking_override_action_index();
        let already_valid = match (first_snap, first_action) {
            (Some(s), Some(a)) => s < a,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if already_valid {
            return false;
        }

        // Remove misplaced later snapshots before re-inserting at the safe pre-override anchor.
        self.section.lines.retain(|line| {
            let (k, v, _) = parse_line_ref(line);
            !matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case("SnapshotInitialTextures"))
        });
        let snap_pos = self.find_unconditional_snapshot_anchor();
        self.section
            .lines
            .insert(snap_pos.0, format!("{}run = SnapshotInitialTextures", snap_pos.1));
        true
    }

    fn normalize_top_level_post_restore(&mut self) -> bool {
        let scope = ScopeTree::parse(&self.section.lines);
        let mut has_top_level_post = false;
        let mut needs_rewrite = false;

        for (idx, line) in self.section.lines.iter().enumerate() {
            let (k, v, _) = parse_line_ref(line);
            if let (Some(key), Some(val)) = (k, v) {
                if val.trim().eq_ignore_ascii_case("RestoreInitialTextures") {
                    if Self::is_post_run_key(key) && scope.depth_at(idx) == 0 && !has_top_level_post {
                        has_top_level_post = true;
                    } else if key.eq_ignore_ascii_case("run") || Self::is_post_run_key(key) {
                        needs_rewrite = true;
                    }
                }
            }
        }

        if has_top_level_post && !needs_rewrite {
            return false;
        }

        let mut modified = false;
        let mut kept_top_post = false;
        let mut idx = 0usize;
        self.section.lines.retain(|line| {
            let cur_idx = idx;
            idx += 1;
            let (k, v, _) = parse_line_ref(line);
            if let (Some(key), Some(val)) = (k, v) {
                if val.trim().eq_ignore_ascii_case("RestoreInitialTextures")
                    && (key.eq_ignore_ascii_case("run") || Self::is_post_run_key(key))
                {
                    if Self::is_post_run_key(key) && scope.depth_at(cur_idx) == 0 && !kept_top_post {
                        kept_top_post = true;
                        return true;
                    }
                    modified = true;
                    return false;
                }
            }
            true
        });

        if !kept_top_post {
            self.section
                .push_key_value_tight("post run", "RestoreInitialTextures", "");
            modified = true;
        }
        modified
    }

    /// Injects pre-override `SnapshotInitialTextures` and top-level `post run = RestoreInitialTextures`
    /// when shared cleanup command lists are absent.
    pub fn ensure_unmanaged_dhash_lifecycle(&mut self, needs_snapshot: bool, needs_restore: bool) -> bool {
        if !needs_snapshot && !needs_restore {
            return false;
        }
        let mut modified = false;

        if needs_snapshot && self.ensure_snapshot_before_overrides() {
            modified = true;
        }

        if needs_restore && self.normalize_top_level_post_restore() {
            modified = true;
        }

        modified
    }

    fn is_texture_mutation_line(line: &str) -> bool {
        let (k, v, _) = parse_line_ref(line);
        k.is_some_and(|key| {
            let low = key.to_ascii_lowercase();
            (low.starts_with("ps-t[") && low.ends_with(']'))
                || Self::is_direct_ps_slot_key(&low)
                || low.starts_with("resource\\rabbitfx\\")
                || (low == "run"
                    && v.is_some_and(|val| val.trim().to_ascii_lowercase().starts_with("commandlist\\rabbitfx\\")))
        })
    }

    fn assigned_var_name(line: &str) -> Option<String> {
        let (Some(k), Some(_), _) = parse_line_ref(line) else {
            return None;
        };
        let mut s = k.trim();
        loop {
            let low = s.to_ascii_lowercase();
            if let Some(rest) = low.strip_prefix("post").filter(|r| r.starts_with(char::is_whitespace)) {
                let offset = low.len() - rest.len();
                s = s[offset..].trim_start();
                continue;
            }
            if let Some(rest) = low.strip_prefix("local").filter(|r| r.starts_with(char::is_whitespace)) {
                let offset = low.len() - rest.len();
                s = s[offset..].trim_start();
                continue;
            }
            break;
        }
        s.starts_with('$').then(|| s.to_ascii_lowercase())
    }

    /// Returns true when this component calls `run = CommandListTriggerResourceOverrides`
    /// exactly once, strictly before any texture mutation, and at a control-flow depth that
    /// dominates all `ps-t[Filter*]` bindings (and `CommandListCleanupSharedResources` if used).
    pub fn has_single_pre_mutation_trigger(&self, calls_cleanup: bool) -> bool {
        let trigger_name = self.trigger_commandlist();
        let cleanup_name = self.cleanup_commandlist();
        let mut trig_idx: Option<usize> = None;
        let mut trig_count = 0usize;
        for (idx, line) in self.section.lines.iter().enumerate() {
            let (k, v, _) = parse_line_ref(line);
            if matches!((k, v), (Some(key), Some(val))
                if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(&trigger_name))
            {
                trig_idx = Some(idx);
                trig_count += 1;
            }
        }
        let Some(trig_idx) = trig_idx else {
            return false;
        };
        if trig_count != 1 {
            return false;
        }
        let skip_before_trig = self.find_handling_skip_index().filter(|&skip_idx| skip_idx < trig_idx);
        let has_blocking_pre_mutation = self.section.lines[..trig_idx].iter().enumerate().any(|(idx, l)| {
            if !Self::is_texture_mutation_line(l) {
                return false;
            }
            // Pre-guard `ps-tN = null` unbinds and RabbitFX lines (which only touch private
            // `ps-t50..65` slots) placed before `handling = skip` do not mutate `ps-t0..15`
            // and must not pull `SnapshotInitialTextures` outside the guarded draw/cleanup scope.
            if skip_before_trig.is_some_and(|skip_idx| idx < skip_idx)
                && (Self::is_direct_ps_slot_null_unbind(l) || Self::is_rabbitfx_line(l))
            {
                return false;
            }
            true
        });
        if has_blocking_pre_mutation {
            return false;
        }

        let scope = ScopeTree::parse(&self.section.lines);
        for (idx, line) in self.section.lines.iter().enumerate() {
            let (k, v, _) = parse_line_ref(line);
            let is_filter_bind = k.is_some_and(|key| {
                let kl = key.trim().to_ascii_lowercase();
                kl.starts_with("ps-t[") && kl.ends_with(']')
            });
            let is_cleanup_call = calls_cleanup
                && matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(&cleanup_name));

            if (is_filter_bind || is_cleanup_call) && !scope.dominates(trig_idx, idx) {
                return false;
            }
        }
        true
    }

    /// Hoists `run = CommandListTriggerResourceOverrides` right after `SnapshotInitialTextures`
    /// (or `handling = skip` when Snapshot lives inside Trigger) when texture mutations precede it
    /// in the same control-flow block, so `CheckTextureOverride = ps-t*` still observes original game textures.
    pub fn ensure_trigger_before_texture_mutations(&mut self, protected_vars: &HashSet<String>) -> bool {
        let trigger_name = self.trigger_commandlist();
        // Multi-pass components (e.g. per-sub-draw `$texture_id` + BackupTexture/Trigger/RestoreTexture)
        // intentionally invoke Trigger multiple times after per-pass setup; never hoist them.
        if self.count_run_target(&trigger_name) > 1 {
            return false;
        }
        let find_run = |target: &str| -> Option<usize> {
            self.section.lines.iter().position(|line| {
                let (k, v, _) = parse_line_ref(line);
                matches!((k, v), (Some(key), Some(val))
                    if key.eq_ignore_ascii_case("run") && val.trim().eq_ignore_ascii_case(target))
            })
        };
        let anchor_idx = find_run("SnapshotInitialTextures").or_else(|| {
            self.section.lines.iter().position(|line| {
                let (k, v, _) = parse_line_ref(line);
                k.is_some_and(|key| key.eq_ignore_ascii_case("handling"))
                    && v.is_some_and(|val| val.trim().eq_ignore_ascii_case("skip"))
            })
        });
        let Some(anchor_idx) = anchor_idx else {
            return false;
        };
        let Some(trig_idx) = find_run(&trigger_name) else {
            return false;
        };
        if trig_idx <= anchor_idx + 1 {
            return false;
        }

        let scope = ScopeTree::parse(&self.section.lines);
        if !scope.same_block(anchor_idx, trig_idx) {
            return false;
        }

        let between = &self.section.lines[(anchor_idx + 1)..trig_idx];
        let has_mutation = between.iter().any(|l| Self::is_texture_mutation_line(l));
        if !has_mutation {
            return false;
        }
        let writes_protected = between
            .iter()
            .any(|l| Self::assigned_var_name(l).is_some_and(|v| protected_vars.contains(&v)));
        if writes_protected {
            return false;
        }

        let indent = Self::line_indent(&self.section.lines[anchor_idx]);
        self.section.lines.remove(trig_idx);
        self.section
            .lines
            .insert(anchor_idx + 1, format!("{}run = {}", indent, trigger_name));
        true
    }
}

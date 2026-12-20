// src-core/src/fixers/skip_override.rs

use std::collections::{HashMap, HashSet};

use crate::{
    config::CharacterConfig,
    domain::{
        cst::{IniCstDocument, IniCstSection},
        package_workspace::PackageWorkspace,
        pipeline::{PipelineFixer, PipelineStage},
    },
    errors::FixerError,
    fixers::traits::FixerContext,
    infra::ini_syntax::parse_line_ref,
};

/// Injects missing `[TextureOverrideSkip]` (`handling = skip`) blocks configured per character
/// (e.g., Lynae VB0 `34c0d81d` to avoid overlapping base upper-body geometry).
pub struct SkipOverrideFixer;

impl SkipOverrideFixer {
    /// Returns true when any `[TextureOverride*]` section in `ini` matches `hash_low` and sets `handling = skip`.
    pub fn doc_has_skip_override(ini: &IniCstDocument, hash_low: &str) -> bool {
        ini.iter_texture_overrides().any(|sec| {
            sec.get_value_ref("hash")
                .is_some_and(|h| h.trim().eq_ignore_ascii_case(hash_low))
                && section_has_handling_skip(sec)
        })
    }

    /// Injects `[TextureOverrideSkip]` for `hash_low` into `ini` if not already present locally.
    pub fn ensure_skip_override_in_doc(ini: &mut IniCstDocument, hash_low: &str) -> bool {
        if Self::doc_has_skip_override(ini, hash_low) {
            return false;
        }
        inject_skip_override_section(ini, hash_low)
    }

    /// Package-wide pass running after MeshGated matching so multi-INI mods check all live documents
    /// and inject at most one skip override per character hash across the package.
    pub(crate) fn run_package_cross_file(
        workspace: &mut PackageWorkspace,
        configs: &HashMap<String, CharacterConfig>,
    ) -> Result<bool, FixerError> {
        let mut required_hosts: Vec<(String, Vec<usize>)> = Vec::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();

        for (doc_idx, doc) in workspace.docs.iter().enumerate() {
            if doc.read_error.is_some() || doc.matched_characters.is_empty() {
                continue;
            }
            for char_name in &doc.matched_characters {
                let Some(config) = configs.get(char_name) else {
                    continue;
                };
                let Some(skip_hashes) = config.skip_overrides.as_ref().filter(|v| !v.is_empty()) else {
                    continue;
                };
                for raw_hash in skip_hashes {
                    let hash_low = raw_hash.trim().to_ascii_lowercase();
                    if hash_low.is_empty() {
                        continue;
                    }
                    if seen_hashes.insert(hash_low.clone()) {
                        required_hosts.push((hash_low, vec![doc_idx]));
                    } else if let Some((_, docs)) = required_hosts.iter_mut().find(|(h, _)| h == &hash_low) {
                        if !docs.contains(&doc_idx) {
                            docs.push(doc_idx);
                        }
                    }
                }
            }
        }

        if required_hosts.is_empty() {
            return Ok(false);
        }

        let mut any_modified = false;
        for (hash_low, candidate_docs) in required_hosts {
            let exists_in_live_docs = workspace
                .docs
                .iter()
                .any(|d| d.read_error.is_none() && Self::doc_has_skip_override(&d.ini, &hash_low));
            if exists_in_live_docs || workspace.graph.has_package_skip_override(&hash_low) {
                continue;
            }

            let Some(host_idx) = select_best_host_doc(&workspace.docs, &candidate_docs) else {
                continue;
            };
            if inject_skip_override_section(&mut workspace.docs[host_idx].ini, &hash_low) {
                workspace.docs[host_idx].mark_ini_modified();
                workspace.docs[host_idx].record_applied_fixer("SkipOverrideFixer");
                log::info!(
                    "  + [{}] added [TextureOverrideSkip] (hash = {})",
                    workspace.docs[host_idx]
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("mod.ini"),
                    hash_low
                );
                any_modified = true;
            }
        }

        Ok(any_modified)
    }
}

impl PipelineFixer for SkipOverrideFixer {
    fn name(&self) -> &'static str {
        "SkipOverrideFixer"
    }

    fn stage(&self) -> PipelineStage {
        PipelineStage::MeshGated
    }

    fn run(&self, ctx: &mut FixerContext<'_>) -> Result<bool, FixerError> {
        let Some(skip_hashes) = ctx.config.skip_overrides.as_ref().filter(|v| !v.is_empty()) else {
            return Ok(false);
        };

        let mut modified = false;
        for raw_hash in skip_hashes {
            let hash_low = raw_hash.trim().to_ascii_lowercase();
            if hash_low.is_empty() {
                continue;
            }
            if Self::doc_has_skip_override(&ctx.mod_ctx.ini, &hash_low) {
                continue;
            }
            if ctx
                .symbol_graph()
                .is_some_and(|g| g.has_package_skip_override(&hash_low))
            {
                continue;
            }
            if inject_skip_override_section(&mut ctx.mod_ctx.ini, &hash_low) {
                log::info!(
                    "  + [{}] added [TextureOverrideSkip] (hash = {})",
                    ctx.mod_ctx
                        .file_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("mod.ini"),
                    hash_low
                );
                modified = true;
            }
        }

        Ok(modified)
    }
}

fn section_has_handling_skip(sec: &IniCstSection) -> bool {
    sec.lines.iter().any(|line| {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            return false;
        };
        k.trim().eq_ignore_ascii_case("handling") && v.trim().eq_ignore_ascii_case("skip")
    })
}

fn select_best_host_doc(
    docs: &[crate::domain::package_workspace::PackageDocument],
    candidate_docs: &[usize],
) -> Option<usize> {
    candidate_docs.iter().copied().max_by_key(|&idx| {
        let ini = &docs[idx].ini;
        let has_comp = ini.sections.iter().any(|s| s.is_component_section());
        let has_draw = ini.sections.iter().any(|s| {
            s.is_component_section()
                && s.lines.iter().any(|l| {
                    parse_line_ref(l)
                        .0
                        .is_some_and(|k| k.trim().eq_ignore_ascii_case("drawindexed"))
                })
        });
        (has_draw as u8, has_comp as u8, std::cmp::Reverse(idx))
    })
}

fn pick_skip_section_name(ini: &IniCstDocument, hash_low: &str) -> String {
    if !ini.has_section("TextureOverrideSkip") {
        return "TextureOverrideSkip".to_string();
    }
    let hashed = format!("TextureOverrideSkip_{}", hash_low);
    if !ini.has_section(&hashed) {
        return hashed;
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{}_{}", hashed, suffix);
        if !ini.has_section(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

fn find_skip_insert_index(ini: &IniCstDocument) -> usize {
    if let Some(last_comp) = ini.sections.iter().rposition(|s| s.is_component_section()) {
        return last_comp + 1;
    }
    if let Some(last_ovr) = ini
        .sections
        .iter()
        .rposition(|s| s.is_texture_override() && !s.name.to_ascii_lowercase().contains("shapekey"))
    {
        return last_ovr + 1;
    }
    ini.sections.len()
}

/// Detaches trailing EOF comment lines (e.g. WWMI `; Autogenerated ---` footer) from the current last section
/// so inserting a section at the end keeps the file footer intact at EOF.
fn take_trailing_eof_comment_block(lines: &mut Vec<String>) -> Vec<String> {
    let mut end = lines.len();
    while end > 0 && lines[end - 1].trim().is_empty() {
        end -= 1;
    }
    let mut comment_start = end;
    while comment_start > 0 {
        let t = lines[comment_start - 1].trim();
        if t.starts_with(';') || t.is_empty() {
            comment_start -= 1;
        } else {
            break;
        }
    }
    while comment_start < end && lines[comment_start].trim().is_empty() {
        comment_start += 1;
    }
    if comment_start >= end {
        return Vec::new();
    }
    let drained: Vec<String> = lines.drain(comment_start..).collect();
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    drained
        .into_iter()
        .rev()
        .skip_while(|l| l.trim().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

fn inject_skip_override_section(ini: &mut IniCstDocument, hash_low: &str) -> bool {
    let sec_name = pick_skip_section_name(ini, hash_low);
    let mut new_sec = IniCstSection::new(&sec_name);
    new_sec.lines = vec![format!("hash = {}", hash_low), "handling = skip".to_string()];

    let insert_idx = find_skip_insert_index(ini);
    if insert_idx >= ini.sections.len() {
        if let Some(last) = ini.sections.last_mut() {
            let eof_comments = take_trailing_eof_comment_block(&mut last.lines);
            if !eof_comments.is_empty() {
                new_sec.lines.push(String::new());
                new_sec.lines.extend(eof_comments);
            }
        }
        ini.sections.push(new_sec);
    } else {
        ini.sections.insert(insert_idx, new_sec);
    }
    true
}

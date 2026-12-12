// src-core/src/fixers/slot_fix/cross_file.rs
//
// Cross-file 3DMigoto namespace resolution for slot_fix.
// Allows `[TextureOverride*]` roots in one .ini file (e.g. `mod.ini`) to trace
// `run = CommandList\<Namespace>\<Section>` calls into sibling .ini files
// (e.g. `Main.ini` declaring `namespace = <Namespace>`).

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use rayon::prelude::*;

use crate::{
    config::{CharacterConfig, CompiledSlotRule},
    domain::cst::IniCstDocument,
    infra::ini_syntax::parse_line_ref,
};

use super::{
    anchor::{compute_stmt_sig, parse_wmf_anchor_line},
    scope::collect_run_targets,
    statement::parse_slot_statement,
};

const NAMESPACE_PREFIXES: [&str; 5] = [
    "commandlist",
    "customshader",
    "textureoverride",
    "shaderoverride",
    "shaderregex",
];

#[derive(Debug, Clone)]
pub struct IndexedSlotStmt {
    pub slot: String,
    pub is_null_clear: bool,
    pub anchor_rule_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IndexedSection {
    pub name: String,
    pub name_lower: String,
    pub is_texture_override: bool,
    pub hash: Option<String>,
    pub match_first_index: Option<String>,
    pub co_mutated: bool,
    pub run_targets: Vec<String>,
    pub slot_stmts: Vec<IndexedSlotStmt>,
}

#[derive(Debug, Clone)]
pub struct IndexedFile {
    pub path: PathBuf,
    pub parent_dir: PathBuf,
    pub namespace: Option<String>,
    pub sections: Vec<IndexedSection>,
    pub sec_by_lower: HashMap<String, usize>,
}

#[derive(Debug, Default)]
pub struct CrossFileIndex {
    pub files: Vec<IndexedFile>,
    pub file_by_path: HashMap<PathBuf, usize>,
    pub files_by_namespace: HashMap<String, Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct RemoteRootScope {
    pub root_file: PathBuf,
    pub root_name: String,
    pub entry_sections_in_target: Vec<String>,
    pub remote_unmarked_stmts: Vec<(String, bool)>,
    pub remote_co_mutated: bool,
}

#[derive(Debug, Default, Clone)]
pub struct LocalRootRemoteInfo {
    pub remote_unmarked_stmts: Vec<(String, bool)>,
    pub remote_redirect_map: HashMap<String, String>,
}

#[derive(Debug, Default)]
pub struct CrossFileDocPlan {
    pub remote_roots: Vec<RemoteRootScope>,
    pub local_root_info: HashMap<String, LocalRootRemoteInfo>,
    pub foreign_polluted_sections_in_target: HashSet<String>,
    pub cross_file_shared_sections_to_clone: HashSet<String>,
}

pub fn norm_path_key(path: &Path) -> PathBuf {
    crate::infra::path::canonical_match_key(path)
}

fn is_target_ini_file(path: &Path) -> bool {
    let exclude = ["desktop", "ntuser", "disabled_backup", "disabled"];
    let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name_str.to_ascii_lowercase();
    let is_ini = path
        .extension()
        .and_then(|e| e.to_str())
        .map_or(false, |ext| ext.eq_ignore_ascii_case("ini"));
    is_ini && !exclude.iter().any(|kw| name.contains(kw))
}

fn extract_namespace(doc: &IniCstDocument) -> Option<String> {
    for line in &doc.pre_lines {
        let (k, v, _) = parse_line_ref(line);
        if let (Some(k), Some(v)) = (k, v) {
            if k.eq_ignore_ascii_case("namespace") {
                let ns = v.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
                if !ns.is_empty() {
                    return Some(ns);
                }
            }
        }
    }
    None
}

fn index_document(path: &Path, doc: &IniCstDocument, co_mutated_sections: &HashSet<String>) -> IndexedFile {
    let norm_path = norm_path_key(path);
    let parent_dir = norm_path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
    let namespace = extract_namespace(doc);
    let co_mutated_lower: HashSet<String> = co_mutated_sections.iter().map(|s| s.to_ascii_lowercase()).collect();

    let mut sections = Vec::with_capacity(doc.sections.len());
    let mut sec_by_lower = HashMap::with_capacity(doc.sections.len());

    for (idx, sec) in doc.sections.iter().enumerate() {
        let name_lower = sec.name.to_ascii_lowercase();
        let is_texture_override = name_lower.starts_with("textureoverride");
        let hash = sec.get_value_ref("hash").map(|h| h.trim().to_ascii_lowercase());
        let match_first_index = sec.get_value_ref("match_first_index").map(|m| m.trim().to_string());
        let co_mutated = co_mutated_lower.contains(&name_lower);
        let run_targets = collect_run_targets(sec);

        let mut slot_stmts = Vec::new();
        for (line_idx, raw_line) in sec.lines.iter().enumerate() {
            let Some(stmt) = parse_slot_statement(raw_line) else {
                continue;
            };
            let anchor_rule_id = line_idx.checked_sub(1).and_then(|prev_idx| {
                let anchor = sec.lines.get(prev_idx).and_then(|l| parse_wmf_anchor_line(l))?;
                if anchor.sig == compute_stmt_sig(raw_line) {
                    Some(anchor.rule_id)
                } else {
                    None
                }
            });
            slot_stmts.push(IndexedSlotStmt {
                slot: stmt.slot,
                is_null_clear: stmt.is_null_clear,
                anchor_rule_id,
            });
        }

        sec_by_lower.insert(name_lower.clone(), idx);
        sections.push(IndexedSection {
            name: sec.name.clone(),
            name_lower,
            is_texture_override,
            hash,
            match_first_index,
            co_mutated,
            run_targets,
            slot_stmts,
        });
    }

    IndexedFile {
        path: norm_path,
        parent_dir,
        namespace,
        sections,
        sec_by_lower,
    }
}

fn index_file(path: &Path) -> Option<IndexedFile> {
    let content = std::fs::read_to_string(path).ok()?;
    let doc = IniCstDocument::parse(&content);
    Some(index_document(path, &doc, &HashSet::new()))
}

fn is_same_mod_package(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn common_component_depth(a: &Path, b: &Path) -> usize {
    a.components()
        .zip(b.components())
        .take_while(|(ca, cb)| ca == cb)
        .count()
}

impl CrossFileIndex {
    pub fn from_paths(paths: &[PathBuf]) -> Self {
        let indexed: Vec<IndexedFile> = paths.par_iter().filter_map(|p| index_file(p)).collect();
        Self::from_indexed_files(indexed)
    }

    /// Builds a [`CrossFileIndex`] directly from in-memory CST documents and their co-mutated sections.
    pub fn from_doc_refs(docs: &[(PathBuf, &IniCstDocument, &HashSet<String>)]) -> Self {
        let indexed: Vec<IndexedFile> = docs
            .iter()
            .map(|(path, doc, co_mutated)| index_document(path, doc, co_mutated))
            .collect();
        Self::from_indexed_files(indexed)
    }

    fn from_indexed_files(indexed: Vec<IndexedFile>) -> Self {
        let mut file_by_path = HashMap::with_capacity(indexed.len());
        let mut files_by_namespace: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, file) in indexed.iter().enumerate() {
            file_by_path.insert(file.path.clone(), idx);
            if let Some(ns) = &file.namespace {
                files_by_namespace.entry(ns.clone()).or_default().push(idx);
            }
        }

        Self {
            files: indexed,
            file_by_path,
            files_by_namespace,
        }
    }

    /// Discovers sibling `.ini` files in `ini_path`'s directory when no batch index was provided.
    pub fn discover_around(ini_path: &Path) -> Option<Arc<Self>> {
        let parent = ini_path.parent()?;
        if parent.as_os_str().is_empty() || !parent.is_dir() {
            return None;
        }
        let entries = std::fs::read_dir(parent).ok()?;
        let mut paths = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() && is_target_ini_file(&p) {
                paths.push(p);
            }
        }
        if paths.len() < 2 {
            return None;
        }
        Some(Arc::new(Self::from_paths(&paths)))
    }

    pub fn resolve_run(&self, caller_file_idx: usize, raw_target: &str) -> Option<(usize, usize)> {
        let caller = self.files.get(caller_file_idx)?;
        let norm = raw_target
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }

        if !norm.contains('\\') {
            if let Some(&sec_idx) = caller.sec_by_lower.get(&norm) {
                return Some((caller_file_idx, sec_idx));
            }
            // Global-namespace sibling `.ini` files in the same directory share unscoped names.
            if caller.namespace.is_none() {
                for (idx, file) in self.files.iter().enumerate() {
                    if idx != caller_file_idx && file.namespace.is_none() && file.parent_dir == caller.parent_dir {
                        if let Some(&sec_idx) = file.sec_by_lower.get(&norm) {
                            return Some((idx, sec_idx));
                        }
                    }
                }
            }
            return None;
        }

        for prefix in NAMESPACE_PREFIXES {
            let prefix_slash = format!("{prefix}\\");
            let Some(after_prefix) = norm.strip_prefix(&prefix_slash) else {
                continue;
            };

            let mut best: Option<(bool, usize, usize, usize)> = None;
            for (ns, file_indices) in &self.files_by_namespace {
                let Some(rest) = after_prefix.strip_prefix(ns).and_then(|s| s.strip_prefix('\\')) else {
                    continue;
                };
                let target_sec = format!("{prefix}{rest}");
                for &cand_idx in file_indices {
                    let cand = &self.files[cand_idx];
                    if !is_same_mod_package(&caller.parent_dir, &cand.parent_dir) {
                        continue;
                    }
                    let Some(&sec_idx) = cand.sec_by_lower.get(&target_sec) else {
                        continue;
                    };
                    let same_dir = caller.parent_dir == cand.parent_dir;
                    let depth = common_component_depth(&caller.parent_dir, &cand.parent_dir);
                    let score = (same_dir, depth);
                    if best
                        .map(|(b_same, b_depth, _, _)| score > (b_same, b_depth))
                        .unwrap_or(true)
                    {
                        best = Some((same_dir, depth, cand_idx, sec_idx));
                    }
                }
            }
            if let Some((_, _, f_idx, s_idx)) = best {
                return Some((f_idx, s_idx));
            }
        }
        None
    }

    pub fn compute_cross_file_scope(&self, root_file_idx: usize, root_sec_idx: usize) -> Vec<(usize, usize)> {
        let mut visited: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut queue: Vec<(usize, usize)> = vec![(root_file_idx, root_sec_idx)];
        visited.insert((root_file_idx, root_sec_idx));

        while let Some((f_idx, s_idx)) = queue.pop() {
            let Some(sec) = self.files.get(f_idx).and_then(|f| f.sections.get(s_idx)) else {
                continue;
            };
            for target in &sec.run_targets {
                if let Some(next) = self.resolve_run(f_idx, target) {
                    if visited.insert(next) {
                        queue.push(next);
                    }
                }
            }
        }
        visited.into_iter().collect()
    }

    pub fn roots_for_rule(&self, rule: &CompiledSlotRule) -> Vec<(usize, usize)> {
        let hashes = rule.hash_set();
        let mfi: HashSet<String> = rule.match_first_index.iter().map(|s| s.trim().to_string()).collect();

        let mut out = Vec::new();
        for (f_idx, file) in self.files.iter().enumerate() {
            for (s_idx, sec) in file.sections.iter().enumerate() {
                if !sec.is_texture_override {
                    continue;
                }
                let hash_hit = sec.hash.as_ref().map(|h| hashes.contains(h)).unwrap_or(false);
                let mfi_hit =
                    !mfi.is_empty() && sec.match_first_index.as_ref().map(|v| mfi.contains(v)).unwrap_or(false);
                if hash_hit || mfi_hit {
                    out.push((f_idx, s_idx));
                }
            }
        }
        out
    }

    pub fn all_hash_roots(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for (f_idx, file) in self.files.iter().enumerate() {
            for (s_idx, sec) in file.sections.iter().enumerate() {
                if sec.is_texture_override && sec.hash.is_some() {
                    out.push((f_idx, s_idx));
                }
            }
        }
        out
    }

    /// True when any component root for `rule` reaches `target_path` from another file.
    pub fn rule_reaches_file(&self, rule: &CompiledSlotRule, target_path: &Path) -> bool {
        let key = norm_path_key(target_path);
        let Some(&target_idx) = self.file_by_path.get(&key) else {
            return false;
        };
        for (rf, rs) in self.roots_for_rule(rule) {
            if rf == target_idx {
                return true;
            }
            if !is_same_mod_package(&self.files[rf].parent_dir, &self.files[target_idx].parent_dir) {
                continue;
            }
            let scope = self.compute_cross_file_scope(rf, rs);
            if scope.iter().any(|&(f_idx, _)| f_idx == target_idx) {
                return true;
            }
        }
        false
    }

    fn collect_unmarked_in_other_files(
        &self,
        scope: &[(usize, usize)],
        target_file_idx: usize,
        rule: &CompiledSlotRule,
    ) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for &(f_idx, s_idx) in scope {
            if f_idx == target_file_idx {
                continue;
            }
            let Some(sec) = self.files.get(f_idx).and_then(|f| f.sections.get(s_idx)) else {
                continue;
            };
            for stmt in &sec.slot_stmts {
                if !rule.is_affected(&stmt.slot) {
                    continue;
                }
                let is_marked_for_rule = stmt
                    .anchor_rule_id
                    .as_ref()
                    .map(|rid| rid == &rule.rule_id)
                    .unwrap_or(false);
                if !is_marked_for_rule {
                    out.push((stmt.slot.clone(), stmt.is_null_clear));
                }
            }
        }
        out
    }

    pub fn plan_for_document(
        &self,
        target_path: &Path,
        rule: &CompiledSlotRule,
        config: &CharacterConfig,
    ) -> CrossFileDocPlan {
        let key = norm_path_key(target_path);
        let Some(&target_idx) = self.file_by_path.get(&key) else {
            return CrossFileDocPlan::default();
        };

        let old_hashes: HashSet<String> = config
            .main_hashes
            .iter()
            .flat_map(|rep| rep.old.iter())
            .map(|h| h.to_ascii_lowercase())
            .collect();

        let rule_roots = self.roots_for_rule(rule);
        let rule_root_set: HashSet<(usize, usize)> = rule_roots.iter().copied().collect();

        // Collect all nodes in target_idx polluted by foreign hash roots in the same mod package.
        let target_parent = &self.files[target_idx].parent_dir;
        let mut foreign_polluted: HashSet<usize> = HashSet::new();
        for (rf, rs) in self.all_hash_roots() {
            if rule_root_set.contains(&(rf, rs)) {
                continue;
            }
            if !is_same_mod_package(&self.files[rf].parent_dir, target_parent) {
                continue;
            }
            for (f_idx, s_idx) in self.compute_cross_file_scope(rf, rs) {
                if f_idx == target_idx {
                    foreign_polluted.insert(s_idx);
                }
            }
        }

        // Also compute all nodes in other files polluted by foreign hash roots (for cross-file clone redirects).
        let mut foreign_polluted_global: HashSet<(usize, usize)> = HashSet::new();
        for (rf, rs) in self.all_hash_roots() {
            if rule_root_set.contains(&(rf, rs)) {
                continue;
            }
            if !is_same_mod_package(&self.files[rf].parent_dir, target_parent) {
                continue;
            }
            foreign_polluted_global.extend(self.compute_cross_file_scope(rf, rs));
        }

        let mut plan = CrossFileDocPlan {
            foreign_polluted_sections_in_target: foreign_polluted
                .iter()
                .filter_map(|&s_idx| self.files[target_idx].sections.get(s_idx).map(|s| s.name_lower.clone()))
                .collect(),
            ..Default::default()
        };

        let suffix = format!("_{}", rule.rule_id);

        for &(rf, rs) in &rule_roots {
            if !is_same_mod_package(&self.files[rf].parent_dir, target_parent) {
                continue;
            }
            let scope = self.compute_cross_file_scope(rf, rs);
            let root_sec = &self.files[rf].sections[rs];

            if rf == target_idx {
                let remote_unmarked = self.collect_unmarked_in_other_files(&scope, target_idx, rule);
                let mut remote_redirect_map = HashMap::new();
                // Check cross-file run targets inside target_idx's scope that point to polluted remote sections
                // with shiftable statements.
                for &(f_idx, s_idx) in &scope {
                    if f_idx != target_idx {
                        continue;
                    }
                    let caller_sec = &self.files[f_idx].sections[s_idx];
                    for raw_target in &caller_sec.run_targets {
                        if let Some((dest_f, dest_s)) = self.resolve_run(f_idx, raw_target) {
                            if dest_f != target_idx && foreign_polluted_global.contains(&(dest_f, dest_s)) {
                                let dest_sec = &self.files[dest_f].sections[dest_s];
                                let has_shiftable = dest_sec.slot_stmts.iter().any(|st| rule.is_affected(&st.slot));
                                if has_shiftable {
                                    let norm_t = raw_target.trim().trim_matches('"').to_ascii_lowercase();
                                    let new_t = format!("{}{}", raw_target.trim().trim_matches('"'), suffix);
                                    remote_redirect_map.insert(norm_t, new_t);
                                }
                            }
                        }
                    }
                }
                plan.local_root_info.insert(
                    root_sec.name_lower.clone(),
                    LocalRootRemoteInfo {
                        remote_unmarked_stmts: remote_unmarked,
                        remote_redirect_map,
                    },
                );
            } else {
                // Remote root reaching sections inside target_idx.
                let mut entry_sections = Vec::new();
                for &(f_idx, s_idx) in &scope {
                    if f_idx != target_idx {
                        continue;
                    }
                    let sec = &self.files[target_idx].sections[s_idx];
                    entry_sections.push(sec.name.clone());

                    // Check if any caller in another file calls this section cross-file AND this section
                    // is polluted by a foreign root and has shiftable statements.
                    if foreign_polluted.contains(&s_idx) && sec.slot_stmts.iter().any(|st| rule.is_affected(&st.slot)) {
                        // Only mark as cross-file entry to clone if directly entered from outside target_idx.
                        let entered_cross_file = scope.iter().any(|&(cf, cs)| {
                            cf != target_idx
                                && self.files[cf].sections[cs]
                                    .run_targets
                                    .iter()
                                    .any(|rt| self.resolve_run(cf, rt) == Some((target_idx, s_idx)))
                        });
                        if entered_cross_file {
                            plan.cross_file_shared_sections_to_clone.insert(sec.name_lower.clone());
                        }
                    }
                }

                if entry_sections.is_empty() {
                    continue;
                }

                let remote_unmarked = self.collect_unmarked_in_other_files(&scope, target_idx, rule);
                let remote_co_mutated =
                    root_sec.co_mutated || root_sec.hash.as_ref().map(|h| old_hashes.contains(h)).unwrap_or(false);

                plan.remote_roots.push(RemoteRootScope {
                    root_file: self.files[rf].path.clone(),
                    root_name: root_sec.name.clone(),
                    entry_sections_in_target: entry_sections,
                    remote_unmarked_stmts: remote_unmarked,
                    remote_co_mutated,
                });
            }
        }

        plan
    }
}

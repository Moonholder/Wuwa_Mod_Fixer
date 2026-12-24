// src-core/src/domain/symbol_graph.rs

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    domain::{asset_inventory::normalize_resource_ref, cst::IniCstDocument},
    infra::{fs as fs_utils, ini_syntax::parse_line_ref, path::canonical_match_key},
};

const NAMESPACE_PREFIXES: [&str; 6] = [
    "commandlist",
    "customshader",
    "textureoverride",
    "shaderoverride",
    "shaderregex",
    "resource",
];

/// Returns true for built-in runtime hook command lists that never author user texture bindings.
pub fn is_ignored_helper_commandlist(target: &str) -> bool {
    let norm = target.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    let is_prefixed_lifecycle = norm.starts_with("commandlist_")
        && (norm.ends_with("_triggerresourceoverrides")
            || norm.ends_with("_overridesharedresources")
            || norm.ends_with("_cleanupsharedresources"));
    matches!(
        norm.as_str(),
        "snapshotinitialtextures"
            | "restoreinitialtextures"
            | "commandlisttriggerresourceoverrides"
            | "commandlistoverridesharedresources"
            | "commandlistcleanupsharedresources"
    ) || is_prefixed_lifecycle
        || norm.starts_with("commandlist\\rabbitfx\\")
        || is_external_framework_ref(&norm)
}

/// Returns true for external WWMI / RabbitFX / 3DMigoto framework namespaces, variables,
/// and global runtime bypass resources that live outside individual mod packages.
pub fn is_external_framework_ref(target: &str) -> bool {
    let norm = target.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    let trimmed = norm.trim_start_matches('\\');
    if trimmed.is_empty() || trimmed.starts_with('$') {
        return true;
    }
    if trimmed.starts_with("resourcebypass") || matches!(trimmed, "resourcenull" | "resource_null") {
        return true;
    }
    if matches!(
        trimmed,
        "null" | "none" | "clear" | "rt0" | "rt1" | "rt2" | "rt3" | "bb" | "this" | "ib" | "o0"
    ) || (trimmed.starts_with("vb") && trimmed[2..].bytes().all(|b| b.is_ascii_digit()))
        || (trimmed.starts_with("ps-t") && trimmed[4..].bytes().all(|b| b.is_ascii_digit()))
        || (trimmed.starts_with("vs-t") && trimmed[4..].bytes().all(|b| b.is_ascii_digit()))
        || (trimmed.starts_with("cs-t") && trimmed[4..].bytes().all(|b| b.is_ascii_digit()))
        || (trimmed.starts_with("cs-u") && trimmed[4..].bytes().all(|b| b.is_ascii_digit()))
    {
        return true;
    }

    let segments: Vec<&str> = trimmed.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 2 {
        for seg in &segments[..segments.len() - 1] {
            if seg.starts_with("wwmi")
                || seg.starts_with("rabbitfx")
                || matches!(
                    *seg,
                    "texfx" | "orfix" | "gimi" | "srmi" | "zzmi" | "efmi" | "shaderfixes" | "global" | "shared"
                )
            {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct SymbolNode {
    pub name: String,
    pub name_lower: String,
    pub component_id: Option<u32>,
    pub component_prefix: Option<String>,
    pub is_texture_override: bool,
    pub is_filter: bool,
    pub filter_spec: Option<(String, String)>,
    pub hash: Option<String>,
    pub filename: Option<String>,
    pub has_inline_backing: bool,
    pub has_drawindexed: bool,
    pub has_filter_binding: bool,
    pub used_filters: Vec<String>,
    pub has_legacy_this: bool,
    pub has_handling_skip: bool,
    pub run_targets: Vec<String>,
    pub bindings: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct SymbolFile {
    pub path: PathBuf,
    pub raw_path: PathBuf,
    pub parent_dir: PathBuf,
    pub declaring_dir: PathBuf,
    pub namespace: Option<String>,
    pub referenced_namespaces: HashSet<String>,
    pub has_components: bool,
    pub has_drawindexed: bool,
    pub has_legacy_this: bool,
    pub declared_filters: HashMap<String, (String, String)>,
    pub nodes: Vec<SymbolNode>,
    pub node_by_lower: HashMap<String, usize>,
}

/// Cross-file `[Resource*]` resolution result preserving the declaring INI's directory.
#[derive(Debug, Clone)]
pub struct ResolvedResource {
    pub file_idx: usize,
    pub section_idx: usize,
    pub declaring_dir: PathBuf,
    pub filename: Option<String>,
    pub has_inline_backing: bool,
}

impl ResolvedResource {
    /// Resolves `filename` relative to the declaring INI's directory rather than the caller's directory.
    pub fn resolved_disk_path(&self) -> Option<PathBuf> {
        let fname = self.filename.as_deref()?;
        fs_utils::resolve_relative_path(&self.declaring_dir, fname)
    }
}

/// Ownership summary for a `[CommandList*]` section reachable across the package call graph.
#[derive(Debug, Clone, Default)]
pub struct CommandListOwnership {
    pub component_ids: HashSet<u32>,
    pub owner_file_indices: HashSet<usize>,
    pub polluted_by_non_component: bool,
}

/// Cross-section and cross-file 3DMigoto symbol & call-graph index shared across fixers.
#[derive(Debug, Clone, Default)]
pub struct SymbolGraph {
    pub files: Vec<SymbolFile>,
    pub file_by_key: HashMap<PathBuf, usize>,
    pub files_by_namespace: HashMap<String, Vec<usize>>,
}

fn path_lookup_key(path: &Path) -> PathBuf {
    canonical_match_key(path)
}

fn is_target_ini_file(path: &Path) -> bool {
    let exclude = ["desktop", "ntuser", "disabled_backup", "disabled"];
    let Some(name_str) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name_low = name_str.to_ascii_lowercase();
    let is_ini = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ini"));
    is_ini && !name_low.contains("backup") && !exclude.iter().any(|kw| name_low.contains(kw))
}

fn collect_sibling_ini_paths(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name_low.starts_with("disabled") {
            continue;
        }
        if p.is_dir() {
            collect_sibling_ini_paths(&p, depth + 1, out);
        } else if p.is_file() && is_target_ini_file(&p) {
            out.push(p);
        }
    }
}

fn extract_namespace(doc: &IniCstDocument) -> Option<String> {
    for line in &doc.pre_lines {
        let (Some(k), Some(v), _) = parse_line_ref(line) else {
            continue;
        };
        if k.eq_ignore_ascii_case("namespace") {
            let ns = v.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
            if !ns.is_empty() {
                return Some(ns);
            }
        }
    }
    None
}

fn is_same_mod_package(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a) || a.parent().is_some_and(|p| b.parent() == Some(p))
}

fn common_component_depth(a: &Path, b: &Path) -> usize {
    a.components()
        .zip(b.components())
        .take_while(|(ca, cb)| ca == cb)
        .count()
}

fn index_document(path: PathBuf, doc: &IniCstDocument) -> SymbolFile {
    let norm_key = path_lookup_key(&path);
    let parent_dir = norm_key.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
    let declaring_dir = path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
    let namespace = extract_namespace(doc);

    let mut has_components = false;
    let mut file_has_drawindexed = false;
    let mut file_has_legacy_this = false;
    let mut referenced_namespaces: HashSet<String> = HashSet::new();
    let mut declared_filters: HashMap<String, (String, String)> = HashMap::new();
    let mut nodes = Vec::with_capacity(doc.sections.len());
    let mut node_by_lower = HashMap::with_capacity(doc.sections.len());

    for (idx, sec) in doc.sections.iter().enumerate() {
        let name_lower = sec.name.to_ascii_lowercase();
        let (component_prefix, component_id) =
            match crate::domain::cst::IniCstSection::parse_component_header(&sec.name) {
                Some((pref, cid)) => (pref.map(str::to_string), Some(cid)),
                None => (None, None),
            };
        if component_id.is_some() {
            has_components = true;
        }
        let is_tex_ovr = name_lower.starts_with("textureoverride");
        let is_filter = name_lower.starts_with("filter");
        let filter_spec = if is_filter {
            match (sec.get_value_ref("match_format"), sec.get_value_ref("match_dhash")) {
                (Some(fmt), Some(dh)) => {
                    let pair = (fmt.trim().to_ascii_uppercase(), dh.trim().to_ascii_lowercase());
                    declared_filters.insert(name_lower.clone(), pair.clone());
                    Some(pair)
                }
                _ => None,
            }
        } else {
            None
        };
        let hash = sec.get_value_ref("hash").map(|h| h.trim().to_ascii_lowercase());
        let filename = sec.get_unquoted_value("filename");
        let has_inline_backing = name_lower.starts_with("resource")
            && (sec.get_value_ref("data").is_some()
                || sec.get_value_ref("type").is_some()
                || sec.get_value_ref("format").is_some());

        let mut has_drawindexed = false;
        let mut has_filter_binding = false;
        let mut used_filters = Vec::new();
        let mut has_legacy_this = false;
        let mut has_handling_skip = false;
        let mut run_targets = Vec::new();
        let mut bindings = Vec::new();

        for line in &sec.lines {
            let code = line.split(';').next().unwrap_or("");
            let bytes = code.as_bytes();
            let mut bi = 0usize;
            while bi + 2 < bytes.len() {
                if bytes[bi] == b'$' && bytes[bi + 1] == b'\\' {
                    let start = bi + 2;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'\\')
                    {
                        end += 1;
                    }
                    if let Some((ns_part, _)) = code[start..end].rsplit_once('\\') {
                        let ns_low = ns_part.to_ascii_lowercase();
                        if !ns_low.is_empty() && ns_low != "wwmiv1" && !ns_low.starts_with("rabbitfx") {
                            referenced_namespaces.insert(ns_low);
                        }
                    }
                    bi = end;
                } else {
                    bi += 1;
                }
            }
            let (Some(k), Some(v), _) = parse_line_ref(line) else {
                continue;
            };
            let key_low = k.trim().to_ascii_lowercase();
            let val_trim = v.trim();
            if key_low == "drawindexed" {
                has_drawindexed = true;
                if component_id.is_some() {
                    file_has_drawindexed = true;
                }
                continue;
            }
            if key_low == "run" {
                if !val_trim.is_empty() {
                    run_targets.push(val_trim.to_string());
                }
                continue;
            }
            if key_low == "handling" && val_trim.eq_ignore_ascii_case("skip") {
                has_handling_skip = true;
                continue;
            }
            if key_low == "this" {
                has_legacy_this = true;
                if is_tex_ovr {
                    file_has_legacy_this = true;
                }
            }
            if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                let trimmed_filter = filter_name.trim().to_string();
                if !trimmed_filter.is_empty() {
                    has_filter_binding = true;
                    used_filters.push(trimmed_filter);
                }
                bindings.push((key_low, val_trim.to_string()));
                continue;
            }
            if key_low == "this" || key_low.starts_with("ps-t") || key_low.starts_with("resource") {
                bindings.push((key_low, val_trim.to_string()));
            }
        }

        node_by_lower.insert(name_lower.clone(), idx);
        nodes.push(SymbolNode {
            name: sec.name.clone(),
            name_lower,
            component_id,
            component_prefix,
            is_texture_override: is_tex_ovr,
            is_filter,
            filter_spec,
            hash,
            filename,
            has_inline_backing,
            has_drawindexed,
            has_filter_binding,
            used_filters,
            has_legacy_this,
            has_handling_skip,
            run_targets,
            bindings,
        });
    }

    SymbolFile {
        path: norm_key,
        raw_path: path,
        parent_dir,
        declaring_dir,
        namespace,
        referenced_namespaces,
        has_components,
        has_drawindexed: file_has_drawindexed,
        has_legacy_this: file_has_legacy_this,
        declared_filters,
        nodes,
        node_by_lower,
    }
}

impl SymbolGraph {
    pub fn from_paths(paths: &[PathBuf]) -> Self {
        let docs: Vec<(PathBuf, IniCstDocument)> = paths
            .iter()
            .filter_map(|p| {
                let content = std::fs::read_to_string(p).ok()?;
                Some((p.clone(), IniCstDocument::parse(&content)))
            })
            .collect();
        Self::from_documents(docs)
    }

    pub fn from_documents(docs: Vec<(PathBuf, IniCstDocument)>) -> Self {
        let refs: Vec<(PathBuf, &IniCstDocument)> = docs.iter().map(|(p, d)| (p.clone(), d)).collect();
        Self::from_doc_refs(&refs)
    }

    /// Builds a [`SymbolGraph`] from already-parsed CST references without disk I/O or CST cloning.
    pub fn from_doc_refs(docs: &[(PathBuf, &IniCstDocument)]) -> Self {
        let mut files = Vec::with_capacity(docs.len());
        let mut file_by_key = HashMap::with_capacity(docs.len());
        let mut files_by_namespace: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, (path, doc)) in docs.iter().enumerate() {
            let indexed = index_document(path.clone(), doc);
            file_by_key.insert(indexed.path.clone(), idx);
            if let Some(ns) = &indexed.namespace {
                files_by_namespace.entry(ns.clone()).or_default().push(idx);
            }
            files.push(indexed);
        }

        Self {
            files,
            file_by_key,
            files_by_namespace,
        }
    }

    /// Re-indexes a single modified document in place so live queries observe mutations immediately.
    pub fn refresh_document(&mut self, file_idx: usize, doc: &IniCstDocument) {
        let Some(existing) = self.files.get(file_idx) else {
            return;
        };
        let raw_path = existing.raw_path.clone();
        let old_ns = existing.namespace.clone();
        let updated = index_document(raw_path, doc);
        let new_ns = updated.namespace.clone();
        if old_ns != new_ns {
            if let Some(ns) = old_ns {
                if let Some(list) = self.files_by_namespace.get_mut(&ns) {
                    list.retain(|&idx| idx != file_idx);
                    if list.is_empty() {
                        self.files_by_namespace.remove(&ns);
                    }
                }
            }
            if let Some(ns) = new_ns {
                let list = self.files_by_namespace.entry(ns).or_default();
                if !list.contains(&file_idx) {
                    list.push(file_idx);
                }
            }
        }
        self.files[file_idx] = updated;
    }

    pub fn discover_around(ini_path: &Path) -> Option<Arc<Self>> {
        let parent = ini_path.parent()?;
        if parent.as_os_str().is_empty() || !parent.is_dir() {
            return None;
        }
        let mut paths = Vec::new();
        collect_sibling_ini_paths(parent, 0, &mut paths);
        if paths.len() < 2 {
            return None;
        }
        paths.sort();
        paths.dedup();
        Some(Arc::new(Self::from_paths(&paths)))
    }

    pub fn file_index(&self, path: &Path) -> Option<usize> {
        self.file_by_key.get(&path_lookup_key(path)).copied()
    }

    /// Returns true if a normalized namespaced reference targets any namespace declared in this graph.
    pub fn references_known_namespace(&self, norm_ref: &str) -> bool {
        let norm = norm_ref
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        let trimmed = norm.trim_start_matches('\\');
        for ns in self.files_by_namespace.keys() {
            if trimmed.starts_with(&format!("{ns}\\")) {
                return true;
            }
            for prefix in NAMESPACE_PREFIXES.iter().chain(&["filter"]) {
                if let Some(after) = trimmed.strip_prefix(&format!("{prefix}\\")) {
                    if after.starts_with(&format!("{ns}\\")) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn resolve_run(&self, caller_file_idx: usize, raw_target: &str) -> Option<(usize, usize)> {
        let caller = self.files.get(caller_file_idx)?;
        let norm = raw_target
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        if norm.is_empty() || is_ignored_helper_commandlist(&norm) {
            return None;
        }

        if !norm.contains('\\') {
            if let Some(&sec_idx) = caller.node_by_lower.get(&norm) {
                return Some((caller_file_idx, sec_idx));
            }
            if caller.namespace.is_none() {
                for (idx, file) in self.files.iter().enumerate() {
                    if idx != caller_file_idx && file.namespace.is_none() && file.parent_dir == caller.parent_dir {
                        if let Some(&sec_idx) = file.node_by_lower.get(&norm) {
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
                    let Some(&sec_idx) = cand.node_by_lower.get(&target_sec) else {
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

    pub fn resolve_resource(&self, caller_file_idx: Option<usize>, raw_ref: &str) -> Option<(usize, usize)> {
        let (_, clean_ref) = normalize_resource_ref(raw_ref)?;
        let norm = clean_ref.replace('/', "\\").to_ascii_lowercase();

        if let Some(f_idx) = caller_file_idx {
            if let Some(hit) = self.resolve_run(f_idx, &norm) {
                return Some(hit);
            }
            // Handle 3DMigoto `\Namespace\ResourceFoo` explicit root-namespace syntax.
            let stripped = norm.strip_prefix('\\').unwrap_or(&norm);
            if let Some((ns_part, sec_part)) = stripped.rsplit_once('\\') {
                if let Some(file_indices) = self.files_by_namespace.get(ns_part) {
                    for &cand_idx in file_indices {
                        if let Some(&sec_idx) = self.files[cand_idx].node_by_lower.get(sec_part) {
                            return Some((cand_idx, sec_idx));
                        }
                    }
                }
            }
            return None;
        }

        if !norm.contains('\\') {
            for (idx, file) in self.files.iter().enumerate() {
                if let Some(&sec_idx) = file.node_by_lower.get(&norm) {
                    return Some((idx, sec_idx));
                }
            }
        }
        None
    }

    pub fn resolve_resource_filename(&self, caller_file: Option<&Path>, resource_name: &str) -> Option<String> {
        self.resolve_resource_info(caller_file, resource_name)
            .and_then(|info| info.filename)
    }

    /// Resolves a resource reference across sections/files and preserves the declaring INI's directory.
    pub fn resolve_resource_info(&self, caller_file: Option<&Path>, resource_name: &str) -> Option<ResolvedResource> {
        let caller_idx = caller_file.and_then(|p| self.file_index(p));
        let (f_idx, s_idx) = self.resolve_resource(caller_idx, resource_name)?;
        let file = self.files.get(f_idx)?;
        let node = file.nodes.get(s_idx)?;
        Some(ResolvedResource {
            file_idx: f_idx,
            section_idx: s_idx,
            declaring_dir: file.declaring_dir.clone(),
            filename: node.filename.clone(),
            has_inline_backing: node.has_inline_backing,
        })
    }

    /// Resolves a `[Filter*]` name (local or `Filter\<Namespace>\<Name>`) relative to `caller_file_idx`.
    pub fn resolve_filter(&self, caller_file_idx: usize, raw_filter_name: &str) -> Option<(usize, usize)> {
        let caller = self.files.get(caller_file_idx)?;
        let norm = raw_filter_name
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        if !norm.contains('\\') {
            if let Some(&sec_idx) = caller.node_by_lower.get(&norm) {
                if caller.nodes[sec_idx].is_filter {
                    return Some((caller_file_idx, sec_idx));
                }
            }
            if caller.namespace.is_none() {
                for (idx, file) in self.files.iter().enumerate() {
                    if idx != caller_file_idx && file.namespace.is_none() && file.parent_dir == caller.parent_dir {
                        if let Some(&sec_idx) = file.node_by_lower.get(&norm) {
                            if file.nodes[sec_idx].is_filter {
                                return Some((idx, sec_idx));
                            }
                        }
                    }
                }
            }
            return None;
        }

        let after_prefix = norm.strip_prefix("filter\\").unwrap_or(&norm);
        let mut best: Option<(bool, usize, usize, usize)> = None;
        for (ns, file_indices) in &self.files_by_namespace {
            let Some(rest) = after_prefix.strip_prefix(ns).and_then(|s| s.strip_prefix('\\')) else {
                continue;
            };
            let target_sec = format!("filter{rest}");
            for &cand_idx in file_indices {
                let cand = &self.files[cand_idx];
                if !is_same_mod_package(&caller.parent_dir, &cand.parent_dir) {
                    continue;
                }
                let Some(&sec_idx) = cand.node_by_lower.get(&target_sec) else {
                    continue;
                };
                if !cand.nodes[sec_idx].is_filter {
                    continue;
                }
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
        best.map(|(_, _, f_idx, s_idx)| (f_idx, s_idx))
    }

    /// Returns true if `(file_idx, sec_idx)` binds a `ps-t[Filter*]` locally or transitively via `run = ...`.
    pub fn section_reaches_filter_binding(&self, file_idx: usize, sec_idx: usize) -> bool {
        self.reachable_sections(file_idx, sec_idx).into_iter().any(|(rf, rs)| {
            self.files
                .get(rf)
                .and_then(|f| f.nodes.get(rs))
                .is_some_and(|n| n.has_filter_binding)
        })
    }

    /// Returns true if any component in `file_idx` has a direct or transitive `ps-t[Filter*]` binding.
    pub fn file_has_effective_filter_binding(&self, file_idx: usize) -> bool {
        let Some(file) = self.files.get(file_idx) else {
            return false;
        };
        file.nodes
            .iter()
            .enumerate()
            .any(|(s_idx, node)| node.component_id.is_some() && self.section_reaches_filter_binding(file_idx, s_idx))
    }

    /// Returns true if any `[TextureOverride*]` in the package defines `hash` with `handling = skip`.
    pub fn has_package_skip_override(&self, hash: &str) -> bool {
        let target_low = hash.trim().to_ascii_lowercase();
        if target_low.is_empty() {
            return false;
        }
        self.files.iter().any(|file| {
            file.nodes.iter().any(|node| {
                node.is_texture_override && node.has_handling_skip && node.hash.as_deref() == Some(target_low.as_str())
            })
        })
    }

    /// Returns true if any `[TextureOverride*]` in the package (optionally excluding `exclude_file`)
    /// targets any lowercase hash in `hashes` with a non-null resource binding.
    pub fn has_package_override_for_hashes(&self, hashes: &HashSet<String>, exclude_file: Option<&Path>) -> bool {
        let exclude_key = exclude_file.map(path_lookup_key);
        for file in &self.files {
            if exclude_key.as_ref().is_some_and(|ex| &file.path == ex) {
                continue;
            }
            for node in &file.nodes {
                if !node.is_texture_override || node.component_id.is_some() {
                    continue;
                }
                if node.hash.as_ref().is_some_and(|h| hashes.contains(h))
                    && node.bindings.iter().any(|(_, v)| normalize_resource_ref(v).is_some())
                {
                    return true;
                }
            }
        }
        false
    }

    /// Returns true if any active component or reachable CommandList in the package (optionally excluding
    /// `exclude_file`) binds a `[Filter*]` matching `(format_upper, dhash_low)` in `dh_specs`.
    pub fn has_package_filter_for_specs(&self, dh_specs: &[(String, String)], exclude_file: Option<&Path>) -> bool {
        if dh_specs.is_empty() {
            return false;
        }
        let exclude_key = exclude_file.map(path_lookup_key);
        let spec_set: HashSet<(&str, &str)> = dh_specs.iter().map(|(f, d)| (f.as_str(), d.as_str())).collect();

        for (f_idx, file) in self.files.iter().enumerate() {
            if exclude_key.as_ref().is_some_and(|ex| &file.path == ex) {
                continue;
            }
            for (s_idx, node) in file.nodes.iter().enumerate() {
                if node.component_id.is_none() {
                    continue;
                }
                for (rf, rs) in self.reachable_sections(f_idx, s_idx) {
                    let rnode = &self.files[rf].nodes[rs];
                    for filter_name in &rnode.used_filters {
                        let resolved = self
                            .resolve_filter(rf, filter_name)
                            .and_then(|(ff, fs)| self.files[ff].nodes[fs].filter_spec.as_ref());
                        if let Some((fmt, dh)) = resolved {
                            if spec_set.contains(&(fmt.as_str(), dh.as_str())) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Computes all file indices connected to `seed_files` via cross-file `run`, resource, or filter edges.
    pub fn connected_file_indices(&self, seed_files: &HashSet<usize>) -> HashSet<usize> {
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); self.files.len()];
        for (f_idx, file) in self.files.iter().enumerate() {
            for node in &file.nodes {
                for target in &node.run_targets {
                    if let Some((dest_f, _)) = self.resolve_run(f_idx, target) {
                        if dest_f != f_idx {
                            adj[f_idx].push(dest_f);
                            adj[dest_f].push(f_idx);
                        }
                    }
                }
                for (key_low, val) in &node.bindings {
                    if let Some((_, res_ref)) = normalize_resource_ref(val) {
                        if let Some((dest_f, _)) = self.resolve_resource(Some(f_idx), res_ref) {
                            if dest_f != f_idx {
                                adj[f_idx].push(dest_f);
                                adj[dest_f].push(f_idx);
                            }
                        }
                    }
                    if let Some(filter_name) = key_low.strip_prefix("ps-t[").and_then(|s| s.strip_suffix(']')) {
                        if let Some((dest_f, _)) = self.resolve_filter(f_idx, filter_name) {
                            if dest_f != f_idx {
                                adj[f_idx].push(dest_f);
                                adj[dest_f].push(f_idx);
                            }
                        }
                    }
                }
            }
            for ns_low in &file.referenced_namespaces {
                if let Some(targets) = self.files_by_namespace.get(ns_low) {
                    for &dest_f in targets {
                        if dest_f != f_idx && is_same_mod_package(&file.parent_dir, &self.files[dest_f].parent_dir) {
                            adj[f_idx].push(dest_f);
                            adj[dest_f].push(f_idx);
                        }
                    }
                }
            }
        }

        let mut visited = seed_files.clone();
        let mut queue: Vec<usize> = seed_files.iter().copied().collect();
        while let Some(cur) = queue.pop() {
            if let Some(neighbors) = adj.get(cur) {
                for &next in neighbors {
                    if visited.insert(next) {
                        queue.push(next);
                    }
                }
            }
        }
        visited
    }

    /// Traces component vs non-component ownership for all reachable `[CommandList*]` sections across the package.
    pub fn commandlist_component_owners(&self) -> HashMap<(usize, usize), CommandListOwnership> {
        let mut owners: HashMap<(usize, usize), CommandListOwnership> = HashMap::new();
        for (f_idx, file) in self.files.iter().enumerate() {
            for (s_idx, node) in file.nodes.iter().enumerate() {
                let is_component = node.component_id.is_some();
                let is_non_component_root = node.is_texture_override && !is_component
                    || node.name_lower.starts_with("customshader")
                    || node.name_lower.starts_with("shaderoverride");
                if !is_component && !is_non_component_root {
                    continue;
                }
                for (rf, rs) in self.reachable_sections(f_idx, s_idx) {
                    let target_node = &self.files[rf].nodes[rs];
                    if target_node.component_id.is_some() || !target_node.name_lower.starts_with("commandlist") {
                        continue;
                    }
                    let entry = owners.entry((rf, rs)).or_default();
                    if let Some(cid) = node.component_id {
                        entry.component_ids.insert(cid);
                        entry.owner_file_indices.insert(f_idx);
                    } else {
                        entry.polluted_by_non_component = true;
                    }
                }
            }
        }
        owners
    }

    /// Collects all reachable `(file_idx, sec_idx)` sections starting from `(start_file_idx, start_sec_idx)`,
    /// safely handling cyclic `run = ...` graphs.
    pub fn reachable_sections(&self, start_file_idx: usize, start_sec_idx: usize) -> Vec<(usize, usize)> {
        let mut visited: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut order = Vec::new();
        let mut queue = Vec::new();
        if self
            .files
            .get(start_file_idx)
            .and_then(|f| f.nodes.get(start_sec_idx))
            .is_some()
        {
            visited.insert((start_file_idx, start_sec_idx));
            queue.push((start_file_idx, start_sec_idx));
        }

        while let Some((f_idx, s_idx)) = queue.pop() {
            order.push((f_idx, s_idx));
            let Some(node) = self.files.get(f_idx).and_then(|f| f.nodes.get(s_idx)) else {
                continue;
            };
            for target in &node.run_targets {
                if let Some(next) = self.resolve_run(f_idx, target) {
                    if visited.insert(next) {
                        queue.push(next);
                    }
                }
            }
        }
        order
    }

    /// Cycle-safe BFS collecting reachable local section names inside a single document,
    /// skipping built-in runtime/RabbitFX hooks.
    pub fn reachable_local_section_names(doc: &IniCstDocument, start_section_name: &str) -> Vec<String> {
        let mut by_lower: HashMap<String, usize> = HashMap::new();
        for (idx, sec) in doc.sections.iter().enumerate() {
            by_lower.insert(sec.name.to_ascii_lowercase(), idx);
        }
        let Some(&start_idx) = by_lower.get(&start_section_name.to_ascii_lowercase()) else {
            return Vec::new();
        };

        let mut visited: HashSet<usize> = HashSet::from([start_idx]);
        let mut queue = Vec::from([start_idx]);
        let mut out = Vec::new();

        while let Some(sec_idx) = queue.pop() {
            let sec = &doc.sections[sec_idx];
            out.push(sec.name.clone());
            for line in &sec.lines {
                let (Some(k), Some(v), _) = parse_line_ref(line) else {
                    continue;
                };
                if !k.eq_ignore_ascii_case("run") {
                    continue;
                }
                let target = v.trim();
                if target.is_empty() || is_ignored_helper_commandlist(target) {
                    continue;
                }
                if let Some(&next_idx) = by_lower.get(&target.to_ascii_lowercase()) {
                    if visited.insert(next_idx) {
                        queue.push(next_idx);
                    }
                }
            }
        }
        out
    }

    /// Returns true if a sibling draw-less INI in this graph still declares legacy `this = ...` overrides.
    pub fn has_companion_texture_ini(&self, current_ini_path: Option<&Path>) -> bool {
        let current_key = current_ini_path.map(path_lookup_key);
        self.files.iter().any(|file| {
            if let Some(ref cur) = current_key {
                if &file.path == cur {
                    return false;
                }
            }
            !file.has_components && file.has_legacy_this
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_cross_file_namespaced_commandlist_and_resource() {
        let main_ini = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 12345678
run = CommandList\\Char\\Skin\\ApplyTextures
",
        );
        let skin_ini = IniCstDocument::parse(
            "\
namespace = Char\\Skin

[CommandListApplyTextures]
this = Resource\\Char\\Skin\\Diffuse

[ResourceDiffuse]
filename = Textures/SkinDiffuse.dds
",
        );
        let graph = SymbolGraph::from_documents(vec![
            (PathBuf::from("pkg/mod.ini"), main_ini),
            (PathBuf::from("pkg/skin/skin.ini"), skin_ini),
        ]);

        let main_idx = graph.file_index(Path::new("pkg/mod.ini")).unwrap();
        let (target_f, target_s) = graph
            .resolve_run(main_idx, "CommandList\\Char\\Skin\\ApplyTextures")
            .expect("must resolve namespaced CommandList");
        assert_eq!(graph.files[target_f].nodes[target_s].name, "CommandListApplyTextures");

        let fname = graph.resolve_resource_filename(Some(Path::new("pkg/mod.ini")), "Resource\\Char\\Skin\\Diffuse");
        assert_eq!(fname.as_deref(), Some("Textures/SkinDiffuse.dds"));
    }

    #[test]
    fn reachable_sections_handles_cycles_safely_and_detects_companions() {
        let doc_a = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
run = CommandListHelperA

[CommandListHelperA]
run = CommandListHelperB
run = CommandList\\RabbitFX\\SetTextures

[CommandListHelperB]
run = CommandListHelperA
this = ResourceBody
",
        );
        let doc_b = IniCstDocument::parse(
            "\
[TextureOverrideExtra]
hash = 87654321
this = ResourceExtra
",
        );
        let local = SymbolGraph::reachable_local_section_names(&doc_a, "TextureOverrideComponent0");
        assert_eq!(
            local,
            vec!["TextureOverrideComponent0", "CommandListHelperA", "CommandListHelperB"]
        );

        let graph = SymbolGraph::from_documents(vec![
            (PathBuf::from("mod/mod.ini"), doc_a),
            (PathBuf::from("mod/textures.ini"), doc_b),
        ]);
        let f_idx = graph.file_index(Path::new("mod/mod.ini")).unwrap();
        let reachable = graph.reachable_sections(f_idx, 0);
        assert_eq!(reachable.len(), 3);
        assert!(graph.has_companion_texture_ini(Some(Path::new("mod/mod.ini"))));
        assert!(!graph.has_companion_texture_ini(Some(Path::new("mod/textures.ini"))));
    }

    #[test]
    fn live_refresh_declaring_dir_connectivity_and_commandlist_ownership() {
        let mod_a = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 11111111
run = CommandList\\Char\\Skin\\Apply
drawindexed = 100, 0, 0
",
        );
        let skin_a = IniCstDocument::parse(
            "\
namespace = Char\\Skin

[CommandListApply]
ps-t1 = ResourceHair

[ResourceHair]
filename = Textures/Hair.dds
",
        );
        let char_b = IniCstDocument::parse(
            "\
[TextureOverrideComponent0]
hash = 22222222
drawindexed = 50, 0, 0
",
        );

        let mod_p = PathBuf::from("pkg/mod.ini");
        let skin_p = PathBuf::from("pkg/skin/skin.ini");
        let other_p = PathBuf::from("pkg/other.ini");

        let mut graph = SymbolGraph::from_doc_refs(&[
            (mod_p.clone(), &mod_a),
            (skin_p.clone(), &skin_a),
            (other_p.clone(), &char_b),
        ]);

        let mod_f = graph.file_index(&mod_p).unwrap();
        let skin_f = graph.file_index(&skin_p).unwrap();
        let other_f = graph.file_index(&other_p).unwrap();

        // Graph connectivity must link mod.ini <-> skin.ini while isolating unrelated other.ini.
        let connected = graph.connected_file_indices(&HashSet::from([mod_f]));
        assert!(connected.contains(&mod_f));
        assert!(connected.contains(&skin_f));
        assert!(!connected.contains(&other_f));

        // Declaring dir of ResourceHair must be pkg/skin, not pkg.
        let res_info = graph
            .resolve_resource_info(Some(&skin_p), "ResourceHair")
            .expect("ResourceHair resolves");
        assert_eq!(res_info.declaring_dir, PathBuf::from("pkg/skin"));

        // CommandListApply is exclusively owned by Component 0.
        let owners = graph.commandlist_component_owners();
        let cl_s = graph.files[skin_f].node_by_lower["commandlistapply"];
        let own = &owners[&(skin_f, cl_s)];
        assert_eq!(own.component_ids, HashSet::from([0]));
        assert!(!own.polluted_by_non_component);
        assert!(!graph.file_has_effective_filter_binding(mod_f));

        // Live refresh after converting CommandListApply to dHash updates transitive reachability.
        let skin_updated = IniCstDocument::parse(
            "\
namespace = Char\\Skin

[CommandListApply]
ps-t[FilterHair] = ref ResourceHair

[FilterHair]
match_format = BC7_UNORM_SRGB
match_dhash = aabbccdd11223344

[ResourceHair]
filename = Textures/Hair.dds
",
        );
        graph.refresh_document(skin_f, &skin_updated);
        assert!(graph.file_has_effective_filter_binding(mod_f));
    }
}

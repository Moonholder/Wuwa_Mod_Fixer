// Batch directory and single-file orchestration engine inside the application layer.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use log::{debug, error, info};
use rayon::prelude::*;
use walkdir::WalkDir;

/// Dedicated Rayon pool for batch mod fixing:
/// - 8 MiB worker stack prevents Windows `STATUS_STACK_OVERFLOW` on deep INI/CST passes.
/// - Caps concurrency at 8 workers to prevent simultaneous 4K/8K DDS decoding OOM spikes.
static BATCH_POOL: LazyLock<Option<rayon::ThreadPool>> = LazyLock::new(|| {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(8 * 1024 * 1024)
        .thread_name(|idx| format!("wmf-batch-{idx}"))
        .build()
        .ok()
});

use super::reports::{
    AssetChange, AssetChangeKind, Diagnostic, DiagnosticSeverity, FixReport, ModPackageReport, ModPackageStatus,
    diagnostics_from_invariant_report, diagnostics_from_invariant_report_with_content,
};
use crate::{
    config::{CharacterConfig, CharacterDHashIndex, SharedTextureNode, try_config},
    domain::{
        asset_store::StagedAssetKind,
        options::FixerOptions,
        package::{group_into_packages, merge_sibling_namespace_packages_with_configs},
        package_workspace::PackageWorkspace,
        pipeline::FixerPipeline,
        symbol_graph::SymbolGraph,
    },
    errors::FixerError,
    events::{EventSink, FixSummary, PipelineEvent},
    fixers::slot_fix::{CrossFileIndex, OverlapPolicy, SlotFixSession},
    infra::ini_syntax::extract_ini_hashes,
    t,
};

#[derive(Debug, Clone, Default)]
pub struct ProcessFileOutcome {
    pub modified: bool,
    pub matched_characters: Vec<String>,
    pub applied_fixers: Vec<String>,
    pub asset_changes: Vec<AssetChange>,
    pub diagnostics: Vec<Diagnostic>,
}

pub struct ModFixer {
    configs: HashMap<String, CharacterConfig>,
    shared_textures: Arc<HashMap<String, SharedTextureNode>>,
    dhash_indices: Arc<HashMap<String, Arc<CharacterDHashIndex>>>,
    hash_to_characters: HashMap<String, Vec<String>>,
    pipeline: FixerPipeline,
    pub options: FixerOptions,
    event_sink: Arc<dyn EventSink>,
    cancel_flag: Arc<AtomicBool>,
}

impl ModFixer {
    /// Constructs a `ModFixer` from a consolidated [`FixerOptions`] configuration,
    /// prebuilding per-character dHash indices once across the entire batch.
    pub fn from_options(
        configs: &HashMap<String, CharacterConfig>,
        options: FixerOptions,
        event_sink: Arc<dyn EventSink>,
        cancel_flag: Arc<AtomicBool>,
    ) -> Self {
        let mut hash_to_characters: HashMap<String, Vec<String>> = HashMap::new();
        let shared_textures = Arc::new(
            try_config()
                .map(|c| c.settings_ref().shared_textures.clone())
                .unwrap_or_default(),
        );
        let mut dhash_indices = HashMap::with_capacity(configs.len());

        for (char_name, config) in configs {
            dhash_indices.insert(
                char_name.clone(),
                Arc::new(CharacterDHashIndex::build(config, &shared_textures)),
            );
            for hr in &config.main_hashes {
                for old in &hr.old {
                    hash_to_characters
                        .entry(old.to_lowercase())
                        .or_default()
                        .push(char_name.clone());
                }
                hash_to_characters
                    .entry(hr.new.to_lowercase())
                    .or_default()
                    .push(char_name.clone());
            }
            for (hash, node) in &config.textures {
                hash_to_characters
                    .entry(hash.to_lowercase())
                    .or_default()
                    .push(char_name.clone());
                for rep in &node.replace {
                    hash_to_characters
                        .entry(rep.to_lowercase())
                        .or_default()
                        .push(char_name.clone());
                }
            }
        }
        for list in hash_to_characters.values_mut() {
            list.sort_unstable();
            list.dedup();
        }

        Self {
            configs: configs.clone(),
            shared_textures,
            dhash_indices: Arc::new(dhash_indices),
            hash_to_characters,
            pipeline: FixerPipeline::production(),
            options,
            event_sink,
            cancel_flag,
        }
    }

    /// Builder: enables or disables conversion to XXMI v1.3.3+ dhash filters.
    pub fn with_dhash_convert(mut self, enabled: bool) -> Self {
        self.options.enable_dhash_convert = enabled;
        self
    }

    /// Builder: selects the phase 1 overlap policy (CLI `--slot-overlap`, GUI toggle).
    pub fn with_slot_overlap_policy(mut self, policy: OverlapPolicy) -> Self {
        self.options.slot_overlap_policy = policy;
        self
    }

    /// Builder: toggles dry-run preview mode (runs analysis and fixers without writing to disk).
    pub fn with_dry_run(mut self, enabled: bool) -> Self {
        self.options.dry_run = enabled;
        self
    }

    pub fn process_directory(&self, dir: &Path) -> FixSummary {
        self.process_directory_report(dir).summary
    }

    /// Discovers active `.ini` targets inside `dir`, excluding backup and disabled manifests.
    pub fn discover_target_files(dir: &Path) -> Vec<PathBuf> {
        WalkDir::new(dir)
            .follow_links(true)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| Self::is_target_file(e.path()))
            .map(|e| e.path().to_path_buf())
            .collect()
    }

    /// Processes a root directory into package-level structured reports and top-level summary.
    pub fn process_directory_report(&self, dir: &Path) -> FixReport {
        let start_time = std::time::Instant::now();
        let target_files = Self::discover_target_files(dir);

        let total = target_files.len();
        let session_time = chrono::Local::now().format("%Y-%m-%d %H-%M-%S").to_string();

        // One shared two-phase session for the whole batch: each package worker forks
        // this session with its own package-scoped in-memory `CrossFileIndex`, while sharing
        // the batch ambiguity queue and session timestamp for atomic `--rollback`.
        let slot_session = Arc::new(
            SlotFixSession::new(
                session_time.clone(),
                self.options.slot_overlap_policy,
                dir.to_path_buf(),
            )
            .with_sink(self.event_sink.clone()),
        );

        self.event_sink.emit(PipelineEvent::Start {
            mode: "fix".to_string(),
            total,
            session_time: Some(session_time.clone()),
        });

        self.event_sink.emit(PipelineEvent::Stage {
            stage: crate::domain::pipeline::PipelineStage::PreProcess,
            description: crate::localization::get_text_with_fallback(
                "pipeline.stage_preprocess",
                &crate::localization::config::get_lang(),
                "阶段 1/4: 结构预处理与哈希替换",
            ),
        });

        let success = std::sync::atomic::AtomicUsize::new(0);
        let skipped = std::sync::atomic::AtomicUsize::new(0);
        let errors = std::sync::atomic::AtomicUsize::new(0);
        let started = std::sync::atomic::AtomicUsize::new(0);
        let emit_lock = std::sync::Mutex::new(0usize);

        let packages =
            merge_sibling_namespace_packages_with_configs(group_into_packages(dir, &target_files), Some(&self.configs));

        // Execute packages in parallel inside the dedicated 8 MiB-stack bounded pool; within each
        // package, all INIs share one PackageWorkspace (single parse, live SymbolGraph, shared
        // AssetStore, and atomic package commit).
        let run_packages = || {
            packages
                .into_par_iter()
                .filter_map(|pkg| {
                    if self.cancel_flag.load(Ordering::Relaxed) {
                        return None;
                    }

                    for path in &pkg.ini_files {
                        let start_idx = started.fetch_add(1, Ordering::Relaxed) + 1;
                        let start_percent = if total > 0 {
                            (start_idx as f64 / total as f64 * 1000.0).round() / 10.0
                        } else {
                            100.0
                        };
                        self.event_sink.emit(PipelineEvent::FileStart {
                            path: path.display().to_string(),
                            current: start_idx,
                            total,
                            percent: start_percent,
                        });
                    }

                    let mut workspace = PackageWorkspace::load(
                        &pkg,
                        self.options,
                        Some(session_time.clone()),
                        &slot_session,
                        Arc::clone(&self.shared_textures),
                        Arc::clone(&self.dhash_indices),
                    );

                    let package_exec_err = self
                        .pipeline
                        .execute_package(
                            &mut workspace,
                            &self.configs,
                            &self.hash_to_characters,
                            self.options.enable_texture_override,
                        )
                        .and_then(|()| workspace.commit().map(|_| ()))
                        .err()
                        .map(|e| e.to_string());

                    let mut matched_chars = Vec::new();
                    let mut applied_fixers = Vec::new();
                    let mut modified_inis = Vec::new();
                    let mut skipped_inis = Vec::new();
                    let mut failed_inis = Vec::new();
                    let mut asset_changes: Vec<AssetChange> = Vec::new();
                    let mut diagnostics = Vec::new();

                    for (asset_path, kind) in workspace.assets.staged_writes() {
                        if !asset_changes.iter().any(|c| c.path == asset_path) {
                            asset_changes.push(AssetChange {
                                path: asset_path,
                                kind: match kind {
                                    StagedAssetKind::ModifyExisting => AssetChangeKind::Modified,
                                    StagedAssetKind::CreateNew => AssetChangeKind::Created,
                                },
                            });
                        }
                    }

                    // Acquire sequenced emit lock to ensure strictly monotonic progress across threads.
                    let mut guard = emit_lock.lock().unwrap_or_else(|e| e.into_inner());
                    for doc in &workspace.docs {
                        let done_idx = *guard + 1;
                        *guard = done_idx;
                        let done_percent = if total > 0 {
                            (done_idx as f64 / total as f64 * 1000.0).round() / 10.0
                        } else {
                            100.0
                        };

                        if let Some(err_msg) = doc.read_error.as_ref().or(package_exec_err.as_ref()) {
                            error!(
                                "{}",
                                t!(
                                    process_file_error,
                                    file_path = doc.path.display(),
                                    exception = err_msg.clone()
                                )
                            );
                            errors.fetch_add(1, Ordering::Relaxed);
                            failed_inis.push(doc.path.clone());
                            diagnostics.push(Diagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: "process_file_error".to_string(),
                                message: err_msg.clone(),
                                path: Some(doc.path.clone()),
                                section: None,
                                line: None,
                                end_line: None,
                            });
                            self.event_sink.emit(PipelineEvent::FileError {
                                path: doc.path.display().to_string(),
                                error: err_msg.clone(),
                                error_key: Some("pipeline.process_file_error".to_string()),
                                current: done_idx,
                                total,
                                percent: done_percent,
                            });
                        } else {
                            for ch in &doc.matched_characters {
                                if !matched_chars.contains(ch) {
                                    matched_chars.push(ch.clone());
                                }
                            }
                            for fixer_name in &doc.applied_fixers {
                                if !applied_fixers.contains(fixer_name) {
                                    applied_fixers.push(fixer_name.clone());
                                }
                            }
                            if let Some(ref inv_report) = doc.invariant_report {
                                let rendered = if doc.ini_modified {
                                    Some(doc.ini.to_string())
                                } else {
                                    None
                                };
                                let raw = rendered.as_deref().unwrap_or(doc.original_content.as_str());
                                diagnostics.extend(diagnostics_from_invariant_report_with_content(
                                    &doc.path,
                                    inv_report,
                                    Some(raw),
                                ));
                            }

                            if doc.ini_modified || doc.asset_modified {
                                info!("{}", t!(process_file_done, file_path = doc.path.display()));
                                success.fetch_add(1, Ordering::Relaxed);
                                modified_inis.push(doc.path.clone());
                                let char_str = if doc.matched_characters.is_empty() {
                                    None
                                } else {
                                    Some(doc.matched_characters.join(", "))
                                };
                                self.event_sink.emit(PipelineEvent::FileSuccess {
                                    path: doc.path.display().to_string(),
                                    character: char_str,
                                    current: done_idx,
                                    total,
                                    percent: done_percent,
                                });
                            } else {
                                skipped.fetch_add(1, Ordering::Relaxed);
                                skipped_inis.push(doc.path.clone());
                                self.event_sink.emit(PipelineEvent::FileSkipped {
                                    path: doc.path.display().to_string(),
                                    reason: crate::localization::get_text_with_fallback(
                                        "pipeline.file_skipped_no_match",
                                        &crate::localization::config::get_lang(),
                                        "无需修复或未匹配到目标角色",
                                    ),
                                    reason_key: Some("pipeline.file_skipped_no_match".to_string()),
                                    current: done_idx,
                                    total,
                                    percent: done_percent,
                                });
                            }
                        }

                        self.event_sink.emit(PipelineEvent::Progress {
                            current: done_idx,
                            total,
                            percent: done_percent,
                            status_text: None,
                        });
                    }
                    drop(guard);

                    let status = if !failed_inis.is_empty() {
                        if modified_inis.is_empty() && skipped_inis.is_empty() {
                            ModPackageStatus::Failed
                        } else {
                            ModPackageStatus::PartialError
                        }
                    } else if self.options.dry_run {
                        if !modified_inis.is_empty() || !asset_changes.is_empty() {
                            ModPackageStatus::PreviewModified
                        } else {
                            ModPackageStatus::PreviewClean
                        }
                    } else if !modified_inis.is_empty() || !asset_changes.is_empty() {
                        ModPackageStatus::Fixed
                    } else {
                        ModPackageStatus::Skipped
                    };

                    let display_name = Self::format_package_display_name(dir, &pkg.root_dir);
                    matched_chars.sort_unstable();

                    Some(ModPackageReport {
                        root_dir: pkg.root_dir,
                        display_name,
                        status,
                        matched_characters: matched_chars,
                        applied_fixers,
                        modified_inis,
                        skipped_inis,
                        failed_inis,
                        asset_changes,
                        diagnostics,
                    })
                })
                .collect::<Vec<ModPackageReport>>()
        };
        let mut package_reports: Vec<ModPackageReport> = match BATCH_POOL.as_ref() {
            Some(pool) => pool.install(run_packages),
            None => run_packages(),
        };

        package_reports.sort_by(|a, b| a.root_dir.cmp(&b.root_dir));

        let report_diagnostics: Vec<Diagnostic> = package_reports
            .iter()
            .flat_map(|pkg| pkg.diagnostics.iter().cloned())
            .collect();

        let is_cancelled = self.cancel_flag.load(Ordering::Relaxed);
        let s = success.load(Ordering::Relaxed);
        let sk = skipped.load(Ordering::Relaxed);
        let err = errors.load(Ordering::Relaxed);
        let f = err;

        if is_cancelled {
            let cur = *emit_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.event_sink
                .emit(PipelineEvent::TaskCancelled { current: cur, total });
            info!("{}", t!(operation_cancelled));
        }

        let summary = FixSummary {
            total_files: total,
            success_count: s,
            skipped_count: sk,
            failure_count: err,
            elapsed_ms: start_time.elapsed().as_millis() as u64,
            session_ts: Some(session_time.clone()),
            ambiguous_items: slot_session.ambiguous_snapshot(),
        };

        // Persist the ambiguity queue so a later invocation (or a third-party
        // launcher) can finish phase 2 with `--resolve-session <ts>`.
        if !self.options.dry_run && !summary.ambiguous_items.is_empty() {
            crate::slot_fix::save_session_manifest(dir, &session_time, &summary.ambiguous_items);
        }

        let finish_msg = t!(
            process_folder_done,
            folder_path = dir.display(),
            success_count = s,
            failure_count = f
        );
        info!("{}", finish_msg);

        self.event_sink.emit(PipelineEvent::Finish {
            success: !is_cancelled && err == 0,
            message: finish_msg,
            summary: Some(summary.clone()),
        });

        FixReport {
            target_dir: dir.to_path_buf(),
            dry_run: self.options.dry_run,
            cancelled: is_cancelled,
            summary,
            packages: package_reports,
            diagnostics: report_diagnostics,
        }
    }

    fn format_package_display_name(scan_root: &Path, pkg_root: &Path) -> String {
        if let Ok(rel) = pkg_root.strip_prefix(scan_root) {
            if !rel.as_os_str().is_empty() {
                return rel.to_string_lossy().replace('\\', "/");
            }
        }
        pkg_root
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| pkg_root.display().to_string())
    }

    pub fn is_target_file(path: &Path) -> bool {
        let exclude = ["desktop", "ntuser", "disabled_backup", "disabled"];
        if let Some(file_name) = path.file_name() {
            if let Some(name_str) = file_name.to_str() {
                let name = name_str.to_lowercase();
                let is_ini = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map_or(false, |ext| ext.eq_ignore_ascii_case("ini"));
                return is_ini && !exclude.iter().any(|kw| name.contains(kw));
            }
        }
        false
    }

    pub fn process_file(&self, path: &Path) -> Result<bool, FixerError> {
        self.process_file_with_session(path, None)
    }

    pub fn process_file_with_session(&self, path: &Path, session_time: Option<&str>) -> Result<bool, FixerError> {
        self.process_file_outcome(path, session_time).map(|o| o.modified)
    }

    pub fn process_file_outcome(
        &self,
        path: &Path,
        session_time: Option<&str>,
    ) -> Result<ProcessFileOutcome, FixerError> {
        self.process_file_shared(path, session_time, None, None, None)
    }

    /// Processes one .ini file with an optional batch-wide slot-fix session and package context.
    fn process_file_shared(
        &self,
        path: &Path,
        session_time: Option<&str>,
        slot_session: Option<&Arc<SlotFixSession>>,
        symbol_graph: Option<&Arc<SymbolGraph>>,
        mut shared_backed_up: Option<&mut HashSet<PathBuf>>,
    ) -> Result<ProcessFileOutcome, FixerError> {
        let content = std::fs::read_to_string(path)?;

        let original_hashes = extract_ini_hashes(&content);

        let local_session = match slot_session {
            Some(session) => session.clone(),
            None => {
                let mut builder = SlotFixSession::new(
                    session_time.unwrap_or_default().to_string(),
                    self.options.slot_overlap_policy,
                    path.parent().map(|p| p.to_path_buf()).unwrap_or_default(),
                )
                .with_sink(self.event_sink.clone());
                if let Some(cf) = CrossFileIndex::discover_around(path) {
                    builder = builder.with_cross_file(cf);
                }
                Arc::new(builder)
            }
        };

        let resolved_symbol_graph = symbol_graph.cloned().or_else(|| SymbolGraph::discover_around(path));

        let t_pc = std::time::Instant::now();
        let mut potential_chars = self.find_potential_characters(&original_hashes);
        if let Some(cf) = &local_session.cross_file {
            for (char_name, cfg) in &self.configs {
                if let Some(rule) = &cfg.slot_fix {
                    if !potential_chars.contains(char_name) && cf.rule_reaches_file(rule, path) {
                        potential_chars.push(char_name.clone());
                    }
                }
            }
            potential_chars.sort_unstable();
        }
        crate::domain::pipeline::record_prof("find_potential_characters", t_pc.elapsed().as_micros() as u64);
        if potential_chars.is_empty() {
            debug!("Skipping {} - No matching potential characters found.", path.display());
            return Ok(ProcessFileOutcome::default());
        }

        let t_mc = std::time::Instant::now();
        let mut mod_ctx =
            crate::domain::context::ModContext::with_options(path, content, original_hashes, self.options)
                .with_shared_cache(Arc::clone(&self.shared_textures), Arc::clone(&self.dhash_indices));
        if let Some(graph) = resolved_symbol_graph {
            mod_ctx = mod_ctx.with_symbol_graph(graph);
        }
        mod_ctx.session_time = session_time.map(|s| s.to_string());
        mod_ctx.slot_session = local_session;
        if let Some(ref mut pkg_bak) = shared_backed_up {
            mod_ctx.backed_up = std::mem::take(*pkg_bak);
        }
        crate::domain::pipeline::record_prof("ModContext::with_options", t_mc.elapsed().as_micros() as u64);

        let exec_and_commit = (|| {
            let exec_result = self.pipeline.execute(
                &mut mod_ctx,
                &self.configs,
                &potential_chars,
                self.options.enable_texture_override,
            )?;

            let t_commit = std::time::Instant::now();
            let committed = mod_ctx.commit()?;
            crate::domain::pipeline::record_prof("commit", t_commit.elapsed().as_micros() as u64);
            Ok::<_, FixerError>((exec_result, committed))
        })();

        if let Some(pkg_bak) = shared_backed_up {
            *pkg_bak = std::mem::take(&mut mod_ctx.backed_up);
        }

        let (exec_result, committed) = exec_and_commit?;
        let asset_changes: Vec<AssetChange> = mod_ctx
            .assets
            .staged_writes()
            .into_iter()
            .map(|(asset_path, kind)| AssetChange {
                path: asset_path,
                kind: match kind {
                    StagedAssetKind::ModifyExisting => AssetChangeKind::Modified,
                    StagedAssetKind::CreateNew => AssetChangeKind::Created,
                },
            })
            .collect();
        let diagnostics = exec_result
            .invariant_report
            .as_ref()
            .map(|report| diagnostics_from_invariant_report(path, report))
            .unwrap_or_default();

        if committed || exec_result.modified {
            info!("{}", t!(process_file_done, file_path = path.display()));
            Ok(ProcessFileOutcome {
                modified: true,
                matched_characters: exec_result.matched_characters,
                applied_fixers: exec_result.applied_fixers,
                asset_changes,
                diagnostics,
            })
        } else {
            Ok(ProcessFileOutcome {
                modified: false,
                matched_characters: exec_result.matched_characters,
                applied_fixers: exec_result.applied_fixers,
                asset_changes,
                diagnostics,
            })
        }
    }

    fn find_potential_characters(&self, file_hashes: &HashSet<String>) -> Vec<String> {
        let mut matched_chars = HashSet::new();
        for hash in file_hashes {
            if let Some(chars) = self.hash_to_characters.get(hash) {
                for c in chars {
                    matched_chars.insert(c.clone());
                }
            }
        }

        let mut result: Vec<String> = matched_chars.into_iter().collect();
        result.sort_unstable();
        result
    }
}

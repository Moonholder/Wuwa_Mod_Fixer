// Structured application-layer request, package report, verification report, and diagnostic types.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
    domain::{
        invariant_verifier::{InvariantKind, InvariantReport, InvariantSeverity},
        options::FixerOptions,
    },
    events::FixSummary,
};

/// Unified request payload accepted by CLI and Tauri/GUI entrypoints.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FixRequest {
    pub target_dir: PathBuf,
    pub options: FixerOptions,
    pub dry_run: bool,
}

impl FixRequest {
    pub fn new(target_dir: impl Into<PathBuf>, options: FixerOptions) -> Self {
        let dry_run = options.dry_run;
        Self {
            target_dir: target_dir.into(),
            options,
            dry_run,
        }
    }

    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self.options.dry_run = dry_run;
        self
    }

    /// Merges top-level `dry_run` with `options.dry_run`.
    pub fn effective_options(&self) -> FixerOptions {
        let mut opts = self.options;
        opts.dry_run = opts.dry_run || self.dry_run;
        opts
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Structured diagnostic entry suitable for CLI reporting, JSON serialization, and UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetChangeKind {
    Modified,
    Created,
}

/// Binary resource mutation or creation (DDS textures, vertex/index buffers, companion files).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetChange {
    pub path: PathBuf,
    pub kind: AssetChangeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModPackageStatus {
    Fixed,
    Skipped,
    PartialError,
    Failed,
    PreviewModified,
    PreviewClean,
}

/// Aggregated outcome for a single logical mod package directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModPackageReport {
    pub root_dir: PathBuf,
    pub display_name: String,
    pub status: ModPackageStatus,
    pub matched_characters: Vec<String>,
    pub applied_fixers: Vec<String>,
    pub modified_inis: Vec<PathBuf>,
    pub skipped_inis: Vec<PathBuf>,
    pub failed_inis: Vec<PathBuf>,
    pub asset_changes: Vec<AssetChange>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Complete batch execution or preview report returned by [`super::FixApplicationService`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixReport {
    pub target_dir: PathBuf,
    pub dry_run: bool,
    pub cancelled: bool,
    pub summary: FixSummary,
    pub packages: Vec<ModPackageReport>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyFileReport {
    pub path: PathBuf,
    pub clean: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<Diagnostic>,
}

/// Static INI structural & dHash lifecycle verification summary across a directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub target_dir: PathBuf,
    pub total_files: usize,
    pub clean_files: usize,
    pub files_with_errors: usize,
    pub files_with_warnings: usize,
    pub files: Vec<VerifyFileReport>,
}

/// Maps `InvariantVerifier` findings into structured application-layer diagnostics.
pub fn diagnostics_from_invariant_report(path: &Path, report: &InvariantReport) -> Vec<Diagnostic> {
    diagnostics_from_invariant_report_with_content(path, report, None)
}

/// Maps `InvariantVerifier` findings with exact 1-based physical line ranges when raw source is supplied.
pub fn diagnostics_from_invariant_report_with_content(
    path: &Path,
    report: &InvariantReport,
    raw_content: Option<&str>,
) -> Vec<Diagnostic> {
    let spans = raw_content.map(crate::domain::editor::span_index::compute_section_spans);
    report
        .violations
        .iter()
        .map(|v| {
            let severity = match v.severity {
                InvariantSeverity::Error => DiagnosticSeverity::Error,
                InvariantSeverity::Warning => DiagnosticSeverity::Warning,
            };
            let (code, section) = match &v.kind {
                InvariantKind::DanglingFilterRef { section, .. } => ("dangling_filter_ref", Some(section.clone())),
                InvariantKind::MalformedFilterSection { section, .. } => {
                    ("malformed_filter_section", Some(section.clone()))
                }
                InvariantKind::OrphanFilterSection { section } => ("orphan_filter_section", Some(section.clone())),
                InvariantKind::DuplicateSameBranchFilterBinding { section, .. } => {
                    ("duplicate_same_branch_filter_binding", Some(section.clone()))
                }
                InvariantKind::SnapshotBeforeHeaderGuard { section, .. } => {
                    ("snapshot_before_header_guard", Some(section.clone()))
                }
                InvariantKind::UnpairedSnapshotRestore { section, .. } => {
                    ("unpaired_snapshot_restore", Some(section.clone()))
                }
                InvariantKind::SyncRestoreInDrawlessCompanion { section, .. } => {
                    ("sync_restore_in_drawless_companion", Some(section.clone()))
                }
                InvariantKind::UnbalancedControlFlow { section, .. } => {
                    ("unbalanced_control_flow", Some(section.clone()))
                }
            };
            let (line, end_line) = match (spans.as_deref(), raw_content) {
                (Some(sp), Some(src)) => crate::domain::editor::span_index::resolve_violation_lines(sp, src, &v.kind),
                _ => (None, None),
            };
            Diagnostic {
                severity,
                code: code.to_string(),
                message: v.message.clone(),
                path: Some(path.to_path_buf()),
                section,
                line,
                end_line,
            }
        })
        .collect()
}

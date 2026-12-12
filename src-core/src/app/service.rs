// Cohesive application-layer service facade used by CLI, GUI, and integration tests.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use super::{
    batch_runner::ModFixer,
    reports::{
        Diagnostic, DiagnosticSeverity, FixReport, FixRequest, VerifyFileReport, VerifyReport,
        diagnostics_from_invariant_report,
    },
};
use crate::{
    config::{CharacterConfig, config},
    domain::{
        cst::IniCstDocument, invariant_verifier::InvariantVerifier, package::group_into_packages,
        symbol_graph::SymbolGraph,
    },
    events::EventSink,
};

/// Single cohesive application facade used by CLI, GUI, and integration tests.
pub struct FixApplicationService {
    configs: HashMap<String, CharacterConfig>,
}

impl FixApplicationService {
    pub fn new(configs: HashMap<String, CharacterConfig>) -> Self {
        Self { configs }
    }

    pub fn from_global_config() -> Self {
        Self::new(config().characters_ref().clone())
    }

    /// Runs full analysis + fixer simulation without writing `.BAK` or modified files to disk.
    pub fn preview(&self, req: &FixRequest, sink: Arc<dyn EventSink>, cancel: Arc<AtomicBool>) -> FixReport {
        let mut options = req.effective_options();
        options.dry_run = true;
        let fixer = ModFixer::from_options(&self.configs, options, sink, cancel);
        fixer.process_directory_report(&req.target_dir)
    }

    /// Executes the fix pipeline according to `req.effective_options()`.
    pub fn execute(&self, req: &FixRequest, sink: Arc<dyn EventSink>, cancel: Arc<AtomicBool>) -> FixReport {
        let options = req.effective_options();
        let fixer = ModFixer::from_options(&self.configs, options, sink, cancel);
        fixer.process_directory_report(&req.target_dir)
    }

    /// Verifies static structural and cross-file package invariants across all active `.ini` files under `dir`.
    pub fn verify_directory(&self, dir: &Path) -> VerifyReport {
        let mut paths = ModFixer::discover_target_files(dir);
        paths.sort();

        let packages = group_into_packages(dir, &paths);
        let mut files = Vec::with_capacity(paths.len());
        let mut clean_files = 0usize;
        let mut files_with_errors = 0usize;
        let mut files_with_warnings = 0usize;

        for pkg in packages {
            let mut parsed_docs: Vec<(std::path::PathBuf, IniCstDocument)> = Vec::new();
            for path in pkg.ini_files {
                match std::fs::read_to_string(&path) {
                    Ok(content) => {
                        parsed_docs.push((path, IniCstDocument::parse(&content)));
                    }
                    Err(e) => {
                        files_with_errors += 1;
                        files.push(VerifyFileReport {
                            path: path.clone(),
                            clean: false,
                            error_count: 1,
                            warning_count: 0,
                            diagnostics: vec![Diagnostic {
                                severity: DiagnosticSeverity::Error,
                                code: "ini_read_error".to_string(),
                                message: e.to_string(),
                                path: Some(path),
                                section: None,
                            }],
                        });
                    }
                }
            }

            let doc_refs: Vec<(std::path::PathBuf, &IniCstDocument)> =
                parsed_docs.iter().map(|(p, d)| (p.clone(), d)).collect();
            let graph = SymbolGraph::from_doc_refs(&doc_refs);
            for (path, inv) in InvariantVerifier::verify_package(&doc_refs, &graph) {
                let error_count = inv.errors().len();
                let warning_count = inv.warnings().len();
                let clean = inv.is_clean();
                if clean {
                    clean_files += 1;
                }
                if error_count > 0 {
                    files_with_errors += 1;
                }
                if warning_count > 0 {
                    files_with_warnings += 1;
                }
                let diagnostics = diagnostics_from_invariant_report(&path, &inv);
                files.push(VerifyFileReport {
                    path,
                    clean,
                    error_count,
                    warning_count,
                    diagnostics,
                });
            }
        }

        files.sort_by(|a, b| a.path.cmp(&b.path));

        VerifyReport {
            target_dir: dir.to_path_buf(),
            total_files: files.len(),
            clean_files,
            files_with_errors,
            files_with_warnings,
            files,
        }
    }
}

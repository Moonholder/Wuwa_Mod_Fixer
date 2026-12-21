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
        diagnostics_from_invariant_report_with_content,
    },
};
use crate::{
    config::{CharacterConfig, config},
    domain::{
        cst::IniCstDocument,
        editor::{
            inspector::{
                build_package_semantic_index, collect_dangling_ref_diagnostics, collect_syntax_and_semantic_diagnostics,
            },
            span_index::{SectionSpan, compute_section_spans},
        },
        invariant_verifier::InvariantVerifier,
        package::group_into_packages,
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
            let mut parsed_docs: Vec<(std::path::PathBuf, String, IniCstDocument, Vec<SectionSpan>)> = Vec::new();
            for path in pkg.ini_files {
                match std::fs::read_to_string(&path) {
                    Ok(content) => {
                        let cst = IniCstDocument::parse(&content);
                        let spans = compute_section_spans(&content);
                        parsed_docs.push((path, content, cst, spans));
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
                                line: None,
                                end_line: None,
                            }],
                        });
                    }
                }
            }

            let doc_refs: Vec<(std::path::PathBuf, &IniCstDocument)> =
                parsed_docs.iter().map(|(p, _, d, _)| (p.clone(), d)).collect();
            let semantic_docs: Vec<(std::path::PathBuf, &str, &IniCstDocument, &[SectionSpan])> = parsed_docs
                .iter()
                .map(|(p, raw, d, spans)| (p.clone(), raw.as_str(), d, spans.as_slice()))
                .collect();
            let doc_by_path: HashMap<&std::path::Path, (&str, &[SectionSpan])> = parsed_docs
                .iter()
                .map(|(p, raw, _, spans)| (p.as_path(), (raw.as_str(), spans.as_slice())))
                .collect();
            let graph = SymbolGraph::from_doc_refs(&doc_refs);
            let semantic_index = build_package_semantic_index(&semantic_docs);

            for (path, inv) in InvariantVerifier::verify_package(&doc_refs, &graph) {
                let raw_and_spans = doc_by_path.get(path.as_path()).copied();
                let mut diagnostics =
                    diagnostics_from_invariant_report_with_content(&path, &inv, raw_and_spans.map(|(r, _)| r));
                if let Some((raw, spans)) = raw_and_spans {
                    diagnostics.extend(collect_dangling_ref_diagnostics(&path, raw, spans, &graph));
                    diagnostics.extend(collect_syntax_and_semantic_diagnostics(
                        &path,
                        raw,
                        spans,
                        &semantic_index,
                    ));
                }

                let error_count = diagnostics
                    .iter()
                    .filter(|d| d.severity == DiagnosticSeverity::Error)
                    .count();
                let warning_count = diagnostics
                    .iter()
                    .filter(|d| d.severity == DiagnosticSeverity::Warning)
                    .count();
                let clean = error_count == 0 && warning_count == 0;
                if clean {
                    clean_files += 1;
                }
                if error_count > 0 {
                    files_with_errors += 1;
                }
                if warning_count > 0 {
                    files_with_warnings += 1;
                }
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

// Application-layer orchestration modules: reports, batch runner, rollback, and service facade.

pub mod batch_runner;
pub mod editor_service;
pub mod reports;
pub mod rollback;
pub mod service;

pub use batch_runner::{ModFixer, ProcessFileOutcome};
pub use editor_service::EditorService;
pub use reports::{
    AssetChange, AssetChangeKind, Diagnostic, DiagnosticSeverity, FixReport, FixRequest, ModPackageReport,
    ModPackageStatus, VerifyFileReport, VerifyReport, diagnostics_from_invariant_report,
    diagnostics_from_invariant_report_with_content,
};
pub use service::FixApplicationService;

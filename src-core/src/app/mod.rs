// Application-layer orchestration modules: reports, batch runner, rollback, and service facade.

pub mod batch_runner;
pub mod reports;
pub mod rollback;
pub mod service;

pub use batch_runner::{ModFixer, ProcessFileOutcome};
pub use reports::{
    AssetChange, AssetChangeKind, Diagnostic, DiagnosticSeverity, FixReport, FixRequest, ModPackageReport,
    ModPackageStatus, VerifyFileReport, VerifyReport, diagnostics_from_invariant_report,
};
pub use service::FixApplicationService;

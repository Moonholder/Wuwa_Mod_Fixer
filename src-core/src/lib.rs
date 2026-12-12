// src-core/src/lib.rs
// Pure Rust core library — no GUI, no CLI, no Tauri dependencies.

#[macro_use]
pub mod localization;
pub mod app;
pub mod config;
pub mod domain;
pub mod errors;
pub mod events;
pub mod fixers;
pub mod infra;
pub mod settings;

pub use app::{
    AssetChange, AssetChangeKind, Diagnostic, DiagnosticSeverity, FixApplicationService, FixReport, FixRequest,
    ModFixer, ModPackageReport, ModPackageStatus, ProcessFileOutcome, VerifyFileReport, VerifyReport, rollback,
};
pub use domain::options::FixerOptions;
pub use events::{
    ChannelEventSink, EventLevel, EventSink, FixSummary, FnEventSink, NullEventSink, PipelineEvent, event_channel,
};
pub use fixers::slot_fix;

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn test_config_loading_and_fallback_masks() {
        crate::config::init_config().await;
        let global_config = crate::config::config();
        let lynae = global_config.characters_ref().get("Lynae").unwrap();
        assert!(lynae.fallback_masks.is_some());
    }
}

// src-cli/src/output.rs
// Unified CLI rendering for core `PipelineEvent`, structured `FixReport`/`VerifyReport`, and notes.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use serde::Serialize;
use wuwa_mod_core::{self as core, ModPackageStatus};

use crate::{args::OutputFormat, i18n::tr};

#[derive(Serialize)]
struct FixReportEnvelope<'a> {
    event: &'static str,
    report: &'a core::FixReport,
}

#[derive(Serialize)]
struct VerifyReportEnvelope<'a> {
    event: &'static str,
    report: &'a core::VerifyReport,
}

/// Writes a core `PipelineEvent` line in NDJSON mode.
pub fn emit_json_pipeline_event(event: &core::PipelineEvent) {
    if let Ok(json) = serde_json::to_string(event) {
        println!("{json}");
    }
}

/// Writes a structured terminal finish event using the unified `PipelineEvent::Finish` contract.
pub fn emit_json_finish(success: bool, message: impl Into<String>) {
    emit_json_pipeline_event(&core::PipelineEvent::Finish {
        success,
        message: message.into(),
        summary: None,
    });
}

/// Writes the aggregated `FixReport` envelope after pipeline completion.
pub fn emit_json_fix_report(report: &core::FixReport) {
    let payload = FixReportEnvelope {
        event: "fix_report",
        report,
    };
    if let Ok(json) = serde_json::to_string(&payload) {
        println!("{json}");
    }
}

/// Writes the structured static `VerifyReport` envelope.
pub fn emit_json_verify_report(report: &core::VerifyReport) {
    let payload = VerifyReportEnvelope {
        event: "verify_report",
        report,
    };
    if let Ok(json) = serde_json::to_string(&payload) {
        println!("{json}");
    }
}

#[derive(Clone)]
pub struct CliProgressReporter {
    current: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    format: OutputFormat,
}

impl CliProgressReporter {
    pub fn new(format: OutputFormat) -> Self {
        Self {
            current: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicUsize::new(0)),
            format,
        }
    }

    pub fn current(&self) -> usize {
        self.current.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }
}

impl core::EventSink for CliProgressReporter {
    fn emit(&self, event: core::PipelineEvent) {
        match &event {
            core::PipelineEvent::Start { total, .. } => {
                self.total.store(*total, Ordering::Relaxed);
            }
            core::PipelineEvent::Progress { current, total, .. } => {
                self.current.store(*current, Ordering::Relaxed);
                self.total.store(*total, Ordering::Relaxed);
            }
            _ => {}
        }

        if self.format == OutputFormat::Json {
            emit_json_pipeline_event(&event);
            return;
        }

        match event {
            core::PipelineEvent::FileStart {
                path,
                current,
                total,
                percent,
            } => {
                println!("  \x1b[90m[{}/{}] ({:.1}%)\x1b[0m {}", current, total, percent, path);
            }
            core::PipelineEvent::FileSuccess { path, character, .. } => {
                if let Some(char_name) = character {
                    println!("  \x1b[32m✓\x1b[0m {} \x1b[36m[{}]\x1b[0m", path, char_name);
                } else {
                    println!("  \x1b[32m✓\x1b[0m {}", path);
                }
            }
            core::PipelineEvent::FileSkipped { path, reason, .. } => {
                println!("  \x1b[90m- {} ({})\x1b[0m", path, reason);
            }
            core::PipelineEvent::FileError { path, error, .. } => {
                eprintln!("  \x1b[31m✗\x1b[0m {} ({})", path, error);
            }
            core::PipelineEvent::Log { level, message, .. } => {
                println!("  \x1b[90m[{}]\x1b[0m {}", level, message);
            }
            core::PipelineEvent::SlotFix {
                status,
                file,
                section,
                reason,
                changes,
                lines,
                item_id,
                ..
            } => match status {
                core::events::SlotFixStatus::Applied | core::events::SlotFixStatus::PinnedExisting => {
                    let tag = if status == core::events::SlotFixStatus::Applied {
                        tr("移位", "shifted")
                    } else {
                        tr("补齐锚点", "pinned")
                    };
                    println!(
                        "  \x1b[36m[slot]\x1b[0m {} \x1b[90m{} {}\x1b[0m ({} {})",
                        file,
                        section.as_deref().unwrap_or("-"),
                        reason.as_deref().unwrap_or(""),
                        changes.len(),
                        tag
                    );
                }
                core::events::SlotFixStatus::AmbiguousPending | core::events::SlotFixStatus::MixedEpochConflict => {
                    let is_conflict = status == core::events::SlotFixStatus::MixedEpochConflict;
                    let label = if is_conflict {
                        tr("行混杂冲突待确认", "line(s) conflict pending")
                    } else {
                        tr("行待确认", "line(s) pending")
                    };
                    println!(
                        "  \x1b[33m[slot:?]\x1b[0m {} \x1b[90m{} / {} ({} {})\x1b[0m",
                        file,
                        section.as_deref().unwrap_or("-"),
                        item_id.as_deref().unwrap_or("-"),
                        lines.len(),
                        label
                    );
                }
            },
            core::PipelineEvent::Finish { summary, .. } => {
                if let Some(s) = summary {
                    println!(
                        "\n  \x1b[32m{}: {}\x1b[0m | \x1b[90m{}: {}\x1b[0m | \x1b[31m{}: {}\x1b[0m  ({}ms)",
                        tr("成功", "success"),
                        s.success_count,
                        tr("跳过", "skipped"),
                        s.skipped_count,
                        tr("失败", "failed"),
                        s.failure_count,
                        s.elapsed_ms
                    );
                }
            }
            _ => {}
        }
    }
}

fn format_package_status(status: ModPackageStatus) -> &'static str {
    match status {
        ModPackageStatus::Fixed => tr("已修复", "FIXED"),
        ModPackageStatus::Skipped => tr("已跳过", "SKIPPED"),
        ModPackageStatus::PartialError => tr("部分异常", "PARTIAL"),
        ModPackageStatus::Failed => tr("失败", "FAILED"),
        ModPackageStatus::PreviewModified => tr("待修复", "WOULD FIX"),
        ModPackageStatus::PreviewClean => tr("无需改动", "CLEAN"),
    }
}

/// Prints a concise per-package summary and any diagnostics emitted during fix/preview.
pub fn render_fix_report_text(report: &core::FixReport) {
    if report.dry_run {
        println!(
            "\n  \x1b[36m[Dry-Run {}]\x1b[0m {}",
            tr("预览", "Preview"),
            tr(
                "未对磁盘写入任何文件或 .BAK 备份。",
                "No files or .BAK backups were written to disk."
            )
        );
    }

    if report.packages.is_empty() {
        return;
    }

    println!(
        "\n\x1b[1m{}\x1b[0m",
        tr("-- Mod 包处理概览 --", "-- Package Summary --")
    );
    for pkg in &report.packages {
        let color = match pkg.status {
            ModPackageStatus::Fixed | ModPackageStatus::PreviewModified => "\x1b[32m",
            ModPackageStatus::Skipped | ModPackageStatus::PreviewClean => "\x1b[90m",
            ModPackageStatus::PartialError => "\x1b[33m",
            ModPackageStatus::Failed => "\x1b[31m",
        };
        let chars_badge = if pkg.matched_characters.is_empty() {
            String::new()
        } else {
            format!(" [{}]", pkg.matched_characters.join(", "))
        };
        let fixers_badge = if pkg.applied_fixers.is_empty() {
            String::new()
        } else {
            format!(" -> {}", pkg.applied_fixers.join(", "))
        };
        println!(
            "  {color}[{}]\x1b[0m {}{} \x1b[90m(ini: {}, assets: {}{})\x1b[0m",
            format_package_status(pkg.status),
            pkg.display_name,
            chars_badge,
            pkg.modified_inis.len(),
            pkg.asset_changes.len(),
            fixers_badge
        );
    }

    if !report.diagnostics.is_empty() {
        println!("\n\x1b[33m{}\x1b[0m", tr("-- 诊断信息 --", "-- Diagnostics --"));
        for diag in &report.diagnostics {
            render_diagnostic_line(diag);
        }
    }
}

/// Prints static structural and dHash invariant check results.
pub fn render_verify_report_text(report: &core::VerifyReport) {
    println!(
        "\n  {}: {} | \x1b[32m{}: {}\x1b[0m | \x1b[31m{}: {}\x1b[0m | \x1b[33m{}: {}\x1b[0m",
        tr("检查文件", "Checked"),
        report.total_files,
        tr("干净", "Clean"),
        report.clean_files,
        tr("含错误", "Errors"),
        report.files_with_errors,
        tr("含警告", "Warnings"),
        report.files_with_warnings,
    );

    for file in &report.files {
        if file.diagnostics.is_empty() {
            continue;
        }
        println!("\n  \x1b[1m{}\x1b[0m", file.path.display());
        for diag in &file.diagnostics {
            render_diagnostic_line(diag);
        }
    }
}

fn render_diagnostic_line(diag: &core::Diagnostic) {
    let (badge, color) = match diag.severity {
        core::DiagnosticSeverity::Error => ("ERROR", "\x1b[31m"),
        core::DiagnosticSeverity::Warning => ("WARN", "\x1b[33m"),
        core::DiagnosticSeverity::Info => ("INFO", "\x1b[36m"),
    };
    let section_suffix = diag.section.as_deref().map(|s| format!(" [{s}]")).unwrap_or_default();
    println!(
        "    {color}[{badge}]\x1b[0m {}{section_suffix}: {}",
        diag.code, diag.message
    );
}

pub fn show_intro() {
    let lang = core::localization::config::get_lang();
    let config_ver = core::config::try_config()
        .map(|c| c.version_ref().current_version.clone())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

    println!(
        "\x1b[1;36m{} v{}\x1b[0m \x1b[90m(规则库 v{})\x1b[0m",
        tr("Wuwa Mod Fixer - 命令行模式", "Wuwa Mod Fixer - CLI Mode"),
        env!("CARGO_PKG_VERSION"),
        config_ver
    );

    let intro = core::localization::config::get_text("intro", &lang);
    if !intro.is_empty() && intro != "intro" {
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        for line in intro.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if trimmed.starts_with('*') || trimmed.starts_with('-') {
                    println!("  \x1b[32m{}\x1b[0m", trimmed);
                } else {
                    println!("  \x1b[1m{}\x1b[0m", trimmed);
                }
            }
        }
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
    }
    println!();
}

fn format_terminal_markdown(text: &str) -> String {
    let mut out = String::new();
    let mut in_code_block = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code_block = !in_code_block;
            if in_code_block {
                out.push_str("    \x1b[90m┌── [Engine.ini] ────────────────────────\x1b[0m\n");
            } else {
                out.push_str("    \x1b[90m└────────────────────────────────────────\x1b[0m\n");
            }
            continue;
        }

        if in_code_block {
            let colored_line = if trimmed.starts_with('[') && trimmed.ends_with(']') {
                format!("    \x1b[90m│\x1b[0m \x1b[1;33m{}\x1b[0m", trimmed)
            } else if trimmed.contains('=') {
                let parts: Vec<&str> = trimmed.splitn(2, '=').collect();
                format!(
                    "    \x1b[90m│\x1b[0m \x1b[32m{}\x1b[0m=\x1b[36m{}\x1b[0m",
                    parts[0], parts[1]
                )
            } else {
                format!("    \x1b[90m│\x1b[0m \x1b[37m{}\x1b[0m", trimmed)
            };
            out.push_str(&colored_line);
            out.push('\n');
            continue;
        }

        // Inline markdown formatting for bold and code
        let mut formatted = line.to_string();
        while let Some(start) = formatted.find('`') {
            if let Some(end) = formatted[start + 1..].find('`') {
                let code_content = &formatted[start + 1..start + 1 + end];
                let replacement = format!("\x1b[36m{}\x1b[0m", code_content);
                formatted.replace_range(start..start + 2 + end, &replacement);
            } else {
                break;
            }
        }
        while let Some(start) = formatted.find("**") {
            if let Some(end) = formatted[start + 2..].find("**") {
                let bold_content = &formatted[start + 2..start + 2 + end];
                let replacement = format!("\x1b[1;37m{}\x1b[0m", bold_content);
                formatted.replace_range(start..start + 4 + end, &replacement);
            } else {
                break;
            }
        }

        if formatted.trim_start().starts_with('>') {
            let clean = formatted.trim_start().trim_start_matches('>').trim();
            out.push_str(&format!("    \x1b[36m│\x1b[0m \x1b[90m{}\x1b[0m\n", clean));
        } else {
            out.push_str(&format!("    {}\n", formatted.trim_end()));
        }
    }
    out
}

pub fn show_detailed_notes() {
    let lang = core::localization::config::get_lang();
    println!("\n\x1b[1m{}\x1b[0m", tr("-- 更新说明 --", "-- Update Notes --"));
    println!("\x1b[90m--------------------------------------------------\x1b[0m");

    let intro = core::localization::config::get_text("intro", &lang);
    if !intro.is_empty() && intro != "intro" {
        println!(
            "  \x1b[1;32m{}\x1b[0m:\n{}",
            tr("当前版本修复更新内容", "Current Version Fix Updates"),
            format_terminal_markdown(intro.trim())
        );
    }

    let intro_note = core::localization::config::get_text("intro_note", &lang);
    if !intro_note.is_empty() && intro_note != "intro_note" {
        println!(
            "\n  \x1b[1;33m{}\x1b[0m:\n{}",
            tr(
                "游戏资源与 Engine.ini 设置要求",
                "Game Resources & Engine.ini Requirements"
            ),
            format_terminal_markdown(&intro_note)
        );
    }

    let graphics_note = core::localization::config::get_text("graphics_setting_note", &lang);
    if !graphics_note.is_empty() && graphics_note != "graphics_setting_note" {
        println!(
            "\n  \x1b[1;33m{}\x1b[0m:\n  {}",
            tr("画质预设注意事项", "Preset Notice"),
            graphics_note.trim()
        );
    }

    let compat_note = core::localization::config::get_text("compatibility_note", &lang);
    if !compat_note.is_empty() && compat_note != "compatibility_note" {
        println!(
            "\n  \x1b[90m{}\x1b[0m:\n{}",
            tr("旧版兼容模式说明", "Compatibility Mode Note"),
            format_terminal_markdown(&compat_note)
        );
    }

    println!(
        "\n  \x1b[36m{}\x1b[0m:\n  {}",
        tr("热重载提示", "Hot Reload Tip"),
        tr(
            "Mod 修复完成后，在游戏内按 F10 即可重新载入生效，无需重启游戏。",
            "After fixing, press F10 in-game to reload mods without restarting."
        )
    );

    println!("\x1b[90m--------------------------------------------------\x1b[0m\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use wuwa_mod_core::{EventSink, FixSummary, PipelineEvent};

    #[test]
    fn test_pipeline_event_and_report_json_serialization() {
        let start_ev = PipelineEvent::Start {
            mode: "fix".to_string(),
            total: 10,
            session_time: None,
        };
        let start_json = serde_json::to_string(&start_ev).unwrap();
        assert_eq!(start_json, r#"{"event":"start","mode":"fix","total":10}"#);

        let finish_ev = PipelineEvent::Finish {
            success: true,
            message: "Done".to_string(),
            summary: None,
        };
        let finish_json = serde_json::to_string(&finish_ev).unwrap();
        assert_eq!(finish_json, r#"{"event":"finish","success":true,"message":"Done"}"#);

        let fix_env = FixReportEnvelope {
            event: "fix_report",
            report: &core::FixReport {
                summary: FixSummary {
                    total_files: 1,
                    success_count: 1,
                    ..Default::default()
                },
                dry_run: true,
                ..Default::default()
            },
        };
        let fix_json = serde_json::to_string(&fix_env).unwrap();
        assert!(fix_json.contains(r#""event":"fix_report""#));
        assert!(fix_json.contains(r#""dry_run":true"#));
    }

    #[test]
    fn test_cli_event_sink_pipeline_events() {
        let reporter = CliProgressReporter::new(OutputFormat::Text);
        reporter.emit(PipelineEvent::Start {
            mode: "fix".to_string(),
            total: 10,
            session_time: None,
        });
        assert_eq!(reporter.total(), 10);
        assert_eq!(reporter.current(), 0);

        reporter.emit(PipelineEvent::Progress {
            current: 4,
            total: 10,
            percent: 40.0,
            status_text: None,
        });
        assert_eq!(reporter.current(), 4);
    }
}

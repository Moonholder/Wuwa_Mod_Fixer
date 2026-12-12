// src-cli/src/runner.rs
// Non-interactive CLI workflow orchestration built directly on core::FixApplicationService.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
};

use wuwa_mod_core::{self as core, FixApplicationService, FixRequest};

use crate::{
    args::{CliArgs, OutputFormat, clean_path},
    i18n::tr,
    interactive,
    output::{
        CliProgressReporter, emit_json_finish, emit_json_fix_report, emit_json_pipeline_event, emit_json_verify_report,
        render_fix_report_text, render_verify_report_text,
    },
};

pub fn run_direct_fix(args: &CliArgs) {
    let is_json = args.format == OutputFormat::Json;
    let path = clean_path(args.path.as_deref().unwrap_or_default());
    if !Path::new(&path).is_dir() {
        if is_json {
            emit_json_finish(false, "Invalid directory path.");
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                tr("错误：无效的文件夹路径。", "Error: Invalid directory path.")
            );
        }
        std::process::exit(1);
    }

    if args.derived_hashes && args.stable_texture {
        if is_json {
            emit_json_finish(
                false,
                "'--derived-hashes' and '--stable-texture' are mutually exclusive.",
            );
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                tr(
                    "错误：'--derived-hashes' 与 '--stable-texture' 不能同时启用。",
                    "Error: '--derived-hashes' and '--stable-texture' are mutually exclusive."
                )
            );
        }
        std::process::exit(1);
    }

    if !is_json {
        let mode_title = if args.dry_run {
            tr(
                "Wuwa Mod Fixer - 预检预览模式 (Dry-Run)",
                "Wuwa Mod Fixer - Preview Mode (Dry-Run)",
            )
        } else {
            tr("Wuwa Mod Fixer - 直接修复模式", "Wuwa Mod Fixer - Direct Fix Mode")
        };
        println!("\x1b[1m{}\x1b[0m", mode_title);
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        println!("  {}: {}", tr("路径", "Path"), path);
        println!(
            "  {}: {}",
            tr(
                "dHash 体系转换 (需 XXMI-DLL v1.4.6 / v1.3.3+)",
                "dHash Conversion (XXMI-DLL v1.4.6 / v1.3.3+)"
            ),
            if args.to_fixer_options().enable_dhash_convert {
                "✓"
            } else {
                "✗"
            }
        );
        println!(
            "  {}: {}",
            tr("补全贴图状态", "Derived Hashes"),
            if args.derived_hashes { "✓" } else { "✗" }
        );
        println!(
            "  {}: {}",
            tr("应用稳定纹理", "Stable Texture"),
            if args.stable_texture { "✓" } else { "✗" }
        );
        println!(
            "  {}: {}",
            tr("修复爱弥斯机兵", "Aemeath Mech Fix"),
            if args.aemeath_mech { "✓" } else { "✗" }
        );
        println!(
            "  {}: {}",
            tr("模组破洞/部位缺失修复", "Fix Mesh Holes/Missing Parts"),
            if args.rendering_33 { "✓" } else { "✗" }
        );
        println!(
            "  {}: {}",
            tr("风主眼部修复", "Aero Eye Fix"),
            match args.aero_fix {
                1 => tr("TexCoord 覆盖", "TexCoord Override"),
                2 => tr("贴图镜像反转", "Texture Mirror Flip"),
                _ => tr("关闭", "Disabled"),
            }
        );
        println!(
            "  {}: {}",
            tr("歧义槽位策略", "Slot Overlap Policy"),
            match args.slot_policy().unwrap_or_default() {
                core::slot_fix::OverlapPolicy::Ask => tr("结束时询问", "Ask at the end"),
                core::slot_fix::OverlapPolicy::ShiftAll => tr("全部按旧版移位", "Shift all (old)"),
                core::slot_fix::OverlapPolicy::KeepAllAndPin => tr("全部按新版保留", "Keep all (new)"),
                core::slot_fix::OverlapPolicy::SkipAll => tr("全部跳过", "Skip all"),
            }
        );
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        println!("\n\x1b[90m{}\x1b[0m", tr("处理中...", "Processing..."));
    }

    let progress = Arc::new(CliProgressReporter::new(args.format));
    let cancel_token = Arc::new(AtomicBool::new(false));
    let req = FixRequest::new(&path, args.to_fixer_options());
    let service = FixApplicationService::from_global_config();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if args.dry_run {
            service.preview(&req, progress, cancel_token)
        } else {
            service.execute(&req, progress, cancel_token)
        }
    }));

    match result {
        Ok(report) => {
            if is_json {
                emit_json_fix_report(&report);
            } else {
                if report.summary.total_files == 0 {
                    println!(
                        "\n\x1b[33m{}\x1b[0m",
                        tr(
                            "未在目标目录中找到可处理的 .ini 文件，请确认路径正确且已解压。",
                            "No processable .ini files found in target directory. Please verify the path and ensure it is extracted."
                        )
                    );
                }
                render_fix_report_text(&report);
                if args.dry_run {
                    if !report.summary.ambiguous_items.is_empty() {
                        interactive::print_ambiguous_report(&report.summary.ambiguous_items);
                    }
                } else {
                    interactive::resolve_ambiguous_interactively(&report.summary);
                }
            }
            if report.summary.failure_count > 0 {
                std::process::exit(1);
            }
        }
        Err(e) => {
            if is_json {
                let err_msg = e
                    .downcast_ref::<String>()
                    .map(|s| s.as_str())
                    .or_else(|| e.downcast_ref::<&str>().copied())
                    .unwrap_or("Unexpected error during mod fixing");
                emit_json_finish(false, err_msg);
            } else {
                eprintln!("\x1b[31m{}\x1b[0m", tr("发生未预期异常", "Unexpected error"));
            }
            std::process::exit(1);
        }
    }
}

pub fn run_direct_verify(args: &CliArgs) {
    let is_json = args.format == OutputFormat::Json;
    let path = clean_path(args.path.as_deref().unwrap_or_default());
    let dir = Path::new(&path);

    if !dir.is_dir() {
        if is_json {
            emit_json_finish(false, "Invalid directory path.");
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                tr("错误：无效的文件夹路径。", "Error: Invalid directory path.")
            );
        }
        std::process::exit(1);
    }

    if !is_json {
        println!(
            "\x1b[1m{}\x1b[0m",
            tr(
                "Wuwa Mod Fixer - 静态结构校验模式",
                "Wuwa Mod Fixer - Static Verify Mode"
            )
        );
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        println!("  {}: {}", tr("路径", "Path"), path);
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
    }

    let report = FixApplicationService::new(HashMap::new()).verify_directory(dir);

    if is_json {
        emit_json_verify_report(&report);
        emit_json_finish(
            report.files_with_errors == 0,
            format!(
                "Verified {} file(s): {} clean, {} with errors, {} with warnings.",
                report.total_files, report.clean_files, report.files_with_errors, report.files_with_warnings
            ),
        );
    } else {
        render_verify_report_text(&report);
    }

    if report.files_with_errors > 0 {
        std::process::exit(1);
    }
}

fn canonical_path_eq(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

pub fn run_direct_rollback(args: &CliArgs) {
    let is_json = args.format == OutputFormat::Json;
    let path = clean_path(args.path.as_deref().unwrap_or_default());
    let dir = Path::new(&path);

    if !dir.is_dir() {
        if is_json {
            emit_json_finish(false, "Invalid directory path.");
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                tr("错误：无效的文件夹路径。", "Error: Invalid directory path.")
            );
        }
        std::process::exit(1);
    }

    let has_fix_options =
        args.derived_hashes || args.stable_texture || args.aemeath_mech || args.rendering_33 || args.aero_fix > 0;
    if has_fix_options {
        if is_json {
            emit_json_finish(
                false,
                "'--rollback' cannot be used with fix options. Run rollback separately.",
            );
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                tr(
                    "错误：'--rollback' 不能与修复选项同时使用，请单独执行回滚。",
                    "Error: '--rollback' cannot be used with fix options. Run rollback separately."
                )
            );
        }
        std::process::exit(1);
    }

    if !is_json {
        println!(
            "\x1b[1m{}\x1b[0m",
            tr("Wuwa Mod Fixer - 回滚模式", "Wuwa Mod Fixer - Rollback Mode")
        );
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        println!("  {}: {}", tr("路径", "Path"), path);
        println!("\x1b[90m{}\x1b[0m", tr("扫描备份文件...", "Scanning backup files..."));
    }

    if let Some(pkg_arg) = &args.package {
        let candidate = Path::new(&clean_path(pkg_arg)).to_path_buf();
        let pkg_path: PathBuf = if candidate.is_absolute() {
            candidate
        } else {
            dir.join(candidate)
        };

        let packages = match core::rollback::scan_backups_by_package(dir) {
            Ok(p) => p,
            Err(e) => {
                if is_json {
                    emit_json_finish(false, e.to_string());
                } else {
                    eprintln!(
                        "\x1b[31m{} {}\x1b[0m",
                        tr("扫描备份失败:", "Failed to scan backups:"),
                        e
                    );
                }
                std::process::exit(1);
            }
        };

        let Some(pkg) = packages
            .into_iter()
            .find(|p| canonical_path_eq(&p.package_root, &pkg_path) || p.display_name == pkg_arg.replace('\\', "/"))
        else {
            let msg = format!("No backup groups found for package '{pkg_arg}'.");
            if is_json {
                emit_json_finish(false, &msg);
            } else {
                eprintln!("\x1b[31m{}\x1b[0m", msg);
            }
            std::process::exit(1);
        };

        let latest_key = pkg.latest_group_key.clone();
        let file_count = pkg.groups.first().map(|g| g.files.len()).unwrap_or(pkg.total_files);
        if is_json {
            emit_json_pipeline_event(&core::PipelineEvent::Start {
                mode: "rollback".to_string(),
                total: file_count,
                session_time: Some(latest_key.clone()),
            });
        } else {
            println!(
                "  {}: {} ({} | {} {})",
                tr("单包回滚目标", "Package rollback target"),
                pkg.display_name,
                latest_key,
                file_count,
                tr("个文件", "files")
            );
            println!("\x1b[90m--------------------------------------------------\x1b[0m");
            println!("\n\x1b[90m{}\x1b[0m", tr("正在回滚...", "Rolling back..."));
        }

        match core::rollback::execute_package_rollback(dir, &pkg.package_root, &latest_key) {
            Ok(_) => {
                if is_json {
                    emit_json_finish(true, format!("Rollback completed for package '{}'.", pkg.display_name));
                } else {
                    println!("\x1b[32m{}\x1b[0m", tr("单包回滚完成。", "Package rollback completed."));
                }
            }
            Err(e) => {
                if is_json {
                    emit_json_finish(false, e.to_string());
                } else {
                    eprintln!("\x1b[31m{} {}\x1b[0m", tr("回滚失败:", "Rollback failed:"), e);
                }
                std::process::exit(1);
            }
        }
        return;
    }

    let backups = core::rollback::scan_backups(dir).unwrap_or_default();
    if backups.is_empty() {
        if is_json {
            emit_json_finish(true, "No backup files found. Nothing to rollback.");
        } else {
            println!(
                "\x1b[33m{}\x1b[0m",
                tr(
                    "未找到可用的备份文件 (.BAK)，无需回滚。",
                    "No backup files (.BAK) found. Nothing to rollback."
                )
            );
        }
        return;
    }

    let latest = &backups[0];
    if is_json {
        emit_json_pipeline_event(&core::PipelineEvent::Start {
            mode: "rollback".to_string(),
            total: latest.files.len(),
            session_time: Some(latest.group_key.clone()),
        });
    } else {
        println!(
            "  {}: {}  ({} {})",
            tr("回滚目标", "Rollback target"),
            latest.group_key,
            latest.files.len(),
            tr("个文件", "files")
        );
        println!("\x1b[90m--------------------------------------------------\x1b[0m");
        println!("\n\x1b[90m{}\x1b[0m", tr("正在回滚...", "Rolling back..."));
    }

    match core::rollback::execute_rollback(dir, &latest.group_key) {
        Ok(_) => {
            if is_json {
                emit_json_finish(true, "Rollback completed.");
            } else {
                println!("\x1b[32m{}\x1b[0m", tr("回滚完成。", "Rollback completed."));
            }
        }
        Err(e) => {
            if is_json {
                emit_json_finish(false, e.to_string());
            } else {
                eprintln!("\x1b[31m{} {}\x1b[0m", tr("回滚失败:", "Rollback failed:"), e);
            }
            std::process::exit(1);
        }
    }
}

/// Headless phase 2 (`--resolve-session <ts> --shift-ids ... --keep-ids ...`).
pub fn run_resolve_session(args: &CliArgs, session_ts: &str) {
    let is_json = args.format == OutputFormat::Json;
    let cfg = core::config::config();
    match core::slot_fix::resolve_session(session_ts, cfg.characters_ref(), &args.shift_ids, &args.keep_ids) {
        Ok((touched, changed)) => {
            if is_json {
                emit_json_finish(
                    true,
                    format!("Resolved {changed} of {touched} ambiguous slot component(s) in session '{session_ts}'."),
                );
            } else {
                println!(
                    "\x1b[32m{}\x1b[0m {} / {}",
                    tr("歧义槽位已固化:", "Ambiguous slots resolved:"),
                    changed,
                    touched
                );
            }
        }
        Err(e) => {
            if is_json {
                emit_json_finish(false, e.to_string());
            } else {
                eprintln!("\x1b[31m{} {}\x1b[0m", tr("固化失败:", "Resolve failed:"), e);
            }
            std::process::exit(1);
        }
    }
}

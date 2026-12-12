// src-cli/src/interactive.rs
// Interactive terminal (TUI) flows delegating execution, verification, and rollback to src-core.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

use inquire::{Confirm, MultiSelect, Select, Text};
use wuwa_mod_core::{
    self as core, FixApplicationService, FixRequest, FixerOptions,
    settings::{UserSettings, load_settings, save_settings},
};

use crate::{
    args::{OutputFormat, clean_path},
    i18n::tr,
    output::{CliProgressReporter, render_fix_report_text, render_verify_report_text, show_detailed_notes, show_intro},
};

pub fn ask_load_remote() -> bool {
    Confirm::new(tr("联网获取最新配置?", "Fetch latest config from internet?"))
        .with_default(true)
        .prompt()
        .unwrap_or(false)
}

pub fn run_interactive(rt: &tokio::runtime::Runtime) {
    let mut settings = load_settings();

    show_intro();

    loop {
        let opt_fix = tr("一键修复", "Start Fix").to_string();
        let opt_preview = tr("预检预览 (Dry-Run)", "Preview Changes (Dry-Run)").to_string();
        let opt_verify = tr("静态结构校验", "Verify Mod INIs").to_string();
        let opt_rollback = tr("回滚管理", "Rollback Manager").to_string();
        let opt_update = tr("更新配置", "Update Config").to_string();
        let opt_notes = tr("更新说明", "View Update Notes & Notice").to_string();
        let opt_exit = tr("退出程序", "Exit").to_string();

        let options = vec![
            opt_fix.clone(),
            opt_preview.clone(),
            opt_verify.clone(),
            opt_rollback.clone(),
            opt_update.clone(),
            opt_notes.clone(),
            opt_exit.clone(),
        ];

        let ans = Select::new(tr("请选择操作:", "Select Action:"), options).prompt();
        match ans {
            Ok(choice) if choice == opt_fix => run_fix_or_preview_flow(&mut settings, false),
            Ok(choice) if choice == opt_preview => run_fix_or_preview_flow(&mut settings, true),
            Ok(choice) if choice == opt_verify => run_verify_flow(&mut settings),
            Ok(choice) if choice == opt_rollback => run_rollback_flow(&mut settings),
            Ok(choice) if choice == opt_update => run_update_flow(rt),
            Ok(choice) if choice == opt_notes => show_detailed_notes(),
            Ok(choice) if choice == opt_exit => break,
            Err(_) => break,
            _ => {}
        }
    }
}

fn prompt_valid_folder(settings: &mut UserSettings, prompt_new: &str, prompt_with_last: &str) -> Option<String> {
    let default = settings.last_folder.as_deref().unwrap_or(".");
    let prompt_msg = if let Some(last) = &settings.last_folder {
        format!("{prompt_with_last} [{last}]:")
    } else {
        prompt_new.to_string()
    };

    let path = loop {
        match Text::new(&prompt_msg).with_default(default).prompt() {
            Ok(p) => {
                let c = clean_path(&p);
                if Path::new(&c).is_dir() {
                    break c;
                }
                println!(
                    "\x1b[31m{}\x1b[0m",
                    tr("错误：无效的文件夹路径。", "Error: Invalid directory path.")
                );
            }
            Err(_) => return None,
        }
    };

    settings.last_folder = Some(path.clone());
    save_settings(settings);
    Some(path)
}

fn run_fix_or_preview_flow(settings: &mut UserSettings, dry_run: bool) {
    let Some(path) = prompt_valid_folder(
        settings,
        tr(
            "输入 Mod 文件夹路径 (可直接拖放):",
            "Enter Mod folder path (drag & drop supported):",
        ),
        tr(
            "输入 Mod 文件夹路径 (支持拖放，回车使用上次路径)",
            "Enter Mod folder path (drag & drop supported, Enter to use last)",
        ),
    ) else {
        return;
    };

    let dir = Path::new(&path);
    let ini_count = core::ModFixer::discover_target_files(dir).len();

    if ini_count == 0 {
        println!(
            "\n\x1b[33m{}\x1b[0m\n",
            tr(
                "未在目标目录中找到可处理的 .ini 文件，请确认路径正确且已解压。",
                "No processable .ini files found in target directory. Please verify the path and ensure it is extracted."
            )
        );
        return;
    }

    println!(
        "\n  \x1b[32m✓\x1b[0m {} ({} {})",
        tr("目标目录已识别", "Target directory verified"),
        ini_count,
        tr("个 Mod 配置文件", "mod .ini file(s)")
    );

    print_fix_options_help();

    let opt_dhash = tr(
        "dHash 新版体系转换 (默认开启 / 推荐 XXMI-DLL v1.4.6)",
        "dHash System Conversion (Default On / recommends XXMI-DLL v1.4.6)",
    )
    .to_string();
    let opt_tex = tr(
        "补全贴图状态 (仅关闭 dHash 时生效)",
        "Add Derived Hashes (legacy non-dHash mode only)",
    )
    .to_string();
    let opt_aemeath = tr("修复爱弥斯机兵形态的模型异常", "Fix Aemeath's mech form model error").to_string();
    let opt_rendering = tr("模组破洞/部位缺失修复", "Fix Mesh Holes / Missing Parts").to_string();
    let opt_aero = tr("女漂-风主形态眼部修复", "Aero FemaleRover Eye Fix").to_string();

    let default_indices: Vec<usize> = if settings.is_dhash_convert_enabled() {
        vec![0]
    } else {
        Vec::new()
    };

    let selected = match MultiSelect::new(
        tr(
            "选择修复选项 (空格勾选/取消, 回车确认):",
            "Select fix options (Space toggle, Enter confirm):",
        ),
        vec![&opt_dhash, &opt_tex, &opt_aemeath, &opt_rendering, &opt_aero],
    )
    .with_default(&default_indices)
    .prompt()
    {
        Ok(s) => s,
        Err(_) => return,
    };

    let enable_dhash = selected.contains(&&opt_dhash);
    let enable_tex = !enable_dhash && selected.contains(&&opt_tex);
    let enable_stable = false;
    let enable_aemeath = selected.contains(&&opt_aemeath);
    let enable_rendering = selected.contains(&&opt_rendering);
    let enable_aero = selected.contains(&&opt_aero);

    settings.enable_dhash_convert = Some(enable_dhash);
    save_settings(settings);

    let aero_mode = if enable_aero {
        let m1 = tr("TexCoord 覆盖", "TexCoord Override").to_string();
        let m2 = tr("贴图镜像反转", "Texture Mirror Flip").to_string();
        let sel = Select::new(
            tr(
                "选择风主眼部修复方式 (若一种无效请回滚换另一种):",
                "Select Aero fix method (if issues occur, rollback and try the other):",
            ),
            vec![m1.clone(), m2.clone()],
        )
        .prompt()
        .unwrap_or_else(|_| m1.clone());
        if sel == m1 { 1u8 } else { 2u8 }
    } else {
        0
    };

    println!("\n\x1b[90m{}\x1b[0m", tr("处理中...", "Processing..."));
    let progress = Arc::new(CliProgressReporter::new(OutputFormat::Text));
    let cancel_token = Arc::new(AtomicBool::new(false));
    let options = FixerOptions::new(enable_tex, enable_stable, enable_aemeath, enable_rendering, aero_mode)
        .with_dhash_convert(enable_dhash)
        .with_dry_run(dry_run);
    let req = FixRequest::new(&path, options);
    let service = FixApplicationService::from_global_config();

    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let report = if dry_run {
            service.preview(&req, progress, cancel_token)
        } else {
            service.execute(&req, progress, cancel_token)
        };
        render_fix_report_text(&report);
        if dry_run {
            if !report.summary.ambiguous_items.is_empty() {
                print_ambiguous_report(&report.summary.ambiguous_items);
            }
        } else {
            resolve_ambiguous_interactively(&report.summary);
        }
    }));

    if !dry_run {
        println!(
            "\n  \x1b[90m{}\x1b[0m\n",
            tr(
                "提示：修改已保存，游戏内按 F10 即可热重载生效。若效果异常可随时在主菜单中使用「回滚管理」一键还原。",
                "Notice: Fix applied. Press F10 in-game to reload. If issues occur, use 'Rollback Manager' in main menu to revert."
            )
        );
    } else {
        println!();
    }
}

fn run_verify_flow(settings: &mut UserSettings) {
    let Some(path) = prompt_valid_folder(
        settings,
        tr("输入要校验的 Mod 文件夹路径:", "Enter Mod folder to verify:"),
        tr(
            "输入要校验的 Mod 文件夹路径 (回车使用上次路径)",
            "Enter Mod folder to verify (Enter to use last)",
        ),
    ) else {
        return;
    };

    println!("\x1b[90m{}\x1b[0m", tr("扫描并校验中...", "Scanning and verifying..."));
    let report = FixApplicationService::new(HashMap::new()).verify_directory(Path::new(&path));
    render_verify_report_text(&report);
    println!();
}

fn print_fix_options_help() {
    println!("\n\x1b[1m{}\x1b[0m", tr("-- 修复选项说明 --", "-- Fix Options Info --"));

    println!(
        "  \x1b[1m{}\x1b[0m",
        tr(
            "dHash 新版体系转换 (默认开启 / 推荐 XXMI-DLL v1.4.6，最低 v1.3.3+)",
            "dHash System Conversion (Default On / recommends XXMI-DLL v1.4.6, min v1.3.3+)"
        )
    );
    println!(
        "    \x1b[90m{}\x1b[0m",
        tr(
            "自动将旧版 8 位贴图 Hash、ps-t 槽位及旧版 RabbitFX 纹理替换迁移为 Filter 视觉匹配（跨版本/画质/LOD 免维护；若仍使用旧版 XXMI-DLL 请取消勾选）",
            "Migrates legacy 8-char hashes, ps-t slots, and RabbitFX texture swaps into visual dHash Filters (resilient across patches/quality/LODs; uncheck for older XXMI-DLL)"
        )
    );

    println!(
        "  \x1b[1m{}\x1b[0m",
        tr(
            "补全贴图状态 (仅关闭 dHash 时生效)",
            "Add Derived Hashes (Legacy non-dHash mode only)"
        )
    );
    println!(
        "    \x1b[90m{}\x1b[0m",
        tr(
            "仅用于未启用 dHash 的传统模式兜底，为少数重点维护角色补全额外状态 Hash",
            "Legacy fallback when dHash is disabled; adds derived state hashes for selected maintained characters"
        )
    );

    println!(
        "  \x1b[1m{}\x1b[0m",
        tr("修复爱弥斯机兵形态的模型异常", "Fix Aemeath's mech form model error")
    );
    println!(
        "    \x1b[90m{}\x1b[0m",
        tr(
            "不要对正常的爱弥斯机兵模组启用此功能，不要重复修复",
            "Do not enable this function for Aemeath mech mods that are already normal, do not repeat the fix"
        )
    );

    println!(
        "  \x1b[1m{}\x1b[0m",
        tr("模组破洞/部位缺失修复", "Fix Mesh Holes / Missing Parts")
    );
    println!(
        "    \x1b[90m{}\x1b[0m",
        tr(
            "修复在游戏 3.3 版本后因为旧Mod中Color1的脏数据导致身体部位未显示或破洞的问题。",
            "Fix missing body parts or mesh holes caused by old WWMI export data after version 3.3+."
        )
    );

    println!(
        "  \x1b[1m{}\x1b[0m",
        tr("女漂-风主形态眼部修复", "Aero FemaleRover Eye Fix")
    );
    println!(
        "    \x1b[90m{}\x1b[0m\n",
        tr(
            "确保你的 mod 存在此问题，否则不要开启!",
            "Make sure your mod has this problem, otherwise don't enable!"
        )
    );
}

fn format_display_timestamp(group_key: &str) -> String {
    if group_key.len() >= 16 {
        let mut s = group_key.to_string();
        s.replace_range(13..14, ":");
        s
    } else {
        group_key.to_string()
    }
}

fn confirm_rollback() -> bool {
    if !Confirm::new(tr(
        "确定要执行回滚吗？(当前修复将被覆盖)",
        "Are you sure? (Current fixes will be overwritten)",
    ))
    .with_default(false)
    .prompt()
    .unwrap_or(false)
    {
        println!("\x1b[90m{}\x1b[0m\n", tr("已取消。", "Canceled."));
        return false;
    }
    true
}

fn run_rollback_flow(settings: &mut UserSettings) {
    let Some(path) = prompt_valid_folder(
        settings,
        tr("输入 Mod 文件夹路径以扫描备份:", "Enter Mod folder to scan backups:"),
        tr(
            "输入 Mod 文件夹路径以扫描备份 (回车使用上次路径)",
            "Enter Mod folder to scan backups (Enter to use last)",
        ),
    ) else {
        return;
    };

    let dir = Path::new(&path);
    println!("\x1b[90m{}\x1b[0m", tr("扫描中...", "Scanning..."));
    let backups = core::rollback::scan_backups(dir).unwrap_or_default();
    let pkg_backups = core::rollback::scan_backups_by_package(dir).unwrap_or_default();

    if backups.is_empty() {
        println!(
            "\x1b[33m{}\x1b[0m\n",
            tr(
                "未找到可用的备份文件 (.BAK)，无需回滚。",
                "No backup files (.BAK) found. Nothing to rollback."
            )
        );
        return;
    }

    let opt_restore_all = tr("全部还原 (还原到最初状态)", "Restore All (to earliest)").to_string();
    let opt_back = tr("返回上一级", "Go Back").to_string();

    enum RollbackChoice {
        All(String),
        GlobalGroup(String),
        SinglePackage(std::path::PathBuf, String, String),
        Back,
    }

    let mut labels = vec![opt_restore_all];
    let mut actions = vec![RollbackChoice::All(backups.last().unwrap().group_key.clone())];

    if pkg_backups.len() > 1 {
        for pkg in &pkg_backups {
            labels.push(format!(
                "[{}] {} ({} | {} {})",
                tr("单包", "Pkg"),
                pkg.display_name,
                format_display_timestamp(&pkg.latest_group_key),
                pkg.total_files,
                tr("个备份", "backups")
            ));
            actions.push(RollbackChoice::SinglePackage(
                pkg.package_root.clone(),
                pkg.latest_group_key.clone(),
                pkg.display_name.clone(),
            ));
        }
    }

    for b in &backups {
        labels.push(format!(
            "{}  ({} {})",
            format_display_timestamp(&b.group_key),
            b.files.len(),
            tr("个文件", "files")
        ));
        actions.push(RollbackChoice::GlobalGroup(b.group_key.clone()));
    }

    labels.push(opt_back);
    actions.push(RollbackChoice::Back);

    if let Ok(choice) = Select::new(tr("选择要回滚的备份:", "Select backup to restore:"), labels.clone()).prompt()
    {
        let Some(idx) = labels.iter().position(|x| x == &choice) else {
            return;
        };
        match &actions[idx] {
            RollbackChoice::Back => {}
            RollbackChoice::All(group_key) => {
                if !confirm_rollback() {
                    return;
                }
                println!(
                    "\x1b[90m{} {}\x1b[0m",
                    tr("正在还原全部...", "Restoring all..."),
                    group_key
                );
                match core::rollback::execute_rollback(dir, group_key) {
                    Ok(_) => println!("\x1b[32m{}\x1b[0m\n", tr("回滚完成。", "Rollback completed.")),
                    Err(e) => println!("\x1b[31m{} {}\x1b[0m\n", tr("回滚失败:", "Rollback failed:"), e),
                }
            }
            RollbackChoice::GlobalGroup(group_key) => {
                if !confirm_rollback() {
                    return;
                }
                println!("\x1b[90m{} {}\x1b[0m", tr("正在回滚...", "Rolling back..."), group_key);
                match core::rollback::execute_rollback(dir, group_key) {
                    Ok(_) => println!("\x1b[32m{}\x1b[0m\n", tr("回滚完成。", "Rollback completed.")),
                    Err(e) => println!("\x1b[31m{} {}\x1b[0m\n", tr("回滚失败:", "Rollback failed:"), e),
                }
            }
            RollbackChoice::SinglePackage(pkg_root, group_key, name) => {
                if !confirm_rollback() {
                    return;
                }
                println!(
                    "\x1b[90m{} {} ({})\x1b[0m",
                    tr("正在回滚单包:", "Rolling back package:"),
                    name,
                    group_key
                );
                match core::rollback::execute_package_rollback(dir, pkg_root, group_key) {
                    Ok(_) => println!(
                        "\x1b[32m{}\x1b[0m\n",
                        tr("单包回滚完成。", "Package rollback completed.")
                    ),
                    Err(e) => println!("\x1b[31m{} {}\x1b[0m\n", tr("回滚失败:", "Rollback failed:"), e),
                }
            }
        }
    }
}

fn run_update_flow(rt: &tokio::runtime::Runtime) {
    println!("\x1b[90m{}\x1b[0m", tr("检查更新中...", "Checking for updates..."));
    rt.block_on(async {
        let _ = core::config::force_reload_remote_config().await;
        match core::config::check_update_status() {
            core::config::UpdateStatus::NoUpdate => {
                println!(
                    "\x1b[32m{}\x1b[0m\n",
                    tr("配置与程序均已是最新。", "Config and program are up-to-date.")
                );
                show_intro();
            }
            core::config::UpdateStatus::OptionalUpdate(ver, url) => println!(
                "\x1b[33m{} v{}\n{}: {}\x1b[0m\n",
                tr("发现新版本", "New version"),
                ver,
                tr("下载", "Download"),
                url
            ),
            core::config::UpdateStatus::MandatoryUpdate(ver, url) => println!(
                "\x1b[31m{} v{}\n{}: {}\x1b[0m\n",
                tr("必须更新以适配配置", "Mandatory update"),
                ver,
                tr("下载", "Download"),
                url
            ),
        }
    });
}

/// Prints the phase 1 ambiguity queue grouped by mod folder.
pub fn print_ambiguous_report(items: &[core::slot_fix::AmbiguousSlotItem]) {
    let mut groups: Vec<(String, Vec<(usize, &core::slot_fix::AmbiguousSlotItem)>)> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let key = if item.mod_folder_name.is_empty() {
            item.rel_ini_path.clone()
        } else {
            item.mod_folder_name.clone()
        };
        match groups.iter_mut().find(|(k, _)| k == &key) {
            Some((_, bucket)) => bucket.push((idx, item)),
            None => groups.push((key, vec![(idx, item)])),
        }
    }

    println!(
        "\n\x1b[33m{}\x1b[0m",
        tr(
            "待确认槽位状态 (以下模组既无锚点、无联动、也无历史备份可反查):",
            "Slot state needs confirmation (no anchor, no co-mutation, no backup lineage):"
        )
    );
    for (folder, bucket) in groups {
        println!("  \x1b[1m{}\x1b[0m", folder);
        for (idx, item) in bucket {
            println!(
                "    \x1b[90m[{}]\x1b[0m {} :: \x1b[36m{}\x1b[0m  \x1b[90m(id {})\x1b[0m",
                idx + 1,
                item.rel_ini_path,
                item.section_name,
                item.item_id
            );
            if let Some(conflict) = &item.conflict_reason {
                println!("         \x1b[31m[!] {}\x1b[0m", conflict);
            }
            for line in &item.affected_lines {
                println!(
                    "         \x1b[90mL{}:\x1b[0m {}  \x1b[90m-> {} | orig={}\x1b[0m",
                    line.line_number, line.raw_code, line.if_shifted_slot, line.if_kept_orig_slot
                );
            }
        }
    }
}

/// Interactive phase 2 (text mode + TTY only).
pub fn resolve_ambiguous_interactively(summary: &core::FixSummary) {
    use std::io::IsTerminal;

    let items = &summary.ambiguous_items;
    if items.is_empty() || !std::io::stdin().is_terminal() {
        return;
    }
    let Some(session_ts) = summary.session_ts.clone() else {
        return;
    };

    print_ambiguous_report(items);

    let answer = Text::new(tr(
        "输入 [s] 全部按旧版移位 / [k] 全部按新版保留并锁定 / [n] 全部跳过 / 或输入序号(如 1,3)指定移位项:",
        "Enter [s] shift all (old version) / [k] keep & pin all (new version) / [n] skip all / or indices (e.g. 1,3) to shift:",
    ))
    .with_default("n")
    .prompt();

    let Ok(answer) = answer else { return };
    let answer = answer.trim().to_ascii_lowercase();

    let decisions: Vec<(usize, core::slot_fix::OverlapDecision)> = match answer.as_str() {
        "s" | "shift" => (0..items.len())
            .map(|i| (i, core::slot_fix::OverlapDecision::Shift))
            .collect(),
        "k" | "keep" => (0..items.len())
            .map(|i| (i, core::slot_fix::OverlapDecision::KeepAndPin))
            .collect(),
        "" | "n" | "skip" => Vec::new(),
        other => other
            .split(',')
            .filter_map(|part| part.trim().parse::<usize>().ok())
            .filter(|n| *n >= 1 && *n <= items.len())
            .map(|n| (n - 1, core::slot_fix::OverlapDecision::Shift))
            .collect(),
    };

    if decisions.is_empty() {
        println!(
            "  \x1b[90m{}\x1b[0m\n",
            tr(
                "已跳过，未修改任何歧义组件。可稍后使用 --resolve-session 继续。",
                "Skipped. No ambiguous component was modified. Resume later with --resolve-session."
            )
        );
        return;
    }

    let cfg = core::config::config();
    let chars = cfg.characters_ref();
    let (mut ok, mut failed) = (0usize, 0usize);
    for (idx, decision) in &decisions {
        let item = &items[*idx];
        let Some(rule) = core::slot_fix::find_rule(chars, &item.rule_id) else {
            failed += 1;
            continue;
        };
        let Some(char_cfg) = chars
            .values()
            .find(|c| c.slot_fix.as_ref().map(|r| r.rule_id == item.rule_id).unwrap_or(false))
        else {
            failed += 1;
            continue;
        };
        match core::slot_fix::resolve_ambiguous_item(item, rule, char_cfg, *decision, &session_ts) {
            Ok(true) => {
                ok += 1;
                println!(
                    "  \x1b[32m✓\x1b[0m {} :: {} \x1b[90m({})\x1b[0m",
                    item.rel_ini_path,
                    item.section_name,
                    match decision {
                        core::slot_fix::OverlapDecision::Shift => tr("旧版移位", "shifted (old version)").to_string(),
                        core::slot_fix::OverlapDecision::KeepAndPin => tr("新版保留", "kept (new version)").to_string(),
                        core::slot_fix::OverlapDecision::Epoch(ep) => format!("epoch {ep}"),
                    }
                );
            }
            Ok(false) => {}
            Err(e) => {
                failed += 1;
                eprintln!("  \x1b[31m✗\x1b[0m {} ({})", item.rel_ini_path, e);
            }
        }
    }

    if decisions.len() == items.len() && failed == 0 {
        core::slot_fix::clear_session_manifest(&session_ts);
    }
    println!(
        "\n  \x1b[32m{}\x1b[0m {}{}\n",
        tr("已固化歧义槽位:", "Ambiguous slots fixed:"),
        ok,
        if failed > 0 {
            format!(", {} failed", failed)
        } else {
            String::new()
        }
    );
}

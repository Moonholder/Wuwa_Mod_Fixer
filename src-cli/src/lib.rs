// src-cli/src/lib.rs
// Standalone, headless CLI crate for Wuwa Mod Fixer.
// Decoupled from all GUI / Tauri dependencies.

pub mod args;
pub mod i18n;
pub mod interactive;
pub mod output;
pub mod runner;

use std::io::IsTerminal;

use wuwa_mod_core as core;

pub use args::{CliArgs, OutputFormat, clean_path, parse_args};
pub use interactive::{ask_load_remote, run_interactive};
pub use output::{
    CliProgressReporter, emit_json_finish, emit_json_fix_report, emit_json_pipeline_event, emit_json_verify_report,
    show_intro,
};
pub use runner::{run_direct_fix, run_direct_rollback, run_direct_verify, run_resolve_session};

pub fn run(args: CliArgs, is_dev: bool) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    if let Some(config_path) = &args.config {
        core::config::set_config_override_path(config_path);
    }

    if args.path.is_none()
        && args.resolve_session.is_none()
        && (args.format == OutputFormat::Json || args.verify || args.dry_run || args.rollback)
    {
        if args.format == OutputFormat::Json {
            emit_json_finish(false, "Missing required argument '--path <DIR>'.");
        } else {
            eprintln!(
                "\x1b[31m{}\x1b[0m",
                i18n::tr(
                    "错误：该模式必须提供 '--path <DIR>' 参数。",
                    "Error: '--path <DIR>' is required for this mode."
                )
            );
        }
        std::process::exit(1);
    }

    if let Some(session_ts) = args.resolve_session.clone() {
        rt.block_on(core::config::init_config());
        run_resolve_session(&args, &session_ts);
        return;
    }

    if args.path.is_some() && args.verify {
        run_direct_verify(&args);
    } else if args.path.is_some() && args.rollback {
        run_direct_rollback(&args);
    } else {
        rt.block_on(core::config::init_config());
        if args.path.is_some() {
            if !is_dev && args.online {
                let _ = rt.block_on(core::config::force_reload_remote_config());
            }
            log::info!("Config: {}", core::config::config().version_ref().current_version);
            run_direct_fix(&args);
        } else {
            if !std::io::stdin().is_terminal() {
                eprintln!(
                    "{}",
                    i18n::tr(
                        "错误：未检测到交互式终端 (Non-TTY)。自动化调用请提供 '--path <DIR>' 参数。",
                        "Error: Non-interactive terminal (Non-TTY) detected. For automated invocations, please specify '--path <DIR>'."
                    )
                );
                std::process::exit(1);
            }

            if !is_dev && ask_load_remote() {
                let _ = rt.block_on(core::config::force_reload_remote_config());
            }
            run_interactive(&rt);
        }
    }
}

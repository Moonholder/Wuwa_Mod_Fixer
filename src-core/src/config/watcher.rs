// src-core/src/config/watcher.rs
// Debug-mode dev watcher recompiling `config.yml` and hot-swapping `GlobalConfig`.

use std::time::SystemTime;

use super::{
    loader::{CONFIG, CONFIG_CHANGED},
    schema::GlobalConfig,
};

/// Traverses directories upwards to locate a workspace file.
pub(super) fn find_workspace_file(name: &str) -> Option<std::path::PathBuf> {
    if let Ok(mut dir) = std::env::current_dir() {
        loop {
            let path = dir.join(name);
            if path.exists() {
                return Some(path);
            }
            if !dir.pop() {
                break;
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe;
        while dir.pop() {
            let path = dir.join(name);
            if path.exists() {
                return Some(path);
            }
        }
    }
    None
}

pub(super) fn precompile_config_if_newer() {
    if let (Some(yml_path), Some(json_path), Some(script_path)) = (
        find_workspace_file("config.yml"),
        find_workspace_file("config.json"),
        find_workspace_file("scripts/compile_config.js"),
    ) {
        let yml_mtime = yml_path.metadata().and_then(|m| m.modified()).ok();
        let json_mtime = json_path.metadata().and_then(|m| m.modified()).ok();
        if let (Some(ym), Some(jm)) = (yml_mtime, json_mtime) {
            if ym > jm {
                log::info!("[DEV] config.yml is newer than config.json, pre-compiling on startup...");
                let mut cmd = std::process::Command::new("node");
                cmd.arg(script_path);
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000);
                }
                let _ = cmd.output();
            }
        }
    }
}

pub(super) fn spawn_dev_rules_watcher() {
    std::thread::spawn(move || {
        let yml_path = match find_workspace_file("config.yml") {
            Some(path) => path,
            None => {
                log::error!("[DEV] Error: config.yml could not be found in parent directories!");
                return;
            }
        };

        let workspace_root = yml_path.parent().unwrap().to_path_buf();
        let config_json_path = workspace_root.join("config.json");
        let compile_script_path = workspace_root.join("scripts").join("compile_config.js");

        log::info!("[DEV] Rules auto-reload watcher spawned!");
        log::info!("[DEV] Monitoring: {}", yml_path.display());
        log::info!("[DEV] Workspace root: {}", workspace_root.display());

        let mut last_modified_yml = yml_path
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        let mut last_modified_json = config_json_path
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);

        loop {
            std::thread::sleep(std::time::Duration::from_millis(1000));

            // 1. Check config.yml first
            let mut yml_changed = false;
            if let Ok(metadata) = yml_path.metadata() {
                if let Ok(modified) = metadata.modified() {
                    if modified > last_modified_yml {
                        last_modified_yml = modified;
                        yml_changed = true;
                    }
                }
            }

            if yml_changed {
                log::info!("[DEV] config.yml change detected! Recompiling config...");
                // Debounce slightly to let editor finish writing
                std::thread::sleep(std::time::Duration::from_millis(100));

                let mut cmd = std::process::Command::new("node");
                cmd.current_dir(&workspace_root);
                cmd.arg(&compile_script_path);
                #[cfg(target_os = "windows")]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
                }

                let compile_status = cmd.status();
                match compile_status {
                    Ok(stat) if stat.success() => {
                        if let Ok(metadata) = config_json_path.metadata() {
                            if let Ok(modified) = metadata.modified() {
                                last_modified_json = modified;
                            }
                        }

                        match std::fs::read_to_string(&config_json_path) {
                            Ok(config_data) => match serde_json::from_str::<GlobalConfig>(&config_data) {
                                Ok(new_config) => {
                                    if let Some(arc_swap) = CONFIG.get() {
                                        arc_swap.store(std::sync::Arc::new(new_config));
                                        CONFIG_CHANGED.store(true, std::sync::atomic::Ordering::SeqCst);
                                        log::info!("[DEV] Config successfully auto-reloaded in running app!");
                                    }
                                }
                                Err(e) => log::error!("[DEV] Failed to parse config.json after changes: {e:?}"),
                            },
                            Err(e) => log::error!("[DEV] Failed to read config.json: {e:?}"),
                        }
                    }
                    Ok(_) => {
                        log::error!("[DEV] Recompile failed: compile_config.js exited with non-zero status.");
                    }
                    Err(e) => {
                        log::error!("[DEV] Failed to execute Node.js to compile config.yml: {e:?}");
                    }
                }
                continue;
            }

            // 2. Direct config.json change check (fallback)
            if let Ok(metadata) = config_json_path.metadata() {
                if let Ok(modified) = metadata.modified() {
                    if modified > last_modified_json {
                        last_modified_json = modified;
                        log::info!("[DEV] config.json direct change detected, reloading in-memory config...");

                        match std::fs::read_to_string(&config_json_path) {
                            Ok(config_data) => match serde_json::from_str::<GlobalConfig>(&config_data) {
                                Ok(new_config) => {
                                    if let Some(arc_swap) = CONFIG.get() {
                                        arc_swap.store(std::sync::Arc::new(new_config));
                                        CONFIG_CHANGED.store(true, std::sync::atomic::Ordering::SeqCst);
                                        log::info!("[DEV] Config successfully auto-reloaded from config.json!");
                                    }
                                }
                                Err(e) => log::error!("[DEV] Failed to parse config.json after change: {e:?}"),
                            },
                            Err(e) => log::error!("[DEV] Failed to read config.json: {e:?}"),
                        }
                    }
                }
            }
        }
    });
}

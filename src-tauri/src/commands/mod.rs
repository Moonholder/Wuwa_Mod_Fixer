pub mod config;
pub mod editor;
pub mod fix;
pub mod rollback;
pub mod settings;
pub mod shell;
pub mod updater;

pub fn generate_handlers() -> impl Fn(tauri::ipc::Invoke) -> bool {
    tauri::generate_handler![
        // Fix operations
        fix::start_fix,
        fix::preview_fix,
        fix::verify_directory,
        fix::cancel_fix,
        fix::resolve_ambiguous_slots,
        // Rollback
        rollback::scan_rollback_overview,
        rollback::scan_backups,
        rollback::scan_backups_by_package,
        rollback::do_rollback,
        rollback::rollback_package,
        rollback::get_backup_size,
        rollback::clean_backups,
        // Config & locale
        config::refresh_config,
        config::reload_remote_config,
        config::get_config_meta,
        config::get_intro_logs,
        config::get_update_status,
        config::get_detected_locale,
        config::is_chinese_mainland,
        config::get_os,
        // User settings
        settings::get_settings,
        settings::save_settings,
        // Updater
        updater::check_update,
        updater::download_and_apply_update,
        // Shell / filesystem
        shell::export_logs,
        shell::pick_folder,
        shell::open_url,
        shell::open_path,
        // Semantic Inspector & INI Workbench
        editor::editor_list_packages,
        editor::editor_inspect_package,
        editor::editor_read_ini,
        editor::editor_validate_buffer,
        editor::editor_save_ini,
        editor::editor_save_structured_patches,
        editor::editor_diff_ini,
        editor::editor_list_diff_files,
        editor::editor_preview_texture,
    ]
}

// src-tauri/src/commands/updater.rs
// Thin Tauri IPC adapter delegating update lifecycle operations to services::updater.

use tauri::{AppHandle, Emitter};

use crate::{
    error::AppError,
    services::updater::{self, UpdateCheckResult, UpdateEvent, UpdateManifest},
};

#[tauri::command]
pub async fn check_update(proxy_node: String) -> Result<UpdateCheckResult, AppError> {
    updater::check_update(&proxy_node).await
}

#[tauri::command]
pub async fn download_and_apply_update(
    manifest: UpdateManifest,
    proxy_node: String,
    app_handle: AppHandle,
) -> Result<(), AppError> {
    updater::download_and_apply_update(manifest, &proxy_node, move |ev| match ev {
        UpdateEvent::NodeSwitch(node_id) => {
            let _ = app_handle.emit("updater:node_switch", node_id);
        }
        UpdateEvent::Progress(progress) => {
            let _ = app_handle.emit("updater:progress", progress);
        }
    })
    .await
}

// src-tauri/src/commands/editor.rs — Typed Tauri commands driving core::app::editor_service::EditorService

use std::path::PathBuf;

use wuwa_mod_core::{
    app::editor_service::{
        DiffIniRequest, EditorError, EditorService, IniFileContent, PackageDiffSummary, PackageDiffSummaryRequest,
        PackageListItem, SaveIniRequest, SaveIniResult, SaveStructuredPatchesRequest, SaveStructuredPatchesResult,
        TexturePreviewPayload,
    },
    domain::editor::{EditorValidationResult, IniDiffPayload, PackageEditorSnapshot},
};

use super::fix::FixTaskState;
use crate::error::AppError;

pub fn map_editor_error(err: EditorError) -> AppError {
    match err {
        EditorError::RevisionConflict { .. } => AppError::FileLocked(err.to_string()),
        EditorError::SandboxViolation(_) | EditorError::InvalidInput(_) => AppError::InvalidInput(err.to_string()),
        EditorError::Io(e) => AppError::Io(e.to_string()),
        EditorError::Internal(msg) => AppError::Internal(msg),
    }
}

pub fn ensure_fix_task_idle(state: &FixTaskState) -> Result<(), AppError> {
    if let Ok(guard) = state.cancel_flag.lock() {
        if guard.is_some() {
            return Err(AppError::FileLocked(
                "Cannot modify files while a batch fix task is running".to_string(),
            ));
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn editor_list_packages(root_dir: String) -> Result<Vec<PackageListItem>, AppError> {
    tokio::task::spawn_blocking(move || {
        EditorService::list_packages(PathBuf::from(root_dir).as_path()).map_err(map_editor_error)
    })
    .await
    .unwrap_or_else(|_| Err(AppError::Internal("Editor list packages task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_inspect_package(root_dir: String, package_path: String) -> Result<PackageEditorSnapshot, AppError> {
    tokio::task::spawn_blocking(move || {
        EditorService::inspect_package(PathBuf::from(root_dir).as_path(), PathBuf::from(package_path).as_path())
            .map_err(map_editor_error)
    })
    .await
    .unwrap_or_else(|_| Err(AppError::Internal("Editor inspect task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_read_ini(root_dir: String, file_path: String) -> Result<IniFileContent, AppError> {
    tokio::task::spawn_blocking(move || {
        EditorService::read_ini(PathBuf::from(root_dir).as_path(), PathBuf::from(file_path).as_path())
            .map_err(map_editor_error)
    })
    .await
    .unwrap_or_else(|_| Err(AppError::Internal("Editor read task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_validate_buffer(
    root_dir: String,
    file_path: String,
    draft_content: String,
) -> Result<EditorValidationResult, AppError> {
    tokio::task::spawn_blocking(move || {
        EditorService::validate_buffer(
            PathBuf::from(root_dir).as_path(),
            PathBuf::from(file_path).as_path(),
            &draft_content,
        )
        .map_err(map_editor_error)
    })
    .await
    .unwrap_or_else(|_| Err(AppError::Internal("Editor validate task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_save_ini(
    state: tauri::State<'_, FixTaskState>,
    request: SaveIniRequest,
) -> Result<SaveIniResult, AppError> {
    ensure_fix_task_idle(&state)?;
    tokio::task::spawn_blocking(move || EditorService::save_ini(&request).map_err(map_editor_error))
        .await
        .unwrap_or_else(|_| Err(AppError::Internal("Editor save task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_save_structured_patches(
    state: tauri::State<'_, FixTaskState>,
    request: SaveStructuredPatchesRequest,
) -> Result<SaveStructuredPatchesResult, AppError> {
    ensure_fix_task_idle(&state)?;
    tokio::task::spawn_blocking(move || EditorService::save_structured_patches(&request).map_err(map_editor_error))
        .await
        .unwrap_or_else(|_| Err(AppError::Internal("Editor structured save task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_diff_ini(request: DiffIniRequest) -> Result<IniDiffPayload, AppError> {
    tokio::task::spawn_blocking(move || EditorService::diff_ini(&request).map_err(map_editor_error))
        .await
        .unwrap_or_else(|_| Err(AppError::Internal("Editor diff task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_list_diff_files(request: PackageDiffSummaryRequest) -> Result<PackageDiffSummary, AppError> {
    tokio::task::spawn_blocking(move || EditorService::list_package_diff_files(&request).map_err(map_editor_error))
        .await
        .unwrap_or_else(|_| Err(AppError::Internal("Editor diff file list task panicked".to_string())))
}

#[tauri::command]
pub async fn editor_preview_texture(
    root_dir: String,
    texture_path: String,
    max_size: Option<u32>,
) -> Result<TexturePreviewPayload, AppError> {
    let clamp_size = max_size.unwrap_or(256);
    tokio::task::spawn_blocking(move || {
        EditorService::preview_texture(
            PathBuf::from(root_dir).as_path(),
            PathBuf::from(texture_path).as_path(),
            clamp_size,
        )
        .map_err(map_editor_error)
    })
    .await
    .unwrap_or_else(|_| Err(AppError::Internal("Editor texture preview task panicked".to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex, atomic::AtomicBool};

    #[test]
    fn test_ensure_fix_task_idle_blocks_writes_when_running() {
        let idle_state = FixTaskState {
            cancel_flag: Arc::new(Mutex::new(None)),
        };
        assert!(ensure_fix_task_idle(&idle_state).is_ok());

        let busy_state = FixTaskState {
            cancel_flag: Arc::new(Mutex::new(Some(Arc::new(AtomicBool::new(false))))),
        };
        assert!(matches!(
            ensure_fix_task_idle(&busy_state),
            Err(AppError::FileLocked(_))
        ));
    }

    #[test]
    fn test_map_editor_error_preserves_semantic_error_kinds() {
        let rev = EditorError::RevisionConflict {
            file_path: "a.ini".to_string(),
            expected_revision: "1".to_string(),
            actual_revision: "2".to_string(),
        };
        assert!(matches!(map_editor_error(rev), AppError::FileLocked(_)));
        assert!(matches!(
            map_editor_error(EditorError::SandboxViolation("escape".to_string())),
            AppError::InvalidInput(_)
        ));
    }
}

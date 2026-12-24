// fix.rs — Typed Tauri commands driving core::FixApplicationService
// Streams PipelineEvent + structured LogPayload via Tauri events and returns FixReport / VerifyReport.

use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use serde::Serialize;
use tauri::{AppHandle, Emitter};
use wuwa_mod_core as core;

use crate::error::AppError;

#[derive(Clone, Debug, Serialize)]
pub struct LogPayload {
    pub level: String,
    pub message: String,
}

struct TauriEventSink {
    app: AppHandle,
    current: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    last_emit: std::sync::Mutex<std::time::Instant>,
    last_filestart: std::sync::Mutex<std::time::Instant>,
    last_file_done: std::sync::Mutex<std::time::Instant>,
}

impl core::EventSink for TauriEventSink {
    fn emit(&self, event: core::PipelineEvent) {
        match event {
            core::PipelineEvent::Start { total, .. } => {
                self.total.store(total, Ordering::Relaxed);
                let _ = self.app.emit("fix:pipeline_event", &event);
            }
            core::PipelineEvent::Progress { current, total, .. } => {
                self.current.store(current, Ordering::Relaxed);
                self.total.store(total, Ordering::Relaxed);

                let mut should_emit = current == total;
                if !should_emit {
                    if let Ok(mut last) = self.last_emit.try_lock() {
                        if last.elapsed() > std::time::Duration::from_millis(40) {
                            *last = std::time::Instant::now();
                            should_emit = true;
                        }
                    }
                }

                if should_emit {
                    let _ = self.app.emit("fix:pipeline_event", &event);
                }
            }
            core::PipelineEvent::FileStart {
                ref path,
                current,
                total,
                ..
            } => {
                crate::lifecycle::set_last_active_file(Some(path.clone()));
                let mut should_emit = current == total || current <= 1;
                if !should_emit {
                    if let Ok(mut last) = self.last_filestart.try_lock() {
                        if last.elapsed() > std::time::Duration::from_millis(50) {
                            *last = std::time::Instant::now();
                            should_emit = true;
                        }
                    }
                }
                if should_emit {
                    let _ = self.app.emit("fix:pipeline_event", &event);
                }
            }
            core::PipelineEvent::FileSuccess { current, total, .. }
            | core::PipelineEvent::FileSkipped { current, total, .. } => {
                let mut should_emit = current == total || current <= 1;
                if !should_emit {
                    if let Ok(mut last) = self.last_file_done.try_lock() {
                        if last.elapsed() > std::time::Duration::from_millis(50) {
                            *last = std::time::Instant::now();
                            should_emit = true;
                        }
                    }
                }
                if should_emit {
                    let _ = self.app.emit("fix:pipeline_event", &event);
                }
            }
            // Critical lifecycle, error, and completion events are always dispatched immediately.
            _ => {
                let _ = self.app.emit("fix:pipeline_event", &event);
            }
        }
    }
}

#[derive(Clone)]
pub struct FixTaskState {
    pub cancel_flag: Arc<std::sync::Mutex<Option<Arc<AtomicBool>>>>,
}

struct FixTaskCleanupGuard {
    cancel_flag: Arc<std::sync::Mutex<Option<Arc<AtomicBool>>>>,
}

impl Drop for FixTaskCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.cancel_flag.lock() {
            *guard = None;
        }
        crate::GUI_LOG_TX.store(None);
        crate::lifecycle::set_last_active_file(None);
    }
}

pub fn validate_fix_request(request: &core::FixRequest) -> Result<(), AppError> {
    if !request.target_dir.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "Target directory does not exist or is not a directory: {}",
            request.target_dir.display()
        )));
    }
    if request.options.enable_texture_override && request.options.enable_stable_texture {
        return Err(AppError::InvalidInput(
            "enable_texture_override and enable_stable_texture cannot be enabled together".to_string(),
        ));
    }
    if request.options.aero_fix_mode > 2 {
        return Err(AppError::InvalidInput(format!(
            "Unsupported aero_fix_mode {}, expected 0..=2",
            request.options.aero_fix_mode
        )));
    }
    Ok(())
}

async fn execute_fix_request(
    app: AppHandle,
    state: tauri::State<'_, FixTaskState>,
    mut request: core::FixRequest,
    force_dry_run: bool,
) -> Result<core::FixReport, AppError> {
    if force_dry_run {
        request.dry_run = true;
        request.options.dry_run = true;
    }
    validate_fix_request(&request)?;

    let cancel_token = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = state.cancel_flag.lock() {
        if guard.is_some() {
            return Err(AppError::FileLocked(core::localization::get_text_for_current_lang(
                "app.task_already_running",
                "已有修复任务正在运行，请勿重复触发！",
            )));
        }
        *guard = Some(cancel_token.clone());
    }

    // Stream structured log payloads directly from `DualLogger`.
    let (tx, mut rx) = tokio::sync::broadcast::channel::<LogPayload>(512);
    crate::GUI_LOG_TX.store(Some(Arc::new(tx)));

    let app_log = app.clone();
    let log_task = tokio::spawn(async move {
        let mut batch = Vec::new();
        let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(50));
        loop {
            tokio::select! {
                res = rx.recv() => match res {
                    Ok(payload) => {
                        batch.push(payload);
                        if batch.len() >= 200 {
                            let _ = app_log.emit("fix:logs", std::mem::take(&mut batch));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                },
                _ = interval.tick() => {
                    if !batch.is_empty() {
                        let _ = app_log.emit("fix:logs", std::mem::take(&mut batch));
                    }
                }
            }
        }
        if !batch.is_empty() {
            let _ = app_log.emit("fix:logs", batch);
        }
    });

    let app_sink = app.clone();
    let cancel_flag_clone = state.cancel_flag.clone();
    let blocking_result = tokio::task::spawn_blocking(move || {
        let _guard = FixTaskCleanupGuard {
            cancel_flag: cancel_flag_clone,
        };

        let event_sink = Arc::new(TauriEventSink {
            app: app_sink,
            current: Arc::new(AtomicUsize::new(0)),
            total: Arc::new(AtomicUsize::new(0)),
            last_emit: std::sync::Mutex::new(std::time::Instant::now()),
            last_filestart: std::sync::Mutex::new(std::time::Instant::now()),
            last_file_done: std::sync::Mutex::new(std::time::Instant::now()),
        });

        let service = core::FixApplicationService::from_global_config();
        if request.dry_run || request.options.dry_run {
            service.preview(&request, event_sink, cancel_token)
        } else {
            service.execute(&request, event_sink, cancel_token)
        }
    })
    .await;

    // Ensure the broadcast sender is cleared so `log_task` drains and exits cleanly.
    crate::GUI_LOG_TX.store(None);
    let _ = log_task.await;

    match blocking_result {
        Ok(report) => {
            let _ = app.emit("fix:done", ());
            Ok(report)
        }
        Err(_) => {
            let _ = app.emit("fix:done", ());
            Err(AppError::Internal("Fix task panicked".to_string()))
        }
    }
}

#[tauri::command]
pub async fn cancel_fix(state: tauri::State<'_, FixTaskState>) -> Result<(), AppError> {
    if let Ok(guard) = state.cancel_flag.lock() {
        if let Some(ref token) = *guard {
            token.store(true, Ordering::Release);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn start_fix(
    app: AppHandle,
    state: tauri::State<'_, FixTaskState>,
    request: core::FixRequest,
) -> Result<core::FixReport, AppError> {
    execute_fix_request(app, state, request, false).await
}

#[tauri::command]
pub async fn preview_fix(
    app: AppHandle,
    state: tauri::State<'_, FixTaskState>,
    request: core::FixRequest,
) -> Result<core::FixReport, AppError> {
    execute_fix_request(app, state, request, true).await
}

#[tauri::command]
pub async fn verify_directory(path: String) -> Result<core::VerifyReport, AppError> {
    let target = Path::new(&path);
    if !target.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "Target directory does not exist or is not a directory: {path}"
        )));
    }
    let dir = target.to_path_buf();
    tokio::task::spawn_blocking(move || core::FixApplicationService::new(HashMap::new()).verify_directory(&dir))
        .await
        .map_err(|_| AppError::Internal("Verify task panicked".to_string()))
}

/// Phase 2 of the two-phase slot-fix session.
///
/// Reuses the exact `session_ts` recorded by phase 1, so the backups written by
/// both phases share one timestamp and a single rollback reverts everything.
#[tauri::command]
pub async fn resolve_ambiguous_slots(
    session_ts: String,
    shift_ids: Vec<String>,
    keep_ids: Vec<String>,
) -> Result<SlotResolvePayload, AppError> {
    let cfg = core::config::config();
    match core::slot_fix::resolve_session_detailed(&session_ts, cfg.characters_ref(), &shift_ids, &keep_ids) {
        Ok(outcome) => Ok(SlotResolvePayload {
            session_ts,
            touched: outcome.touched,
            changed: outcome.changed,
            modified_inis: outcome.modified_inis,
        }),
        Err(e) => Err(AppError::Internal(e.to_string())),
    }
}

#[derive(Clone, Serialize)]
pub struct SlotResolvePayload {
    pub session_ts: String,
    pub touched: usize,
    pub changed: usize,
    pub modified_inis: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fix_request_json_deserialization_and_validation() {
        let temp_dir = std::env::temp_dir();
        let raw = serde_json::json!({
            "target_dir": temp_dir,
            "dry_run": true,
            "options": {
                "enable_texture_override": false,
                "enable_stable_texture": false,
                "enable_fix_aemeath_mech": false,
                "enable_rendering33_fix": true,
                "aero_fix_mode": 0,
                "enable_dhash_convert": true,
                "slot_overlap_policy": "shift_all",
                "dry_run": true
            }
        });
        let req: core::FixRequest = serde_json::from_value(raw).unwrap();
        assert!(req.dry_run);
        assert!(req.options.enable_rendering33_fix);
        assert_eq!(req.options.slot_overlap_policy, core::slot_fix::OverlapPolicy::ShiftAll);
        assert!(validate_fix_request(&req).is_ok());

        let mut bad_missing = req.clone();
        bad_missing.target_dir = temp_dir.join("definitely_missing_wmf_dir_xyz");
        assert!(matches!(
            validate_fix_request(&bad_missing),
            Err(AppError::InvalidInput(_))
        ));

        let mut bad_mutex = req.clone();
        bad_mutex.options.enable_texture_override = true;
        bad_mutex.options.enable_stable_texture = true;
        assert!(matches!(
            validate_fix_request(&bad_mutex),
            Err(AppError::InvalidInput(_))
        ));

        let mut bad_aero = req;
        bad_aero.options.aero_fix_mode = 3;
        assert!(matches!(
            validate_fix_request(&bad_aero),
            Err(AppError::InvalidInput(_))
        ));
    }
}

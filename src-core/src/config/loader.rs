// src-core/src/config/loader.rs
// Config loading, remote hot-swap, and version validation.

use std::{
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use reqwest::Client;
use semver::Version;

use super::schema::GlobalConfig;

/// Thread-safe, lock-free global config.
/// OnceLock ensures one-time initialization; ArcSwap enables safe hot-reload.
/// Old Arc<GlobalConfig> is automatically freed when all references drop.
pub(super) static CONFIG: OnceLock<ArcSwap<GlobalConfig>> = OnceLock::new();
static CONFIG_OVERRIDE_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Global atomic flag indicating that the config has been hot-reloaded and UI needs to refresh.
pub static CONFIG_CHANGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[derive(Debug)]
pub enum ConfigError {
    SerdeError(serde_json::Error),
    IoError(std::io::Error),
    NetworkError(reqwest::Error),
    AllRemoteFailed,
    Semver(String),
    VersionMismatch(String),
}

impl From<serde_json::Error> for ConfigError {
    fn from(e: serde_json::Error) -> Self {
        ConfigError::SerdeError(e)
    }
}
impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        ConfigError::IoError(e)
    }
}
impl From<semver::Error> for ConfigError {
    fn from(e: semver::Error) -> Self {
        ConfigError::Semver(format!("{e}"))
    }
}
impl From<reqwest::Error> for ConfigError {
    fn from(e: reqwest::Error) -> Self {
        ConfigError::NetworkError(e)
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::SerdeError(e) => write!(f, "JSON parse error: {e}"),
            Self::IoError(e) => write!(f, "IO error: {e}"),
            Self::NetworkError(e) => write!(f, "Network error: {e}"),
            Self::AllRemoteFailed => write!(f, "All remote config sources unavailable"),
            Self::Semver(e) => write!(f, "Semver parse error: {e}"),
            Self::VersionMismatch(e) => write!(f, "Version mismatch: {e}"),
        }
    }
}
impl std::error::Error for ConfigError {}

/// Initialize config from local/embedded source (idempotent — first call wins).
/// Remote updates are handled separately via `update_config_from_remote()`.
pub async fn init_config() {
    CONFIG.get_or_init(|| {
        log::debug!("Loading config...");
        let load_start = Instant::now();

        #[cfg(debug_assertions)]
        {
            super::watcher::precompile_config_if_newer();
        }

        let (config_data, is_override) = if let Some(override_path) = config_override_path() {
            log::info!("Loading config from specified path: {}", override_path.display());
            match std::fs::read_to_string(override_path) {
                Ok(content) => (content, true),
                Err(e) => {
                    log::warn!(
                        "Failed to read override config file '{}': {}. Falling back to default loader.",
                        override_path.display(),
                        e
                    );
                    (load_local("config.json"), false)
                }
            }
        } else {
            (load_local("config.json"), false)
        };

        let config: GlobalConfig = if is_override {
            serde_json::from_str(&config_data).unwrap_or_else(|e| {
                log::warn!("Failed to parse override config: {e}. Falling back to default configuration.");
                serde_json::from_str(&load_local("config.json")).unwrap_or_else(|_| {
                    serde_json::from_str(include_str!("../../../config.json"))
                        .expect("Embedded config.json must be valid JSON")
                })
            })
        } else {
            serde_json::from_str(&config_data).unwrap_or_else(|e| {
                log::warn!("Failed to parse local config.json: {e}. Falling back to embedded config.");
                serde_json::from_str(include_str!("../../../config.json"))
                    .expect("Embedded config.json must be valid JSON")
            })
        };

        log::debug!("Config loaded in {:.2?}", load_start.elapsed());

        #[cfg(debug_assertions)]
        {
            super::watcher::spawn_dev_rules_watcher();
        }

        ArcSwap::new(Arc::new(config))
    });
}

/// Core logic to fetch the latest config.json from remote sources and hot-swap it.
pub async fn update_config_from_remote() -> Result<(), ConfigError> {
    let config_data = load_remote_config("config.json").await?;
    let remote_config: GlobalConfig = serde_json::from_str(&config_data).map_err(ConfigError::SerdeError)?;

    if let Some(arc_swap) = CONFIG.get() {
        arc_swap.store(Arc::new(remote_config));
        log::info!("Config successfully updated from remote and hot-swapped.");
    } else {
        CONFIG.get_or_init(|| ArcSwap::new(Arc::new(remote_config)));
        log::info!("Config initialized from remote.");
    }
    Ok(())
}

/// Hot-reload config from remote sources manually.
pub async fn force_reload_remote_config() -> Result<(), ConfigError> {
    if config_override_path().is_some() {
        return Ok(());
    }
    log::info!("Forcing config update from remote...");
    update_config_from_remote().await
}

async fn load_remote_config(file_name: &str) -> Result<String, ConfigError> {
    let remotes = [
        format!("https://gitee.com/moonholder/Wuwa_Mod_Fixer/raw/main/{file_name}"),
        format!("https://raw.githubusercontent.com/Moonholder/Wuwa_Mod_Fixer/main/{file_name}"),
    ];

    let agent_ref = build_agent();
    let mut tasks = Vec::new();
    for url in &remotes {
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let client = agent_ref.clone();
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => resp.text().await.map_err(|e| e.to_string()),
                Ok(resp) => Err(format!("StatusCode: {}", resp.status())),
                Err(e) => Err(e.to_string()),
            }
        }));
    }

    while !tasks.is_empty() {
        let (result, _, rest) = futures::future::select_all(tasks).await;
        tasks = rest;
        if let Ok(Ok(content)) = result {
            log::info!("Remote config loaded: {file_name}");
            for task in &tasks {
                task.abort();
            }
            return Ok(content);
        }
    }
    Err(ConfigError::AllRemoteFailed)
}

fn load_local(file_name: &str) -> String {
    let path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
        .join(file_name);

    if path.exists() {
        if let Ok(content) = std::fs::read_to_string(&path) {
            log::info!("Loaded local config from disk: {}", path.display());
            return content;
        }
    }

    #[cfg(debug_assertions)]
    {
        if let Some(workspace_path) = super::watcher::find_workspace_file(file_name) {
            if let Ok(content) = std::fs::read_to_string(&workspace_path) {
                log::info!("Loaded config from workspace disk: {}", workspace_path.display());
                return content;
            }
        }
    }

    log::debug!("Loaded embedded config: config.json");
    include_str!("../../../config.json").to_string()
}

pub fn set_config_override_path(path: impl Into<PathBuf>) {
    let path = path.into();
    if CONFIG_OVERRIDE_PATH.set(path.clone()).is_err() {
        if let Some(current) = CONFIG_OVERRIDE_PATH.get() {
            if current != &path {
                log::warn!(
                    "Config override path already set to {}, ignoring change to {}",
                    current.display(),
                    path.display()
                );
            }
        }
    }
}

pub fn config_override_path() -> Option<&'static PathBuf> {
    CONFIG_OVERRIDE_PATH.get()
}

static GLOBAL_AGENT: OnceLock<Client> = OnceLock::new();

fn build_agent() -> &'static Client {
    GLOBAL_AGENT.get_or_init(|| {
        Client::builder()
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| Client::new())
    })
}

fn load_config() -> Arc<GlobalConfig> {
    CONFIG
        .get()
        .expect("Config not initialized — call init_config() first")
        .load_full()
}

/// Safely attempts to get the current config snapshot if already initialized.
pub fn try_config() -> Option<Arc<GlobalConfig>> {
    CONFIG.get().map(|c| c.load_full())
}

/// Load the current config snapshot as an Arc.
pub fn config() -> Arc<GlobalConfig> {
    load_config()
}

pub fn check_version() -> Result<String, ConfigError> {
    let current_ver = Version::parse(env!("CARGO_PKG_VERSION").trim_start_matches('v'))?;
    let cfg = load_config();
    let config = cfg.version_ref();
    let min_ver = Version::parse(config.min_required_version.trim_start_matches('v'))?;
    if current_ver < min_ver {
        return Err(ConfigError::VersionMismatch(format!(
            "Current version {current_ver} < required {min_ver}. Update: {}",
            config.update_url
        )));
    }
    Ok(format!("Config version: {}", config.current_version))
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum UpdateStatus {
    NoUpdate,
    OptionalUpdate(String, String),
    MandatoryUpdate(String, String),
}

pub fn check_update_status() -> UpdateStatus {
    let cfg = load_config();
    let config = cfg.version_ref();
    if let Ok(current) = Version::parse(env!("CARGO_PKG_VERSION").trim_start_matches('v')) {
        if let Ok(min_req) = Version::parse(config.min_required_version.trim_start_matches('v')) {
            if current < min_req {
                let target = config
                    .latest_program_version
                    .clone()
                    .unwrap_or_else(|| config.min_required_version.clone());
                return UpdateStatus::MandatoryUpdate(target, config.update_url.clone());
            }
        }
        if let Some(latest_str) = &config.latest_program_version {
            if let Ok(latest) = Version::parse(latest_str.trim_start_matches('v')) {
                if latest > current {
                    return UpdateStatus::OptionalUpdate(latest_str.clone(), config.update_url.clone());
                }
            }
        }
    }
    UpdateStatus::NoUpdate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::dhash_index::CharacterDHashIndex;

    #[tokio::test]
    async fn test_real_config_hiyuki_and_shared_textures() {
        init_config().await;
        let cfg = config();
        let hiyuki = cfg.characters_ref().get("Hiyuki").expect("Hiyuki config present");
        let idx = CharacterDHashIndex::build(hiyuki, &cfg.settings_ref().shared_textures);

        let normal = idx.resolve_by_hash("bf052424").expect("Hiyuki replace hash resolves");
        assert_eq!(normal.canonical_hash, "af2d362b");
        assert_eq!(normal.component_ids, vec![3]);
        assert_eq!(normal.dh[0].dhash, "6c65c9e69684a58d");
        assert_eq!(normal.dh[0].format, "BC7_UNORM");

        let by_slot = idx.resolve_by_component_slot(3, 0);
        assert!(by_slot.iter().any(|t| t.canonical_hash == "af2d362b"));
        assert!(by_slot.iter().any(|t| t.canonical_hash == "11e01fe8"));

        assert!(idx.resolve_by_hash("db167ce9").is_some_and(|t| t.is_shared));
        assert!(idx.resolve_by_hash("031bd594").is_some_and(|t| t.is_shared));
    }

    #[tokio::test]
    async fn compiled_config_loads_declarative_rover_aero_and_hair_rules() {
        init_config().await;
        let cfg = config();
        let chars = cfg.characters_ref();

        let frover = chars.get("RoverFemale").expect("RoverFemale must exist");
        assert_eq!(
            frover.shapekey_fix.as_ref().and_then(|s| s.face_partition_components),
            Some([2, 5])
        );
        let aero = frover.aero_fix.as_ref().expect("RoverFemale.aero_fix must exist");
        assert_eq!(aero.component_id, 5);
        assert_eq!(aero.target_hash, "a856c4f2");
        assert_eq!(aero.resource_name, "ResourceTextureFRoverAeroEyes");
        assert_eq!(aero.texture_asset_id, "frover_aero_eyes_dds");
        assert_eq!(aero.texcoord_asset_id, "frover_c5_texcoord_buf");

        let mrover = chars.get("RoverMale").expect("RoverMale must exist");
        assert_eq!(
            mrover.shapekey_fix.as_ref().and_then(|s| s.face_partition_components),
            Some([1, 4])
        );
        let hair = mrover.hair_fix.as_ref().expect("RoverMale.hair_fix must exist");
        assert_eq!(hair.source_component, 0);
        assert_eq!(hair.target_component, 6);
        let fb = hair
            .fallback_texture
            .as_ref()
            .expect("RoverMale.hair_fix.fallback_texture must exist");
        assert_eq!(fb.asset_id, "mrover_hair_c6d");
        assert_eq!(fb.filename, "Textures/RoverMaleHair_D.dds");
        assert_eq!(fb.resource_name, "ResourceTextureRoverMaleHair");
    }
}

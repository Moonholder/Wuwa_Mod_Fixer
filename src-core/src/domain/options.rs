// src-core/src/domain/options.rs

use crate::slot_fix::OverlapPolicy;

/// Consolidated pipeline options replacing scattered boolean flags across `ModFixer` and `ModContext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FixerOptions {
    pub enable_texture_override: bool,
    pub enable_stable_texture: bool,
    pub enable_fix_aemeath_mech: bool,
    pub enable_rendering33_fix: bool,
    pub aero_fix_mode: u8,
    pub enable_dhash_convert: bool,
    pub slot_overlap_policy: OverlapPolicy,
    pub dry_run: bool,
}

impl Default for FixerOptions {
    fn default() -> Self {
        Self {
            enable_texture_override: false,
            enable_stable_texture: false,
            enable_fix_aemeath_mech: false,
            enable_rendering33_fix: false,
            aero_fix_mode: 0,
            enable_dhash_convert: true,
            slot_overlap_policy: OverlapPolicy::Ask,
            dry_run: false,
        }
    }
}

impl FixerOptions {
    pub fn new(
        enable_texture_override: bool,
        enable_stable_texture: bool,
        enable_fix_aemeath_mech: bool,
        enable_rendering33_fix: bool,
        aero_fix_mode: u8,
    ) -> Self {
        Self {
            enable_texture_override,
            enable_stable_texture,
            enable_fix_aemeath_mech,
            enable_rendering33_fix,
            aero_fix_mode,
            ..Self::default()
        }
    }

    pub fn with_texture_override(mut self, enabled: bool) -> Self {
        self.enable_texture_override = enabled;
        self
    }

    pub fn with_stable_texture(mut self, enabled: bool) -> Self {
        self.enable_stable_texture = enabled;
        self
    }

    pub fn with_fix_aemeath_mech(mut self, enabled: bool) -> Self {
        self.enable_fix_aemeath_mech = enabled;
        self
    }

    pub fn with_rendering33_fix(mut self, enabled: bool) -> Self {
        self.enable_rendering33_fix = enabled;
        self
    }

    pub fn with_aero_fix_mode(mut self, mode: u8) -> Self {
        self.aero_fix_mode = mode;
        self
    }

    pub fn with_dhash_convert(mut self, enabled: bool) -> Self {
        self.enable_dhash_convert = enabled;
        self
    }

    pub fn with_slot_overlap_policy(mut self, policy: OverlapPolicy) -> Self {
        self.slot_overlap_policy = policy;
        self
    }

    pub fn with_dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = enabled;
        self
    }
}

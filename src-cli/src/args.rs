// src-cli/src/args.rs
// CLI argument parsing, validation, and conversion to core `FixerOptions`.

use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use wuwa_mod_core::{self as core, FixerOptions};

use crate::{i18n::tr, output::emit_json_finish};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
}

#[derive(Parser, Debug, Clone, Default)]
#[command(
    name = "Wuwa_Mod_Fixer",
    author,
    version,
    about = "Automated pipeline fixer for Wuthering Waves mods",
    long_about = None
)]
pub struct CliArgs {
    /// Target directory containing mods to fix, verify, or rollback
    #[arg(long, value_name = "DIR")]
    pub path: Option<String>,

    /// Path to custom config file
    #[arg(long, value_name = "FILE")]
    pub config: Option<String>,

    /// Disable automatic conversion to XXMI v1.3.3+ dHash Filter bindings
    #[arg(long)]
    pub no_dhash: bool,

    /// Explicitly ensure XXMI v1.3.3+ dHash conversion is enabled (default: on)
    #[arg(long)]
    pub dhash: bool,

    /// Enable derived LOD texture hash replacements
    #[arg(long)]
    pub derived_hashes: bool,

    /// Enable stable texture hash replacements
    #[arg(long)]
    pub stable_texture: bool,

    /// Fix abnormal model geometry for Aemeath Mech
    #[arg(long)]
    pub aemeath_mech: bool,

    /// Enable Rendering 3.3 pipeline fix
    #[arg(long)]
    pub rendering_33: bool,

    /// Aero fix mode: 1 (TexCoord Override) or 2 (Texture Mirror Flip)
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8))]
    pub aero_fix: u8,

    /// Preview fixes without modifying disk files or creating .BAK backups
    #[arg(long)]
    pub dry_run: bool,

    /// Read-only verification of INI structural & dHash lifecycle invariants
    #[arg(long)]
    pub verify: bool,

    /// Fetch latest remote configuration online
    #[arg(long)]
    pub online: bool,

    /// Rollback target directory using existing backups
    #[arg(long)]
    pub rollback: bool,

    /// Rollback only a single mod package subdirectory (requires --rollback)
    #[arg(long, value_name = "DIR")]
    pub package: Option<String>,

    /// Run in command-line interface mode
    #[arg(long)]
    pub cli: bool,

    /// Output format for stdout stream (text, json)
    #[arg(long, value_enum, default_value = "text")]
    pub format: OutputFormat,

    /// Phase 1 policy for genuinely ambiguous overlap slots:
    /// ask (defer to phase 2), shift (old version), keep (new version), skip
    #[arg(long, value_name = "MODE", default_value = "ask")]
    pub slot_overlap: String,

    /// Phase 2: resolve a previously recorded ambiguous slot session
    #[arg(long, value_name = "SESSION_TS")]
    pub resolve_session: Option<String>,

    /// Phase 2: item ids to interpret as "old version, shift them"
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub shift_ids: Vec<String>,

    /// Phase 2: item ids to interpret as "new version, keep and pin them"
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    pub keep_ids: Vec<String>,
}

impl CliArgs {
    pub fn is_cli_mode(&self) -> bool {
        self.cli
            || self.path.is_some()
            || self.rollback
            || self.dry_run
            || self.verify
            || self.package.is_some()
            || self.config.is_some()
            || self.dhash
            || self.no_dhash
            || self.derived_hashes
            || self.stable_texture
            || self.aemeath_mech
            || self.rendering_33
            || self.aero_fix > 0
            || self.online
            || self.format == OutputFormat::Json
            || self.resolve_session.is_some()
    }

    /// Parses `--slot-overlap` into the core policy enum.
    pub fn slot_policy(&self) -> Option<core::slot_fix::OverlapPolicy> {
        core::slot_fix::OverlapPolicy::parse(&self.slot_overlap)
    }

    /// Maps CLI flags into the consolidated `core::FixerOptions` contract.
    pub fn to_fixer_options(&self) -> FixerOptions {
        FixerOptions::new(
            self.derived_hashes,
            self.stable_texture,
            self.aemeath_mech,
            self.rendering_33,
            self.aero_fix,
        )
        .with_dhash_convert(!self.no_dhash)
        .with_slot_overlap_policy(self.slot_policy().unwrap_or_default())
        .with_dry_run(self.dry_run)
    }

    /// Validates mutually exclusive or out-of-range flag combinations.
    /// Returns `(zh_msg, en_msg)` on invalid combinations.
    pub fn validate(&self) -> Result<(), (&'static str, &'static str)> {
        if self.aero_fix > 2 {
            return Err((
                "错误：--aero-fix 仅接受 1 (TexCoord 覆盖) 或 2 (贴图镜像反转)。",
                "Error: --aero-fix accepts only 1 (TexCoord Override) or 2 (Texture Mirror Flip).",
            ));
        }
        if self.slot_policy().is_none() {
            return Err((
                "错误：--slot-overlap 仅接受 ask / shift / keep / skip。",
                "Error: --slot-overlap accepts only ask / shift / keep / skip.",
            ));
        }
        if self.verify && self.rollback {
            return Err((
                "错误：'--verify' 与 '--rollback' 不能同时使用。",
                "Error: '--verify' and '--rollback' cannot be used together.",
            ));
        }
        if self.verify && self.dry_run {
            return Err((
                "错误：'--verify' 与 '--dry-run' 不能同时使用。",
                "Error: '--verify' and '--dry-run' cannot be used together.",
            ));
        }
        if self.rollback && self.dry_run {
            return Err((
                "错误：'--rollback' 与 '--dry-run' 不能同时使用。",
                "Error: '--rollback' and '--dry-run' cannot be used together.",
            ));
        }
        if self.package.is_some() && !self.rollback {
            return Err((
                "错误：'--package' 必须配合 '--rollback' 使用。",
                "Error: '--package' requires '--rollback'.",
            ));
        }
        if self.resolve_session.is_some() && (self.verify || self.rollback || self.dry_run) {
            return Err((
                "错误：'--resolve-session' 不能与 '--verify'、'--rollback' 或 '--dry-run' 混用。",
                "Error: '--resolve-session' cannot be combined with '--verify', '--rollback', or '--dry-run'.",
            ));
        }
        Ok(())
    }
}

pub fn parse_args() -> CliArgs {
    match CliArgs::try_parse() {
        Ok(args) => {
            if let Err((zh, en)) = args.validate() {
                if args.format == OutputFormat::Json {
                    emit_json_finish(false, en);
                } else {
                    eprintln!("\x1b[31m{}\x1b[0m", tr(zh, en));
                }
                std::process::exit(1);
            }
            args
        }
        Err(err) => {
            err.exit();
        }
    }
}

pub fn clean_path(p: &str) -> String {
    let mut cleaned = p.trim().to_string();

    // 1. Remove PowerShell drag-and-drop leading '&'
    if cleaned.starts_with('&') {
        cleaned = cleaned[1..].trim().to_string();
    }

    // 2. Strip quotes
    cleaned = cleaned.trim_matches('\'').trim_matches('"').trim().to_string();

    // 3. Normalize slashes & trim trailing slashes (except root "C:\" or "/")
    if cleaned.len() > 3 {
        while cleaned.ends_with('\\') || cleaned.ends_with('/') {
            cleaned.pop();
        }
    }

    // 4. Resolve canonical or absolute path if directory exists
    if let Ok(canonical) = std::fs::canonicalize(&cleaned) {
        let s = canonical.to_string_lossy().to_string();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
        return s;
    }

    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clean_path_variations() {
        assert_eq!(clean_path(r#"  "D:\Games\Mods\"  "#), r#"D:\Games\Mods"#);
        assert_eq!(clean_path(r#"& 'C:\MyMods/sub/' "#), r#"C:\MyMods/sub"#);
        assert_eq!(clean_path(r#"'D:/test'"#), r#"D:/test"#);
    }

    #[test]
    fn test_cli_args_parsing_defaults_and_new_flags() {
        let defaults = CliArgs::try_parse_from(["Wuwa_Mod_Fixer"]).unwrap();
        assert_eq!(defaults.format, OutputFormat::Text);
        assert!(!defaults.dhash);
        assert!(!defaults.no_dhash);
        assert!(defaults.to_fixer_options().enable_dhash_convert);
        assert!(!defaults.dry_run);
        assert!(!defaults.verify);
        assert!(defaults.package.is_none());
        assert!(!defaults.is_cli_mode());
        assert!(defaults.validate().is_ok());

        let dhash_on = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--dhash"]).unwrap();
        assert!(dhash_on.dhash);
        assert!(dhash_on.is_cli_mode());
        assert!(dhash_on.to_fixer_options().enable_dhash_convert);

        let no_dhash = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--no-dhash"]).unwrap();
        assert!(no_dhash.no_dhash);
        assert!(no_dhash.is_cli_mode());
        assert!(!no_dhash.to_fixer_options().enable_dhash_convert);

        let dry = CliArgs::try_parse_from([
            "Wuwa_Mod_Fixer",
            "--path",
            "C:/mods",
            "--dry-run",
            "--format",
            "json",
            "--rendering-33",
            "--slot-overlap",
            "shift",
        ])
        .unwrap();
        assert_eq!(dry.format, OutputFormat::Json);
        assert_eq!(dry.path.as_deref(), Some("C:/mods"));
        assert!(dry.dry_run);
        assert!(dry.rendering_33);
        assert!(dry.is_cli_mode());
        assert!(dry.validate().is_ok());
        let opts = dry.to_fixer_options();
        assert!(opts.dry_run);
        assert!(opts.enable_rendering33_fix);
        assert_eq!(opts.slot_overlap_policy, core::slot_fix::OverlapPolicy::ShiftAll);

        let verify = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--path", "C:/mods", "--verify"]).unwrap();
        assert!(verify.verify);
        assert!(verify.is_cli_mode());
        assert!(verify.validate().is_ok());

        let pkg_rb = CliArgs::try_parse_from([
            "Wuwa_Mod_Fixer",
            "--path",
            "C:/mods",
            "--rollback",
            "--package",
            "HiyukiMod",
        ])
        .unwrap();
        assert_eq!(pkg_rb.package.as_deref(), Some("HiyukiMod"));
        assert!(pkg_rb.validate().is_ok());
    }

    #[test]
    fn test_cli_args_validation_rejects_conflicting_modes() {
        let verify_dry = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--verify", "--dry-run"]).unwrap();
        assert!(verify_dry.validate().is_err());

        let pkg_no_rb = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--package", "ModA"]).unwrap();
        assert!(pkg_no_rb.validate().is_err());

        let rb_dry = CliArgs::try_parse_from(["Wuwa_Mod_Fixer", "--rollback", "--dry-run"]).unwrap();
        assert!(rb_dry.validate().is_err());
    }
}

// src-core/src/domain/pipeline.rs

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{CharacterConfig, try_config},
    domain::{
        context::ModContext, cst::IniCstDocument, invariant_verifier::InvariantVerifier,
        package_workspace::PackageWorkspace,
    },
    errors::FixerError,
    fixers::traits::FixerContext,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PipelineStage {
    PreProcess = 1,
    FeatureAdapt = 2,
    MeshGated = 3,
    PostProcess = 4,
}

impl std::fmt::Display for PipelineStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreProcess => write!(f, "PreProcess"),
            Self::FeatureAdapt => write!(f, "FeatureAdapt"),
            Self::MeshGated => write!(f, "MeshGated"),
            Self::PostProcess => write!(f, "PostProcess"),
        }
    }
}

pub trait PipelineFixer: Send + Sync {
    fn name(&self) -> &'static str;
    fn stage(&self) -> PipelineStage;
    fn run(&self, ctx: &mut FixerContext) -> Result<bool, FixerError>;
}

#[derive(Debug, Clone, Default)]
pub struct PipelineExecutionResult {
    pub modified: bool,
    pub matched_characters: Vec<String>,
    pub applied_fixers: Vec<String>,
    pub invariant_report: Option<crate::domain::invariant_verifier::InvariantReport>,
}

fn push_unique_fixer(applied_fixers: &mut Vec<String>, name: &str) {
    if !applied_fixers.iter().any(|existing| existing == name) {
        applied_fixers.push(name.to_string());
    }
}

pub static PROF_FIXERS: std::sync::Mutex<Option<std::collections::HashMap<&'static str, (AtomicU64, AtomicU64)>>> =
    std::sync::Mutex::new(None);

pub fn init_prof() {
    let mut map = std::collections::HashMap::new();
    let names = [
        "HashReplaceFixer",
        "SlotFixFixer",
        "DHashConvertFixer",
        "RuleReplaceFixer",
        "VertexRemapFixer",
        "Rendering33Fixer",
        "StrideFixer",
        "AeroFixer",
        "ShapeKeyFixer",
        "HairFixer",
        "MaterialmapFixer",
        "materialmap::read_dds",
        "materialmap::backup",
        "materialmap::export_jpeg",
        "RabbitFxFixer",
        "CutoutMaskFixer",
        "SkipOverrideFixer",
        "ResourceOverrideFixer",
        "DeriveRedirectFixer",
        "ModContext::with_options",
        "check_mesh_character_match",
        "commit",
        "find_potential_characters",
    ];
    for name in names {
        map.insert(name, (AtomicU64::new(0), AtomicU64::new(0)));
    }
    if let Ok(mut guard) = PROF_FIXERS.lock() {
        *guard = Some(map);
    }
}

pub fn print_prof() {
    if let Ok(guard) = PROF_FIXERS.lock() {
        if let Some(ref map) = *guard {
            log::debug!("\n================== TIMING BREAKDOWN ==================");
            let mut list: Vec<_> = map.iter().collect();
            list.sort_by_key(|(_, (us, _))| std::cmp::Reverse(us.load(Ordering::Relaxed)));
            for (name, (us, count)) in list {
                let total_us = us.load(Ordering::Relaxed);
                let cnt = count.load(Ordering::Relaxed);
                let ms = total_us as f64 / 1000.0;
                if total_us > 0 || cnt > 0 {
                    log::debug!(
                        "{:30} | total: {:10.2} ms | calls: {:5} | avg: {:8.2} us",
                        name,
                        ms,
                        cnt,
                        if cnt > 0 { total_us as f64 / cnt as f64 } else { 0.0 }
                    );
                }
            }
            log::debug!("======================================================\n");
        }
    }
}

pub fn record_prof(name: &'static str, us: u64) {
    if let Ok(guard) = PROF_FIXERS.lock() {
        if let Some(ref map) = *guard {
            if let Some((total_us, count)) = map.get(name) {
                total_us.fetch_add(us, Ordering::Relaxed);
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub struct FixerPipeline {
    preprocess_fixers: Vec<Box<dyn PipelineFixer>>,
    feature_fixers: Vec<Box<dyn PipelineFixer>>,
    mesh_fixers: Vec<Box<dyn PipelineFixer>>,
    postprocess_fixers: Vec<Box<dyn PipelineFixer>>,
}

impl FixerPipeline {
    pub fn new() -> Self {
        Self {
            preprocess_fixers: Vec::new(),
            feature_fixers: Vec::new(),
            mesh_fixers: Vec::new(),
            postprocess_fixers: Vec::new(),
        }
    }

    pub fn from_fixers(fixers: Vec<Box<dyn PipelineFixer>>) -> Self {
        let mut preprocess_fixers = Vec::new();
        let mut feature_fixers = Vec::new();
        let mut mesh_fixers = Vec::new();
        let mut postprocess_fixers = Vec::new();

        for fixer in fixers {
            match fixer.stage() {
                PipelineStage::PreProcess => preprocess_fixers.push(fixer),
                PipelineStage::FeatureAdapt => feature_fixers.push(fixer),
                PipelineStage::MeshGated => mesh_fixers.push(fixer),
                PipelineStage::PostProcess => postprocess_fixers.push(fixer),
            }
        }

        Self {
            preprocess_fixers,
            feature_fixers,
            mesh_fixers,
            postprocess_fixers,
        }
    }

    pub fn production() -> Self {
        use crate::fixers::{
            aero_fix::AeroFixer, cutout_mask::CutoutMaskFixer, dhash_convert::DHashConvertFixer, hair_fix::HairFixer,
            hash_replace::HashReplaceFixer, materialmap::MaterialmapFixer, rabbit_fx::RabbitFxFixer,
            rendering_3_3::Rendering33Fixer, resource_override::ResourceOverrideFixer, rule_replace::RuleReplaceFixer,
            shapekey::ShapeKeyFixer, skip_override::SkipOverrideFixer, slot_fix::SlotFixFixer, stride::StrideFixer,
            vertex_remap::VertexRemapFixer,
        };

        Self::from_fixers(vec![
            // Phase 1: PreProcess (unconditional hash replacement)
            Box::new(HashReplaceFixer),
            // Step 2 of the documented pipeline order: statement-level slot shift.
            // MUST run right after HashReplaceFixer (it consumes `co_mutated_sections`
            // and must see the post-step-1 `vb0` hash) and before every specialised
            // pipeline (dhash-convert / rendering-33 / stable-texture / derived-hashes / aero-fix).
            Box::new(SlotFixFixer),
            // Step 3: migrate legacy hash overrides and hardcoded `ps-tN` slots to XXMI dhash filters.
            Box::new(DHashConvertFixer),
            // Phase 2: FeatureAdapt (texture-fingerprint adaptation)
            Box::new(MaterialmapFixer),
            // Phase 3: MeshGated (strictly topological character mesh fixes)
            // Must run before RuleReplaceFixer modifies `vg_offset` so `component_remap`
            // derives global VG indices from the pre-migration Blend.buf offsets.
            Box::new(VertexRemapFixer),
            Box::new(RuleReplaceFixer),
            Box::new(Rendering33Fixer),
            Box::new(StrideFixer),
            Box::new(AeroFixer),
            Box::new(ShapeKeyFixer),
            Box::new(HairFixer),
            Box::new(RabbitFxFixer),
            Box::new(CutoutMaskFixer),
            Box::new(SkipOverrideFixer),
            // Phase 4: PostProcess (resource slots)
            Box::new(ResourceOverrideFixer),
        ])
    }

    pub fn builder() -> FixerPipelineBuilder {
        FixerPipelineBuilder::new()
    }

    /// Orchestrates end-to-end multi-phase fixer pipeline execution
    pub fn execute(
        &self,
        mod_ctx: &mut ModContext,
        configs: &HashMap<String, CharacterConfig>,
        potential_chars: &[String],
        enable_texture_override: bool,
    ) -> Result<PipelineExecutionResult, FixerError> {
        let mut overall_modified = false;
        let mut matched_characters = Vec::new();
        let mut applied_fixers = Vec::new();

        // 1. PreProcess: Unconditional hash replacements across all potential characters
        for char_name in potential_chars {
            if let Some(config) = configs.get(char_name) {
                let mut ctx = FixerContext::new(mod_ctx, config, char_name);
                for fixer in &self.preprocess_fixers {
                    let t0 = std::time::Instant::now();
                    let res = fixer.run(&mut ctx)?;
                    record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
                    if res {
                        overall_modified = true;
                        push_unique_fixer(&mut applied_fixers, fixer.name());
                    }
                }
            }
        }

        // 2. FeatureAdapt: Texture/feature-based adaptations (not gated by mesh matching)
        for char_name in potential_chars {
            if let Some(config) = configs.get(char_name) {
                let mut ctx = FixerContext::new(mod_ctx, config, char_name);
                for fixer in &self.feature_fixers {
                    let t0 = std::time::Instant::now();
                    let res = fixer.run(&mut ctx)?;
                    record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
                    if res {
                        overall_modified = true;
                        push_unique_fixer(&mut applied_fixers, fixer.name());
                    }
                }
            }
        }

        // 3. MeshGated: Strictly gated by character main mesh verification
        for char_name in potential_chars {
            let Some(config) = configs.get(char_name) else {
                continue;
            };

            let t_cm = std::time::Instant::now();
            let is_match = self.check_mesh_match(&mod_ctx.ini, char_name, config);
            record_prof("check_mesh_character_match", t_cm.elapsed().as_micros() as u64);

            if is_match {
                matched_characters.push(char_name.clone());
                log::info!("{}", crate::t!(match_character_prompt, character = char_name));

                let mut ctx = FixerContext::new(mod_ctx, config, char_name);
                for fixer in &self.mesh_fixers {
                    let t0 = std::time::Instant::now();
                    let res = fixer.run(&mut ctx)?;
                    record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
                    if res {
                        overall_modified = true;
                        push_unique_fixer(&mut applied_fixers, fixer.name());
                    }
                }
            }
        }

        // 4. PostProcess: Global multi-character aggregation & resource slot declarations
        let active_chars = if !matched_characters.is_empty() {
            &matched_characters[..]
        } else {
            potential_chars
        };

        if execute_derive_redirects(mod_ctx, configs, active_chars, enable_texture_override)? {
            overall_modified = true;
            push_unique_fixer(&mut applied_fixers, "DeriveRedirectFixer");
        }

        // Individual post-process fixers
        for char_name in active_chars {
            if let Some(c) = configs.get(char_name) {
                let mut ctx = FixerContext::new(mod_ctx, c, char_name);
                for fixer in &self.postprocess_fixers {
                    let t0 = std::time::Instant::now();
                    let res = fixer.run(&mut ctx)?;
                    record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
                    if res {
                        overall_modified = true;
                        push_unique_fixer(&mut applied_fixers, fixer.name());
                    }
                }
            }
        }

        if mod_ctx.options.enable_dhash_convert {
            let active_configs: Vec<(&str, &CharacterConfig)> = active_chars
                .iter()
                .filter_map(|name| configs.get(name).map(|c| (name.as_str(), c)))
                .collect();
            let mod_dir = mod_ctx.mod_dir.clone();
            let file_path = mod_ctx.file_path.clone();
            let indices = mod_ctx.dhash_indices_arc();
            let orig_hashes = mod_ctx.original_hashes.clone();
            if crate::domain::dhash_lifecycle::finalize_pipeline_dhash_lifecycle_with_context(
                &mut mod_ctx.ini,
                &active_configs,
                indices.as_ref(),
                &orig_hashes,
                Some(mod_dir.as_path()),
                Some(file_path.as_path()),
                Some(&mod_ctx.assets),
                mod_ctx.symbol_graph.as_deref(),
            ) {
                mod_ctx.mark_ini_modified();
                overall_modified = true;
                push_unique_fixer(&mut applied_fixers, "DHashLifecyclePostProcessor");
            }
        }

        let mut invariant_report = None;
        if overall_modified && mod_ctx.options.enable_dhash_convert {
            let report = crate::domain::invariant_verifier::InvariantVerifier::verify(&mod_ctx.ini);
            if report.has_errors() {
                log::warn!(
                    "Invariant check reported issues for {}:\n{}",
                    mod_ctx.file_path.display(),
                    report.format_summary()
                );
            }
            invariant_report = Some(report);
        }

        Ok(PipelineExecutionResult {
            modified: overall_modified,
            matched_characters,
            applied_fixers,
            invariant_report,
        })
    }

    /// Orchestrates stage-synchronized, cross-file fixer execution across an entire [`PackageWorkspace`].
    pub fn execute_package(
        &self,
        workspace: &mut PackageWorkspace,
        configs: &HashMap<String, CharacterConfig>,
        hash_to_characters: &HashMap<String, Vec<String>>,
        enable_texture_override: bool,
    ) -> Result<(), FixerError> {
        let doc_count = workspace.docs.len();
        if doc_count == 0 {
            return Ok(());
        }

        // 1. Resolve per-document character matches and propagate only along graph-connected components.
        let t_pc = std::time::Instant::now();
        let mut doc_chars: Vec<Vec<String>> = vec![Vec::new(); doc_count];
        let mut seeds_by_char: HashMap<String, HashSet<usize>> = HashMap::new();

        for (doc_idx, doc) in workspace.docs.iter().enumerate() {
            if doc.read_error.is_some() {
                continue;
            }
            let mut matched = HashSet::new();
            for h in &doc.original_hashes {
                if let Some(chars) = hash_to_characters.get(h) {
                    for c in chars {
                        matched.insert(c.clone());
                    }
                }
            }
            let mut sorted: Vec<String> = matched.into_iter().collect();
            sorted.sort_unstable();
            if let Some(graph_idx) = workspace.graph.file_index(&doc.path) {
                for ch in &sorted {
                    seeds_by_char.entry(ch.clone()).or_default().insert(graph_idx);
                }
            }
            doc_chars[doc_idx] = sorted;
        }

        for (char_name, seed_graph_files) in seeds_by_char {
            let connected = workspace.graph.connected_file_indices(&seed_graph_files);
            for (doc_idx, doc) in workspace.docs.iter().enumerate() {
                if doc.read_error.is_some() {
                    continue;
                }
                if let Some(graph_idx) = workspace.graph.file_index(&doc.path) {
                    if connected.contains(&graph_idx) && !doc_chars[doc_idx].contains(&char_name) {
                        doc_chars[doc_idx].push(char_name.clone());
                    }
                }
            }
        }
        for list in &mut doc_chars {
            list.sort_unstable();
            list.dedup();
        }
        record_prof("find_potential_characters", t_pc.elapsed().as_micros() as u64);

        // 2a. PreProcess Sub-stage 1: HashReplaceFixer across all matched docs.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let chars = chars_ref.clone();
            for fixer in self.preprocess_fixers.iter().filter(|f| f.name() == "HashReplaceFixer") {
                Self::run_package_fixer_for_chars(workspace, doc_idx, &chars, configs, fixer.as_ref())?;
            }
        }

        // Build package-scoped in-memory CrossFileIndex after HashReplace so SlotFixFixer sees
        // post-HashReplace vb0 hashes AND exact `co_mutated_sections` with zero extra disk reads.
        workspace.rebuild_slot_cross_file();
        if let Some(cf) = workspace.slot_session.cross_file.clone() {
            for (doc_idx, doc) in workspace.docs.iter().enumerate() {
                if doc.read_error.is_some() {
                    continue;
                }
                for (char_name, cfg) in configs {
                    if let Some(rule) = &cfg.slot_fix {
                        if !doc_chars[doc_idx].contains(char_name) && cf.rule_reaches_file(rule, &doc.path) {
                            doc_chars[doc_idx].push(char_name.clone());
                        }
                    }
                }
                doc_chars[doc_idx].sort_unstable();
                doc_chars[doc_idx].dedup();
            }
        }

        // 2b. PreProcess Sub-stage 2: SlotFixFixer across all matched docs.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let chars = chars_ref.clone();
            for fixer in self.preprocess_fixers.iter().filter(|f| f.name() == "SlotFixFixer") {
                Self::run_package_fixer_for_chars(workspace, doc_idx, &chars, configs, fixer.as_ref())?;
            }
        }

        // 2c. PreProcess Sub-stage 3: DHashConvertFixer (and any custom preprocess fixers) + cross-file passes.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let chars = chars_ref.clone();
            for fixer in self
                .preprocess_fixers
                .iter()
                .filter(|f| f.name() != "HashReplaceFixer" && f.name() != "SlotFixFixer")
            {
                Self::run_package_fixer_for_chars(workspace, doc_idx, &chars, configs, fixer.as_ref())?;
            }
        }
        if workspace.options.enable_dhash_convert
            && self.preprocess_fixers.iter().any(|f| f.name() == "DHashConvertFixer")
        {
            let t_cf = std::time::Instant::now();
            crate::fixers::dhash_convert::run_package_cross_file_dhash_passes(workspace, configs, &doc_chars);
            record_prof("DHashConvertFixer", t_cf.elapsed().as_micros() as u64);
        }

        // 3. FeatureAdapt: local per-doc pass followed by cross-file Materialmap resolution.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let chars = chars_ref.clone();
            for fixer in &self.feature_fixers {
                Self::run_package_fixer_for_chars(workspace, doc_idx, &chars, configs, fixer.as_ref())?;
            }
        }
        if self.feature_fixers.iter().any(|f| f.name() == "MaterialmapFixer") {
            let t_mm = std::time::Instant::now();
            crate::fixers::materialmap::MaterialmapFixer::run_package_cross_file(workspace, configs, &doc_chars)?;
            record_prof("MaterialmapFixer", t_mm.elapsed().as_micros() as u64);
        }

        // 4. MeshGated: strictly gated by character main mesh verification per doc.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let chars = chars_ref.clone();
            for char_name in chars {
                let Some(config) = configs.get(&char_name) else {
                    continue;
                };
                let t_cm = std::time::Instant::now();
                let is_match = self.check_mesh_match(&workspace.docs[doc_idx].ini, &char_name, config);
                record_prof("check_mesh_character_match", t_cm.elapsed().as_micros() as u64);

                if is_match {
                    workspace.docs[doc_idx].record_matched_character(&char_name);
                    log::info!("{}", crate::t!(match_character_prompt, character = char_name));
                    for fixer in &self.mesh_fixers {
                        if fixer.name() == "SkipOverrideFixer" {
                            continue;
                        }
                        Self::run_package_fixer_for_one_char(workspace, doc_idx, &char_name, config, fixer.as_ref())?;
                    }
                }
            }
        }
        if self.mesh_fixers.iter().any(|f| f.name() == "SkipOverrideFixer") {
            let t_so = std::time::Instant::now();
            crate::fixers::skip_override::SkipOverrideFixer::run_package_cross_file(workspace, configs)?;
            record_prof("SkipOverrideFixer", t_so.elapsed().as_micros() as u64);
        }

        // 5. PostProcess: DeriveRedirect -> ResourceOverride -> transitive dHash lifecycle convergence.
        for (doc_idx, chars_ref) in doc_chars.iter().enumerate().take(doc_count) {
            if workspace.docs[doc_idx].read_error.is_some() || chars_ref.is_empty() {
                continue;
            }
            let active_chars = if !workspace.docs[doc_idx].matched_characters.is_empty() {
                workspace.docs[doc_idx].matched_characters.clone()
            } else {
                doc_chars[doc_idx].clone()
            };

            let derive_modified = workspace.with_doc_context(doc_idx, |mod_ctx| {
                execute_derive_redirects(mod_ctx, configs, &active_chars, enable_texture_override)
            })?;
            if derive_modified {
                workspace.docs[doc_idx].record_applied_fixer("DeriveRedirectFixer");
            }

            for fixer in &self.postprocess_fixers {
                Self::run_package_fixer_for_chars(workspace, doc_idx, &active_chars, configs, fixer.as_ref())?;
            }

            if workspace.options.enable_dhash_convert {
                let lifecycle_modified = workspace.with_doc_context(doc_idx, |mod_ctx| {
                    let active_configs: Vec<(&str, &CharacterConfig)> = active_chars
                        .iter()
                        .filter_map(|name| configs.get(name).map(|c| (name.as_str(), c)))
                        .collect();
                    let mod_dir = mod_ctx.mod_dir.clone();
                    let file_path = mod_ctx.file_path.clone();
                    let indices = mod_ctx.dhash_indices_arc();
                    let orig_hashes = mod_ctx.original_hashes.clone();
                    if crate::domain::dhash_lifecycle::finalize_pipeline_dhash_lifecycle_with_context(
                        &mut mod_ctx.ini,
                        &active_configs,
                        indices.as_ref(),
                        &orig_hashes,
                        Some(mod_dir.as_path()),
                        Some(file_path.as_path()),
                        Some(&mod_ctx.assets),
                        mod_ctx.symbol_graph.as_deref(),
                    ) {
                        mod_ctx.mark_ini_modified();
                        Ok(true)
                    } else {
                        Ok(false)
                    }
                })?;
                if lifecycle_modified {
                    workspace.docs[doc_idx].record_applied_fixer("DHashLifecyclePostProcessor");
                }
            }
        }

        workspace.reconcile_net_ini_modifications();

        // 6. Package-wide invariant verification across all modified documents.
        if workspace.options.enable_dhash_convert {
            let valid_refs: Vec<(std::path::PathBuf, &IniCstDocument)> = workspace
                .docs
                .iter()
                .filter(|d| d.read_error.is_none())
                .map(|d| (d.path.clone(), &d.ini))
                .collect();
            let reports = InvariantVerifier::verify_package(&valid_refs, &workspace.graph);
            for (path, report) in reports {
                if let Some(doc_idx) = workspace.doc_index(&path) {
                    let doc = &mut workspace.docs[doc_idx];
                    if doc.ini_modified || doc.asset_modified {
                        if report.has_errors() {
                            log::warn!(
                                "Invariant check reported issues for {}:\n{}",
                                doc.path.display(),
                                report.format_summary()
                            );
                        }
                        doc.invariant_report = Some(report);
                    }
                }
            }
        }

        Ok(())
    }

    fn run_package_fixer_for_chars(
        workspace: &mut PackageWorkspace,
        doc_idx: usize,
        chars: &[String],
        configs: &HashMap<String, CharacterConfig>,
        fixer: &dyn PipelineFixer,
    ) -> Result<(), FixerError> {
        for char_name in chars {
            let Some(config) = configs.get(char_name) else {
                continue;
            };
            Self::run_package_fixer_for_one_char(workspace, doc_idx, char_name, config, fixer)?;
        }
        Ok(())
    }

    fn run_package_fixer_for_one_char(
        workspace: &mut PackageWorkspace,
        doc_idx: usize,
        char_name: &str,
        config: &CharacterConfig,
        fixer: &dyn PipelineFixer,
    ) -> Result<(), FixerError> {
        let mut staged_changed = false;
        let res = workspace.with_doc_context(doc_idx, |mod_ctx| {
            let before_staged = mod_ctx.assets.staged_writes().len();
            let mut ctx = FixerContext::new(mod_ctx, config, char_name);
            let t0 = std::time::Instant::now();
            let res = fixer.run(&mut ctx)?;
            record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
            let after_staged = ctx.mod_ctx.assets.staged_writes().len();
            if res && (after_staged != before_staged || !ctx.mod_ctx.ini_modified) {
                staged_changed = true;
            }
            Ok(res)
        })?;
        if res {
            if staged_changed {
                workspace.docs[doc_idx].asset_modified = true;
            }
            workspace.docs[doc_idx].record_applied_fixer(fixer.name());
        }
        Ok(())
    }

    /// Check if the INI contains mesh components for the given character
    pub fn check_mesh_match(&self, ini: &IniCstDocument, char_name: &str, config: &CharacterConfig) -> bool {
        let mut vb0_hashes = HashSet::new();
        let mut sk_hashes = HashSet::new();

        if let Some(vb0) = config.main_hashes.first() {
            for h in vb0.old.iter().chain(std::iter::once(&vb0.new)) {
                vb0_hashes.insert(h.to_lowercase());
            }
        }

        let check_shape_key = try_config()
            .map(|cfg| cfg.settings_ref().early_characters.iter().any(|c| c == char_name))
            .unwrap_or(false);
        if check_shape_key {
            if let Some(sk) = config.main_hashes.get(1) {
                for h in sk.old.iter().chain(std::iter::once(&sk.new)) {
                    sk_hashes.insert(h.to_lowercase());
                }
            }
        }

        if vb0_hashes.is_empty() && sk_hashes.is_empty() {
            return false;
        }

        for sec in &ini.sections {
            let sec_name_lower = sec.name.to_lowercase();
            let is_component_like = sec_name_lower.contains("component")
                || (sec_name_lower.starts_with("textureoverride")
                    && (sec.get_value("match_first_index").is_some() || sec.get_value("drawindexed").is_some()));
            let is_shape_key_like = check_shape_key && sec_name_lower.contains("shapekey");
            if is_component_like || is_shape_key_like {
                if let Some(h) = sec.get_value("hash") {
                    let hash_lower = h.trim().to_lowercase();
                    if is_component_like && vb0_hashes.contains(&hash_lower) {
                        return true;
                    }
                    if is_shape_key_like && sk_hashes.contains(&hash_lower) {
                        log::info!("{}", crate::t!(found_old_mod));
                        return true;
                    }
                }
            }
        }

        false
    }

    pub fn execute_stage(&self, stage: PipelineStage, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let fixers = match stage {
            PipelineStage::PreProcess => &self.preprocess_fixers,
            PipelineStage::FeatureAdapt => &self.feature_fixers,
            PipelineStage::MeshGated => &self.mesh_fixers,
            PipelineStage::PostProcess => &self.postprocess_fixers,
        };
        let mut modified = false;
        for fixer in fixers {
            let t0 = std::time::Instant::now();
            let res = fixer.run(ctx)?;
            record_prof(fixer.name(), t0.elapsed().as_micros() as u64);
            if res {
                modified = true;
            }
        }
        Ok(modified)
    }

    pub fn execute_mesh_stages(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        self.execute_stage(PipelineStage::MeshGated, ctx)
    }

    pub fn execute_all(&self, ctx: &mut FixerContext) -> Result<bool, FixerError> {
        let mut modified = false;
        for fixer in self
            .preprocess_fixers
            .iter()
            .chain(&self.feature_fixers)
            .chain(&self.mesh_fixers)
            .chain(&self.postprocess_fixers)
        {
            if fixer.run(ctx)? {
                modified = true;
            }
        }
        Ok(modified)
    }
}

fn execute_derive_redirects(
    mod_ctx: &mut ModContext,
    configs: &HashMap<String, CharacterConfig>,
    active_chars: &[String],
    enable_texture_override: bool,
) -> Result<bool, FixerError> {
    let mut modified = false;
    let global_cfg = try_config();
    let state_removers = global_cfg
        .as_ref()
        .map(|c| &c.settings_ref().state_texture_removers[..])
        .unwrap_or(&[]);
    let mut derive_configs = Vec::new();
    let mut active_only_derive_configs = Vec::new();
    for char_name in active_chars {
        let Some(c) = configs.get(char_name) else {
            continue;
        };
        if enable_texture_override || state_removers.iter().any(|s| s == char_name) {
            derive_configs.push(c);
        } else if mod_ctx.options.enable_dhash_convert {
            active_only_derive_configs.push(c);
        }
    }
    if !derive_configs.is_empty() {
        let t_dr = std::time::Instant::now();
        if crate::fixers::derive_redirect::DeriveRedirectFixer::run_multi_with_package(
            &mut mod_ctx.ini,
            &derive_configs,
            false,
            Some(mod_ctx.mod_dir.as_path()),
            Some(&mod_ctx.assets),
            mod_ctx.symbol_graph.as_deref(),
            Some(mod_ctx.file_path.as_path()),
        )? {
            mod_ctx.mark_ini_modified();
            modified = true;
        }
        record_prof("DeriveRedirectFixer", t_dr.elapsed().as_micros() as u64);
    }
    if !active_only_derive_configs.is_empty() {
        let t_dr = std::time::Instant::now();
        if crate::fixers::derive_redirect::DeriveRedirectFixer::run_multi_with_package(
            &mut mod_ctx.ini,
            &active_only_derive_configs,
            true,
            Some(mod_ctx.mod_dir.as_path()),
            Some(&mod_ctx.assets),
            mod_ctx.symbol_graph.as_deref(),
            Some(mod_ctx.file_path.as_path()),
        )? {
            mod_ctx.mark_ini_modified();
            modified = true;
        }
        record_prof("DeriveRedirectFixer", t_dr.elapsed().as_micros() as u64);
    }
    Ok(modified)
}

pub struct FixerPipelineBuilder {
    fixers: Vec<Box<dyn PipelineFixer>>,
}

impl FixerPipelineBuilder {
    pub fn new() -> Self {
        Self { fixers: Vec::new() }
    }

    pub fn add<F: PipelineFixer + 'static>(mut self, fixer: F) -> Self {
        self.fixers.push(Box::new(fixer));
        self
    }

    pub fn build(self) -> FixerPipeline {
        FixerPipeline::from_fixers(self.fixers)
    }
}

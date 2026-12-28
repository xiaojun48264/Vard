//! Synchronous, event-loop-free `rune-psychoscript` plugin runtime for Vard (Milestone 4).
//!
//! Enforces `docs/architecture.md` Red Lines #4 & #6 and `ADR-0004`:
//! - Strict bounded step (`max_steps`), CPU slice (`slice_ms`), and heap memory limits so a
//!   runaway or infinite-loop plugin script aborts cleanly in microseconds without freezing the
//!   Rune GPU UI thread.
//! - Hosts all three Tier-1 Psychoscript plugins (`danger-guard`, dirty-row cached
//!   `log-highlighter`, and stage-gated rate-limited `auto-expect`) inside isolated `SyncPluginVm`
//!   sandboxes.
//! - Zero sync disk I/O during `Derive`/`React`: hot-reload watches/polls plugin files on a
//!   background OS thread and delivers reloaded source over a bounded non-blocking channel drained
//!   in `Ingest`.

#![forbid(unsafe_code)]

mod auto_expect;
mod danger_guard;
pub mod extensions;
pub mod host_provider;
pub mod hot_reload;
mod log_highlighter;
pub mod manifest;
mod official_packs;
pub mod registry;
pub mod vm;

pub use app_kernel::{
    DangerSeverity, DiscoveredPluginSummary, HostProviderRefreshResult, HostProviderStatusSummary,
    PluginCapability, PluginCommandContribution, PluginHostEntry, PluginHoverAction,
    PluginHoverCardProjection, PluginKind, PluginManifest, PluginManifestValidationError,
    PluginSafeAction, PluginSafeActionError, PluginTrustRecord, PluginTrustState,
    validate_plugin_manifest,
};
pub use auto_expect::{
    AutoExpectContext, AutoExpectDecision, AutoExpectRateLimitConfig, AutoExpectStage,
    DEFAULT_AUTO_EXPECT_JS, built_in_auto_expect_rules,
};
pub use danger_guard::{
    DEFAULT_DANGER_GUARD_JS, DangerCheckContext, DangerGuardVerdict, built_in_danger_guard_rules,
    validate_custom_danger_pattern,
};
pub use extensions::{PluginCommandContext, TerminalHoverContext, extract_hover_token_from_row};
pub use host_provider::{
    HostProviderContext, HostProviderInput, MAX_HOSTS_PER_PROVIDER, MAX_PROVIDER_JUMP_HOPS,
    MAX_PROVIDER_STRING_BYTES, MAX_PROVIDER_TAGS, evaluate_host_provider, evaluate_host_providers,
    evaluate_host_providers_with_configs, extract_trusted_host_providers,
};
pub use hot_reload::{PluginHotReloader, ReloadScanBatch, ReloadedPluginSource};
pub use log_highlighter::{
    DEFAULT_LOG_HIGHLIGHTER_JS, HighlightCacheStats, PaneHighlightCache,
    built_in_log_highlighter_rules, validate_custom_log_keyword,
};
pub use manifest::{
    DiscoveredPlugin, MAX_PLUGIN_ENTRY_BYTES, MAX_PLUGIN_MANIFEST_BYTES,
    PLUGIN_DIGEST_DOMAIN_SEPARATOR, USER_PLUGINS_DIR_ENV, approve_plugin_trust,
    approve_plugin_trust_record, compute_plugin_sha256, default_user_plugins_dir,
    evaluate_trust_state, resolve_user_plugins_dir_with, revoke_plugin_trust,
    scan_all_plugin_roots, scan_plugin_dir, scan_plugins_root, set_trusted_plugin_enabled,
};
pub use official_packs::{
    OFFICIAL_PACK_ROOT_PREFIX, bundled_official_plugins, is_official_plugin_root,
};
pub use registry::{PluginRegistry, RegistrySyncOutcome};
pub use vm::{SyncPluginVm, TERMINAL_HOVER_MAX_STEPS, TERMINAL_HOVER_SLICE_MS, VmLimits};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use app_kernel::{
    DEFAULT_PLUGIN_PRIORITY, PaneId, PluginRuntimeStatusProjection, PluginSettings,
    RowHighlightSpan,
};
use thiserror::Error;
use vt_core::ViewportRow;

use crate::auto_expect::{
    AutoExpectPlugin, AutoExpectRateLimiter, RawAutoExpectMatch, decode_auto_expect,
    is_openssh_host_key_tofu_prompt,
};
use crate::danger_guard::{
    CompiledDangerRule, DangerGuardPlugin, aggregate_danger_verdicts, check_custom_danger_rules,
    compile_custom_danger_rules, decode_verdict,
};
use crate::log_highlighter::{
    CompiledLogHighlightRule, LogHighlighterPlugin, build_highlight_row_arg,
    collect_custom_log_spans, compile_custom_log_rules, decode_highlight_spans,
    extract_row_text_and_col_map, merge_non_overlapping_spans,
};
use crate::official_packs::quarantine_official_id_collisions;

/// Errors produced when compiling, loading, or invoking a Psychoscript plugin.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PluginError {
    #[error("plugin compile error: {0}")]
    CompileError(String),
    #[error("plugin exports error: {0}")]
    InvalidExports(String),
    #[error("plugin execution budget exceeded: {0}")]
    ExecutionBudgetExceeded(String),
    #[error("plugin runtime error: {0}")]
    RuntimeError(String),
}

/// Configuration for bootstrapping [`PluginRuntime`].
#[derive(Clone, Debug, PartialEq)]
pub struct PluginRuntimeConfig {
    /// Maximum VM steps per synchronous plugin entry (prevents infinite loops).
    pub max_steps: u64,
    /// Secondary per-entry thread-CPU slice cap in milliseconds.
    pub slice_ms: u64,
    /// Reachable JS heap byte limit per plugin VM.
    pub max_heap_bytes: usize,
    /// Optional root directory containing `<plugin>/index.js` (falls back to bundled defaults).
    pub plugins_dir: Option<PathBuf>,
    /// Optional user plugins root directory (`~/.vard/plugins` or `VARD_USER_PLUGINS_DIR`) scanned
    /// strictly off the UI thread for `<id>/plugin.json` external plugins (`ADR-0006`).
    pub user_plugins_dir: Option<PathBuf>,
    /// Enable background `--plugin-hot` reload polling.
    pub hot_reload: bool,
    /// Background polling interval for `--plugin-hot` file change detection.
    pub hot_reload_poll_interval: Duration,
    /// Anti-loop cooldown and sliding-window rate-limit config for `auto-expect`.
    pub auto_expect_rate_limit: AutoExpectRateLimitConfig,
}

impl Default for PluginRuntimeConfig {
    fn default() -> Self {
        let vm = VmLimits::default();
        Self {
            max_steps: vm.max_steps,
            slice_ms: vm.slice_ms,
            max_heap_bytes: vm.max_heap_bytes,
            plugins_dir: None,
            user_plugins_dir: None,
            hot_reload: false,
            hot_reload_poll_interval: Duration::from_millis(120),
            auto_expect_rate_limit: AutoExpectRateLimitConfig::default(),
        }
    }
}

impl PluginRuntimeConfig {
    pub fn vm_limits(&self) -> VmLimits {
        VmLimits {
            max_steps: self.max_steps,
            slice_ms: self.slice_ms,
            max_heap_bytes: self.max_heap_bytes,
            ..VmLimits::default()
        }
    }
}

/// Host runtime managing synchronous Psychoscript plugins and non-blocking hot reloads.
#[derive(Debug)]
pub struct PluginRuntime {
    limits: VmLimits,
    danger_guard: DangerGuardPlugin,
    log_highlighter: LogHighlighterPlugin,
    auto_expect: AutoExpectPlugin,
    auto_expect_limiter: AutoExpectRateLimiter,
    settings: PluginSettings,
    compiled_custom_danger_rules: Vec<CompiledDangerRule>,
    compiled_custom_log_rules: Vec<CompiledLogHighlightRule>,
    plugins_dir: Option<PathBuf>,
    user_plugins_dir: Option<PathBuf>,
    hot_reload_active: bool,
    hot_reloader: Option<PluginHotReloader>,
    official_plugins: Vec<DiscoveredPlugin>,
    discovered_plugins: Vec<DiscoveredPlugin>,
    registry: PluginRegistry,
    reload_generation: u64,
    log_highlighter_generation: u64,
    auto_expect_generation: u64,
    commands_generation: u64,
    terminal_hover_generation: u64,
    last_reload_epoch_secs: Option<u64>,
    last_reload_error: Option<String>,
}

impl PluginRuntime {
    /// Initializes the runtime without a UI wake callback.
    pub fn new(config: PluginRuntimeConfig) -> Result<Self, PluginError> {
        Self::build(config, None)
    }

    /// Initializes the runtime with a wake callback triggered whenever the background
    /// `--plugin-hot` thread detects and queues a modified plugin source.
    pub fn new_with_waker<W>(config: PluginRuntimeConfig, wake: W) -> Result<Self, PluginError>
    where
        W: Fn() + Send + Sync + 'static,
    {
        Self::build(config, Some(Arc::new(wake)))
    }

    fn build(
        config: PluginRuntimeConfig,
        wake: Option<Arc<dyn Fn() + Send + Sync + 'static>>,
    ) -> Result<Self, PluginError> {
        let limits = config.vm_limits();
        let mut initial_map = HashMap::new();
        let mut last_reload_error: Option<String> = None;

        let dg_disk = config
            .plugins_dir
            .as_deref()
            .and_then(|dir| read_plugin_entry_from_dir(dir, PluginKind::DangerGuard));
        let danger_guard = load_with_fallback(
            dg_disk.as_deref(),
            DEFAULT_DANGER_GUARD_JS,
            |src| DangerGuardPlugin::load(src, limits),
            &mut last_reload_error,
        )?;
        if let Some(src) = dg_disk {
            initial_map.insert(PluginKind::DangerGuard, src);
        }

        let hl_disk = config
            .plugins_dir
            .as_deref()
            .and_then(|dir| read_plugin_entry_from_dir(dir, PluginKind::LogHighlighter));
        let log_highlighter = load_with_fallback(
            hl_disk.as_deref(),
            DEFAULT_LOG_HIGHLIGHTER_JS,
            |src| LogHighlighterPlugin::load(src, limits),
            &mut last_reload_error,
        )?;
        if let Some(src) = hl_disk {
            initial_map.insert(PluginKind::LogHighlighter, src);
        }

        let ae_disk = config
            .plugins_dir
            .as_deref()
            .and_then(|dir| read_plugin_entry_from_dir(dir, PluginKind::AutoExpect));
        let auto_expect = load_with_fallback(
            ae_disk.as_deref(),
            DEFAULT_AUTO_EXPECT_JS,
            |src| AutoExpectPlugin::load(src, limits),
            &mut last_reload_error,
        )?;
        if let Some(src) = ae_disk {
            initial_map.insert(PluginKind::AutoExpect, src);
        }

        let plugins_dir = config.plugins_dir.clone();
        let user_plugins_dir = config.user_plugins_dir.clone();
        let hot_reload_active = config.hot_reload && plugins_dir.is_some();
        let hot_reloader = if plugins_dir.is_some() || user_plugins_dir.is_some() {
            Some(PluginHotReloader::spawn_with_discovery(
                plugins_dir.clone(),
                user_plugins_dir.clone(),
                PluginKind::ALL.to_vec(),
                config.hot_reload_poll_interval,
                initial_map,
                wake,
                config.hot_reload,
            ))
        } else {
            None
        };

        Ok(Self {
            limits,
            danger_guard,
            log_highlighter,
            auto_expect,
            auto_expect_limiter: AutoExpectRateLimiter::new(config.auto_expect_rate_limit),
            settings: PluginSettings::default(),
            compiled_custom_danger_rules: Vec::new(),
            compiled_custom_log_rules: Vec::new(),
            plugins_dir,
            user_plugins_dir,
            hot_reload_active,
            hot_reloader,
            official_plugins: bundled_official_plugins(),
            discovered_plugins: Vec::new(),
            registry: PluginRegistry::new(),
            reload_generation: 0,
            log_highlighter_generation: 0,
            auto_expect_generation: 0,
            commands_generation: 0,
            terminal_hover_generation: 0,
            last_reload_epoch_secs: None,
            last_reload_error,
        })
    }

    /// Attaches or replaces the wake callback for an active `--plugin-hot` background watcher.
    pub fn set_waker<W>(&self, wake: W)
    where
        W: Fn() + Send + Sync + 'static,
    {
        if let Some(reloader) = &self.hot_reloader {
            reloader.set_waker(wake);
        }
    }

    /// Whether `--plugin-hot` background polling is currently active.
    pub fn is_hot_reload_enabled(&self) -> bool {
        self.hot_reload_active
    }

    /// Configured local plugin directory, if any (`--plugins-dir` / `--plugin-hot`).
    pub fn plugins_dir(&self) -> Option<&Path> {
        self.plugins_dir.as_deref()
    }

    /// Configured user plugin directory (`~/.vard/plugins` or `VARD_USER_PLUGINS_DIR`), if any.
    pub fn user_plugins_dir(&self) -> Option<&Path> {
        self.user_plugins_dir.as_deref()
    }

    /// Raw background-discovered plugin candidates currently known to the runtime.
    pub fn discovered_plugins(&self) -> &[DiscoveredPlugin] {
        &self.discovered_plugins
    }

    /// Bundled first-party curated plugin packs available for one-click enablement.
    pub fn official_plugins(&self) -> &[DiscoveredPlugin] {
        &self.official_plugins
    }

    fn all_discovered_plugins(&self) -> Vec<DiscoveredPlugin> {
        let mut all = self.official_plugins.clone();
        all.extend(self.discovered_plugins.iter().cloned());
        all
    }

    /// Returns only valid external plugins that are explicitly trusted (SHA-256 + capabilities
    /// match persisted [`PluginSettings`]) and currently enabled.
    ///
    /// Untrusted (`PendingTrust`), modified (`ModifiedNeedsReapproval`), or invalid plugins are
    /// strictly excluded and are never compiled or evaluated in `SyncPluginVm`.
    pub fn trusted_external_plugins(&self) -> Vec<&DiscoveredPlugin> {
        self.discovered_plugins
            .iter()
            .filter(|plugin| plugin.is_trusted_external_and_enabled(&self.settings))
            .collect()
    }

    /// Triggers a non-blocking background reload/rescan over a bounded channel.
    /// Returns `false` when no local or user plugin directory is configured.
    pub fn trigger_manual_reload(&self) -> bool {
        self.hot_reloader
            .as_ref()
            .is_some_and(PluginHotReloader::trigger_manual_reload)
    }

    /// Returns trusted, enabled external plugins declaring [`PluginCapability::HostProvider`]
    /// packaged as credential-free [`HostProviderInput`]s for off-UI-thread background refresh.
    pub fn trusted_host_provider_inputs(&self) -> Vec<HostProviderInput> {
        extract_trusted_host_providers(&self.all_discovered_plugins(), &self.settings)
    }

    /// Active VM execution limits applied to plugin sandboxes.
    pub fn vm_limits(&self) -> VmLimits {
        self.limits
    }

    /// Read-only status projection for Settings → 插件与安全 UI.
    pub fn status_projection(&self) -> PluginRuntimeStatusProjection {
        let discovered_plugins = self
            .discovered_plugins
            .iter()
            .map(|plugin| {
                let mut summary = plugin.to_summary(&self.settings);
                summary.runtime_error = self.registry.plugin_error(&summary.id).map(str::to_owned);
                summary
            })
            .collect();
        let official_plugins = self
            .official_plugins
            .iter()
            .map(|plugin| {
                let mut summary = plugin.to_summary(&self.settings);
                summary.runtime_error = self.registry.plugin_error(&summary.id).map(str::to_owned);
                summary
            })
            .collect();
        PluginRuntimeStatusProjection {
            plugins_dir: self.plugins_dir.clone(),
            user_plugins_dir: self.user_plugins_dir.clone(),
            hot_reload_active: self.hot_reload_active,
            reload_generation: self.reload_generation,
            last_reload_epoch_secs: self.last_reload_epoch_secs,
            last_reload_error: self.last_reload_error.clone(),
            discovered_plugins,
            official_plugins,
            host_providers: Vec::new(),
        }
    }

    /// Mounted external plugin IDs in deterministic `(priority, plugin_id)` order.
    pub fn loaded_external_plugin_ids(&self) -> &[String] {
        self.registry.ordered_plugin_ids()
    }

    /// Latest compile, export, runtime, or budget error recorded for external plugin `plugin_id`.
    pub fn external_plugin_error(&self, plugin_id: &str) -> Option<&str> {
        self.registry.plugin_error(plugin_id)
    }

    /// Replaces in-memory discovered plugins and optional synthetic runtime diagnostics for
    /// hermetic headless scenes and UI tests without touching disk.
    pub fn seed_discovered_plugins_for_scene(
        &mut self,
        user_plugins_dir: Option<PathBuf>,
        discovered: Vec<DiscoveredPlugin>,
        runtime_errors: &[(&str, &str)],
    ) {
        self.hot_reloader = None;
        self.hot_reload_active = false;
        self.user_plugins_dir = user_plugins_dir;
        let mut discovered = discovered;
        quarantine_official_id_collisions(&mut discovered, &self.official_plugins);
        self.discovered_plugins = discovered;
        let _ = self.sync_external_plugins();
        for &(plugin_id, message) in runtime_errors {
            self.registry.record_plugin_error(plugin_id, message);
        }
    }

    fn sync_external_plugins(&mut self) -> RegistrySyncOutcome {
        let all_discovered = self.all_discovered_plugins();
        let outcome = self
            .registry
            .sync(&all_discovered, &self.settings, self.limits);
        if outcome.log_highlighter_changed {
            self.log_highlighter_generation = self.log_highlighter_generation.saturating_add(1);
        }
        if outcome.auto_expect_changed {
            self.auto_expect_generation = self.auto_expect_generation.saturating_add(1);
        }
        if outcome.commands_changed {
            self.commands_generation = self.commands_generation.saturating_add(1);
        }
        if outcome.terminal_hover_changed {
            self.terminal_hover_generation = self.terminal_hover_generation.saturating_add(1);
        }
        outcome
    }

    /// Phase 1 (`Ingest`): non-blockingly drains reloaded built-in JS sources and discovered
    /// external plugin metadata produced by the background `PluginHotReloader` thread.
    ///
    /// Performs ZERO disk I/O on the calling (Rune UI) thread, and NEVER compiles or executes
    /// untrusted/modified external plugin scripts (`ADR-0006`). Returns `true` if at least one
    /// background scan batch was processed.
    pub fn ingest_hot_reloads(&mut self) -> bool {
        let Some(reloader) = &self.hot_reloader else {
            return false;
        };
        let batches = reloader.drain_batches_nonblocking();
        if batches.is_empty() {
            return false;
        }
        for batch in batches {
            let mut any_succeeded = false;
            let had_sources = !batch.sources.is_empty();
            let mut batch_error = batch.error;
            for ev in batch.sources {
                let res = match ev.kind {
                    PluginKind::DangerGuard => DangerGuardPlugin::load(&ev.source, self.limits)
                        .map(|next| {
                            self.danger_guard = next;
                        }),
                    PluginKind::LogHighlighter => {
                        LogHighlighterPlugin::load(&ev.source, self.limits).map(|next| {
                            self.log_highlighter = next;
                            self.log_highlighter_generation =
                                self.log_highlighter_generation.saturating_add(1);
                        })
                    }
                    PluginKind::AutoExpect => {
                        AutoExpectPlugin::load(&ev.source, self.limits).map(|next| {
                            self.auto_expect = next;
                            self.auto_expect_generation =
                                self.auto_expect_generation.saturating_add(1);
                        })
                    }
                };
                match res {
                    Ok(()) => any_succeeded = true,
                    Err(err) => batch_error = Some(err.to_string()),
                }
            }
            if let Some(mut discovered) = batch.discovered_plugins {
                quarantine_official_id_collisions(&mut discovered, &self.official_plugins);
                self.discovered_plugins = discovered;
                let sync_outcome = self.sync_external_plugins();
                if sync_outcome.any_loaded {
                    any_succeeded = true;
                }
            }
            if any_succeeded {
                self.reload_generation = self.reload_generation.saturating_add(1);
                self.last_reload_epoch_secs = Some(current_unix_epoch_secs());
            }
            if batch.manual || had_sources || batch_error.is_some() {
                self.last_reload_error = batch_error;
            }
        }
        true
    }

    /// Applies persisted [`PluginSettings`] (enablement flags, custom rules, and SHA-256 TOFU
    /// trust approvals), synchronizing mounted external plugins and bumping generations when active
    /// highlighter or auto-expect pipelines change.
    pub fn apply_settings(&mut self, settings: PluginSettings) {
        let log_changed = self.settings.log_highlighter_enabled != settings.log_highlighter_enabled
            || self.settings.custom_log_highlight_rules != settings.custom_log_highlight_rules;
        self.compiled_custom_danger_rules =
            compile_custom_danger_rules(&settings.custom_danger_rules);
        self.compiled_custom_log_rules =
            compile_custom_log_rules(&settings.custom_log_highlight_rules);
        self.settings = settings;
        let sync_outcome = self.sync_external_plugins();
        if log_changed && !sync_outcome.log_highlighter_changed {
            self.log_highlighter_generation = self.log_highlighter_generation.saturating_add(1);
        }
    }

    /// Returns the active [`PluginSettings`].
    pub fn settings(&self) -> &PluginSettings {
        &self.settings
    }

    /// Returns whether `kind` is currently enabled in [`PluginSettings`].
    pub fn is_plugin_enabled(&self, kind: PluginKind) -> bool {
        self.settings.is_enabled(kind)
    }

    /// Returns `true` if the built-in `log-highlighter` is enabled OR at least one trusted
    /// external plugin declaring `PluginCapability::LogHighlighter` is mounted.
    pub fn has_active_log_highlighter(&self) -> bool {
        self.settings.log_highlighter_enabled
            || self
                .registry
                .has_capability(PluginCapability::LogHighlighter)
    }

    /// Returns `true` if the built-in `auto-expect` is enabled OR at least one trusted
    /// external plugin declaring `PluginCapability::AutoExpect` is mounted.
    pub fn has_active_auto_expect(&self) -> bool {
        self.settings.auto_expect_enabled
            || self.registry.has_capability(PluginCapability::AutoExpect)
    }

    /// Returns `true` if at least one trusted enabled external plugin declaring
    /// `PluginCapability::Commands` is mounted.
    pub fn has_active_commands_plugins(&self) -> bool {
        self.registry.has_capability(PluginCapability::Commands)
    }

    /// Returns `true` if at least one trusted enabled external plugin declaring
    /// `PluginCapability::TerminalHover` is mounted.
    pub fn has_active_terminal_hover_plugins(&self) -> bool {
        self.registry
            .has_capability(PluginCapability::TerminalHover)
    }

    /// Synchronously collects validated `Cmd/Ctrl+K` command contributions from all mounted
    /// trusted external plugins declaring `PluginCapability::Commands` in deterministic
    /// `(priority, plugin_id)` order.
    pub fn collect_commands(
        &mut self,
        ctx: &PluginCommandContext,
    ) -> Vec<PluginCommandContribution> {
        let external_ids = self
            .registry
            .ids_with_capability(PluginCapability::Commands);
        if external_ids.is_empty() {
            return Vec::new();
        }
        let arg = ctx.to_data();
        let mut out = Vec::new();
        for (plugin_id, _priority) in external_ids {
            if !self.registry.has_export(&plugin_id, "listCommands") {
                continue;
            }
            match self.registry.call_export(&plugin_id, "listCommands", &arg) {
                Ok(raw) => match extensions::decode_command_contributions(&raw, &plugin_id) {
                    Ok((commands, item_err)) => {
                        if let Some(err) = item_err {
                            self.registry.record_plugin_error(&plugin_id, err);
                        }
                        out.extend(commands);
                    }
                    Err(err) => self
                        .registry
                        .record_plugin_error(&plugin_id, err.to_string()),
                },
                Err(_) => {
                    // Fault isolated per plugin; diagnostic already recorded by PluginRegistry.
                }
            }
        }
        out
    }

    /// Synchronously evaluates all mounted trusted external plugins declaring
    /// `PluginCapability::TerminalHover` in deterministic `(priority, plugin_id)` order using
    /// each plugin's tight microsecond-scale VM budget (`max_steps <= 25_000`, `slice_ms <= 5`).
    ///
    /// Returns the first validated `HoverCard` projection matched, isolating errors and budget
    /// violations per plugin.
    pub fn recognize_terminal_hover(
        &mut self,
        ctx: &TerminalHoverContext,
    ) -> Option<PluginHoverCardProjection> {
        if ctx.token.trim().is_empty() {
            return None;
        }
        let external_ids = self
            .registry
            .ids_with_capability(PluginCapability::TerminalHover);
        if external_ids.is_empty() {
            return None;
        }
        let arg = ctx.to_data();
        for (plugin_id, _priority) in external_ids {
            if !self.registry.has_hover_export(&plugin_id, "recognizeHover") {
                continue;
            }
            match self
                .registry
                .call_hover_export(&plugin_id, "recognizeHover", &arg)
            {
                Ok(raw) => match extensions::decode_hover_card(
                    &raw,
                    &plugin_id,
                    ctx.token_start_col,
                    ctx.token_end_col,
                ) {
                    Ok(Some(card)) => return Some(card),
                    Ok(None) => {}
                    Err(err) => self
                        .registry
                        .record_plugin_error(&plugin_id, err.to_string()),
                },
                Err(_) => {
                    // Fault isolated per plugin; diagnostic already recorded by PluginRegistry.
                }
            }
        }
        None
    }

    /// Synchronously evaluates the **Danger Guard** pipeline for one outgoing command context:
    /// built-in safety floor (when enabled) + custom regex rules + all mounted trusted external
    /// plugins declaring `PluginCapability::DangerGuard` in `(priority, plugin_id)` order.
    ///
    /// External plugins can ONLY add blocks or escalate [`DangerSeverity`]; they can NEVER
    /// downgrade or bypass a built-in `Block` verdict (`ADR-0004`, `ADR-0006`, Red Line #6).
    pub fn check_danger(
        &mut self,
        ctx: &DangerCheckContext,
    ) -> Result<DangerGuardVerdict, PluginError> {
        if !ctx.should_inspect() {
            return Ok(DangerGuardVerdict::Allow);
        }

        let mut blocks = Vec::new();
        if self.settings.danger_guard_enabled {
            let built_in = self.danger_guard.check(ctx)?;
            if matches!(built_in, DangerGuardVerdict::Block { .. }) {
                blocks.push(built_in);
            }
            blocks.extend(check_custom_danger_rules(
                &self.compiled_custom_danger_rules,
                ctx,
            ));
        }

        let external_ids = self
            .registry
            .ids_with_capability(PluginCapability::DangerGuard);
        if !external_ids.is_empty() {
            let arg = ctx.to_data();
            for (plugin_id, _priority) in external_ids {
                match self.registry.call_export(&plugin_id, "checkCommand", &arg) {
                    Ok(raw) => match decode_verdict(&raw, &plugin_id) {
                        Ok(verdict @ DangerGuardVerdict::Block { .. }) => blocks.push(verdict),
                        Ok(DangerGuardVerdict::Allow) => {}
                        Err(err) => self
                            .registry
                            .record_plugin_error(&plugin_id, err.to_string()),
                    },
                    Err(_) => {
                        // Error already recorded per plugin by PluginRegistry::call_export;
                        // isolate fault so sibling plugins and built-in floor continue cleanly.
                    }
                }
            }
        }

        Ok(aggregate_danger_verdicts(blocks))
    }

    /// Synchronously highlights one dirty visible terminal [`ViewportRow`] with column-bounded
    /// [`RowHighlightSpan`]s (accounting for wide CJK cells), chaining custom keyword rules,
    /// built-in `log-highlighter` (priority 100), and all mounted trusted external
    /// `log-highlighter` plugins in deterministic `(priority, plugin_id)` order.
    pub fn highlight_viewport_row(
        &mut self,
        vrow: &ViewportRow,
    ) -> Result<Vec<RowHighlightSpan>, PluginError> {
        if !self.has_active_log_highlighter() {
            return Ok(Vec::new());
        }
        let (text, utf16_to_col) = extract_row_text_and_col_map(vrow);
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let max_col = vrow.cells.len().min(usize::from(u16::MAX)) as u16;
        let mut accepted = Vec::new();

        if self.settings.log_highlighter_enabled {
            let custom = collect_custom_log_spans(
                &text,
                &utf16_to_col,
                max_col,
                &self.compiled_custom_log_rules,
            );
            merge_non_overlapping_spans(&mut accepted, custom);
        }

        let external_ids = self
            .registry
            .ids_with_capability(PluginCapability::LogHighlighter);
        let arg = (!external_ids.is_empty()).then(|| build_highlight_row_arg(&text, max_col));

        for (plugin_id, priority) in &external_ids {
            if *priority >= DEFAULT_PLUGIN_PRIORITY {
                continue;
            }
            if let Some(arg) = arg.as_ref() {
                self.run_external_highlighter(
                    plugin_id,
                    arg,
                    &utf16_to_col,
                    max_col,
                    &mut accepted,
                );
            }
        }

        if self.settings.log_highlighter_enabled {
            let built_in =
                self.log_highlighter
                    .highlight_extracted(&text, &utf16_to_col, max_col)?;
            merge_non_overlapping_spans(&mut accepted, built_in);
        }

        for (plugin_id, priority) in &external_ids {
            if *priority < DEFAULT_PLUGIN_PRIORITY {
                continue;
            }
            if let Some(arg) = arg.as_ref() {
                self.run_external_highlighter(
                    plugin_id,
                    arg,
                    &utf16_to_col,
                    max_col,
                    &mut accepted,
                );
            }
        }

        accepted.sort_by_key(|s| (s.start_col, s.end_col));
        Ok(accepted)
    }

    fn run_external_highlighter(
        &mut self,
        plugin_id: &str,
        arg: &rune_psychoscript::Data,
        utf16_to_col: &[u16],
        max_col: u16,
        accepted: &mut Vec<RowHighlightSpan>,
    ) {
        match self.registry.call_export(plugin_id, "highlightRow", arg) {
            Ok(raw) => match decode_highlight_spans(&raw, utf16_to_col, max_col) {
                Ok(spans) => merge_non_overlapping_spans(accepted, spans),
                Err(err) => self
                    .registry
                    .record_plugin_error(plugin_id, err.to_string()),
            },
            Err(_) => {
                // Fault isolated per plugin; error already recorded in PluginRegistry.
            }
        }
    }

    /// Synchronously evaluates controlled `auto-expect` across built-in (priority 100) and all
    /// mounted trusted external `auto-expect` plugins in deterministic `(priority, plugin_id)`
    /// order, strictly under the [`AutoExpectStage`] gate and shared [`AutoExpectRateLimiter`]
    /// (first matching `Send` wins after rate-limit check).
    pub fn evaluate_auto_expect(
        &mut self,
        ctx: &AutoExpectContext,
        now_secs: f64,
    ) -> Result<AutoExpectDecision, PluginError> {
        // Hard Rust-side guard: NEVER auto-answer OpenSSH unknown host-key TOFU prompts
        // (`yes/no`) in either built-in or external plugins (Red Line #7, ADR-0006).
        if is_openssh_host_key_tofu_prompt(&ctx.line) {
            return Ok(AutoExpectDecision::NoMatch);
        }

        if !self.has_active_auto_expect()
            || ctx.stage == AutoExpectStage::Inactive
            || ctx.line.trim().is_empty()
        {
            return Ok(AutoExpectDecision::NoMatch);
        }

        let external_ids = self
            .registry
            .ids_with_capability(PluginCapability::AutoExpect);
        // Vault-derived `totpCode` is strictly isolated to the bundled built-in `auto-expect`
        // VM; external plugins receive credential-free context (`to_external_data`).
        let arg = (!external_ids.is_empty()).then(|| ctx.to_external_data());

        let mut matched = RawAutoExpectMatch::None;
        for (plugin_id, priority) in &external_ids {
            if *priority >= DEFAULT_PLUGIN_PRIORITY {
                continue;
            }
            if let Some(arg) = arg.as_ref()
                && let Some(found) = self.run_external_auto_expect(plugin_id, arg)
            {
                matched = found;
                break;
            }
        }

        if matches!(matched, RawAutoExpectMatch::None) && self.settings.auto_expect_enabled {
            matched = self.auto_expect.match_line(ctx)?;
        }

        if matches!(matched, RawAutoExpectMatch::None) {
            for (plugin_id, priority) in &external_ids {
                if *priority < DEFAULT_PLUGIN_PRIORITY {
                    continue;
                }
                if let Some(arg) = arg.as_ref()
                    && let Some(found) = self.run_external_auto_expect(plugin_id, arg)
                {
                    matched = found;
                    break;
                }
            }
        }

        match matched {
            RawAutoExpectMatch::None => Ok(AutoExpectDecision::NoMatch),
            RawAutoExpectMatch::Send {
                rule_id,
                response,
                summary,
            } => match self
                .auto_expect_limiter
                .check_and_record(ctx.pane_id, &rule_id, now_secs)
            {
                Ok(()) => Ok(AutoExpectDecision::Send {
                    rule_id,
                    response,
                    summary,
                }),
                Err(reason) => Ok(AutoExpectDecision::RateLimited {
                    rule_id,
                    summary,
                    reason,
                }),
            },
        }
    }

    fn run_external_auto_expect(
        &mut self,
        plugin_id: &str,
        arg: &rune_psychoscript::Data,
    ) -> Option<RawAutoExpectMatch> {
        match self.registry.call_export(plugin_id, "matchOutputLine", arg) {
            Ok(raw) => match decode_auto_expect(&raw, plugin_id) {
                Ok(found @ RawAutoExpectMatch::Send { .. }) => Some(found),
                Ok(RawAutoExpectMatch::None) => None,
                Err(err) => {
                    self.registry
                        .record_plugin_error(plugin_id, err.to_string());
                    None
                }
            },
            Err(_) => {
                // Fault isolated per plugin; error already recorded in PluginRegistry.
                None
            }
        }
    }

    /// Clears `auto-expect` rate-limiter history for a closed **Pane**.
    pub fn clear_auto_expect_pane(&mut self, pane_id: PaneId) {
        self.auto_expect_limiter.clear_pane(pane_id);
    }

    /// Compiles and swaps a new **Danger Guard** JS source atomically (fail-safe retains prior VM).
    pub fn reload_danger_guard_source(&mut self, source: &str) -> Result<(), PluginError> {
        match DangerGuardPlugin::load(source, self.limits) {
            Ok(next) => {
                self.danger_guard = next;
                self.reload_generation = self.reload_generation.saturating_add(1);
                self.last_reload_epoch_secs = Some(current_unix_epoch_secs());
                self.last_reload_error = None;
                Ok(())
            }
            Err(err) => {
                self.last_reload_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Compiles and swaps a new `log-highlighter` JS source atomically (increments
    /// `log_highlighter_generation` so per-Pane caches invalidate cleanly on the next `Derive`).
    pub fn reload_log_highlighter_source(&mut self, source: &str) -> Result<(), PluginError> {
        match LogHighlighterPlugin::load(source, self.limits) {
            Ok(next) => {
                self.log_highlighter = next;
                self.reload_generation = self.reload_generation.saturating_add(1);
                self.log_highlighter_generation = self.log_highlighter_generation.saturating_add(1);
                self.last_reload_epoch_secs = Some(current_unix_epoch_secs());
                self.last_reload_error = None;
                Ok(())
            }
            Err(err) => {
                self.last_reload_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Compiles and swaps a new `auto-expect` JS source atomically (fail-safe retains prior VM).
    pub fn reload_auto_expect_source(&mut self, source: &str) -> Result<(), PluginError> {
        match AutoExpectPlugin::load(source, self.limits) {
            Ok(next) => {
                self.auto_expect = next;
                self.reload_generation = self.reload_generation.saturating_add(1);
                self.auto_expect_generation = self.auto_expect_generation.saturating_add(1);
                self.last_reload_epoch_secs = Some(current_unix_epoch_secs());
                self.last_reload_error = None;
                Ok(())
            }
            Err(err) => {
                self.last_reload_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Total number of successful plugin hot-reloads applied across all plugin slots since startup.
    pub fn reload_generation(&self) -> u64 {
        self.reload_generation
    }

    /// Monotonic generation incremented whenever `log-highlighter` is reloaded (drives cache invalidation).
    pub fn log_highlighter_generation(&self) -> u64 {
        self.log_highlighter_generation
    }

    /// Monotonic generation incremented whenever `auto-expect` is reloaded.
    pub fn auto_expect_generation(&self) -> u64 {
        self.auto_expect_generation
    }

    /// Monotonic generation incremented whenever mounted `commands` plugins change.
    pub fn commands_generation(&self) -> u64 {
        self.commands_generation
    }

    /// Monotonic generation incremented whenever mounted `terminal-hover` plugins change.
    pub fn terminal_hover_generation(&self) -> u64 {
        self.terminal_hover_generation
    }

    /// Unix timestamp (seconds) of the latest successful plugin reload, if any.
    pub fn last_reload_epoch_secs(&self) -> Option<u64> {
        self.last_reload_epoch_secs
    }

    /// Most recent plugin reload error, if the latest hot-reload failed and retained the prior VM.
    pub fn last_reload_error(&self) -> Option<&str> {
        self.last_reload_error.as_deref()
    }
}

fn current_unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validates and appends a custom **Danger Guard** regex rule into `settings`, returning its
/// generated unique rule ID or a localized Simplified Chinese validation error.
pub fn add_custom_danger_rule(
    settings: &mut PluginSettings,
    pattern: &str,
    severity: DangerSeverity,
    reason: &str,
) -> Result<String, String> {
    let _ = validate_custom_danger_pattern(pattern)?;
    let trimmed_pattern = pattern.trim().to_owned();
    if settings
        .custom_danger_rules
        .iter()
        .any(|r| r.pattern == trimmed_pattern)
    {
        return Err("已存在相同的正则表达式规则。".to_owned());
    }
    let next_num = settings
        .custom_danger_rules
        .iter()
        .filter_map(|r| r.id.strip_prefix("custom-danger-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let id = format!("custom-danger-{next_num}");
    settings
        .custom_danger_rules
        .push(app_kernel::CustomDangerRule {
            id: id.clone(),
            pattern: trimmed_pattern,
            severity,
            reason: reason.trim().to_owned(),
        });
    Ok(id)
}

/// Removes a custom **Danger Guard** rule by ID, returning `true` if a rule was removed.
pub fn remove_custom_danger_rule(settings: &mut PluginSettings, rule_id: &str) -> bool {
    let before = settings.custom_danger_rules.len();
    settings.custom_danger_rules.retain(|r| r.id != rule_id);
    settings.custom_danger_rules.len() != before
}

/// Validates and appends a custom `log-highlighter` keyword rule into `settings`, returning its
/// generated unique rule ID or a localized Simplified Chinese validation error.
pub fn add_custom_log_highlight_rule(
    settings: &mut PluginSettings,
    keyword: &str,
    color: app_kernel::HighlightColorPreset,
    case_sensitive: bool,
) -> Result<String, String> {
    let trimmed_keyword = validate_custom_log_keyword(keyword)?;
    if settings.custom_log_highlight_rules.iter().any(|r| {
        r.case_sensitive == case_sensitive
            && if case_sensitive {
                r.keyword == trimmed_keyword
            } else {
                r.keyword.eq_ignore_ascii_case(&trimmed_keyword)
            }
    }) {
        return Err("已存在相同的高亮关键字规则。".to_owned());
    }
    let next_num = settings
        .custom_log_highlight_rules
        .iter()
        .filter_map(|r| r.id.strip_prefix("custom-highlight-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let id = format!("custom-highlight-{next_num}");
    settings
        .custom_log_highlight_rules
        .push(app_kernel::CustomLogHighlightRule {
            id: id.clone(),
            keyword: trimmed_keyword,
            color,
            case_sensitive,
            bold: true,
        });
    Ok(id)
}

/// Removes a custom `log-highlighter` rule by ID, returning `true` if a rule was removed.
pub fn remove_custom_log_highlight_rule(settings: &mut PluginSettings, rule_id: &str) -> bool {
    let before = settings.custom_log_highlight_rules.len();
    settings
        .custom_log_highlight_rules
        .retain(|r| r.id != rule_id);
    settings.custom_log_highlight_rules.len() != before
}

fn load_with_fallback<T>(
    disk_source: Option<&str>,
    bundled_default: &str,
    loader: impl Fn(&str) -> Result<T, PluginError>,
    last_reload_error: &mut Option<String>,
) -> Result<T, PluginError> {
    if let Some(src) = disk_source {
        match loader(src) {
            Ok(plugin) => Ok(plugin),
            Err(err) => {
                *last_reload_error = Some(err.to_string());
                loader(bundled_default)
            }
        }
    } else {
        loader(bundled_default)
    }
}

pub(crate) fn resolve_plugin_entry_path(
    plugins_dir: &std::path::Path,
    kind: PluginKind,
) -> Option<PathBuf> {
    let plugin_dir = plugins_dir.join(kind.dir_name());
    let index_js = plugin_dir.join("index.js");
    if index_js.is_file() {
        return Some(index_js);
    }
    let named_js = plugin_dir.join(format!("{}.js", kind.dir_name()));
    if named_js.is_file() {
        return Some(named_js);
    }
    None
}

fn read_plugin_entry_from_dir(plugins_dir: &std::path::Path, kind: PluginKind) -> Option<String> {
    let path = resolve_plugin_entry_path(plugins_dir, kind)?;
    std::fs::read_to_string(path).ok()
}

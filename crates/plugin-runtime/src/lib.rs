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
pub mod hot_reload;
mod log_highlighter;
pub mod manifest;
pub mod vm;

pub use app_kernel::{
    DangerSeverity, DiscoveredPluginSummary, PluginCapability, PluginKind, PluginManifest,
    PluginManifestValidationError, PluginTrustRecord, PluginTrustState, validate_plugin_manifest,
};
pub use auto_expect::{
    AutoExpectContext, AutoExpectDecision, AutoExpectRateLimitConfig, AutoExpectStage,
    DEFAULT_AUTO_EXPECT_JS, built_in_auto_expect_rules,
};
pub use danger_guard::{
    DEFAULT_DANGER_GUARD_JS, DangerCheckContext, DangerGuardVerdict, built_in_danger_guard_rules,
    validate_custom_danger_pattern,
};
pub use hot_reload::{PluginHotReloader, ReloadScanBatch, ReloadedPluginSource};
pub use log_highlighter::{
    DEFAULT_LOG_HIGHLIGHTER_JS, HighlightCacheStats, PaneHighlightCache,
    built_in_log_highlighter_rules, validate_custom_log_keyword,
};
pub use manifest::{
    DiscoveredPlugin, MAX_PLUGIN_ENTRY_BYTES, MAX_PLUGIN_MANIFEST_BYTES,
    PLUGIN_DIGEST_DOMAIN_SEPARATOR, USER_PLUGINS_DIR_ENV, approve_plugin_trust,
    compute_plugin_sha256, default_user_plugins_dir, evaluate_trust_state,
    resolve_user_plugins_dir_with, revoke_plugin_trust, scan_all_plugin_roots, scan_plugin_dir,
    scan_plugins_root, set_trusted_plugin_enabled,
};
pub use vm::{SyncPluginVm, VmLimits};

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use app_kernel::{PaneId, PluginRuntimeStatusProjection, PluginSettings, RowHighlightSpan};
use thiserror::Error;
use vt_core::ViewportRow;

use crate::auto_expect::{AutoExpectPlugin, AutoExpectRateLimiter, RawAutoExpectMatch};
use crate::danger_guard::{
    CompiledDangerRule, DangerGuardPlugin, check_custom_danger_rules, compile_custom_danger_rules,
};
use crate::log_highlighter::{
    CompiledLogHighlightRule, LogHighlighterPlugin, compile_custom_log_rules,
    extract_row_text_and_col_map, merge_custom_log_spans,
};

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
    discovered_plugins: Vec<DiscoveredPlugin>,
    reload_generation: u64,
    log_highlighter_generation: u64,
    auto_expect_generation: u64,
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
            discovered_plugins: Vec::new(),
            reload_generation: 0,
            log_highlighter_generation: 0,
            auto_expect_generation: 0,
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

    /// Read-only status projection for Settings → 插件与安全 UI.
    pub fn status_projection(&self) -> PluginRuntimeStatusProjection {
        let discovered_plugins = self
            .discovered_plugins
            .iter()
            .map(|plugin| plugin.to_summary(&self.settings))
            .collect();
        PluginRuntimeStatusProjection {
            plugins_dir: self.plugins_dir.clone(),
            user_plugins_dir: self.user_plugins_dir.clone(),
            hot_reload_active: self.hot_reload_active,
            reload_generation: self.reload_generation,
            last_reload_epoch_secs: self.last_reload_epoch_secs,
            last_reload_error: self.last_reload_error.clone(),
            discovered_plugins,
        }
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
            if let Some(discovered) = batch.discovered_plugins {
                self.discovered_plugins = discovered;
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

    /// Applies persisted [`PluginSettings`] (enablement flags and custom rules), recompiling
    /// custom rules and bumping `log_highlighter_generation` when highlighter config changes.
    pub fn apply_settings(&mut self, settings: PluginSettings) {
        let log_changed = self.settings.log_highlighter_enabled != settings.log_highlighter_enabled
            || self.settings.custom_log_highlight_rules != settings.custom_log_highlight_rules;
        self.compiled_custom_danger_rules =
            compile_custom_danger_rules(&settings.custom_danger_rules);
        self.compiled_custom_log_rules =
            compile_custom_log_rules(&settings.custom_log_highlight_rules);
        self.settings = settings;
        if log_changed {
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

    /// Synchronously evaluates **Danger Guard** for one outgoing command context.
    pub fn check_danger(
        &mut self,
        ctx: &DangerCheckContext,
    ) -> Result<DangerGuardVerdict, PluginError> {
        if !self.settings.danger_guard_enabled {
            return Ok(DangerGuardVerdict::Allow);
        }
        let built_in = self.danger_guard.check(ctx)?;
        if matches!(built_in, DangerGuardVerdict::Block { .. }) {
            return Ok(built_in);
        }
        Ok(check_custom_danger_rules(
            &self.compiled_custom_danger_rules,
            ctx,
        ))
    }

    /// Synchronously highlights one dirty visible terminal [`ViewportRow`] with column-bounded
    /// [`RowHighlightSpan`]s (accounting for wide CJK cells).
    pub fn highlight_viewport_row(
        &mut self,
        vrow: &ViewportRow,
    ) -> Result<Vec<RowHighlightSpan>, PluginError> {
        if !self.settings.log_highlighter_enabled {
            return Ok(Vec::new());
        }
        let (text, utf16_to_col) = extract_row_text_and_col_map(vrow);
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let max_col = vrow.cells.len().min(usize::from(u16::MAX)) as u16;
        let built_in = self
            .log_highlighter
            .highlight_extracted(&text, &utf16_to_col, max_col)?;
        Ok(merge_custom_log_spans(
            &text,
            &utf16_to_col,
            max_col,
            built_in,
            &self.compiled_custom_log_rules,
        ))
    }

    /// Synchronously evaluates controlled `auto-expect` against one gated output line, enforcing
    /// both the stage safety gate (`Inactive` -> immediate `NoMatch`) and anti-loop rate limits.
    pub fn evaluate_auto_expect(
        &mut self,
        ctx: &AutoExpectContext,
        now_secs: f64,
    ) -> Result<AutoExpectDecision, PluginError> {
        if !self.settings.auto_expect_enabled
            || ctx.stage == AutoExpectStage::Inactive
            || ctx.line.trim().is_empty()
        {
            return Ok(AutoExpectDecision::NoMatch);
        }
        match self.auto_expect.match_line(ctx)? {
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

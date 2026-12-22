//! Synchronous, event-loop-free `rune-psychoscript` plugin runtime for Vard (Milestone 4).
//!
//! Enforces `docs/architecture.md` Red Lines #4 & #6 and `ADR-0004`:
//! - Strict bounded step (`max_steps`), CPU slice (`slice_ms`), and heap memory limits so a
//!   runaway or infinite-loop plugin script aborts cleanly in microseconds without freezing the
//!   Rune GPU UI thread.
//! - Modular plugin VM architecture (`SyncPluginVm`, `PluginKind`) so downstream `#17`
//!   (`log-highlighter` and `auto-expect`) plugs cleanly alongside `danger-guard`.
//! - Zero sync disk I/O during `React`: hot-reload watches/polls plugin files on a background OS
//!   thread and delivers reloaded source over a bounded non-blocking channel drained in `Ingest`.

#![forbid(unsafe_code)]

mod danger_guard;
pub mod hot_reload;
pub mod vm;

pub use danger_guard::{
    DEFAULT_DANGER_GUARD_JS, DangerCheckContext, DangerGuardVerdict, DangerSeverity,
};
pub use hot_reload::{PluginHotReloader, ReloadedPluginSource};
pub use vm::{SyncPluginVm, VmLimits};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;

use crate::danger_guard::DangerGuardPlugin;

/// Supported Tier-1 Psychoscript plugin slots hosted by [`PluginRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PluginKind {
    DangerGuard,
}

impl PluginKind {
    /// Relative plugin directory name under `plugins/`.
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::DangerGuard => "danger-guard",
        }
    }
}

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginRuntimeConfig {
    /// Maximum VM steps per synchronous plugin entry (prevents infinite loops).
    pub max_steps: u64,
    /// Secondary per-entry thread-CPU slice cap in milliseconds.
    pub slice_ms: u64,
    /// Reachable JS heap byte limit per plugin VM.
    pub max_heap_bytes: usize,
    /// Optional root directory containing `danger-guard/index.js` (falls back to bundled default).
    pub plugins_dir: Option<PathBuf>,
    /// Enable background `--plugin-hot` reload watching `plugins_dir`.
    pub hot_reload: bool,
    /// Background polling interval for `--plugin-hot` file change detection.
    pub hot_reload_poll_interval: Duration,
}

impl Default for PluginRuntimeConfig {
    fn default() -> Self {
        let vm = VmLimits::default();
        Self {
            max_steps: vm.max_steps,
            slice_ms: vm.slice_ms,
            max_heap_bytes: vm.max_heap_bytes,
            plugins_dir: None,
            hot_reload: false,
            hot_reload_poll_interval: Duration::from_millis(120),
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
    hot_reloader: Option<PluginHotReloader>,
    reload_generation: u64,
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
        let disk_source = config
            .plugins_dir
            .as_deref()
            .and_then(read_danger_guard_entry_from_dir);
        let initial_source = disk_source
            .clone()
            .unwrap_or_else(|| DEFAULT_DANGER_GUARD_JS.to_owned());

        let (danger_guard, last_reload_error) =
            match DangerGuardPlugin::load(&initial_source, limits) {
                Ok(plugin) => (plugin, None),
                Err(err) if disk_source.is_some() => {
                    // Fail-safe: if an on-disk plugin has a startup error, fall back to bundled default
                    // so production Danger Guard protection stays active.
                    let fallback = DangerGuardPlugin::load(DEFAULT_DANGER_GUARD_JS, limits)?;
                    (fallback, Some(err.to_string()))
                }
                Err(err) => return Err(err),
            };

        let hot_reloader = if config.hot_reload
            && let Some(dir) = config.plugins_dir
        {
            let mut initial_map = HashMap::new();
            if let Some(src) = disk_source {
                initial_map.insert(PluginKind::DangerGuard, src);
            }
            Some(PluginHotReloader::spawn(
                dir,
                vec![PluginKind::DangerGuard],
                config.hot_reload_poll_interval,
                initial_map,
                wake,
            ))
        } else {
            None
        };

        Ok(Self {
            limits,
            danger_guard,
            hot_reloader,
            reload_generation: 0,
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

    /// Whether `--plugin-hot` background watching is currently active.
    pub fn is_hot_reload_enabled(&self) -> bool {
        self.hot_reloader.is_some()
    }

    /// Phase 1 (`Ingest`): non-blockingly drains reloaded JS sources produced by the background
    /// `PluginHotReloader` thread and swaps VMs atomically.
    ///
    /// Performs ZERO disk I/O on the calling (Rune UI) thread. Returns `true` if at least one
    /// plugin reload event was processed (whether applied or recorded as a fail-safe error).
    pub fn ingest_hot_reloads(&mut self) -> bool {
        let Some(reloader) = &self.hot_reloader else {
            return false;
        };
        let pending = reloader.drain_nonblocking();
        if pending.is_empty() {
            return false;
        }
        for ev in pending {
            match ev.kind {
                PluginKind::DangerGuard => {
                    let _ = self.reload_danger_guard_source(&ev.source);
                }
            }
        }
        true
    }

    /// Synchronously evaluates **Danger Guard** for one outgoing command context.
    pub fn check_danger(
        &mut self,
        ctx: &DangerCheckContext,
    ) -> Result<DangerGuardVerdict, PluginError> {
        self.danger_guard.check(ctx)
    }

    /// Compiles and swaps a new **Danger Guard** JS source atomically.
    ///
    /// Fail-safe: if compilation or initialization fails, the previous working Danger Guard VM
    /// remains active so production safety is never silently dropped.
    pub fn reload_danger_guard_source(&mut self, source: &str) -> Result<(), PluginError> {
        match DangerGuardPlugin::load(source, self.limits) {
            Ok(next) => {
                self.danger_guard = next;
                self.reload_generation = self.reload_generation.saturating_add(1);
                self.last_reload_error = None;
                Ok(())
            }
            Err(err) => {
                self.last_reload_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Number of successful plugin hot-reloads applied since startup.
    pub fn reload_generation(&self) -> u64 {
        self.reload_generation
    }

    /// Most recent plugin reload error, if the latest hot-reload failed and retained the prior VM.
    pub fn last_reload_error(&self) -> Option<&str> {
        self.last_reload_error.as_deref()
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

fn read_danger_guard_entry_from_dir(plugins_dir: &std::path::Path) -> Option<String> {
    let path = resolve_plugin_entry_path(plugins_dir, PluginKind::DangerGuard)?;
    std::fs::read_to_string(path).ok()
}

//! Dynamic `PluginRegistry` hosting isolated `SyncPluginVm` sandboxes for trusted, enabled
//! external plugins (`ADR-0006`).
//!
//! Security & isolation guarantees:
//! - Only plugins with `trust_state == PluginTrustState::Trusted && enabled == true` are EVER
//!   compiled or mounted; `PendingTrust`, `ModifiedNeedsReapproval`, and `InvalidManifest` plugins
//!   are strictly excluded.
//! - Each external plugin runs in its own isolated `SyncPluginVm` bounded by `max_steps`,
//!   `slice_ms`, and `max_heap_bytes`, and may declare multiple capabilities inside that single VM.
//! - Deterministic execution order is `(priority, plugin_id)` ascending.
//! - Compile, missing-export, runtime, and execution-budget errors are captured per `plugin_id`
//!   without affecting sibling plugins or built-in pipelines.

use std::collections::{BTreeMap, HashSet};

use app_kernel::{PluginCapability, PluginSettings};
use rune_psychoscript::Data;

use crate::PluginError;
use crate::manifest::DiscoveredPlugin;
use crate::vm::{SyncPluginVm, VmLimits};

/// Optional exports recognized for Wave 6 extension capabilities (`commands`, `terminal-hover`,
/// `host-provider`) so multi-capability plugins compile cleanly inside a single VM.
const OPTIONAL_EXTENSION_EXPORTS: &[&str] = &["listCommands", "recognizeHover", "discoverHosts"];

/// Change summary produced when synchronizing [`PluginRegistry`] against discovered manifests and
/// persisted [`PluginSettings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegistrySyncOutcome {
    /// `true` if any external plugin was loaded, reloaded, reordered, or unloaded.
    pub any_changed: bool,
    /// `true` if at least one external plugin compiled & mounted cleanly during this sync.
    pub any_loaded: bool,
    /// `true` if any `log-highlighter` external plugin was loaded, reloaded, reordered, or unloaded.
    pub log_highlighter_changed: bool,
    /// `true` if any `auto-expect` external plugin was loaded, reloaded, reordered, or unloaded.
    pub auto_expect_changed: bool,
    /// `true` if any `commands` external plugin was loaded, reloaded, reordered, or unloaded.
    pub commands_changed: bool,
    /// `true` if any `terminal-hover` external plugin was loaded, reloaded, reordered, or unloaded.
    pub terminal_hover_changed: bool,
}

#[derive(Debug)]
struct LoadedExternalPlugin {
    id: String,
    priority: i32,
    sha256: String,
    capabilities: Vec<PluginCapability>,
    vm: SyncPluginVm,
    /// Isolated tight-budget VM (`max_steps <= 25_000`, `slice_ms <= 5`) used exclusively for
    /// synchronous `recognizeHover` calls so pointer movement stays 60+ fps.
    hover_vm: Option<SyncPluginVm>,
}

impl LoadedExternalPlugin {
    fn has_capability(&self, cap: PluginCapability) -> bool {
        self.capabilities.contains(&cap)
    }
}

/// Dynamic registry of mounted external Psychoscript plugin VMs keyed by `plugin_id`.
#[derive(Debug, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, LoadedExternalPlugin>,
    ordered_ids: Vec<String>,
    plugin_errors: BTreeMap<String, String>,
    failed_loads: BTreeMap<String, String>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently mounted trusted external plugin VMs.
    pub fn len(&self) -> usize {
        self.plugins.len()
    }

    /// Returns `true` when no external plugin VMs are currently mounted.
    pub fn is_empty(&self) -> bool {
        self.plugins.is_empty()
    }

    /// Returns `true` if `plugin_id` currently has a mounted VM.
    pub fn contains(&self, plugin_id: &str) -> bool {
        self.plugins.contains_key(plugin_id)
    }

    /// Mounted external plugin IDs in deterministic `(priority, plugin_id)` order.
    pub fn ordered_plugin_ids(&self) -> &[String] {
        &self.ordered_ids
    }

    /// Returns `true` if at least one mounted external plugin declares `cap`.
    pub fn has_capability(&self, cap: PluginCapability) -> bool {
        self.plugins.values().any(|p| p.has_capability(cap))
    }

    /// Returns `(plugin_id, priority)` pairs for every mounted external plugin declaring `cap`,
    /// sorted in deterministic `(priority, plugin_id)` order.
    pub fn ids_with_capability(&self, cap: PluginCapability) -> Vec<(String, i32)> {
        self.ordered_ids
            .iter()
            .filter_map(|id| {
                let plugin = self.plugins.get(id)?;
                plugin
                    .has_capability(cap)
                    .then(|| (plugin.id.clone(), plugin.priority))
            })
            .collect()
    }

    /// Returns the most recent compile/export/runtime diagnostic error for `plugin_id`, if any.
    pub fn plugin_error(&self, plugin_id: &str) -> Option<&str> {
        self.plugin_errors.get(plugin_id).map(String::as_str)
    }

    /// Records a per-plugin diagnostic error (isolated to `plugin_id`).
    pub fn record_plugin_error(&mut self, plugin_id: &str, error: impl Into<String>) {
        self.plugin_errors
            .insert(plugin_id.to_owned(), error.into());
    }

    /// Returns `true` if `plugin_id` is mounted and exports callable `fn_name` on its primary VM.
    pub fn has_export(&self, plugin_id: &str, fn_name: &str) -> bool {
        self.plugins
            .get(plugin_id)
            .is_some_and(|p| p.vm.has_export(fn_name))
    }

    /// Returns `true` if `plugin_id` is mounted and exports callable `fn_name` on its tight-budget
    /// `terminal-hover` VM.
    pub fn has_hover_export(&self, plugin_id: &str, fn_name: &str) -> bool {
        self.plugins
            .get(plugin_id)
            .and_then(|p| p.hover_vm.as_ref())
            .is_some_and(|vm| vm.has_export(fn_name))
    }

    /// Invokes a pinned export synchronously on `plugin_id`'s isolated VM.
    ///
    /// On error, records the diagnostic string on `plugin_id` before returning `Err`.
    pub fn call_export(
        &mut self,
        plugin_id: &str,
        fn_name: &str,
        arg: &Data,
    ) -> Result<Data, PluginError> {
        let Some(plugin) = self.plugins.get_mut(plugin_id) else {
            return Err(PluginError::RuntimeError(format!(
                "external plugin `{plugin_id}` is not mounted"
            )));
        };
        match plugin.vm.call_export_data(fn_name, arg) {
            Ok(data) => Ok(data),
            Err(err) => {
                self.plugin_errors
                    .insert(plugin_id.to_owned(), err.to_string());
                Err(err)
            }
        }
    }

    /// Invokes a pinned export synchronously on `plugin_id`'s tight-budget `terminal-hover` VM
    /// (`max_steps <= 25_000`, `slice_ms <= 5`).
    pub fn call_hover_export(
        &mut self,
        plugin_id: &str,
        fn_name: &str,
        arg: &Data,
    ) -> Result<Data, PluginError> {
        let Some(plugin) = self.plugins.get_mut(plugin_id) else {
            return Err(PluginError::RuntimeError(format!(
                "external plugin `{plugin_id}` is not mounted"
            )));
        };
        let Some(hover_vm) = plugin.hover_vm.as_mut() else {
            return Err(PluginError::RuntimeError(format!(
                "external plugin `{plugin_id}` has no terminal-hover VM"
            )));
        };
        match hover_vm.call_export_data(fn_name, arg) {
            Ok(data) => Ok(data),
            Err(err) => {
                self.plugin_errors
                    .insert(plugin_id.to_owned(), err.to_string());
                Err(err)
            }
        }
    }

    /// Synchronizes mounted external plugin VMs against the latest background-discovered plugins
    /// and persisted [`PluginSettings`].
    ///
    /// - Newly trusted & enabled plugins are compiled into isolated `SyncPluginVm` instances.
    /// - Modified, revoked, disabled, or removed plugins are unloaded immediately.
    /// - Untrusted or invalid plugins are NEVER compiled or evaluated (`ADR-0006`).
    pub fn sync(
        &mut self,
        discovered: &[DiscoveredPlugin],
        settings: &PluginSettings,
        limits: VmLimits,
    ) -> RegistrySyncOutcome {
        let mut outcome = RegistrySyncOutcome::default();
        let prev_log_order = self.ids_with_capability(PluginCapability::LogHighlighter);
        let prev_auto_order = self.ids_with_capability(PluginCapability::AutoExpect);
        let prev_cmd_order = self.ids_with_capability(PluginCapability::Commands);
        let prev_hover_order = self.ids_with_capability(PluginCapability::TerminalHover);

        let mut desired: BTreeMap<String, &DiscoveredPlugin> = BTreeMap::new();
        for plugin in discovered {
            if plugin.is_trusted_external_and_enabled(settings)
                && let Some(manifest) = &plugin.manifest
            {
                // `host-provider`-only plugins execute strictly on the background host-provider
                // worker thread and must never compile a UI-thread `SyncPluginVm`.
                let normalized_caps = normalize_capabilities(&manifest.capabilities);
                if normalized_caps.as_slice() == [PluginCapability::HostProvider] {
                    continue;
                }
                desired.insert(manifest.id.clone(), plugin);
            }
        }

        // 1. Unload any mounted plugin that is no longer trusted & enabled (disabled, revoked,
        //    tampered/quarantined, or removed from disk).
        let desired_ids: HashSet<&str> = desired.keys().map(String::as_str).collect();
        let to_unload: Vec<String> = self
            .plugins
            .keys()
            .filter(|id| !desired_ids.contains(id.as_str()))
            .cloned()
            .collect();
        for id in to_unload {
            if let Some(removed) = self.plugins.remove(&id) {
                outcome.any_changed = true;
                if removed.has_capability(PluginCapability::LogHighlighter) {
                    outcome.log_highlighter_changed = true;
                }
                if removed.has_capability(PluginCapability::AutoExpect) {
                    outcome.auto_expect_changed = true;
                }
                if removed.has_capability(PluginCapability::Commands) {
                    outcome.commands_changed = true;
                }
                if removed.has_capability(PluginCapability::TerminalHover) {
                    outcome.terminal_hover_changed = true;
                }
            }
            self.plugin_errors.remove(&id);
            self.failed_loads.remove(&id);
        }

        // Clear stale compile/runtime errors for plugins that are no longer desired/enabled.
        self.plugin_errors
            .retain(|id, _| desired_ids.contains(id.as_str()));
        self.failed_loads
            .retain(|id, _| desired_ids.contains(id.as_str()));

        // 2. Mount newly approved/enabled plugins or reload ones whose SHA-256 / capabilities changed.
        for (id, candidate) in desired {
            let (Some(manifest), Some(sha256), Some(source)) =
                (&candidate.manifest, &candidate.sha256, &candidate.source)
            else {
                continue;
            };
            let normalized_caps = normalize_capabilities(&manifest.capabilities);

            if let Some(existing) = self.plugins.get_mut(&id)
                && existing.sha256 == *sha256
                && existing.capabilities == normalized_caps
            {
                if existing.priority != manifest.priority {
                    existing.priority = manifest.priority;
                    outcome.any_changed = true;
                }
                continue;
            }

            if self
                .failed_loads
                .get(&id)
                .is_some_and(|failed_sha| failed_sha == sha256)
            {
                continue;
            }

            let required_exports = required_exports_for_capabilities(&normalized_caps);
            let module_name = format!("external/{}/{}", manifest.id, manifest.entry);
            let primary_result = SyncPluginVm::load_with_optional_exports(
                module_name,
                source,
                limits,
                &required_exports,
                OPTIONAL_EXTENSION_EXPORTS,
            );
            let needs_hover_vm = normalized_caps.contains(&PluginCapability::TerminalHover);
            let loaded_vms = primary_result.and_then(|vm| {
                let hover_vm = if needs_hover_vm {
                    let hover_module = format!("external/{}/{}/hover", manifest.id, manifest.entry);
                    Some(SyncPluginVm::load_with_optional_exports(
                        hover_module,
                        source,
                        limits.for_terminal_hover(),
                        &["recognizeHover"],
                        &[],
                    )?)
                } else {
                    None
                };
                Ok((vm, hover_vm))
            });
            match loaded_vms {
                Ok((vm, hover_vm)) => {
                    let prev = self.plugins.insert(
                        id.clone(),
                        LoadedExternalPlugin {
                            id: id.clone(),
                            priority: manifest.priority,
                            sha256: sha256.clone(),
                            capabilities: normalized_caps.clone(),
                            vm,
                            hover_vm,
                        },
                    );
                    self.plugin_errors.remove(&id);
                    self.failed_loads.remove(&id);
                    outcome.any_changed = true;
                    outcome.any_loaded = true;
                    let had_log = prev
                        .as_ref()
                        .is_some_and(|p| p.has_capability(PluginCapability::LogHighlighter));
                    let has_log = normalized_caps.contains(&PluginCapability::LogHighlighter);
                    if had_log || has_log {
                        outcome.log_highlighter_changed = true;
                    }
                    let had_auto = prev
                        .as_ref()
                        .is_some_and(|p| p.has_capability(PluginCapability::AutoExpect));
                    let has_auto = normalized_caps.contains(&PluginCapability::AutoExpect);
                    if had_auto || has_auto {
                        outcome.auto_expect_changed = true;
                    }
                    let had_cmd = prev
                        .as_ref()
                        .is_some_and(|p| p.has_capability(PluginCapability::Commands));
                    let has_cmd = normalized_caps.contains(&PluginCapability::Commands);
                    if had_cmd || has_cmd {
                        outcome.commands_changed = true;
                    }
                    let had_hover = prev
                        .as_ref()
                        .is_some_and(|p| p.has_capability(PluginCapability::TerminalHover));
                    let has_hover = normalized_caps.contains(&PluginCapability::TerminalHover);
                    if had_hover || has_hover {
                        outcome.terminal_hover_changed = true;
                    }
                }
                Err(err) => {
                    if let Some(prev) = self.plugins.remove(&id) {
                        outcome.any_changed = true;
                        if prev.has_capability(PluginCapability::LogHighlighter) {
                            outcome.log_highlighter_changed = true;
                        }
                        if prev.has_capability(PluginCapability::AutoExpect) {
                            outcome.auto_expect_changed = true;
                        }
                        if prev.has_capability(PluginCapability::Commands) {
                            outcome.commands_changed = true;
                        }
                        if prev.has_capability(PluginCapability::TerminalHover) {
                            outcome.terminal_hover_changed = true;
                        }
                    }
                    self.failed_loads.insert(id.clone(), sha256.clone());
                    self.plugin_errors.insert(id, err.to_string());
                }
            }
        }

        // 3. Rebuild deterministic `(priority, plugin_id)` order.
        let mut ordered: Vec<(i32, String)> = self
            .plugins
            .values()
            .map(|p| (p.priority, p.id.clone()))
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        self.ordered_ids = ordered.into_iter().map(|(_, id)| id).collect();

        if self.ids_with_capability(PluginCapability::LogHighlighter) != prev_log_order {
            outcome.log_highlighter_changed = true;
            outcome.any_changed = true;
        }
        if self.ids_with_capability(PluginCapability::AutoExpect) != prev_auto_order {
            outcome.auto_expect_changed = true;
            outcome.any_changed = true;
        }
        if self.ids_with_capability(PluginCapability::Commands) != prev_cmd_order {
            outcome.commands_changed = true;
            outcome.any_changed = true;
        }
        if self.ids_with_capability(PluginCapability::TerminalHover) != prev_hover_order {
            outcome.terminal_hover_changed = true;
            outcome.any_changed = true;
        }

        outcome
    }
}

fn normalize_capabilities(caps: &[PluginCapability]) -> Vec<PluginCapability> {
    let mut out = caps.to_vec();
    out.sort();
    out.dedup();
    out
}

fn required_exports_for_capabilities(capabilities: &[PluginCapability]) -> Vec<&'static str> {
    let mut exports = Vec::new();
    for cap in capabilities {
        let name = match cap {
            PluginCapability::DangerGuard => Some("checkCommand"),
            PluginCapability::LogHighlighter => Some("highlightRow"),
            PluginCapability::AutoExpect => Some("matchOutputLine"),
            PluginCapability::Commands => Some("listCommands"),
            PluginCapability::TerminalHover | PluginCapability::HostProvider => None,
        };
        if let Some(name) = name
            && !exports.contains(&name)
        {
            exports.push(name);
        }
    }
    exports
}

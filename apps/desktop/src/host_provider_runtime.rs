//! Off-UI-thread background worker and merged projection cache for `host-provider` plugins
//! (`ADR-0006`, Red Line #3 bounded channels, Red Line #4 zero UI-thread sync I/O).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use app_kernel::{
    AppEvent, HostAuthMode, HostId, HostProviderRefreshResult, HostProviderStatusSummary,
    HostProxySummary, HostSource, HostSummary, PluginHostEntry, synthetic_plugin_provider_host_id,
};
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use parking_lot::Mutex;
use plugin_runtime::{HostProviderInput, VmLimits, evaluate_host_providers};
use rune::Waker;

const HOST_PROVIDER_JOB_QUEUE_CAPACITY: usize = 8;
const HOST_PROVIDER_RESULT_QUEUE_CAPACITY: usize = 8;

enum HostProviderJob {
    Refresh {
        generation: u64,
        providers: Vec<HostProviderInput>,
        limits: VmLimits,
    },
    Shutdown,
}

struct HostProviderBatchOutcome {
    generation: u64,
    results: Vec<HostProviderRefreshResult>,
}

struct HostProviderWorker {
    tx_jobs: Option<Sender<HostProviderJob>>,
    rx_outcomes: Receiver<HostProviderBatchOutcome>,
    handle: Option<JoinHandle<()>>,
}

impl HostProviderWorker {
    fn spawn(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (tx_jobs, rx_jobs) = bounded::<HostProviderJob>(HOST_PROVIDER_JOB_QUEUE_CAPACITY);
        let (tx_outcomes, rx_outcomes) =
            bounded::<HostProviderBatchOutcome>(HOST_PROVIDER_RESULT_QUEUE_CAPACITY);

        let handle = thread::Builder::new()
            .name("vard-host-provider".to_owned())
            .spawn(move || {
                while let Ok(job) = rx_jobs.recv() {
                    match job {
                        HostProviderJob::Refresh {
                            generation,
                            providers,
                            limits,
                        } => {
                            let now_epoch_secs = current_unix_epoch_secs();
                            let results =
                                evaluate_host_providers(&providers, now_epoch_secs, limits);
                            let _ = tx_outcomes.try_send(HostProviderBatchOutcome {
                                generation,
                                results,
                            });
                            if let Some(waker) = waker_slot.lock().as_ref() {
                                waker();
                            }
                        }
                        HostProviderJob::Shutdown => break,
                    }
                }
            })
            .expect("failed to spawn vard-host-provider thread");

        Self {
            tx_jobs: Some(tx_jobs),
            rx_outcomes,
            handle: Some(handle),
        }
    }

    fn try_submit(&self, job: HostProviderJob) -> bool {
        let Some(tx) = self.tx_jobs.as_ref() else {
            return false;
        };
        match tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        }
    }
}

impl Drop for HostProviderWorker {
    fn drop(&mut self) {
        if let Some(tx) = self.tx_jobs.take() {
            let _ = tx.try_send(HostProviderJob::Shutdown);
            drop(tx);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Manages off-UI-thread refresh execution and read-only host projections for trusted
/// `host-provider` plugins.
pub struct DesktopHostProviderRuntime {
    last_provider_signature: Vec<(String, String, i32)>,
    provider_order: Vec<String>,
    provider_names: BTreeMap<String, String>,
    provider_results: BTreeMap<String, HostProviderRefreshResult>,
    latest_generation: u64,
    refresh_in_flight: bool,
    worker: HostProviderWorker,
}

impl DesktopHostProviderRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        Self {
            last_provider_signature: Vec::new(),
            provider_order: Vec::new(),
            provider_names: BTreeMap::new(),
            provider_results: BTreeMap::new(),
            latest_generation: 0,
            refresh_in_flight: false,
            worker: HostProviderWorker::spawn(waker_slot),
        }
    }

    /// Compares the active trusted `host-provider` set against the previous snapshot and triggers
    /// a non-blocking background refresh whenever plugins are added, approved, updated, reordered,
    /// disabled, or revoked.
    pub fn sync_providers_if_changed(
        &mut self,
        providers: Vec<HostProviderInput>,
        limits: VmLimits,
    ) -> bool {
        let next_sig: Vec<(String, String, i32)> = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.sha256.clone(), p.priority))
            .collect();
        if next_sig == self.last_provider_signature {
            return false;
        }
        self.last_provider_signature = next_sig;

        let active_ids: HashSet<String> = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_order = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_names = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.provider_name.clone()))
            .collect();
        self.provider_results
            .retain(|id, _| active_ids.contains(id));

        if providers.is_empty() {
            self.latest_generation = self.latest_generation.saturating_add(1);
            self.refresh_in_flight = false;
            return true;
        }

        self.trigger_refresh(providers, limits)
    }

    /// Triggers a non-blocking background refresh of `providers`.
    pub fn trigger_refresh(&mut self, providers: Vec<HostProviderInput>, limits: VmLimits) -> bool {
        self.last_provider_signature = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.sha256.clone(), p.priority))
            .collect();
        let active_ids: HashSet<String> = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_order = providers.iter().map(|p| p.provider_id.clone()).collect();
        self.provider_names = providers
            .iter()
            .map(|p| (p.provider_id.clone(), p.provider_name.clone()))
            .collect();
        self.provider_results
            .retain(|id, _| active_ids.contains(id));

        if providers.is_empty() {
            self.latest_generation = self.latest_generation.saturating_add(1);
            self.refresh_in_flight = false;
            return false;
        }

        self.latest_generation = self.latest_generation.saturating_add(1);
        let submitted = self.worker.try_submit(HostProviderJob::Refresh {
            generation: self.latest_generation,
            providers,
            limits,
        });
        if submitted {
            self.refresh_in_flight = true;
        }
        submitted
    }

    /// Phase 1 (`Ingest`): non-blockingly drains completed provider refresh batches.
    pub fn ingest(&mut self, out_events: &mut Vec<AppEvent>) -> bool {
        let mut changed = false;
        while let Ok(outcome) = self.worker.rx_outcomes.try_recv() {
            if outcome.generation < self.latest_generation {
                continue;
            }
            self.refresh_in_flight = false;
            let active_ids: HashSet<&str> =
                self.provider_order.iter().map(String::as_str).collect();
            let mut total_hosts = 0usize;
            let mut provider_count = 0usize;

            for result in outcome.results {
                if !active_ids.contains(result.provider_id.as_str()) {
                    continue;
                }
                provider_count += 1;
                total_hosts += result.hosts.len();
                if let Some(reason) = &result.error {
                    out_events.push(AppEvent::HostProviderRefreshFailed {
                        provider_id: result.provider_id.clone(),
                        reason: reason.clone(),
                    });
                }
                self.provider_results
                    .insert(result.provider_id.clone(), result);
            }

            out_events.push(AppEvent::HostProvidersRefreshed {
                provider_count,
                host_count: total_hosts,
            });
            changed = true;
        }
        changed
    }

    /// Projects discovered read-only hosts into [`HostSummary`] entries, skipping any `alias`
    /// already claimed by `taken_aliases` (ensuring Vault entries always take precedence).
    pub fn host_summaries(&self, taken_aliases: &HashSet<String>) -> Vec<HostSummary> {
        let mut seen_aliases = taken_aliases.clone();
        let mut out = Vec::new();
        for provider_id in &self.provider_order {
            let Some(result) = self.provider_results.get(provider_id) else {
                continue;
            };
            for entry in &result.hosts {
                if !seen_aliases.insert(entry.alias.clone()) {
                    continue;
                }
                out.push(plugin_entry_to_summary(
                    &result.provider_id,
                    &result.provider_name,
                    entry,
                ));
            }
        }
        out
    }

    /// Looks up a discovered read-only host by its deterministic synthetic [`HostId`].
    pub fn find_host(&self, host_id: HostId) -> Option<(&str, &str, &PluginHostEntry)> {
        for provider_id in &self.provider_order {
            let Some(result) = self.provider_results.get(provider_id) else {
                continue;
            };
            for entry in &result.hosts {
                if synthetic_plugin_provider_host_id(&result.provider_id, &entry.alias) == host_id {
                    return Some((&result.provider_id, &result.provider_name, entry));
                }
            }
        }
        None
    }

    /// Read-only per-provider status & diagnostic summaries for `PluginRuntimeStatusProjection`.
    pub fn status_summaries(&self) -> Vec<HostProviderStatusSummary> {
        self.provider_order
            .iter()
            .map(|provider_id| {
                let provider_name = self
                    .provider_names
                    .get(provider_id)
                    .cloned()
                    .unwrap_or_else(|| provider_id.clone());
                if let Some(res) = self.provider_results.get(provider_id) {
                    HostProviderStatusSummary {
                        provider_id: res.provider_id.clone(),
                        provider_name: res.provider_name.clone(),
                        host_count: res.hosts.len(),
                        last_refreshed_epoch_secs: Some(res.refreshed_epoch_secs),
                        last_error: res.error.clone(),
                        refreshing: self.refresh_in_flight,
                    }
                } else {
                    HostProviderStatusSummary {
                        provider_id: provider_id.clone(),
                        provider_name,
                        host_count: 0,
                        last_refreshed_epoch_secs: None,
                        last_error: None,
                        refreshing: self.refresh_in_flight,
                    }
                }
            })
            .collect()
    }

    pub fn is_refresh_in_flight(&self) -> bool {
        self.refresh_in_flight
    }
}

fn plugin_entry_to_summary(
    provider_id: &str,
    provider_name: &str,
    entry: &PluginHostEntry,
) -> HostSummary {
    HostSummary {
        host_id: synthetic_plugin_provider_host_id(provider_id, &entry.alias),
        alias: entry.alias.clone(),
        label: entry.label.clone(),
        hostname: entry.hostname.clone(),
        port: entry.port,
        user: entry.user.clone(),
        environment: entry.environment,
        group_id: None,
        jump_chain: entry.jump_chain.clone(),
        auth_mode: HostAuthMode::Agent,
        has_saved_password: false,
        has_saved_totp: false,
        certificate: None,
        identity_file: None,
        certificate_file: None,
        fido2_application: None,
        fido2_require_pin: false,
        forward_agent: false,
        export_to_ssh_config: false,
        strict_danger_guard: false,
        auto_expect: false,
        auto_tmux_session: None,
        tmux_control_mode: false,
        proxy: HostProxySummary::default(),
        tags: entry.tags.clone(),
        source: HostSource::PluginProvider {
            provider_id: provider_id.to_owned(),
            provider_name: provider_name.to_owned(),
        },
    }
}

fn current_unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

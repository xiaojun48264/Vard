//! Desktop runtime coordinator for agentless lightweight remote **Host** monitoring
//! (`feature-metrics-bar` + `ssh-core::metrics`).
//!
//! Architecture invariants:
//! - Red Line #3: Consumes samples from a bounded `tokio::sync::mpsc::Receiver<MetricsSample>`.
//! - Red Line #4: Strictly non-blocking `try_recv` on the Rune GPU UI thread; zero sync I/O.
//! - Hard one-click disable & abort-on-drop: disabling immediately aborts and drops the active
//!   [`MetricsPollerHandle`] so ZERO further Exec requests reach the remote **Host**.
//! - Reconnect readiness (#16): exposes explicit `pause()` / `resume_with_transport()` hooks so
//!   reconnect recovery can suspend and cleanly resume polling on the rebuilt **Transport Session**.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use app_kernel::{HostId, MetricsSample, MetricsTarget};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    MetricsPollerConfig, MetricsPollerHandle, PooledTransportHandle, spawn_metrics_poller,
};
use tokio::sync::mpsc;

/// Owns the single active low-frequency metrics poller targeting the currently focused **Pane**.
pub struct DesktopMetricsRuntime {
    enabled: bool,
    paused: bool,
    paused_hosts: HashSet<HostId>,
    active_target: Option<MetricsTarget>,
    poller: Option<MetricsPollerHandle>,
    rx_samples: Option<mpsc::Receiver<MetricsSample>>,
    injected_samples: VecDeque<MetricsSample>,
    config: MetricsPollerConfig,
    waker_slot: Arc<Mutex<Option<Waker>>>,
}

impl DesktopMetricsRuntime {
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        Self::with_config(waker_slot, MetricsPollerConfig::default())
    }

    pub fn with_config(waker_slot: Arc<Mutex<Option<Waker>>>, config: MetricsPollerConfig) -> Self {
        Self {
            enabled: true,
            paused: false,
            paused_hosts: HashSet::new(),
            active_target: None,
            poller: None,
            rx_samples: None,
            injected_samples: VecDeque::new(),
            config,
            waker_slot,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn is_polling(&self) -> bool {
        self.poller
            .as_ref()
            .is_some_and(MetricsPollerHandle::is_running)
    }

    /// Updates the poller configuration used for future poller starts (used by fast tests).
    pub fn set_config(&mut self, config: MetricsPollerConfig) {
        self.config = config;
    }

    pub fn active_target(&self) -> Option<&MetricsTarget> {
        self.active_target.as_ref()
    }

    /// One-click enable/disable switch.
    ///
    /// Setting `enabled = false` immediately stops scheduling, aborts and drops any active
    /// [`MetricsPollerHandle`], drops the sample receiver, and discards any buffered samples.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.stop_poller();
            self.injected_samples.clear();
        }
    }

    /// Pauses active polling (e.g. while a **Transport Session** enters `Reconnecting` in #16),
    /// aborting any in-flight Exec task without altering the user's enabled preference.
    pub fn pause(&mut self) {
        self.paused = true;
        self.stop_poller();
    }

    /// Pauses polling for a single reconnecting **Host** without blocking healthy sibling **Hosts**.
    pub fn pause_host(&mut self, host_id: HostId) {
        self.paused_hosts.insert(host_id);
        if self
            .active_target
            .as_ref()
            .is_some_and(|target| target.host_id == host_id)
        {
            self.stop_poller();
        }
    }

    /// Clears a per-**Host** reconnect pause once its **Transport Session** has reconnected.
    pub fn resume_host(&mut self, host_id: HostId) {
        self.paused_hosts.remove(&host_id);
    }

    /// Resumes polling over a freshly authenticated **Transport Session** after reconnect (#16),
    /// always rebinding the poller onto `transport`.
    pub fn resume_with_transport(
        &mut self,
        rt: &tokio::runtime::Handle,
        transport: PooledTransportHandle,
        target: MetricsTarget,
    ) {
        self.paused = false;
        self.paused_hosts.remove(&target.host_id);
        self.stop_poller();
        self.start_for_transport(rt, transport, target);
    }

    /// Starts (or switches) background Exec polling for `target` reusing `transport`.
    ///
    /// No-ops if metrics are disabled or paused, or if the exact same `(pane_id, host_id)` is
    /// already actively polling.
    pub fn start_for_transport(
        &mut self,
        rt: &tokio::runtime::Handle,
        transport: PooledTransportHandle,
        target: MetricsTarget,
    ) {
        if !self.enabled || self.paused || self.paused_hosts.contains(&target.host_id) {
            self.stop_poller();
            return;
        }
        if self.is_polling()
            && self
                .active_target
                .as_ref()
                .is_some_and(|cur| cur.pane_id == target.pane_id && cur.host_id == target.host_id)
        {
            return;
        }

        self.stop_poller();

        let waker_slot = Arc::clone(&self.waker_slot);
        let (handle, rx) = spawn_metrics_poller(
            rt,
            transport,
            Some(target.pane_id),
            self.config,
            move || {
                if let Some(waker) = waker_slot.lock().as_ref() {
                    waker();
                }
            },
        );
        self.active_target = Some(target);
        self.poller = Some(handle);
        self.rx_samples = Some(rx);
    }

    /// Stops and drops the active poller immediately so ZERO further Exec requests are issued.
    pub fn stop_poller(&mut self) {
        if let Some(mut handle) = self.poller.take() {
            handle.stop();
        }
        self.rx_samples = None;
        self.active_target = None;
    }

    /// Non-blocking `Ingest` drain of newly collected [`MetricsSample`]s.
    pub fn drain_samples(&mut self) -> Vec<MetricsSample> {
        let mut out = Vec::new();
        if let Some(rx) = self.rx_samples.as_mut() {
            while let Ok(sample) = rx.try_recv() {
                out.push(sample);
            }
        }
        while let Some(sample) = self.injected_samples.pop_front() {
            out.push(sample);
        }
        if !self.enabled {
            out.clear();
        }
        out
    }

    /// Injects a deterministic [`MetricsSample`] (used by Rune headless UI tests).
    pub fn inject_sample_for_test(&mut self, sample: MetricsSample) {
        if self.enabled {
            self.injected_samples.push_back(sample);
        }
    }
}

impl Drop for DesktopMetricsRuntime {
    fn drop(&mut self) {
        self.stop_poller();
    }
}

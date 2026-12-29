//! Non-blocking desktop **Tunnel** (`-L` / `-R` / `-D`) runtime bridging
//! `ssh_core::TunnelManager` and `SessionPool` on Tokio to the Rune GPU UI thread.
//!
//! Architecture invariants:
//! - Red Line #3: Consumes `TunnelEvent`s from a bounded `tokio::sync::mpsc::Receiver<TunnelEvent>`.
//! - Red Line #4: Strictly non-blocking `try_recv` and `tokio::Handle::spawn` on the Rune UI
//!   thread; zero sync I/O, zero `block_on`, zero `blocking_send`.
//! - Multiplexing: Reuses `ssh_core::SessionPool` so **Tunnel** **Channels** (`direct-tcpip` /
//!   `tcpip-forward`) share the already-authenticated **Transport Session** with zero repeat auth.
//! - Per-`TunnelId` FIFO serialization: rapid edit/restart/stop commands for the same **Tunnel**
//!   execute in strict order without racing, while distinct **Tunnels** run concurrently.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use app_kernel::{HostId, TunnelEvent, TunnelId, TunnelSpec, TunnelStatus};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{PooledTransportHandle, SessionPool, SshConnectConfig, TunnelManager};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

type DirectTransportMap = HashMap<HostId, (tokio::runtime::Handle, PooledTransportHandle)>;

/// Manages live `-L`, `-R`, and `-D` **Tunnels** off the Rune GPU UI thread.
pub struct DesktopTunnelRuntime {
    manager: TunnelManager,
    rx_events: mpsc::Receiver<TunnelEvent>,
    injected_events: VecDeque<TunnelEvent>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    tokio_handle: Option<tokio::runtime::Handle>,
    pool: Option<SessionPool>,
    host_configs: Arc<Mutex<HashMap<HostId, SshConnectConfig>>>,
    direct_transports: Arc<Mutex<DirectTransportMap>>,
    in_flight_starts: HashMap<TunnelId, JoinHandle<()>>,
    in_flight_stops: HashMap<TunnelId, JoinHandle<()>>,
    in_flight_rebinds: HashMap<HostId, JoinHandle<()>>,
    vault_lock_epoch: Arc<AtomicU64>,
}

impl DesktopTunnelRuntime {
    /// Creates an inactive tunnel runtime for loopback/offline hosts (no Tokio threads spawned).
    pub fn new_disconnected(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let (manager, rx_events) = TunnelManager::new(make_wake(Arc::clone(&waker_slot)));
        Self {
            manager,
            rx_events,
            injected_events: VecDeque::new(),
            waker_slot,
            tokio_handle: None,
            pool: None,
            host_configs: Arc::new(Mutex::new(HashMap::new())),
            direct_transports: Arc::new(Mutex::new(HashMap::new())),
            in_flight_starts: HashMap::new(),
            in_flight_stops: HashMap::new(),
            in_flight_rebinds: HashMap::new(),
            vault_lock_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Creates a live tunnel runtime backed by `pool` on `rt` so **Tunnels** reuse active
    /// **Transport Sessions** with zero repeat authentication.
    pub fn new_with_pool(
        rt: tokio::runtime::Handle,
        pool: SessionPool,
        waker_slot: Arc<Mutex<Option<Waker>>>,
    ) -> Self {
        let (manager, rx_events) = TunnelManager::new(make_wake(Arc::clone(&waker_slot)));
        Self {
            manager,
            rx_events,
            injected_events: VecDeque::new(),
            waker_slot,
            tokio_handle: Some(rt),
            pool: Some(pool),
            host_configs: Arc::new(Mutex::new(HashMap::new())),
            direct_transports: Arc::new(Mutex::new(HashMap::new())),
            in_flight_starts: HashMap::new(),
            in_flight_stops: HashMap::new(),
            in_flight_rebinds: HashMap::new(),
            vault_lock_epoch: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Attaches a live Tokio runtime and shared [`SessionPool`] when lazily initialized.
    pub fn attach_pool(&mut self, rt: tokio::runtime::Handle, pool: SessionPool) {
        if self.tokio_handle.is_none() || self.pool.is_none() {
            self.tokio_handle = Some(rt);
            self.pool = Some(pool);
        }
    }

    /// Registers an `SshConnectConfig` so **Tunnels** targeting `config.host_id` can reuse or
    /// acquire the pooled **Transport Session** on demand.
    pub fn register_host_config(&self, config: SshConnectConfig) {
        self.host_configs.lock().insert(config.host_id, config);
    }

    /// Attaches an explicit pooled **Transport Session** for `host_id` (used by tests or direct
    /// transport rebinds).
    pub fn attach_transport(
        &self,
        host_id: HostId,
        rt: tokio::runtime::Handle,
        transport: PooledTransportHandle,
    ) {
        self.direct_transports
            .lock()
            .insert(host_id, (rt, transport));
    }

    /// Returns a reference to the underlying [`TunnelManager`] (e.g., for `#16` reconnect rebind).
    pub fn manager(&self) -> &TunnelManager {
        &self.manager
    }

    /// Rebuilds all previously enabled `-L` / `-R` / `-D` **Tunnels** for `host_id` onto a freshly
    /// re-authenticated **Transport Session** without blocking the Rune UI thread (Red Line #4).
    pub fn rebind_host_transport(
        &mut self,
        host_id: HostId,
        rt: tokio::runtime::Handle,
        transport: PooledTransportHandle,
    ) -> usize {
        {
            let mut direct = self.direct_transports.lock();
            if direct.contains_key(&host_id) {
                direct.insert(host_id, (rt.clone(), transport.clone()));
            }
        }
        let specs = self.manager.enabled_tunnels_for_host(host_id);
        let count = specs.len();
        if count == 0 {
            return 0;
        }
        // Cancel stale start/rebind tasks for tunnels belonging to this host before rebinding
        // cleanly, while allowing any pending stop tasks to complete before re-opening listeners.
        if let Some(prev_rebind) = self.in_flight_rebinds.remove(&host_id) {
            prev_rebind.abort();
        }
        let mut pending_stops = Vec::new();
        for spec in &specs {
            if let Some(prev_start) = self.in_flight_starts.remove(&spec.id) {
                prev_start.abort();
            }
            if let Some(prev_stop) = self.in_flight_stops.remove(&spec.id) {
                pending_stops.push(prev_stop);
            }
            self.manager.reset_starting_to_stopped_nonblocking(spec.id);
        }
        let manager = self.manager.clone();
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);
        let task = rt.spawn(async move {
            for stop in pending_stops {
                let _ = stop.await;
            }
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            let _ = manager.rebind_transport(host_id, transport).await;
        });
        self.in_flight_rebinds.insert(host_id, task);
        count
    }

    /// Non-blocking drain of newly produced `TunnelEvent`s for Phase 1 (`Ingest`).
    pub fn drain_events(&mut self) -> Vec<TunnelEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx_events.try_recv() {
            out.push(ev);
        }
        while let Some(ev) = self.injected_events.pop_front() {
            out.push(ev);
        }
        out
    }

    /// Injects a deterministic [`TunnelEvent`] (used by Rune headless UI tests).
    pub fn inject_event_for_test(&mut self, event: TunnelEvent) {
        self.injected_events.push_back(event);
    }

    /// Records a non-blocking error status event for `tunnel_id` without spawning async work.
    pub fn emit_error(&mut self, tunnel_id: TunnelId, host_id: HostId, reason: String) {
        self.injected_events.push_back(TunnelEvent::StatusChanged {
            tunnel_id,
            host_id,
            status: TunnelStatus::Error(reason),
            effective_bind_port: None,
        });
        self.wake_ui();
    }

    /// Starts (or restarts) `spec` non-blockingly on the background Tokio runtime.
    pub fn start_tunnel(
        &mut self,
        spec: TunnelSpec,
        fallback_config: Option<SshConnectConfig>,
    ) -> bool {
        let tunnel_id = spec.id;
        let host_id = spec.host_id;
        let lock_epoch = self.vault_lock_epoch.load(Ordering::Acquire);
        let vault_lock_epoch = Arc::clone(&self.vault_lock_epoch);

        if let Some((rt, transport)) = self.direct_transports.lock().get(&host_id).cloned() {
            let prev_start = self.in_flight_starts.remove(&tunnel_id);
            let prev_stop = self.in_flight_stops.remove(&tunnel_id);
            let manager = self.manager.clone();
            let task = rt.spawn(async move {
                if let Some(prev) = prev_start {
                    let _ = prev.await;
                }
                if let Some(prev) = prev_stop {
                    let _ = prev.await;
                }
                if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                    return;
                }
                let _ = manager.start_tunnel(spec, transport).await;
            });
            self.in_flight_starts.insert(tunnel_id, task);
            return true;
        }

        let Some(rt) = self.tokio_handle.clone() else {
            self.emit_error(
                tunnel_id,
                host_id,
                "该主机暂无可用的 SSH 连接，请先建立连接后重试".to_owned(),
            );
            return true;
        };
        let Some(pool) = self.pool.clone() else {
            self.emit_error(
                tunnel_id,
                host_id,
                "SSH 连接管理器尚未就绪，请稍后重试".to_owned(),
            );
            return true;
        };
        let cfg = self
            .host_configs
            .lock()
            .get(&host_id)
            .cloned()
            .or(fallback_config);
        let Some(cfg) = cfg else {
            self.emit_error(
                tunnel_id,
                host_id,
                format!("未找到主机 #{} 的 SSH 连接配置", host_id.0),
            );
            return true;
        };

        let prev_start = self.in_flight_starts.remove(&tunnel_id);
        let prev_stop = self.in_flight_stops.remove(&tunnel_id);
        let manager = self.manager.clone();
        let task = rt.spawn(async move {
            if let Some(prev) = prev_start {
                let _ = prev.await;
            }
            if let Some(prev) = prev_stop {
                let _ = prev.await;
            }
            if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                return;
            }
            match pool.acquire_session(&cfg).await {
                Ok(transport) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    let _ = manager.start_tunnel(spec, transport).await;
                }
                Err(err) => {
                    if vault_lock_epoch.load(Ordering::Acquire) != lock_epoch {
                        return;
                    }
                    manager
                        .report_external_error(spec, err.user_message())
                        .await;
                }
            }
        });
        self.in_flight_starts.insert(tunnel_id, task);
        true
    }

    /// Non-blockingly invalidates any in-flight tunnel starts or transport rebinds queued before
    /// a **Vault** lock so pending tasks cannot open listeners or forwards after lock.
    ///
    /// In-flight `stop_tunnel` tasks are intentionally preserved so active local/remote port
    /// teardowns finish releasing cleanly. Any tunnel stranded in `Starting` is immediately reset
    /// to `Stopped`.
    pub fn cancel_all_on_vault_lock_nonblocking(&mut self) {
        self.vault_lock_epoch.fetch_add(1, Ordering::AcqRel);
        for (_, task) in self.in_flight_starts.drain() {
            task.abort();
        }
        for (_, task) in self.in_flight_rebinds.drain() {
            task.abort();
        }
        self.in_flight_stops.retain(|_, task| !task.is_finished());
        self.manager.reset_all_starting_nonblocking();
    }

    /// Stops `tunnel_id` non-blockingly on the background Tokio runtime, releasing its local or
    /// remote port immediately.
    pub fn stop_tunnel(&mut self, tunnel_id: TunnelId) -> bool {
        let rt = self.tokio_handle.clone().or_else(|| {
            self.direct_transports
                .lock()
                .values()
                .next()
                .map(|(h, _)| h.clone())
        });

        if let Some(prev_start) = self.in_flight_starts.remove(&tunnel_id) {
            prev_start.abort();
        }
        self.manager
            .reset_starting_to_stopped_nonblocking(tunnel_id);

        let Some(rt) = rt else {
            return true;
        };

        let prev_stop = self.in_flight_stops.remove(&tunnel_id);
        let manager = self.manager.clone();
        let task = rt.spawn(async move {
            if let Some(prev) = prev_stop {
                let _ = prev.await;
            }
            let _ = manager.stop_tunnel(tunnel_id).await;
        });
        self.in_flight_stops.insert(tunnel_id, task);
        true
    }

    /// Non-blocking teardown of all active **Tunnels** (used on UI exit / `Drop`).
    pub fn stop_all_nonblocking(&mut self) {
        for (_, task) in self.in_flight_starts.drain() {
            task.abort();
        }
        for (_, task) in self.in_flight_rebinds.drain() {
            task.abort();
        }
        for (_, task) in self.in_flight_stops.drain() {
            task.abort();
        }
        self.manager.stop_all_nonblocking();
    }

    fn wake_ui(&self) {
        if let Some(waker) = self.waker_slot.lock().as_ref() {
            waker();
        }
    }
}

impl Drop for DesktopTunnelRuntime {
    fn drop(&mut self) {
        self.stop_all_nonblocking();
    }
}

fn make_wake(waker_slot: Arc<Mutex<Option<Waker>>>) -> impl Fn() + Send + Sync + 'static {
    move || {
        if let Some(waker) = waker_slot.lock().as_ref() {
            waker();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[test]
    fn vault_lock_aborts_pending_starts_and_rebinds_without_aborting_in_flight_stops() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio rt");
        let waker = Arc::new(Mutex::new(None));
        let mut tunnel_rt = DesktopTunnelRuntime::new_disconnected(waker);

        let start_completed = Arc::new(AtomicBool::new(false));
        let rebind_completed = Arc::new(AtomicBool::new(false));
        let stop_completed = Arc::new(AtomicBool::new(false));

        let sc = Arc::clone(&start_completed);
        tunnel_rt.in_flight_starts.insert(
            TunnelId(1),
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                sc.store(true, Ordering::Release);
            }),
        );
        let rc = Arc::clone(&rebind_completed);
        tunnel_rt.in_flight_rebinds.insert(
            HostId(1),
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                rc.store(true, Ordering::Release);
            }),
        );
        let stc = Arc::clone(&stop_completed);
        tunnel_rt.in_flight_stops.insert(
            TunnelId(2),
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(30)).await;
                stc.store(true, Ordering::Release);
            }),
        );

        let epoch_before = tunnel_rt.vault_lock_epoch.load(Ordering::Acquire);
        tunnel_rt.cancel_all_on_vault_lock_nonblocking();

        assert_eq!(
            tunnel_rt.vault_lock_epoch.load(Ordering::Acquire),
            epoch_before + 1
        );
        assert!(tunnel_rt.in_flight_starts.is_empty());
        assert!(tunnel_rt.in_flight_rebinds.is_empty());
        assert_eq!(
            tunnel_rt.in_flight_stops.len(),
            1,
            "in-flight stop_tunnel teardown must NOT be aborted by Vault lock"
        );

        rt.block_on(async {
            tokio::time::sleep(Duration::from_millis(120)).await;
        });
        assert!(!start_completed.load(Ordering::Acquire));
        assert!(!rebind_completed.load(Ordering::Acquire));
        assert!(
            stop_completed.load(Ordering::Acquire),
            "in-flight stop task must finish releasing listeners cleanly"
        );
    }
}

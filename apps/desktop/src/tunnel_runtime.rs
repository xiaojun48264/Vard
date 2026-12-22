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
    in_flight: HashMap<TunnelId, JoinHandle<()>>,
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
            in_flight: HashMap::new(),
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
            in_flight: HashMap::new(),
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
        // Cancel stale start tasks for tunnels belonging to this host before rebinding cleanly.
        for spec in &specs {
            if let Some(prev) = self.in_flight.remove(&spec.id) {
                prev.abort();
            }
        }
        let manager = self.manager.clone();
        rt.spawn(async move {
            let _ = manager.rebind_transport(host_id, transport).await;
        });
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

        if let Some((rt, transport)) = self.direct_transports.lock().get(&host_id).cloned() {
            let prev = self.in_flight.remove(&tunnel_id);
            let manager = self.manager.clone();
            let task = rt.spawn(async move {
                if let Some(prev) = prev {
                    let _ = prev.await;
                }
                let _ = manager.start_tunnel(spec, transport).await;
            });
            self.in_flight.insert(tunnel_id, task);
            return true;
        }

        let Some(rt) = self.tokio_handle.clone() else {
            self.emit_error(
                tunnel_id,
                host_id,
                "no active SSH transport session available for this Host".to_owned(),
            );
            return true;
        };
        let Some(pool) = self.pool.clone() else {
            self.emit_error(
                tunnel_id,
                host_id,
                "SSH session pool is not initialized".to_owned(),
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
                format!("no SSH connection config found for Host #{}", host_id.0),
            );
            return true;
        };

        let prev = self.in_flight.remove(&tunnel_id);
        let manager = self.manager.clone();
        let task = rt.spawn(async move {
            if let Some(prev) = prev {
                let _ = prev.await;
            }
            match pool.acquire_session(&cfg).await {
                Ok(transport) => {
                    let _ = manager.start_tunnel(spec, transport).await;
                }
                Err(err) => {
                    manager.report_external_error(spec, err.to_string()).await;
                }
            }
        });
        self.in_flight.insert(tunnel_id, task);
        true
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

        let Some(rt) = rt else {
            self.manager.stop_all_nonblocking();
            return true;
        };

        if let Some(prev) = self.in_flight.remove(&tunnel_id) {
            prev.abort();
        }
        let manager = self.manager.clone();
        let task = rt.spawn(async move {
            let _ = manager.stop_tunnel(tunnel_id).await;
        });
        self.in_flight.insert(tunnel_id, task);
        true
    }

    /// Non-blocking teardown of all active **Tunnels** (used on UI exit / `Drop`).
    pub fn stop_all_nonblocking(&mut self) {
        for (_, task) in self.in_flight.drain() {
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
